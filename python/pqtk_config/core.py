"""Makes the TLS config fragment for one server, version, TLS library, and profile."""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field

from pqtk_config import data, names, versions

STALE_DAYS = 90
FORMATS = ("fragment", "full")
FULL_SERVERS = ("envoy", "traefik")
TLS13 = "1.3"
TLS12 = "1.2"


class Refusal(Exception):
    """The tool cannot make a correct fragment for this request. The text says why."""


@dataclass(frozen=True)
class Fragment:
    """The result of ``generate``."""

    server: str
    server_version: str
    tls_lib: str
    tls_lib_version: str
    profile: str
    format: str
    text: str
    """The fragment, or all files of a full config in one text."""
    files: dict[str, str]
    """File name to content. One entry for a fragment; more for a full Traefik config."""
    groups: str
    """The group list, in the server's spelling and syntax."""
    ciphers_tls13: str
    ciphers_tls12: str
    classical_groups: list[str]
    omitted_groups: list[str]
    verified: bool
    """False when a version is below the tested range."""
    warnings: list[str] = field(default_factory=list)
    verify_command: str = ""
    data_date: str = ""
    tool_version: str = ""


@dataclass(frozen=True)
class _Lists:
    groups: str
    first_tier: list[str]
    all_groups: list[str]
    classical: list[str]
    omitted: list[str]
    ciphers13: list[str]
    ciphers12: list[str]


def resolve_lists(
    support: data.Support,
    server: data.Server,
    profile: data.Profile,
    fallback: list[str] | None,
) -> _Lists:
    """The group and cipher lists, in the spelling of the server. The same rules
    as `pqtk-probe profile --server` (GEN-R18)."""
    if not server.tls13_ciphers and not profile.aes128_waiver:
        raise Refusal(
            f"{server.display} cannot limit the TLS 1.3 cipher suites, "
            f"and the profile {profile.name} permits no AES-128 suite"
        )
    if fallback is not None:
        if not any(profile.setting_tiers):
            raise Refusal(f"the profile {profile.name} has no fallback tier to override")
        for group in fallback:
            if group not in support.group_class:
                raise Refusal(f"unknown group: {group}")
            if support.group_class[group] != "classical":
                raise Refusal(f"the fallback list takes classical groups only; {group} is not one")
            if server.spell(group) is None:
                raise Refusal(f"{server.display} does not support the group {group}")
    tiers: list[list[str]] = []
    omitted: list[str] = []
    classical: list[str] = []
    for index, (tier, setting) in enumerate(zip(profile.tiers, profile.setting_tiers, strict=True)):
        wanted = list(fallback) if setting and fallback is not None else list(tier)
        spelled = []
        for group in wanted:
            name = server.spell(group)
            if name is None:
                omitted.append(group)
                continue
            spelled.append(name)
            if support.group_class[group] == "classical":
                classical.append(group)
        if index == 0 and not spelled:
            # GEN-R14: never render an empty first tier.
            raise Refusal(
                f"{server.display} supports no group of the first tier of the profile "
                f"{profile.name} ({', '.join(tier)})"
            )
        if spelled:
            tiers.append(spelled)
    separator = server.tier_separator or ":"
    ciphers13 = [c for c in profile.ciphers if support.cipher_tls[c] == TLS13]
    ciphers12 = [c for c in profile.ciphers if support.cipher_tls[c] == TLS12]
    if server.cipher_names == "openssl":
        ciphers12 = [support.cipher_openssl[c] for c in ciphers12]
    return _Lists(
        groups=separator.join(":".join(tier) for tier in tiers),
        first_tier=tiers[0],
        all_groups=[group for tier in tiers for group in tier],
        classical=classical,
        omitted=omitted,
        ciphers13=ciphers13,
        ciphers12=ciphers12,
    )


def _check_versions(
    server: data.Server, server_version: str, lib: str, lib_version: str
) -> list[str]:
    """Refuse a library that cannot do it. Return "not verified" warnings."""
    try:
        versions.parse_version(server_version)
        versions.parse_version(lib_version)
    except ValueError as error:
        raise Refusal(str(error)) from None
    requirement = next((r for r in server.requires if r.lib == lib), None)
    if requirement is None:
        known = ", ".join(r.lib for r in server.requires)
        raise Refusal(
            f"{server.display} with the TLS library {lib} is not in the support data. "
            f"The data has: {known}"
        )
    if requirement.minimum and not versions.at_least(lib_version, requirement.minimum):
        # GEN-R2: name the minimum version.
        raise Refusal(
            f"{lib} {lib_version} has no hybrid group. {server.display} needs "
            f"{lib} >={requirement.minimum} for post-quantum key exchange. Upgrade {lib} first."
        )
    warnings = []
    if not versions.in_range(lib_version, requirement.versions):
        warnings.append(
            f"not verified: {lib} {lib_version} is not in the tested range "
            f"({requirement.versions}). The fragment can fail. Test it with the verify command."
        )
    if not versions.in_range(server_version, server.versions):
        warnings.append(
            f"not verified: {server.display} {server_version} is not in the tested range "
            f"({server.versions}). The fragment can fail. Test it with the verify command."
        )
    return warnings


# -- Renderers. Each returns the body lines of the fragment, with no header. --


def _nginx(lists: _Lists, tls12: bool) -> list[str]:
    lines = [
        "# Put these lines in the `http` block. nginx ignores `ssl_ecdh_curve` in a",
        "# `server` block that is not the default server of its listen socket (tested).",
        "ssl_protocols TLSv1.2 TLSv1.3;" if tls12 else "ssl_protocols TLSv1.3;",
        f"ssl_ecdh_curve {lists.groups};",
        f"ssl_conf_command Ciphersuites {':'.join(lists.ciphers13)};",
    ]
    if tls12:
        lines.append(f"ssl_ciphers {':'.join(lists.ciphers12)};")
    lines += [
        "ssl_prefer_server_ciphers on;",
        f"# The negotiated group of each connection: one JSON line that {names.MONITOR_BIN} reads.",
        "# Use it with: access_log <file> pqtk_json;",
        *NGINX_LOG_FORMAT,
    ]
    return lines


def _haproxy(lists: _Lists, tls12: bool) -> list[str]:
    version = "TLSv1.2" if tls12 else "TLSv1.3"
    lines = [
        "# Put these lines in the `global` section.",
        f"    ssl-default-bind-options ssl-min-ver {version}",
        f"    ssl-default-bind-curves {lists.groups}",
        f"    ssl-default-bind-ciphersuites {':'.join(lists.ciphers13)}",
    ]
    if tls12:
        lines.append(f"    ssl-default-bind-ciphers {':'.join(lists.ciphers12)}")
    lines += [
        f"# The negotiated group of each connection: one JSON line that {names.MONITOR_BIN} reads.",
        "# Put these two lines in the frontend (mode http):",
        *(f"#     {line}" for line in HAPROXY_LOG_LINES),
    ]
    return lines


def _apache(lists: _Lists, tls12: bool) -> list[str]:
    lines = [
        "# Put these lines in the server config, outside every <VirtualHost>.",
        "SSLProtocol -all +TLSv1.2 +TLSv1.3" if tls12 else "SSLProtocol -all +TLSv1.3",
        f"SSLOpenSSLConfCmd Groups {lists.groups}",
        f"SSLCipherSuite TLSv1.3 {':'.join(lists.ciphers13)}",
    ]
    if tls12:
        lines.append(f"SSLCipherSuite {':'.join(lists.ciphers12)}")
    lines.append("SSLHonorCipherOrder on")
    return lines


def _caddy(lists: _Lists, tls12: bool) -> list[str]:
    lines = [
        "# Put these lines in the `tls` block of the site.",
        "protocols tls1.2 tls1.3" if tls12 else "protocols tls1.3",
        f"curves {' '.join(lists.all_groups)}",
    ]
    if tls12:
        lines.append(f"ciphers {' '.join(lists.ciphers12)}")
    return lines


def _traefik_options(lists: _Lists, tls12: bool) -> list[str]:
    lines = [
        "tls:",
        "  options:",
        "    # Use the name `default`. Traefik applies another name only to a client that",
        "    # sends a server name from a `Host` rule; every other client gets `default` (tested).",
        "    default:",
        f"      minVersion: {'VersionTLS12' if tls12 else 'VersionTLS13'}",
        f"      curvePreferences: [{', '.join(lists.all_groups)}]",
    ]
    if tls12:
        lines.append("      cipherSuites:")
        lines += [f"        - {suite}" for suite in lists.ciphers12]
    return lines


def _traefik(lists: _Lists, tls12: bool) -> list[str]:
    return [
        "# Put this object in the dynamic configuration (the file provider).",
        *_traefik_options(lists, tls12),
    ]


def _envoy_params(lists: _Lists, tls12: bool, indent: str) -> list[str]:
    lines = [
        f"{indent}tls_params:",
        f"{indent}  tls_minimum_protocol_version: {'TLSv1_2' if tls12 else 'TLSv1_3'}",
        f"{indent}  tls_maximum_protocol_version: TLSv1_3",
        f"{indent}  ecdh_curves: [{', '.join(lists.all_groups)}]",
    ]
    if tls12:
        lines.append(f"{indent}  cipher_suites: [{', '.join(lists.ciphers12)}]")
    return lines


def _envoy(lists: _Lists, tls12: bool) -> list[str]:
    return [
        "# Put this object in `common_tls_context` of the DownstreamTlsContext.",
        "# Without `ecdh_curves`, Envoy offers no hybrid group (tested).",
        *_envoy_params(lists, tls12, ""),
        f"# The negotiated group of each connection: one JSON line that {names.MONITOR_BIN} reads.",
        "# Put this object in `log_format` of an access logger:",
        "#     json_format:",
        *(f"#       {line}" for line in ENVOY_LOG_FIELDS),
    ]


# The access log line of specs/01-pq-proxy-images.md, for a stock proxy. The
# monitor reads this format. `service` is the host name of the server.
NGINX_LOG_FORMAT = [
    "log_format pqtk_json escape=json",
    """    '{"time":"$time_iso8601","service":"$hostname","client_addr":"$remote_addr",'""",
    """    '"tls_version":"$ssl_protocol","tls_group":"$ssl_curve","tls_cipher":"$ssl_cipher",'""",
    """    '"method":"$request_method","path":"$uri","status":$status}';""",
]
HAPROXY_LOG_LINES = [
    "http-request set-var(txn.pqtk_path) path",
    """log-format '{"time":"%[date,utime(%Y-%m-%dT%H:%M:%SZ)]","service":"%H","""
    """"client_addr":"%ci","tls_version":"%sslv","tls_group":"%[ssl_fc_curve]","""
    """"tls_cipher":"%sslc","method":"%HM","""
    """"path":"%[var(txn.pqtk_path),json(utf8s)]","status":%ST}'""",
]
ENVOY_LOG_FIELDS = [
    'time: "%START_TIME(%Y-%m-%dT%H:%M:%SZ)%"',
    'service: "%HOSTNAME%"',
    'client_addr: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"',
    'tls_version: "%DOWNSTREAM_TLS_VERSION%"',
    'tls_group: "%DOWNSTREAM_TLS_GROUP%"',
    'tls_cipher: "%DOWNSTREAM_TLS_CIPHER%"',
    'method: "%REQ(:METHOD)%"',
    'path: "%PATH(NQ)%"',
    'status: "%RESPONSE_CODE%"',
]

_RENDERERS = {
    "nginx": _nginx,
    "haproxy": _haproxy,
    "apache": _apache,
    "caddy": _caddy,
    "traefik": _traefik,
    "envoy": _envoy,
}


def _envoy_full(lists: _Lists, tls12: bool, cert: str, key: str, host: str, port: str) -> str:
    params = "\n".join(_envoy_params(lists, tls12, "                "))
    log_fields = "\n".join(f"                          {line}" for line in ENVOY_LOG_FIELDS)
    return f"""static_resources:
  listeners:
    - name: tls
      address: {{ socket_address: {{ address: 0.0.0.0, port_value: 8443 }} }}
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
{params}
                tls_certificates:
                  - certificate_chain: {{ filename: {cert} }}
                    private_key: {{ filename: {key} }}
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: tls
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format:
                        json_format:
{log_fields}
                route_config:
                  virtual_hosts:
                    - name: all
                      domains: ["*"]
                      routes:
                        - match: {{ prefix: / }}
                          route: {{ cluster: backend }}
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: backend
      type: STRICT_DNS
      connect_timeout: 5s
      load_assignment:
        cluster_name: backend
        endpoints:
          - lb_endpoints:
              - endpoint: {{ address: {{ socket_address: {{ address: {host}, port_value: {port} }} }} }}
"""  # noqa: E501


def _traefik_full(lists: _Lists, tls12: bool, cert: str, key: str, backend: str) -> dict[str, str]:
    static = """entryPoints:
  websecure:
    address: ":8443"
providers:
  file:
    filename: /etc/traefik/dynamic.yaml
"""
    options = "\n".join(_traefik_options(lists, tls12)[1:])
    dynamic = f"""tls:
  certificates:
    - certFile: {cert}
      keyFile: {key}
{options}
http:
  routers:
    all:
      rule: PathPrefix(`/`)
      entryPoints: [websecure]
      service: backend
      tls: {{}}
  services:
    backend:
      loadBalancer:
        servers:
          - url: http://{backend}
"""
    return {"traefik.yaml": static, "dynamic.yaml": dynamic}


_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/@[]-")


def _unprotected(tls12: bool) -> str:
    """What a fallback connection lacks (GEN-R20). No condition, and no future event."""
    who = (
        "These connections, and every TLS 1.2 connection, have"
        if tls12
        else "These connections have"
    )
    return f"{who} no protection against an attack on classical key exchange."


def _safe(name: str, value: str) -> str:
    """A value that goes into a config: a small set of characters only."""
    if not value or not set(value) <= _SAFE:
        raise Refusal(f"{name} has a character that is not permitted: {value!r}")
    return value


def generate(
    server: str,
    version: str,
    lib: str,
    lib_version: str,
    profile: str,
    *,
    fallback: list[str] | None = None,
    fmt: str = "fragment",
    cert: str = "/certs/tls.crt",
    key: str = "/certs/tls.key",
    backend: str = "127.0.0.1:8080",
    today: datetime.date | None = None,
    support: data.Support | None = None,
) -> Fragment:
    """Make the TLS fragment (GEN-R12). Raise ``Refusal`` when no correct fragment exists.

    ``fallback`` replaces the classical fallback list of the profile.
    ``fmt`` is ``fragment`` or ``full``; ``full`` exists for Envoy and Traefik
    and takes ``cert``, ``key``, and ``backend`` (host:port).
    """
    from pqtk_config import __version__

    loaded = support or data.load()
    try:
        entry = loaded.server(server)
        policy = loaded.profile(profile)
    except data.DataError as error:
        raise Refusal(str(error)) from None
    if fmt not in FORMATS:
        raise Refusal(f"unknown format: {fmt}")
    if fmt == "full" and server not in FULL_SERVERS:
        raise Refusal(
            f"the full format exists for {' and '.join(FULL_SERVERS)} only. "
            f"For {entry.display} the tool makes the TLS fragment."
        )
    warnings = _check_versions(entry, version, lib, lib_version)
    lists = resolve_lists(loaded, entry, policy, fallback)
    tls12 = policy.min_tls == TLS12

    if lists.omitted:
        warnings.append(
            f"{entry.display} does not support {', '.join(lists.omitted)}. "
            "The fragment omits each of them."
        )
    if lists.classical:
        warnings.append(
            f"classical fallback is ON ({', '.join(lists.classical)}). " + _unprotected(tls12)
        )
    if not entry.tls13_ciphers:
        warnings.append(
            f"{entry.display} accepts TLS_AES_128_GCM_SHA256 in TLS 1.3, and no setting changes "
            "that. The fragment sets the cipher list for TLS 1.2 only."
        )
    if entry.log_variable is None:
        warnings.append(f"{entry.display} cannot log the negotiated group.")
    age = ((today or datetime.date.today()) - entry.verified).days
    if age > STALE_DAYS:
        warnings.append(
            f"the support data for {entry.display} is {age} days old "
            f"(verified {entry.verified.isoformat()}). Check for a newer version of this tool."
        )
    if policy.note:
        warnings.append(policy.note)

    header = [
        f"# {names.TOOL} {__version__}, profile {profile}, data {loaded.data_date}.",
        f"# For {entry.display} {version} with {lib} {lib_version}.",
    ]
    if lists.classical:
        header.append(
            f"# Classical fallback is ON ({', '.join(lists.classical)}). " + _unprotected(tls12)
        )
    head = "\n".join(header) + "\n"

    if fmt == "full":
        _safe("cert", cert)
        _safe("key", key)
        _safe("backend", backend)
        host, _, port = backend.rpartition(":")
        if not host or not port.isdigit():
            raise Refusal(f"backend must be host:port. It is {backend!r}.")
        if server == "envoy":
            files = {"envoy.yaml": head + _envoy_full(lists, tls12, cert, key, host, port)}
        else:
            files = {
                name: head + text
                for name, text in _traefik_full(lists, tls12, cert, key, backend).items()
            }
    else:
        body = "\n".join(_RENDERERS[server](lists, tls12)) + "\n"
        files = {f"{server}-tls-fragment": head + body}

    if len(files) == 1:
        text = next(iter(files.values()))
    else:
        text = "\n".join(f"# ---- file: {name} ----\n{content}" for name, content in files.items())

    flags = "" if entry.tls13_ciphers else " --allow-aes128-tls13"
    return Fragment(
        server=server,
        server_version=version,
        tls_lib=lib,
        tls_lib_version=lib_version,
        profile=profile,
        format=fmt,
        text=text,
        files=files,
        groups=lists.groups,
        ciphers_tls13=":".join(lists.ciphers13) if entry.tls13_ciphers else "",
        ciphers_tls12=":".join(lists.ciphers12),
        classical_groups=lists.classical,
        omitted_groups=lists.omitted,
        verified=not any(w.startswith("not verified") for w in warnings),
        warnings=warnings,
        verify_command=f"{names.PROBE_BIN} check <host:port> --profile {profile}{flags}",
        data_date=loaded.data_date,
        tool_version=__version__,
    )
