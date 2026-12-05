"""The proxy images and what each one can do (specs/01-pq-proxy-images.md).

The tests read this table. It says which rows of the profile matrix apply to
an image, and which limit the image states.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from pqtk_harness import names

AES256 = "TLS_AES_256_GCM_SHA384"
AES128 = "TLS_AES_128_GCM_SHA256"
ALL_PROFILES = ("compat", "pq-required", "cnsa")


@dataclass(frozen=True)
class ImageSpec:
    """One proxy image on one upstream release line."""

    proxy: str
    """The proxy name: a target of ``images/Dockerfile`` and a key of ``[servers]``."""
    build_arg: str
    """The Dockerfile argument that holds the base image."""
    base_pin: str
    """The key of the base image in ``versions.env``."""
    variant: str = ""
    """Empty for the first release line; a name for the other one."""
    profiles: tuple[str, ...] = ALL_PROFILES
    """The profiles that the image can apply. It refuses the others."""
    limits_tls13_ciphers: bool = True
    """False: the proxy accepts AES-128 in TLS 1.3 and the image says so."""
    default_cipher: str = AES256
    """The TLS 1.3 suite that a default OpenSSL 3.5 client gets."""
    logs_group: bool = True
    """False: the access log line has ``"tls_group": null``."""
    tls13_log_name: str = "TLSv1.3"
    """The spelling of TLS 1.3 in the access log."""
    p384_log_name: str = "secp384r1"
    """The spelling of secp384r1 in the access log."""
    modes: tuple[str, ...] = ("http",)
    reload: bool = False
    binaries: tuple[str, ...] = ()
    """Files that must equal the files of the official image (IMG-R1)."""
    version_pattern: str = ""
    """A regular expression for the proxy version and the TLS library in the status line."""
    fips: bool = False
    """True: the FIPS variant (IMG-R20). It holds the OpenSSL FIPS Provider."""

    @property
    def id(self) -> str:
        return "-".join(part for part in (self.proxy, self.variant, self.suffix) if part)

    @property
    def suffix(self) -> str:
        """The last part of the id and of the release tag: ``fips`` or empty."""
        return "fips" if self.fips else ""

    @property
    def target(self) -> str:
        """The target of ``images/Dockerfile``."""
        return self.proxy + ("-fips" if self.fips else "")

    @property
    def name(self) -> str:
        return names.image_name(self.proxy)

    @property
    def tag(self) -> str:
        return names.image_tag(self.proxy, "-".join(p for p in (self.variant, self.suffix) if p))

    @property
    def check_flags(self) -> list[str]:
        """The ``check`` arguments that the image self-test uses."""
        return [] if self.limits_tls13_ciphers else ["--allow-aes128-tls13"]


_OPENSSL_LIBS = ("/usr/lib/*-linux-gnu/libssl.so.3", "/usr/lib/*-linux-gnu/libcrypto.so.3")
_NGINX = {
    "proxy": "nginx",
    "build_arg": "NGINX_IMAGE",
    "modes": ("http", "tcp"),
    "reload": True,
    "binaries": ("/usr/sbin/nginx", *_OPENSSL_LIBS),
    "version_pattern": r"nginx/\d+\.\d+\.\d+, OpenSSL 3\.5\.\d+",
}
_HAPROXY = {
    "proxy": "haproxy",
    "build_arg": "HAPROXY_IMAGE",
    "modes": ("http", "tcp"),
    "reload": True,
    "p384_log_name": "SECP384R1",
    "binaries": ("/usr/local/sbin/haproxy", *_OPENSSL_LIBS),
    "version_pattern": r"HAProxy \d+\.\d+\.\d+\S*, OpenSSL 3\.5\.\d+",
}

NGINX = ImageSpec(base_pin="NGINX_IMAGE", **_NGINX)  # type: ignore[arg-type]
NGINX_STABLE = ImageSpec(base_pin="NGINX_STABLE_IMAGE", variant="stable", **_NGINX)  # type: ignore[arg-type]
HAPROXY = ImageSpec(base_pin="HAPROXY_IMAGE", **_HAPROXY)  # type: ignore[arg-type]
HAPROXY_LTS = ImageSpec(base_pin="HAPROXY_LTS_IMAGE", variant="lts", **_HAPROXY)  # type: ignore[arg-type]
CADDY = ImageSpec(
    proxy="caddy",
    build_arg="CADDY_IMAGE",
    base_pin="CADDY_IMAGE",
    profiles=("compat", "pq-required"),
    limits_tls13_ciphers=False,
    default_cipher=AES128,
    logs_group=False,
    tls13_log_name="tls1.3",
    binaries=("/usr/bin/caddy",),
    version_pattern=r"Caddy \d+\.\d+\.\d+, Go \d+\.\d+(\.\d+)? crypto/tls",
)
ENVOY = ImageSpec(
    proxy="envoy",
    build_arg="ENVOY_IMAGE",
    base_pin="ENVOY_IMAGE",
    profiles=("compat", "pq-required"),
    limits_tls13_ciphers=False,
    p384_log_name="P-384",
    binaries=("/usr/local/bin/envoy",),
    version_pattern=r"Envoy \d+\.\d+\.\d+, BoringSSL",
)

FIPS_MODULE = "OpenSSL FIPS Provider 3.5.9"
"""The module of the FIPS variants: CMVP certificate 5586."""


def _fips(spec: ImageSpec) -> ImageSpec:
    """The FIPS variant of one release line: the same image plus the module."""
    module = FIPS_MODULE.replace(".", r"\.")
    pattern = rf"{spec.version_pattern}, {module} in FIPS mode"
    return replace(spec, fips=True, version_pattern=pattern)


NGINX_FIPS = _fips(NGINX)
NGINX_STABLE_FIPS = _fips(NGINX_STABLE)
HAPROXY_FIPS = _fips(HAPROXY)
HAPROXY_LTS_FIPS = _fips(HAPROXY_LTS)

# One image per proxy: the first release line.
IMAGES = (NGINX, HAPROXY, CADDY, ENVOY)
# The FIPS variants. One per proxy, then the other release lines.
FIPS_IMAGES = (NGINX_FIPS, HAPROXY_FIPS)
ALL_FIPS_IMAGES = (NGINX_FIPS, NGINX_STABLE_FIPS, HAPROXY_FIPS, HAPROXY_LTS_FIPS)
# Every release line and every variant. The profile matrix runs on all of them.
ALL_IMAGES = (NGINX, NGINX_STABLE, HAPROXY, HAPROXY_LTS, CADDY, ENVOY, *ALL_FIPS_IMAGES)


def by_id(image_id: str) -> ImageSpec:
    """Find one image by its id, for example ``nginx-stable``."""
    for spec in ALL_IMAGES:
        if spec.id == image_id:
            return spec
    raise KeyError(image_id)
