"""The `pqtk-config` command line, `detect`, and the matrix page.

Covers GEN-R4, GEN-R5 (the parsers), GEN-R8, GEN-R16 (the ssh argument list), and plan M4.10.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from pqtk_config import cli, data, detect, matrix
from pqtk_harness.versions import REPO_ROOT

SCHEMA = json.loads((REPO_ROOT / "schemas" / "config-fragment-v1.schema.json").read_text())
NGINX = ["--server", "nginx", "--server-version", "1.31.10", "--tls-lib", "openssl",
         "--tls-lib-version", "3.5.9"]  # fmt: skip
ENVOY = ["--server", "envoy", "--server-version", "1.39.6", "--tls-lib", "boringssl",
         "--tls-lib-version", "1"]  # fmt: skip


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    try:
        code = cli.main(list(argv))
    except SystemExit as stop:  # argparse ends the program for a usage error
        code = int(stop.code or 0)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def valid(document: dict[str, Any]) -> dict[str, Any]:
    Draft202012Validator.check_schema(SCHEMA)
    Draft202012Validator(SCHEMA).validate(document)
    return document


def test_generate_prints_the_fragment_on_stdout_and_the_rest_on_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, err = run(capsys, "generate", *NGINX, "--profile", "compat")
    assert code == 0
    assert "ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768/secp384r1;" in out
    assert "warning" not in out
    assert (
        "pqtk-config: warning: classical fallback is ON (secp384r1). These connections, and every "
        "TLS 1.2 connection, have no protection against an attack on classical key exchange."
    ) in err
    assert "pqtk-config: verify the result: pqtk-probe check <host:port> --profile compat" in err


def test_a_refusal_has_exit_code_1_and_names_the_minimum(
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = ["--server", "nginx", "--server-version", "1.24.0", "--tls-lib", "openssl",
            "--tls-lib-version", "3.0.13"]  # fmt: skip
    code, out, err = run(capsys, "generate", *args)
    assert code == 1
    assert out == ""
    assert "refused: openssl 3.0.13 has no hybrid group" in err
    assert ">=3.5.0" in err
    code, out, _ = run(capsys, "generate", *args, "--format", "json")
    assert code == 1
    assert valid(json.loads(out))["refused"] is True


def test_json_output_matches_the_schema(capsys: pytest.CaptureFixture[str]) -> None:
    """GEN-R8."""
    code, out, _ = run(capsys, "generate", *NGINX, "--profile", "pq-required", "--format", "json")
    assert code == 0
    document = valid(json.loads(out))
    assert document["groups"] == "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
    assert document["verified"] is True
    assert document["verify_command"] == "pqtk-probe check <host:port> --profile pq-required"
    code, out, _ = run(capsys, "generate", *ENVOY, "--format", "json", "--full")
    assert valid(json.loads(out))["format"] == "full"


def test_the_full_format_and_its_options(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(
        capsys,
        "generate",
        *ENVOY,
        "--format",
        "full",
        "--backend",
        "app:9000",
        "--cert",
        "/c/a.crt",
    )
    assert code == 0
    assert "address: app, port_value: 9000" in out
    assert "certificate_chain: { filename: /c/a.crt }" in out
    code, _, err = run(capsys, "generate", *NGINX, "--format", "full")
    assert code == 1
    assert "the full format exists for envoy and traefik only" in err


def test_the_fallback_option(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(capsys, "generate", *NGINX, "--profile", "compat", "--fallback-groups", "")
    assert code == 0
    assert "ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768;" in out
    assert "fallback" not in err


def test_the_stale_data_warning_with_a_fixed_date(capsys: pytest.CaptureFixture[str]) -> None:
    """GEN-R4."""
    _, _, err = run(capsys, "generate", *NGINX, "--today", "2027-06-01")
    assert "the support data for nginx is 179 days old (verified 2026-12-04)" in err
    _, _, err = run(capsys, "generate", *NGINX, "--today", "2026-12-05")
    assert "days old" not in err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["generate"],
        ["generate", "--server", "nginx"],
        ["generate", *NGINX, "--format", "xml"],
        ["frobnicate"],
        ["detect", "--ssh-config", "cfg"],
        ["detect", "--ssh", "-oProxyCommand=id"],
    ],
)
def test_a_usage_error_has_exit_code_64(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    code, out, _ = run(capsys, *argv)
    assert code == 64
    assert out == ""


def test_explain(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "explain", "x25519mlkem768")
    assert code == 0
    assert out.startswith("X25519MLKEM768: hybrid\n")
    assert "RFC 10024" in out
    assert "Profiles: compat, pq-required" in out
    code, out, _ = run(capsys, "explain", "secp384r1")
    assert "classical" in out
    assert "No protection against a quantum computer" in out
    assert run(capsys, "explain", "rot13")[0] == 1


def test_every_group_of_a_profile_has_an_explanation() -> None:
    support = data.load()
    for profile in support.profiles.values():
        for group in (g for tier in profile.tiers for g in tier):
            assert group in support.explain, group


def test_matrix(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "matrix")
    assert code == 0
    lines = out.splitlines()
    assert len(lines) == 7
    assert lines[0].startswith("Server")
    assert "refused" in next(line for line in lines if line.startswith("Caddy"))
    code, out, _ = run(capsys, "matrix", "--format", "json")
    assert json.loads(out)["servers"][0]["server"] == "nginx"


def test_the_matrix_page_in_docs_is_current() -> None:
    """Plan M4.10: the page builds from `support.toml`."""
    page = REPO_ROOT / "docs" / "support-matrix.html"
    expected = matrix.page(data.load())
    assert page.is_file(), "run: uv run pqtk-config matrix --format html > docs/support-matrix.html"
    assert page.read_text() == expected
    assert "<script" not in expected
    assert "http://" not in expected and "https://" not in expected


# -- detect: the parsers, with output from the official images ----------------

OUTPUTS: dict[tuple[str, ...], str] = {
    ("nginx", "-V"): (
        "nginx version: nginx/1.31.10\nbuilt by gcc 14.2.0 (Debian 14.2.0-19)\n"
        "built with OpenSSL 3.5.9 29 Sep 2026\nTLS SNI support enabled\n"
    ),
    ("haproxy", "-vv"): (
        "HAProxy version 3.3.19-0cd243e 2026/11/26 - https://haproxy.org/\n"
        "Built with SSL library version : OpenSSL 3.5.9 29 Sep 2026\n"
        "Running on SSL library version : OpenSSL 3.5.9 29 Sep 2026\n"
    ),
    ("caddy", "version"): "v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=\n",
    ("caddy", "build-info"): "go\tgo1.27.3\npath\tcaddy\nmod\tcaddy\t(devel)\t\n",
    ("httpd", "-v"): "Server version: Apache/2.4.71 (Unix)\nServer built:   Nov 30 2026\n",
    ("openssl", "version"): "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)\n",
}


def fake(available: set[str]) -> detect.Runner:
    def run_command(command: Sequence[str]) -> str | None:
        return OUTPUTS.get(tuple(command)) if command[0] in available else None

    return run_command


def test_detect_reads_each_server() -> None:
    found = detect.detect(fake({"nginx", "haproxy", "caddy", "httpd", "openssl"}))
    assert [(f.server, f.server_version, f.tls_lib, f.tls_lib_version) for f in found] == [
        ("nginx", "1.31.10", "openssl", "3.5.9"),
        ("haproxy", "3.3.19-0cd243e", "openssl", "3.5.9"),
        ("caddy", "2.11.9", "go", "1.27.3"),
        ("apache", "2.4.71", "openssl", "3.5.9"),
    ]
    assert "Confirm that mod_ssl loads the same library" in found[3].note
    assert found[0].generate_command("pqtk-config") == (
        "pqtk-config generate --server nginx --server-version 1.31.10 "
        "--tls-lib openssl --tls-lib-version 3.5.9"
    )
    # GEN-R19: the printed command has no `compat`; a named profile is the user's choice.
    assert found[0].generate_command("pqtk-config", "compat").endswith(" --profile compat")


def test_detect_finds_nothing_on_an_empty_host() -> None:
    assert detect.detect(fake(set())) == []
    assert detect.detect(fake({"openssl"})) == []


def test_nginx_running_with_another_library_reports_that_library() -> None:
    text = OUTPUTS["nginx", "-V"].replace(
        "built with OpenSSL 3.5.9 29 Sep 2026",
        "built with OpenSSL 3.0.13 30 Jan 2024 (running with OpenSSL 3.5.9 29 Sep 2026)",
    )
    (found,) = detect.detect(lambda command: text if command[0] == "nginx" else None)
    assert found.tls_lib_version == "3.5.9"


def test_the_ssh_argument_list() -> None:
    """GEN-R16: the host is one argument after `--`; the tool adds no option of its own."""
    assert detect.ssh_command("ops@web1", ["nginx", "-V"]) == ["ssh", "--", "ops@web1", "nginx -V"]
    assert detect.ssh_command("web1", ["haproxy", "-vv"], "/home/me/cfg") == [
        "ssh", "-F", "/home/me/cfg", "--", "web1", "haproxy -vv",
    ]  # fmt: skip


@pytest.mark.parametrize(
    "host", ["-oProxyCommand=id", "-l root", "", "web1 rm", "a;b", "$(id)", "a`b`", "x|y", "a'b"]
)
def test_a_dangerous_ssh_host_is_refused(host: str) -> None:
    with pytest.raises(detect.DetectError, match="not a valid ssh host"):
        detect.ssh_command(host, ["nginx", "-V"])
    with pytest.raises(detect.DetectError):
        detect.ssh_runner(host)


def test_the_default_profile_is_pq_required(capsys: pytest.CaptureFixture[str]) -> None:
    """GEN-R19: with no --profile the fragment has no classical group."""
    code, out, err = run(capsys, "generate", *NGINX)
    assert code == 0
    assert "ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024;" in out
    assert "secp384r1" not in out
    assert "fallback" not in err
    assert "--profile pq-required" in err
