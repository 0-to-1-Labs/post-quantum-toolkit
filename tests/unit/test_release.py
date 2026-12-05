"""The release tools: tags, versions, notes, checksums, and the Homebrew formula (plan M6)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from pqtk_harness.versions import load_versions
from pqtk_release import core
from pqtk_release.cli import main

NGINX_V = "nginx version: nginx/1.31.10\nbuilt with OpenSSL 3.5.9 1 Jan 2026\n"
HAPROXY_VV = (
    "HAProxy version 3.3.19-0a1b2c3 2026/11/20 - https://haproxy.org/\n"
    "Running on OpenSSL version : OpenSSL 3.5.9 1 Jan 2026\n"
)
ENVOY = "envoy  version: 0123abcd/1.39.6/Clean/RELEASE/BoringSSL\n"


def runner(outputs: dict[str, str]) -> core.Runner:
    def run(command: Sequence[str]) -> str | None:
        return outputs.get(" ".join(command))

    return run


def test_an_image_tag_starts_one_proxy_release() -> None:
    release = core.parse_ref("refs/tags/images/nginx/v3")
    assert release == core.Release("image", "nginx", "3")


def test_a_binary_tag_names_the_component_and_its_version() -> None:
    assert core.parse_ref("refs/tags/pqtk-probe/v0.1.0") == core.Release(
        "binary", "pqtk-probe", "0.1.0"
    )
    assert core.parse_ref("refs/tags/pqtk-config/v1.2.3").kind == "python"


@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/main",
        "refs/tags/images/squid/v1",
        "refs/tags/images/nginx/v0",
        "refs/tags/images/nginx/v01",
        "refs/tags/images/nginx/v1;id",
        "refs/tags/images/nginx/latest",
        "refs/tags/pqtk-probe/v1",
        "refs/tags/pqtk-probe/v1.2.3-rc1",
        "refs/tags/pqtk-other/v1.2.3",
    ],
)
def test_a_bad_ref_is_refused(ref: str) -> None:
    with pytest.raises(core.ReleaseError):
        core.parse_ref(ref)


def test_the_tag_of_an_openssl_image_holds_both_versions() -> None:
    versions = core.image_versions("nginx", runner({"nginx -V": NGINX_V}))
    assert core.image_tag(versions, "1") == "1.31.10-openssl3.5.9-pqtk1"
    versions = core.image_versions("haproxy", runner({"haproxy -vv": HAPROXY_VV}))
    assert core.image_tag(versions, "2") == "3.3.19-openssl3.5.9-pqtk2"


def test_the_tag_of_caddy_holds_the_go_version() -> None:
    run = runner({"caddy version": "v2.11.9 h1:abc=\n", "caddy build-info": "go\tgo1.26.1\n"})
    assert core.image_tag(core.image_versions("caddy", run), "1") == "2.11.9-go1.26.1-pqtk1"


def test_the_tag_of_envoy_names_the_library_with_no_version() -> None:
    run = runner({"envoy --version": ENVOY})
    assert core.image_tag(core.image_versions("envoy", run), "4") == "1.39.6-boringssl-pqtk4"


def test_an_image_with_no_readable_version_stops_the_release() -> None:
    with pytest.raises(core.ReleaseError, match="version"):
        core.image_versions("nginx", runner({}))
    with pytest.raises(core.ReleaseError, match="version"):
        core.image_versions("envoy", runner({"envoy --version": "envoy version: x/latest/y"}))


def test_no_tag_is_latest_and_every_tag_is_safe_in_a_shell() -> None:
    with pytest.raises(core.ReleaseError):
        core.image_tag(core.Versions("1.0.0", "openssl", "3.5.9; rm"), "1")
    with pytest.raises(core.ReleaseError):
        core.image_tag(core.Versions("latest", "openssl", "3.5.9"), "1")


def test_the_plan_of_a_tag_release_names_each_release_line() -> None:
    plan = core.plan("refs/tags/images/nginx/v3", "push", "0-To-1-Labs", "acme")
    assert plan["rehearsal"] is False
    assert [line["id"] for line in plan["lines"]] == [
        "nginx",
        "nginx-stable",
        "nginx-fips",
        "nginx-stable-fips",
    ]
    first, second, fips, stable_fips = plan["lines"]
    pins = load_versions()
    assert first["build_arg"] == "NGINX_IMAGE=" + pins["NGINX_IMAGE"]
    assert second["build_arg"] == "NGINX_IMAGE=" + pins["NGINX_STABLE_IMAGE"]
    assert first["ghcr"] == "ghcr.io/0-to-1-labs/pqtk-nginx"
    assert first["dockerhub"] == "docker.io/acme/pqtk-nginx"
    assert first["dev_tag"] == "pqtk-nginx:dev"
    assert second["dev_tag"] == "pqtk-nginx:dev-stable"
    assert first["test_filter"] == (
        "nginx and not nginx-stable and not nginx-fips and not nginx-stable-fips"
    )
    assert second["test_filter"] == "nginx-stable and not nginx-stable-fips"
    assert (first["target"], first["tag_suffix"]) == ("nginx", "")
    # IMG-R20: the FIPS variant of each release line, in the same repository.
    assert (fips["target"], fips["tag_suffix"]) == ("nginx-fips", "fips")
    assert fips["build_arg"] == first["build_arg"]
    assert fips["ghcr"] == first["ghcr"]
    assert fips["dev_tag"] == "pqtk-nginx:dev-fips"
    assert fips["test_filter"] == "nginx-fips"
    assert stable_fips["build_arg"] == second["build_arg"]
    assert stable_fips["dev_tag"] == "pqtk-nginx:dev-stable-fips"
    assert stable_fips["test_filter"] == "nginx-stable-fips"


def test_the_tag_of_a_fips_variant_ends_with_fips() -> None:
    versions = core.Versions("1.31.10", "openssl", "3.5.9")
    assert core.image_tag(versions, "1", "fips") == "1.31.10-openssl3.5.9-pqtk1-fips"
    with pytest.raises(core.ReleaseError, match="suffix"):
        core.image_tag(versions, "1", "latest")


def test_only_nginx_and_haproxy_have_a_fips_variant() -> None:
    for proxy in ("caddy", "envoy"):
        plan = core.plan(f"refs/tags/images/{proxy}/v1", "push", "owner", "acme")
        assert all(line["tag_suffix"] == "" for line in plan["lines"])


def test_a_manual_run_goes_to_the_test_namespace_only() -> None:
    plan = core.plan("refs/heads/m1", "workflow_dispatch", "Owner", "acme", proxy="envoy", n="7")
    assert plan["rehearsal"] is True
    (line,) = plan["lines"]
    assert line["ghcr"] == "ghcr.io/owner/test/pqtk-envoy"
    assert line["dockerhub"] == "docker.io/acme/pqtk-envoy-test"
    assert plan["n"] == "7"


def test_a_tag_push_cannot_be_a_rehearsal_and_a_manual_run_cannot_be_a_release() -> None:
    with pytest.raises(core.ReleaseError):
        core.plan("refs/heads/main", "push", "o", "d")
    with pytest.raises(core.ReleaseError):
        core.plan("refs/heads/main", "workflow_dispatch", "o", "d")  # no proxy, no number
    with pytest.raises(core.ReleaseError):
        core.plan("refs/heads/main", "workflow_dispatch", "o", "d;x", proxy="nginx", n="1")


def test_the_checksum_file_has_one_line_per_file(tmp_path: Path) -> None:
    (tmp_path / "b.tar.gz").write_bytes(b"two")
    (tmp_path / "a.tar.gz").write_bytes(b"one")
    text = core.sha256sums([tmp_path / "b.tar.gz", tmp_path / "a.tar.gz"])
    assert text.splitlines() == [
        f"{hashlib.sha256(b'one').hexdigest()}  a.tar.gz",
        f"{hashlib.sha256(b'two').hexdigest()}  b.tar.gz",
    ]


DIGEST = "sha256:" + "ab" * 32


def test_the_image_notes_hold_the_digest_the_verify_commands_and_the_limit() -> None:
    notes = core.image_notes(
        image="pqtk-nginx",
        tag="1.31.10-openssl3.5.9-pqtk1",
        digest=DIGEST,
        ghcr="ghcr.io/o/pqtk-nginx",
        dockerhub="docker.io/acme/pqtk-nginx",
        repository="O/repo",
        ref="refs/tags/images/nginx/v1",
        test_result="96 passed",
    )
    assert DIGEST in notes
    assert f"cosign verify ghcr.io/o/pqtk-nginx@{DIGEST}" in notes
    assert f"cosign verify docker.io/acme/pqtk-nginx@{DIGEST}" in notes
    assert "cosign verify-attestation --type spdxjson" in notes
    assert (
        "--certificate-identity https://github.com/O/repo/.github/workflows/"
        "release-images.yml@refs/tags/images/nginx/v1" in notes
    )
    assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in notes
    assert "96 passed" in notes
    assert "ECDSA P-256" in notes and "classical" in notes
    # IMG-R38: plain words, no future event, and the digest pin as what holds.
    assert "An attacker who can attack classical signatures can forge it." in notes
    assert "quantum computer" not in notes
    assert "DIGESTS" in notes and "openssl pkeyutl -verify" in notes
    assert "does not depend on a signature" in notes
    assert "latest" not in notes
    for word in ("quantum safe", "quantum-safe", "quantum proof"):
        assert word not in notes.lower()


def test_a_bad_digest_is_refused() -> None:
    with pytest.raises(core.ReleaseError):
        core.image_notes(
            image="pqtk-nginx", tag="t", digest="sha256:abc", ghcr="g", dockerhub="d",
            repository="o/r", ref="refs/tags/images/nginx/v1", test_result="",
        )  # fmt: skip


def test_the_formula_pins_each_url_and_its_checksum() -> None:
    assets = {
        "aarch64-apple-darwin": ("https://example.test/p-macos.tar.gz", "a" * 64),
        "aarch64-unknown-linux-musl": ("https://example.test/p-arm.tar.gz", "b" * 64),
        "x86_64-unknown-linux-musl": ("https://example.test/p-x86.tar.gz", "c" * 64),
    }
    text = core.formula("pqtk-probe", "0.1.0", "https://example.test/home", assets)
    assert "class PqtkProbe < Formula" in text
    assert 'version "0.1.0"' in text
    assert 'license "Apache-2.0"' in text
    for url, digest in assets.values():
        assert f'url "{url}"' in text
        assert f'sha256 "{digest}"' in text
    assert 'bin.install "pqtk-probe"' in text
    assert "--version" in text


def test_the_formula_refuses_a_missing_target_and_a_bad_checksum() -> None:
    with pytest.raises(core.ReleaseError):
        core.formula("pqtk-probe", "0.1.0", "https://h", {})
    assets = {target: ("https://h/x", "zz") for target in core.TARGETS}
    with pytest.raises(core.ReleaseError):
        core.formula("pqtk-probe", "0.1.0", "https://h", assets)


def test_the_version_of_a_component_comes_from_the_repository() -> None:
    assert core.component_version("pqtk-probe") == core.component_version("pqtk-monitor")
    assert core.component_version("pqtk-config").count(".") == 2


def test_a_tag_that_differs_from_the_source_version_is_refused() -> None:
    with pytest.raises(core.ReleaseError, match="version"):
        core.check_version(core.Release("binary", "pqtk-probe", "99.0.0"))
    core.check_version(core.Release("binary", "pqtk-probe", core.component_version("pqtk-probe")))


def test_the_cli_prints_the_plan_as_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["plan", "--ref", "refs/tags/images/caddy/v2", "--event", "push",
         "--owner", "O", "--dockerhub", "acme"]
    )  # fmt: skip
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["proxy"] == "caddy" and plan["n"] == "2"


def test_the_cli_says_why_it_refuses(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["plan", "--ref", "refs/heads/x", "--event", "push", "--owner", "O",
                 "--dockerhub", "a"])  # fmt: skip
    assert code == 1
    assert "refs/heads/x" in capsys.readouterr().err
