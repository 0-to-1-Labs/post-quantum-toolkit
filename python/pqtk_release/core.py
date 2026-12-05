"""The rules of a release (specs/01-pq-proxy-images.md, "Release").

Every value that reaches a shell or a registry passes a strict pattern here
first. The workflows call this module; they hold no rule of their own.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqtk_config import detect
from pqtk_harness import images, names
from pqtk_harness.versions import REPO_ROOT, load_versions

Runner = Callable[[Sequence[str]], str | None]

BINARIES = (names.PROBE_BIN, names.MONITOR_BIN)
PYTHON_PACKAGE = f"{names.PREFIX}-config"
# The release targets of each binary (PRB-R8).
TARGETS = ("aarch64-apple-darwin", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")
OIDC_ISSUER = "https://token.actions.githubusercontent.com"

_IMAGE_REF = re.compile(r"refs/tags/images/([a-z]+)/v([1-9][0-9]*)")
_COMPONENT_REF = re.compile(r"refs/tags/([a-z-]+)/v([0-9]+\.[0-9]+\.[0-9]+)")
_VERSION = re.compile(r"[0-9]+(\.[0-9]+)+")
_NAME = re.compile(r"[a-z0-9]+([._-][a-z0-9]+)*")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PROXIES = tuple(dict.fromkeys(spec.proxy for spec in images.ALL_IMAGES))


class ReleaseError(ValueError):
    """The release cannot go on. The message says why."""


@dataclass(frozen=True)
class Release:
    """What one Git tag releases."""

    kind: str
    """``image``, ``binary``, or ``python``."""
    name: str
    """A proxy name, or the name of a binary or a package."""
    version: str
    """The release number of an image, or a semantic version."""


@dataclass(frozen=True)
class Versions:
    """The versions that an image tag holds."""

    proxy_version: str
    tls_lib: str
    tls_lib_version: str
    """Empty when the proxy prints no library version (Envoy)."""


def parse_ref(ref: str) -> Release:
    """Read a Git ref. Refuse each ref that is not a release tag."""
    if match := _IMAGE_REF.fullmatch(ref):
        proxy, number = match.groups()
        if proxy not in _PROXIES:
            raise ReleaseError(f"{ref}: no image for the proxy {proxy!r}")
        return Release("image", proxy, number)
    if match := _COMPONENT_REF.fullmatch(ref):
        name, version = match.groups()
        if name in BINARIES:
            return Release("binary", name, version)
        if name == PYTHON_PACKAGE:
            return Release("python", name, version)
    raise ReleaseError(
        f"{ref}: not a release tag. Use images/<proxy>/v<n> or <component>/v<major.minor.patch>."
    )


def docker_runner(image: str) -> Runner:
    """A runner that executes one program of an image, with no network."""

    def run(command: Sequence[str]) -> str | None:
        argv = ["docker", "run", "--rm", "--network", "none", "--entrypoint", command[0], image]
        try:
            result = subprocess.run(
                [*argv, *command[1:]],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return result.stdout if result.returncode == 0 else None

    return run


def _numeric(text: str | None) -> str | None:
    match = _VERSION.match(text or "")
    return match.group(0) if match else None


def image_versions(proxy: str, run: Runner) -> Versions:
    """Read the proxy version and the TLS library version from a built image."""
    found: Versions | None = None
    if proxy == "envoy":
        match = re.search(
            r"version: [0-9a-f]+/([0-9.]+)/.*/([A-Za-z]*SSL)\s*$", run(["envoy", "--version"]) or ""
        )
        if match:
            found = Versions(match.group(1), match.group(2).lower(), "")
    else:
        for item in detect.detect(run):
            if item.server == proxy:
                found = Versions(
                    _numeric(item.server_version) or "",
                    item.tls_lib,
                    _numeric(item.tls_lib_version) or "",
                )
    if (
        found is None
        or not _VERSION.fullmatch(found.proxy_version)
        or (proxy != "envoy" and not found.tls_lib_version)
    ):
        raise ReleaseError(
            f"cannot read the {proxy} version and the TLS library version of the image"
        )
    return found


def image_tag(versions: Versions, number: str, suffix: str = "") -> str:
    """The tag of a release image (IMG-R16). It is never ``latest``.

    ``suffix`` is ``fips`` for the FIPS variant (IMG-R20), or empty.
    """
    if suffix not in ("", "fips"):
        raise ReleaseError(f"not a valid tag suffix: {suffix!r}")
    lib_version = versions.tls_lib_version
    if (
        not _VERSION.fullmatch(versions.proxy_version)
        or not re.fullmatch(r"[a-z]+", versions.tls_lib)
        or (lib_version and not _VERSION.fullmatch(lib_version))
        or not re.fullmatch(r"[1-9][0-9]*", number)
    ):
        raise ReleaseError(f"not a valid version for a tag: {versions!r}, release {number!r}")
    tag = f"{versions.proxy_version}-{versions.tls_lib}{lib_version}-{names.PREFIX}{number}"
    return tag + (f"-{suffix}" if suffix else "")


def plan(
    ref: str,
    event: str,
    owner: str,
    dockerhub: str,
    proxy: str = "",
    n: str = "",
) -> dict[str, Any]:
    """What a run of the image workflow builds, and where it publishes.

    A tag push is a release. A manual run is a rehearsal, and a rehearsal can
    reach the test namespace only (IMG-R31).
    """
    owner = owner.lower()
    for value in (owner, dockerhub):
        if not _NAME.fullmatch(value):
            raise ReleaseError(f"not a valid registry namespace: {value!r}")
    if event == "push":
        release = parse_ref(ref)
        if release.kind != "image":
            raise ReleaseError(f"{ref}: not an image release tag")
        rehearsal = False
    elif event == "workflow_dispatch":
        release = parse_ref(f"refs/tags/images/{proxy}/v{n}")
        rehearsal = True
    else:
        raise ReleaseError(f"the event {event!r} cannot start a release")
    pins = load_versions()
    lines = [spec for spec in images.ALL_IMAGES if spec.proxy == release.name]
    out = []
    for spec in lines:
        if rehearsal:
            ghcr = f"ghcr.io/{owner}/test/{spec.name}"
            hub = f"docker.io/{dockerhub}/{spec.name}-test"
        else:
            ghcr = f"ghcr.io/{owner}/{spec.name}"
            hub = f"docker.io/{dockerhub}/{spec.name}"
        # A test id holds the line id. Leave out each other line whose id holds this id.
        longer = [other.id for other in lines if other.id != spec.id and spec.id in other.id]
        test_filter = " and not ".join([spec.id, *longer])
        out.append(
            {
                "id": spec.id,
                "image": spec.name,
                "target": spec.target,
                "tag_suffix": spec.suffix,
                "build_arg": f"{spec.build_arg}={pins[spec.base_pin]}",
                "dev_tag": spec.tag,
                "ghcr": ghcr,
                "dockerhub": hub,
                "test_filter": test_filter,
            }
        )
    return {"proxy": release.name, "n": release.version, "rehearsal": rehearsal, "lines": out}


def component_version(name: str) -> str:
    """The version of a binary or of the Python package, from the source tree."""
    if name in BINARIES:
        cargo = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text())
        return str(cargo["workspace"]["package"]["version"])
    if name == PYTHON_PACKAGE:
        project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
        return str(project["project"]["version"])
    raise ReleaseError(f"no component with the name {name!r}")


def check_version(release: Release) -> None:
    """Refuse a tag whose version differs from the version in the source tree."""
    source = component_version(release.name)
    if source != release.version:
        raise ReleaseError(
            f"the tag says version {release.version}, the source of {release.name} says {source}"
        )


def sha256sums(files: Sequence[Path]) -> str:
    """The text of a ``SHA256SUMS`` file, sorted by file name."""
    lines = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"
        for path in sorted(files, key=lambda path: path.name)
    ]
    return "\n".join(lines) + "\n"


def identity(repository: str, workflow: str, ref: str) -> str:
    """The certificate identity of a keyless signature from a workflow run."""
    return f"https://github.com/{repository}/.github/workflows/{workflow}@{ref}"


SIGNATURE_LIMIT = (
    "The cosign signature and the provenance are classical: cosign signs with ECDSA P-256. "
    "An attacker who can attack classical signatures can forge it. "
    "A SHA-256 digest does not depend on a signature: pin the image by the digest of the "
    "file `DIGESTS`, and check that file with its SLH-DSA signature."
)
DIGESTS_VERIFY = (
    "openssl pkeyutl -verify -in DIGESTS -pubin -inkey pqtk-release.pub -sigfile DIGESTS.sig"
)


def image_notes(
    *,
    image: str,
    tag: str,
    digest: str,
    ghcr: str,
    dockerhub: str,
    repository: str,
    ref: str,
    test_result: str,
) -> str:
    """The release notes of one image: the digest, the verify commands, the test result."""
    if not _DIGEST.fullmatch(digest):
        raise ReleaseError(f"not a sha256 digest: {digest!r}")
    who = (
        f"--certificate-identity {identity(repository, 'release-images.yml', ref)} "
        f"--certificate-oidc-issuer {OIDC_ISSUER}"
    )
    verify = "\n".join(
        f"cosign verify {repo}@{digest} {who}\n"
        f"cosign verify-attestation --type spdxjson {repo}@{digest} {who}"
        for repo in (ghcr, dockerhub)
    )
    return f"""## {image} {tag}

The digest is the same in each registry:

    {digest}

Pull by digest:

    docker pull {ghcr}:{tag}@{digest}
    docker pull {dockerhub}:{tag}@{digest}

Verify the signature and the SBOM before you run the image:

```
{verify}
```

A maintainer adds the files `DIGESTS` and `DIGESTS.sig` to this release after a check of
both registries from outside GitHub. The key is `pqtk-release.pub` in the repository.
Compare the digest above with `DIGESTS`, then verify (OpenSSL 3.5 or later):

    {DIGESTS_VERIFY}

Tests against this digest, on linux/amd64 and linux/arm64: {test_result}

Limits:

- {SIGNATURE_LIMIT}
- The image gives PQ key exchange only to a client that offers a hybrid group.
  Read the README of the image.
"""


def formula(name: str, version: str, homepage: str, assets: Mapping[str, tuple[str, str]]) -> str:
    """A Homebrew formula that installs a released binary. Each URL has its SHA-256."""
    if name not in BINARIES or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ReleaseError(f"no formula for {name!r} version {version!r}")
    for target in TARGETS:
        if target not in assets:
            raise ReleaseError(f"the formula needs an archive for {target}")
        url, digest = assets[target]
        if not _SHA256.fullmatch(digest) or not re.fullmatch(r"https://[A-Za-z0-9._~/%+-]+", url):
            raise ReleaseError(f"{target}: not a valid URL and SHA-256: {url!r}, {digest!r}")

    def source(target: str, indent: str) -> str:
        url, digest = assets[target]
        return f'{indent}url "{url}"\n{indent}sha256 "{digest}"'

    class_name = "".join(part.capitalize() for part in name.split("-"))
    descriptions = {
        names.PROBE_BIN: "Proves which TLS group and SSH key exchange a server negotiates",
        names.MONITOR_BIN: "Counts classical TLS handshakes in access logs",
    }
    text = f"""# typed: strict
# frozen_string_literal: true

# Installs the released binary of {name}. The release workflow writes this file.
class {class_name} < Formula
  desc "{descriptions[name]}"
  homepage "{homepage}"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    depends_on arch: :arm64
    on_arm do
{source("aarch64-apple-darwin", "      ")}
    end
  end

  on_linux do
    on_arm do
{source("aarch64-unknown-linux-musl", "      ")}
    end
    on_intel do
{source("x86_64-unknown-linux-musl", "      ")}
    end
  end

  def install
    bin.install "{name}"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/{name} --version")
  end
end"""
    return text
