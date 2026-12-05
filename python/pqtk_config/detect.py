"""Reads the server and TLS library versions of a host (GEN-R5, GEN-R16).

The tool runs fixed, read-only version commands. Local: with no shell.
Remote: through the system ``ssh`` client, with the user's own SSH
configuration. The tool stores no credential and adds no ``ssh`` option of its own,
except ``-F`` when the user names a configuration file.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

# A runner takes a command and returns its output (stdout and stderr), or
# ``None`` when the program does not exist or fails.
Runner = Callable[[Sequence[str]], str | None]

TIMEOUT = 30


class DetectError(ValueError):
    """The request is not safe or not possible."""


@dataclass(frozen=True)
class Found:
    """One server that the host has."""

    server: str
    server_version: str
    tls_lib: str
    tls_lib_version: str
    note: str = ""

    def generate_command(self, tool: str, profile: str = "") -> str:
        """The command for this server. With no profile, the tool uses its default (GEN-R19)."""
        command = (
            f"{tool} generate --server {self.server} --server-version {self.server_version} "
            f"--tls-lib {self.tls_lib} --tls-lib-version {self.tls_lib_version}"
        )
        return command + (f" --profile {profile}" if profile else "")


def local_runner(command: Sequence[str]) -> str | None:
    """Run a command on this host. No shell."""
    try:
        result = subprocess.run(
            list(command),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def ssh_command(host: str, command: Sequence[str], config: str | None = None) -> list[str]:
    """The ``ssh`` argument list for one remote command.

    The host is one argument after ``--``, so ``ssh`` cannot read it as an
    option. A host that starts with ``-`` is refused also. The remote command
    is a fixed list of words from this module, quoted for the remote shell.
    """
    if not host or host.startswith("-") or any(c.isspace() or c in "'\"`$;&|<>\\" for c in host):
        raise DetectError(f"not a valid ssh host: {host!r}")
    options = ["-F", config] if config else []
    return ["ssh", *options, "--", host, shlex.join(command)]


def ssh_runner(host: str, config: str | None = None) -> Runner:
    """A runner that executes each command on a remote host."""
    ssh_command(host, ["true"], config)  # refuse a bad host before the first command

    def run(command: Sequence[str]) -> str | None:
        try:
            result = subprocess.run(
                ssh_command(host, command, config),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return result.stdout if result.returncode == 0 else None

    return run


def _search(pattern: str, text: str | None) -> str | None:
    match = re.search(pattern, text or "", re.MULTILINE)
    return match.group(1) if match else None


def _nginx(run: Runner) -> Found | None:
    out = run(["nginx", "-V"])
    version = _search(r"nginx version: nginx/(\S+)", out)
    # "running with" is there only when the library differs from the build library.
    lib = _search(r"running with OpenSSL (\S+)", out) or _search(r"built with OpenSSL (\S+)", out)
    if not version or not lib:
        return None
    return Found("nginx", version, "openssl", lib)


def _haproxy(run: Runner) -> Found | None:
    out = run(["haproxy", "-vv"])
    version = _search(r"^HAProxy version (\S+)", out)
    lib = _search(r"^Running on (?:SSL library|OpenSSL) version : OpenSSL (\S+)", out)
    if not version or not lib:
        return None
    return Found("haproxy", version, "openssl", lib)


def _caddy(run: Runner) -> Found | None:
    version = _search(r"^v?(\d[\w.-]*)", run(["caddy", "version"]))
    go = _search(r"^go\s+go(\S+)", run(["caddy", "build-info"]))
    if not version or not go:
        return None
    return Found("caddy", version, "go", go)


def _apache(run: Runner) -> Found | None:
    version = None
    for program in ("httpd", "apache2", "apachectl"):
        version = _search(r"Server version: Apache/(\S+)", run([program, "-v"]))
        if version:
            break
    if not version:
        return None
    lib = _search(r"^OpenSSL (\S+)", run(["openssl", "version"]))
    if not lib:
        return None
    note = (
        "The OpenSSL version is that of the `openssl` program. "
        "Confirm that mod_ssl loads the same library."
    )
    return Found("apache", version, "openssl", lib, note)


_DETECTORS = (_nginx, _haproxy, _caddy, _apache)


def detect(run: Runner = local_runner) -> list[Found]:
    """Return each server that the host has, with its versions."""
    return [found for detector in _DETECTORS if (found := detector(run)) is not None]
