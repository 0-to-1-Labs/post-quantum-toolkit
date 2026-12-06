"""Spec 05, CMP-R9: the middlebox test.

A relay stands between the client and `pqtk-nginx` (profile `compat`) and acts like three
kinds of network device: one that splits the ClientHello across TCP segments, a path
with small segments, and a device that reads only the first packet.
The server log shows whether the handshake completed, and with which group.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness, compat, compat_run, middlebox
from pqtk_harness.compat import Client, Version
from pqtk_harness.images import NGINX, ImageSpec
from pqtk_harness.middlebox import Entry
from pqtk_harness.versions import REPO_ROOT, pinned

HOST = "mbox"
WRITE = os.environ.get(middlebox.WRITE_ENV) == "1"
HYBRID = "X25519MLKEM768"
# One client per TLS library, and two controls with no hybrid group (a small ClientHello).
SELECTED = [
    ("curl-openssl", "Debian 13"),
    ("curl-openssl", "Debian 12"),
    ("python", "3.14"),
    ("node", "24"),
    ("go", "1.27"),
    ("go", "1.23"),
    ("java", "25"),
    ("java-bc", "21"),
    ("java-netty", "25"),
    ("rust-reqwest-013-rustls", ""),
    ("dotnet", "10"),
    ("wget", "Debian 13"),
    ("browser-chromium", ""),
    ("browser-firefox", ""),
]
CLIENTS = {client.directory: client for client in compat.clients()}
CELLS = [
    (CLIENTS[name], next(v for v in CLIENTS[name].versions if v.label == label))
    for name, label in SELECTED
]


@pytest.fixture(scope="module")
def results() -> Iterator[list[Entry]]:
    found: list[Entry] = []
    yield found
    if WRITE and found:
        middlebox.write(found)
        middlebox.update_docs()


@pytest.fixture(scope="module")
def stage(
    harness: Harness, backend: Container, build_image: Callable[[ImageSpec], str]
) -> Iterator[tuple[Container, Container]]:
    """The server has the certificate of the name `mbox`, and the relay has that name on
    the network. So each client connects to the relay and checks the certificate as usual."""
    harness.make_pki(HOST, "classical", HOST)
    env = {
        "PQTK_BACKEND": "backend:80",
        "PQTK_SERVICE": HOST,
        "PQTK_PROFILE": "compat",
        "PQTK_CERT": f"/certs/{HOST}.crt",
        "PQTK_KEY": f"/certs/{HOST}.key",
    }
    server = harness.start_proxy(build_image(NGINX), "mbox-origin", env)
    relay = harness.start(
        pinned("PYTHON_IMAGE"), HOST, certs=False,
        command=["python", "-I", "/relay.py", "mbox-origin:8443"],
        files={"/relay.py": REPO_ROOT / "tools" / "middlebox" / "relay.py"},
    )  # fmt: skip
    deadline = time.monotonic() + 30
    while '"ready": true' not in relay.stdout():
        assert time.monotonic() < deadline, relay.logs()
        time.sleep(0.3)
    yield server, relay


@pytest.mark.skipif(
    os.environ.get(compat.FULL_ENV) != "1",
    reason=f"the middlebox test runs in the weekly job; set {compat.FULL_ENV}=1 (CMP-R15)",
)
@pytest.mark.parametrize("cell", CELLS, ids=lambda cell: f"{cell[0].directory}:{cell[1].label}")
def test_each_client_through_each_kind_of_device(
    harness: Harness,
    stage: tuple[Container, Container],
    results: list[Entry],
    cell: tuple[Client, Version],
) -> None:
    client, version = cell
    server, relay = stage
    image = compat_run.build_client(client, version)
    known = {entry.key: entry for entry in middlebox.load()}
    differences = []
    for mode, port in middlebox.MODES.items():
        # `docker logs` can be a moment late: wait, so a line of the request before
        # this one is not counted as a line of this one.
        time.sleep(0.5)
        before = len(relay.stdout().splitlines())
        row, output = compat_run.request(
            harness, server, image, client, version, "compat", False, address=f"{HOST}:{port}"
        )
        # The relay prints one line per connection. A browser can open more than one;
        # the largest ClientHello of this request counts.
        mine = [json.loads(line) for line in relay.stdout().splitlines()[before:]]
        assert mine and all(line["mode"] == mode for line in mine), relay.stdout()
        hello = max((line["hello_bytes"] for line in mine), default=0)
        segment = max((line["segment_bytes"] for line in mine), default=0)
        entry = Entry(
            client=client.directory, label=version.label, mode=mode, version=row.version,
            tls_lib=row.tls_lib, result=row.result, group=row.group, hello_bytes=hello,
            segment_bytes=segment, error=row.error, tested=row.tested,
        )  # fmt: skip
        results.append(entry)
        # The two modes that only cut the bytes in another way must not change the result:
        # TCP is a byte stream, and each client and the server must accept that.
        if mode in ("split", "small-mss"):
            assert entry.result == "pass", f"{client.directory} fails in the mode {mode}:\n{output}"
        else:
            # The device resets a ClientHello that is larger than one segment, and only that.
            assert (entry.result == "fail") == (hello > segment), output
        old = known.get(entry.key)
        if old is None:
            differences.append(f"{entry.key}: no entry in the file; now {entry.outcome}")
        elif old.outcome != entry.outcome:
            differences.append(f"{entry.key}: the file says {old.outcome}, now {entry.outcome}")
    assert WRITE or not differences, (
        "The result differs from middlebox-matrix.toml. Read the cause, then write the file "
        f"again with {middlebox.WRITE_ENV}=1.\n" + "\n".join(differences)
    )


def test_a_hybrid_clienthello_does_not_fit_one_packet_and_a_classical_one_does() -> None:
    """The reason for this test: read from the file that the test above wrote."""
    entries = {entry.key: entry for entry in middlebox.load()}
    if WRITE and not entries:
        pytest.skip("the first write: the file exists only after this module ends")
    assert entries, "middlebox-matrix.toml is empty"
    new = entries[("curl-openssl", "Debian 13", "first-packet")]
    old = entries[("curl-openssl", "Debian 12", "first-packet")]
    assert entries[("curl-openssl", "Debian 13", "split")].group == HYBRID
    assert new.hello_bytes > new.segment_bytes and new.result == "fail"
    assert old.hello_bytes < old.segment_bytes and old.result == "pass"
