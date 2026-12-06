"""The client compatibility matrix file (specs/05): its form, its schema, and the docs."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

import jsonschema
import pytest

from pqtk_harness import compat
from pqtk_harness.compat import Row
from pqtk_harness.versions import REPO_ROOT, load_versions

DAY = datetime.date(2026, 12, 6)


def row(**changes: object) -> Row:
    values: dict[str, object] = {
        "client": "curl-openssl", "label": "Debian 13", "profile": "pq-required", "pq": False,
        "name": "curl", "family": "CLI", "version": "curl 8.14.1", "tls_lib": "OpenSSL/3.5.9",
        "result": "pass", "group": "X25519MLKEM768", "tls_version": "TLSv1.3", "error": "",
        "tested": DAY, "tool": "pqtk 0.1.0",
    }  # fmt: skip
    values.update(changes)
    return Row(**values)  # type: ignore[arg-type]


def test_the_file_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "matrix.toml"
    failed = row(profile="cnsa", result="fail", group="", error='alert "handshake failure"')
    compat.write([failed, row()], path)
    assert compat.load(path) == sorted([failed, row()])
    # A new row of the same key replaces the old one.
    compat.write([row(group="SecP384r1MLKEM1024")], path)
    assert [r.group for r in compat.load(path)] == ["", "SecP384r1MLKEM1024"]


def test_a_row_must_be_complete() -> None:
    with pytest.raises(ValueError, match="needs its error text"):
        row(result="fail", group="")
    with pytest.raises(ValueError, match="needs the group"):
        row(group="")
    with pytest.raises(ValueError, match="not a profile"):
        row(profile="strict")


def test_each_client_definition_is_valid_and_pinned() -> None:
    """CMP-R2, CMP-R3: three files, and each version names a pin of the versions file."""
    pins = load_versions()
    clients = compat.clients()
    assert len(clients) >= 20
    for client in clients:
        assert (client.path / "Dockerfile").is_file(), client.directory
        assert f"ARG {client.arg}=" in (client.path / "Dockerfile").read_text(), client.directory
        assert client.versions, client.directory
        for version in client.versions:
            assert version.base in pins, f"{client.directory}: no pin {version.base}"


def test_a_client_file_with_a_bad_stage_or_a_double_label_is_refused() -> None:
    with pytest.raises(ValueError, match="not a stage"):
        compat.parse_client("x", 'name = "x"\nbase = "A_IMAGE"\nstage = "udp"\n')
    double = 'name = "x"\nbase = "A"\n[[versions]]\nlabel = "1"\nbase = "A"\n' * 1
    double += '[[versions]]\nlabel = "1"\nbase = "B"\n'
    with pytest.raises(ValueError, match="two times"):
        compat.parse_client("x", double)


def test_the_matrix_file_has_a_row_for_each_client_version_and_profile() -> None:
    """CMP-R1. A client that the harness cannot test yet has no row, and says why."""
    rows = {r.key for r in compat.load()}
    assert rows, "compat-matrix.toml is empty"
    for client in compat.clients():
        for version in client.versions:
            for profile in compat.PROFILES:
                key = (client.directory, version.label, profile, False)
                assert (key in rows) is not bool(client.blocked), key
                if client.pq_setting and not client.blocked:
                    assert (client.directory, version.label, profile, True) in rows, key


def test_the_known_answers() -> None:
    """Spec 05, Validation: a current client negotiates the hybrid group; a client with
    OpenSSL 3.0 does not, and it fails under pq-required with an error text."""
    rows = {r.key: r for r in compat.load()}
    assert rows[("go", "1.27", "pq-required", False)].group == "X25519MLKEM768"
    assert rows[("browser-chromium", "", "pq-required", False)].group == "X25519MLKEM768"
    old = rows[("curl-openssl", "Debian 12", "pq-required", False)]
    assert old.tls_lib.startswith("OpenSSL/3.0") and old.result == "fail" and old.error
    assert rows[("curl-openssl", "Debian 12", "compat", False)].group == "secp384r1"
    # No pass has a classical group under pq-required or cnsa.
    hybrid = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
    for r in rows.values():
        if r.result == "pass" and r.profile != "compat":
            assert r.group in hybrid, r.key


def test_the_json_form_fits_its_schema() -> None:
    """CMP-R10."""
    schema = json.loads((REPO_ROOT / "schemas" / "compat-matrix-v1.schema.json").read_text())
    document = compat.as_json(compat.load())
    jsonschema.validate(document, schema)
    assert len(document["rows"]) == len(compat.load())


def test_the_docs_equal_the_matrix_file() -> None:
    rows = compat.load()
    settings = {client.directory: client.pq_setting for client in compat.clients()}
    assert compat.doc_block(rows, settings) in compat.DOC_FILE.read_text(), (
        "docs/client-compatibility.md is old: run `uv run python -m pqtk_harness.compat`"
    )
    assert compat.HTML_FILE.read_text() == compat.html_page(rows, settings), (
        "docs/client-matrix.html is old: run `uv run python -m pqtk_harness.compat`"
    )
    assert "<script" not in compat.HTML_FILE.read_text()


def test_the_middlebox_file_and_its_docs() -> None:
    """CMP-R9: each selected client has the three modes, and the docs equal the file."""
    from pqtk_harness import middlebox

    entries = middlebox.load()
    assert entries
    by_client: dict[tuple[str, str], set[str]] = {}
    for entry in entries:
        by_client.setdefault((entry.client, entry.label), set()).add(entry.mode)
        assert entry.hello_bytes > 0 and entry.segment_bytes > 0, entry.key
        # The two modes that only cut the bytes in another way change no result.
        if entry.mode != "first-packet":
            assert entry.result == "pass", entry.key
        else:
            assert (entry.result == "fail") == (entry.hello_bytes > entry.segment_bytes), entry.key
    assert all(modes == set(middlebox.MODES) for modes in by_client.values())
    assert middlebox.doc_block(entries) in middlebox.DOC_FILE.read_text(), (
        "docs/client-compatibility.md is old: run `uv run python -m pqtk_harness.middlebox`"
    )
    assert middlebox.load() == sorted(entries)


def test_the_guard_set_names_real_client_versions() -> None:
    """CMP-R15: each entry of the guard set is a version of a client of the repository."""
    known = {(c.directory, v.label) for c in compat.clients() for v in c.versions}
    assert compat.GUARD <= known, compat.GUARD - known
    libraries = {
        row.tls_lib.split()[0] for row in compat.load() if (row.client, row.label) in compat.GUARD
    }
    assert len(libraries) >= 5, libraries
