"""The PQ certificate matrix file (PKI-R16): its form, and that the docs equal it."""

from __future__ import annotations

import datetime
from pathlib import Path

import pytest

from pqtk_harness import pki_matrix
from pqtk_harness.pki_matrix import Entry

DAY = datetime.date(2026, 12, 4)


def entry(**changes: str) -> Entry:
    values = {
        "role": "server",
        "name": "pqtk-nginx",
        "version": "1.31.10",
        "tls_lib": "OpenSSL 3.5.9",
        "chain": "mldsa",
        "result": "pass",
        "error": "",
    }
    values.update(changes)
    return Entry(tested=DAY, **values)


def test_the_file_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "matrix.toml"
    first = entry()
    failed = entry(name="pqtk-x", result="fail", error='tls: "bad" key\n  second line')
    pki_matrix.write([failed, first], path)
    loaded = pki_matrix.load(path)
    # The file holds an error text on one line; the rest of an entry is unchanged.
    assert loaded == sorted(
        [first, entry(name="pqtk-x", result="fail", error='tls: "bad" key second line')]
    )
    # The error text is on one line, with its quotes kept.
    assert 'error = "tls: \\"bad\\" key second line"' in path.read_text()
    assert path.read_text().startswith("# PQ certificate compatibility")


def test_a_new_result_replaces_the_old_one_of_the_same_key(tmp_path: Path) -> None:
    path = tmp_path / "matrix.toml"
    pki_matrix.write([entry(), entry(chain="slhdsa-root")], path)
    pki_matrix.write([entry(result="fail", error="alert 40")], path)
    loaded = {e.chain: e.result for e in pki_matrix.load(path)}
    assert loaded == {"mldsa": "fail", "slhdsa-root": "pass"}


def test_a_failure_needs_its_error_text() -> None:
    with pytest.raises(ValueError, match="error text"):
        entry(result="fail")
    with pytest.raises(ValueError, match="not a result"):
        entry(result="maybe")
    with pytest.raises(ValueError, match="not a role"):
        entry(role="proxy")


def test_a_missing_file_is_an_empty_matrix(tmp_path: Path) -> None:
    assert pki_matrix.load(tmp_path / "none.toml") == []


def test_the_matrix_in_the_repository_parses() -> None:
    for item in pki_matrix.load():
        assert item.chain in ("classical", "mldsa", "slhdsa-root")


def test_the_table_in_the_docs_equals_the_matrix_file() -> None:
    """PKI-R16. Run `uv run python -m pqtk_harness.pki_matrix` after a new test run."""
    text = pki_matrix.DOC_FILE.read_text()
    start = text.index(pki_matrix.DOC_START)
    end = text.index(pki_matrix.DOC_END) + len(pki_matrix.DOC_END)
    assert text[start:end] == pki_matrix.doc_block(pki_matrix.load())


def test_the_docs_table_has_one_row_per_server_and_one_column_per_chain() -> None:
    table = pki_matrix.doc_table(
        [entry(), entry(chain="slhdsa-root", result="fail", error="alert 40")], "server"
    )
    lines = table.splitlines()
    assert len(lines) == 3
    assert "| `pqtk-nginx` | 1.31.10 | OpenSSL 3.5.9 | not tested | pass | fail |" in lines[2]
    assert "alert 40" in lines[2]
