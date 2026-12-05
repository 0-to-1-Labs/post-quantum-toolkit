"""The PQ certificate compatibility matrix (specs/08-private-pki-mldsa.md, PKI-R16).

`pki-matrix.toml` holds one entry per real handshake. A test makes each entry;
no person types one. The key of an entry is its role, name, version, and chain.
"""

from __future__ import annotations

import datetime
import tomllib
from dataclasses import dataclass
from pathlib import Path

from pqtk_harness.versions import REPO_ROOT

MATRIX_FILE = REPO_ROOT / "pki-matrix.toml"
DOC_FILE = REPO_ROOT / "docs" / "private-pki.md"
DOC_START = "<!-- pki-matrix:start (made from pki-matrix.toml; do not edit) -->"
DOC_END = "<!-- pki-matrix:end -->"
CHAIN_TITLES = {
    "classical": "Classical chain (control)",
    "mldsa": "ML-DSA chain",
    "slhdsa-root": "SLH-DSA root",
    "cross-signed": "Cross-signed, both roots",
}
WRITE_ENV = "PQTK_WRITE_PKI_MATRIX"
"""Set to 1 and the PKI tests write their results into the matrix file."""
HEADER = """\
# PQ certificate compatibility (specs/08-private-pki-mldsa.md, Part 1; PKI-R16).
# A test writes this file: PQTK_WRITE_PKI_MATRIX=1 uv run pytest tests/e2e/test_pki_images.py
# One entry is one real TLS 1.3 handshake. Do not edit an entry by hand.
# chain: classical (the control), mldsa (ML-DSA-87 root, ML-DSA-65 issuing CA and leaf),
#        slhdsa-root (SLH-DSA-SHA2-256s root, ML-DSA-65 issuing CA and leaf),
#        cross-signed (the reference CA of pki/pqtk-ca.sh: one ML-DSA-65 issuing CA with a
#        certificate from an SLH-DSA-SHA2-128s root and one from an ML-DSA-87 root; the
#        client trusts both roots).
# A server entry: the server sent that chain, and an `openssl s_client` that trusts
# the root only completed the handshake. A client entry: the client did, against pqtk-nginx.
"""
ROLES = ("server", "client")
RESULTS = ("pass", "fail")


@dataclass(frozen=True, order=True)
class Entry:
    """One handshake result."""

    role: str
    name: str
    version: str
    tls_lib: str
    chain: str
    result: str
    error: str
    tested: datetime.date
    note: str = ""

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise ValueError(f"not a role: {self.role!r}")
        if self.result not in RESULTS:
            raise ValueError(f"not a result: {self.result!r}")
        if self.result == "fail" and not self.error:
            raise ValueError(f"{self.name}: a failure needs its error text")

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.role, self.name, self.version, self.chain)


def _quote(text: str) -> str:
    """A TOML basic string on one line."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + " ".join(escaped.split()) + '"'


def render(entries: list[Entry]) -> str:
    """The text of the matrix file, in a fixed order."""
    parts = [HEADER]
    for entry in sorted(entries):
        lines = [
            "[[entry]]",
            f"role = {_quote(entry.role)}",
            f"name = {_quote(entry.name)}",
            f"version = {_quote(entry.version)}",
            f"tls_lib = {_quote(entry.tls_lib)}",
            f"chain = {_quote(entry.chain)}",
            f"result = {_quote(entry.result)}",
            f"error = {_quote(entry.error)}",
            f"tested = {entry.tested.isoformat()}",
        ]
        if entry.note:
            lines.append(f"note = {_quote(entry.note)}")
        parts.append("\n".join(lines) + "\n")
    return "\n".join(parts)


def load(path: Path = MATRIX_FILE) -> list[Entry]:
    """Read the matrix file. A missing file is an empty matrix."""
    if not path.is_file():
        return []
    data = tomllib.loads(path.read_text())
    return [Entry(**item) for item in data.get("entry", [])]


def merge(old: list[Entry], new: list[Entry]) -> list[Entry]:
    """The old entries, with each new entry in place of the old one of the same key."""
    merged = {entry.key: entry for entry in old}
    merged.update({entry.key: entry for entry in new})
    return sorted(merged.values())


def write(new: list[Entry], path: Path = MATRIX_FILE) -> None:
    """Merge the new entries into the file."""
    path.write_text(render(merge(load(path), new)))


def doc_table(entries: list[Entry], role: str) -> str:
    """The Markdown table of one role: one row per name and version, one column per chain."""
    rows: dict[tuple[str, str, str], dict[str, Entry]] = {}
    for entry in sorted(entries):
        if entry.role == role:
            rows.setdefault((entry.name, entry.version, entry.tls_lib), {})[entry.chain] = entry
    head = ["Name", "Version", "TLS library", *CHAIN_TITLES.values(), "Tested", "Note"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for (name, version, tls_lib), cells in rows.items():
        results = [cells[c].result if c in cells else "not tested" for c in CHAIN_TITLES]
        tested = max(cell.tested for cell in cells.values()).isoformat()
        notes = sorted({cell.note for cell in cells.values() if cell.note})
        errors = sorted({cell.error for cell in cells.values() if cell.error})
        lines.append(
            "| "
            + " | ".join(
                [f"`{name}`", version, tls_lib, *results, tested, " ".join([*notes, *errors])]
            )
            + " |"
        )
    return "\n".join(lines)


def doc_block(entries: list[Entry]) -> str:
    """The part of the docs page that the matrix file gives."""
    parts = [DOC_START, "", "Servers:", "", doc_table(entries, "server")]
    if any(entry.role == "client" for entry in entries):
        parts += ["", "Clients:", "", doc_table(entries, "client")]
    return "\n".join([*parts, "", DOC_END])


def update_doc(path: Path = DOC_FILE, entries: list[Entry] | None = None) -> None:
    """Put the current block into the docs page."""
    text = path.read_text()
    start, end = text.index(DOC_START), text.index(DOC_END) + len(DOC_END)
    path.write_text(text[:start] + doc_block(load() if entries is None else entries) + text[end:])


if __name__ == "__main__":
    update_doc()
