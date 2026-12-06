"""The middlebox results (specs/05-client-compat-harness.md, CMP-R9).

`middlebox-matrix.toml` holds one entry per real request of one client through the
relay of `tools/middlebox/relay.py`. A test makes each entry; no person types one.
"""

from __future__ import annotations

import datetime
import tomllib
from dataclasses import dataclass
from pathlib import Path

from pqtk_harness.versions import REPO_ROOT

MATRIX_FILE = REPO_ROOT / "middlebox-matrix.toml"
DOC_FILE = REPO_ROOT / "docs" / "client-compatibility.md"
DOC_START = "<!-- middlebox-matrix:start (made from middlebox-matrix.toml; do not edit) -->"
DOC_END = "<!-- middlebox-matrix:end -->"
WRITE_ENV = "PQTK_WRITE_MIDDLEBOX_MATRIX"
# The port of each mode of the relay.
MODES = {"split": 8443, "small-mss": 8444, "first-packet": 8445}
HEADER = f"""\
# The middlebox test (specs/05-client-compat-harness.md; CMP-R9).
# A test writes this file: {WRITE_ENV}=1 uv run pytest tests/e2e/test_middlebox.py
# One entry is one real HTTPS request of a client through the relay tools/middlebox/relay.py
# to pqtk-nginx under the profile compat. Do not edit an entry by hand.
# hello_bytes: the size of the ClientHello record, as the relay read it.
# segment_bytes: the maximum segment size of the connection from the client to the relay.
# group: from the access log of the server. Empty when the request failed.
"""


@dataclass(frozen=True, order=True)
class Entry:
    client: str
    label: str
    mode: str
    version: str
    tls_lib: str
    result: str
    group: str
    hello_bytes: int
    segment_bytes: int
    error: str
    tested: datetime.date

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"not a mode: {self.mode!r}")
        if self.result not in ("pass", "fail"):
            raise ValueError(f"not a result: {self.result!r}")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.client, self.label, self.mode)

    @property
    def outcome(self) -> tuple[str, str]:
        return (self.result, self.group)


def _quote(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + " ".join(escaped.split()) + '"'


def render(entries: list[Entry]) -> str:
    parts = [HEADER]
    for entry in sorted(entries):
        parts.append(
            "\n".join(
                [
                    "[[entry]]",
                    f"client = {_quote(entry.client)}",
                    f"label = {_quote(entry.label)}",
                    f"mode = {_quote(entry.mode)}",
                    f"version = {_quote(entry.version)}",
                    f"tls_lib = {_quote(entry.tls_lib)}",
                    f"result = {_quote(entry.result)}",
                    f"group = {_quote(entry.group)}",
                    f"hello_bytes = {entry.hello_bytes}",
                    f"segment_bytes = {entry.segment_bytes}",
                    f"error = {_quote(entry.error)}",
                    f"tested = {entry.tested.isoformat()}",
                ]
            )
            + "\n"
        )
    return "\n".join(parts)


def load(path: Path = MATRIX_FILE) -> list[Entry]:
    if not path.is_file():
        return []
    return [Entry(**item) for item in tomllib.loads(path.read_text()).get("entry", [])]


def write(new: list[Entry], path: Path = MATRIX_FILE) -> None:
    merged = {entry.key: entry for entry in load(path)}
    merged.update({entry.key: entry for entry in new})
    path.write_text(render(sorted(merged.values())))


def doc_block(entries: list[Entry]) -> str:
    """One line per client: the size of its ClientHello, and the result of each mode."""
    lines: dict[tuple[str, str], dict[str, Entry]] = {}
    for entry in sorted(entries):
        lines.setdefault((entry.client, entry.label), {})[entry.mode] = entry
    head = ["Client", "TLS library", "ClientHello, bytes", "Split", "Small segments",
            "Reads the first packet only"]  # fmt: skip
    text = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for cells in lines.values():
        first = next(iter(cells.values()))

        def cell(mode: str, cells: dict[str, Entry] = cells) -> str:
            entry = cells.get(mode)
            if entry is None:
                return "not tested"
            return f"`{entry.group}`" if entry.result == "pass" else "**fails**"

        sizes = sorted({entry.hello_bytes for entry in cells.values() if entry.hello_bytes})
        size = str(sizes[0]) if len(sizes) == 1 else f"{sizes[0]} to {sizes[-1]}" if sizes else ""
        text.append(
            "| "
            + " | ".join([first.version, first.tls_lib, size, *(cell(mode) for mode in MODES)])
            + " |"
        )
    return "\n".join([DOC_START, "", *text, "", DOC_END])


def update_docs() -> None:
    text = DOC_FILE.read_text()
    start, end = text.index(DOC_START), text.index(DOC_END) + len(DOC_END)
    DOC_FILE.write_text(text[:start] + doc_block(load()) + text[end:])


if __name__ == "__main__":
    update_docs()
