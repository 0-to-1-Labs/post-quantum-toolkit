"""The client compatibility matrix (specs/05-client-compat-harness.md).

`compat-matrix.toml` holds one row per real HTTPS request of one client version
against `pqtk-nginx` under one profile. A test makes each row; no person types one.
The negotiated group comes from the access log of the server (CMP-R1).
"""

from __future__ import annotations

import datetime
import html
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqtk_harness.versions import REPO_ROOT

MATRIX_FILE = REPO_ROOT / "compat-matrix.toml"
CLIENTS_DIR = REPO_ROOT / "clients"
DOC_FILE = REPO_ROOT / "docs" / "client-compatibility.md"
HTML_FILE = REPO_ROOT / "docs" / "client-matrix.html"
DOC_START = "<!-- compat-matrix:start (made from compat-matrix.toml; do not edit) -->"
DOC_END = "<!-- compat-matrix:end -->"
PROFILES = ("compat", "pq-required", "cnsa")
RESULTS = ("pass", "fail")
SERVER = "pqtk-nginx"
# The server stage of a client. `http`: one HTTPS request; the log line has the request
# path. `tcp-postgres`: `pqtk-nginx` in the tcp mode in front of a PostgreSQL server;
# the log line of the connection has no path, so the harness takes the next new line.
STAGES = {"http": SERVER, "tcp-postgres": SERVER + " (tcp mode)"}
WRITE_ENV = "PQTK_WRITE_COMPAT_MATRIX"
"""Set to 1 and the matrix test writes its results into the matrix file."""
FULL_ENV = "PQTK_COMPAT_FULL"
"""Set to 1 and the tests cover each client version, and the middlebox test runs."""
# The guard set (CMP-R15): one client version per TLS library, and one with OpenSSL 3.0
# that must fail under pq-required. Each one has a small base image.
GUARD = frozenset({
    ("curl-openssl", "Debian 13"),
    ("curl-openssl", "Debian 12"),
    ("python", "3.14"),
    ("node", "24"),
    ("go", "1.27"),
    ("java", "25"),
    ("java-bc", "25"),
    ("java-netty", "25"),
})  # fmt: skip
SCHEMA = 1
HEADER = f"""\
# Client compatibility (specs/05-client-compat-harness.md; CMP-R10). schema = {SCHEMA}
# A test writes this file: {WRITE_ENV}=1 uv run pytest tests/e2e/test_compat_matrix.py
# One row is one real HTTPS request of one client version against {SERVER} under one
# profile. Do not edit a row by hand. `server` of a row names the server stage.
# group, tls_version: from the access log of the server. Empty when the handshake failed.
# pq = true: the request had the PQ setting of the client turned on (`PQTK_PQ=on`).
# error: the text of the client, when the request failed.
schema = {SCHEMA}
"""


@dataclass(frozen=True)
class Version:
    """One pinned version of a client: a label, and the key of its base image pin."""

    label: str
    base: str


@dataclass(frozen=True)
class Client:
    """One directory under `clients/`."""

    directory: str
    name: str
    family: str
    arg: str
    versions: tuple[Version, ...]
    pq_setting: str
    stage: str = "http"
    blocked: str = ""
    """Why the harness cannot test this client yet. Such a client has no row."""

    @property
    def path(self) -> Path:
        return CLIENTS_DIR / self.directory


def parse_client(directory: str, text: str) -> Client:
    """Read one `client.toml`. `base` names the ARG of the Dockerfile and the default pin."""
    data = tomllib.loads(text)
    arg = str(data["base"])
    listed = data.get("versions") or [{"label": "", "base": arg}]
    versions = tuple(Version(str(item["label"]), str(item["base"])) for item in listed)
    labels = [version.label for version in versions]
    if len(set(labels)) != len(labels):
        raise ValueError(f"{directory}: a version label is there two times")
    return Client(
        directory=directory,
        name=str(data["name"]),
        family=str(data.get("family", "Other")),
        arg=arg,
        versions=versions,
        pq_setting=str(data.get("pq", {}).get("setting", "")),
        stage=_stage(directory, str(data.get("stage", "http"))),
        blocked=str(data.get("blocked", "")),
    )


def _stage(directory: str, stage: str) -> str:
    if stage not in STAGES:
        raise ValueError(f"{directory}: not a stage: {stage!r}")
    return stage


def clients() -> list[Client]:
    """Each client of the repository, in the order of the directory names."""
    return [
        parse_client(path.parent.name, path.read_text())
        for path in sorted(CLIENTS_DIR.glob("*/client.toml"))
    ]


@dataclass(frozen=True, order=True)
class Row:
    """One request result."""

    client: str
    label: str
    profile: str
    pq: bool
    name: str
    family: str
    version: str
    tls_lib: str
    result: str
    group: str
    tls_version: str
    error: str
    tested: datetime.date
    tool: str
    server: str = SERVER

    def __post_init__(self) -> None:
        if self.profile not in PROFILES:
            raise ValueError(f"not a profile: {self.profile!r}")
        if self.result not in RESULTS:
            raise ValueError(f"not a result: {self.result!r}")
        if self.result == "fail" and not self.error:
            raise ValueError(f"{self.client}: a failure needs its error text")
        if self.result == "pass" and not self.group:
            raise ValueError(f"{self.client}: a pass needs the group from the server log")

    @property
    def key(self) -> tuple[str, str, str, bool]:
        return (self.client, self.label, self.profile, self.pq)

    @property
    def outcome(self) -> tuple[str, str]:
        """What a later run must give again: the result and the group."""
        return (self.result, self.group)


def _quote(text: str) -> str:
    """A TOML basic string on one line."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + " ".join(escaped.split()) + '"'


def render(rows: list[Row]) -> str:
    """The text of the matrix file, in a fixed order."""
    parts = [HEADER]
    for row in sorted(rows):
        parts.append(
            "\n".join(
                [
                    "[[row]]",
                    f"client = {_quote(row.client)}",
                    f"label = {_quote(row.label)}",
                    f"profile = {_quote(row.profile)}",
                    f"pq = {'true' if row.pq else 'false'}",
                    f"name = {_quote(row.name)}",
                    f"family = {_quote(row.family)}",
                    f"version = {_quote(row.version)}",
                    f"tls_lib = {_quote(row.tls_lib)}",
                    f"result = {_quote(row.result)}",
                    f"group = {_quote(row.group)}",
                    f"tls_version = {_quote(row.tls_version)}",
                    f"error = {_quote(row.error)}",
                    f"tested = {row.tested.isoformat()}",
                    f"tool = {_quote(row.tool)}",
                    f"server = {_quote(row.server)}",
                ]
            )
            + "\n"
        )
    return "\n".join(parts)


def parse(text: str) -> list[Row]:
    data = tomllib.loads(text)
    if data.get("schema", SCHEMA) != SCHEMA:
        raise ValueError(f"the matrix file has schema {data.get('schema')}, not {SCHEMA}")
    return [Row(**item) for item in data.get("row", [])]


def load(path: Path = MATRIX_FILE) -> list[Row]:
    """Read the matrix file. A missing file is an empty matrix."""
    return parse(path.read_text()) if path.is_file() else []


def merge(old: list[Row], new: list[Row]) -> list[Row]:
    """The old rows, with each new row in place of the old one of the same key."""
    merged = {row.key: row for row in old}
    merged.update({row.key: row for row in new})
    return sorted(merged.values())


def write(new: list[Row], path: Path = MATRIX_FILE) -> None:
    """Merge the new rows into the file."""
    path.write_text(render(merge(load(path), new)))


def as_json(rows: list[Row]) -> dict[str, Any]:
    """The matrix as a JSON document (CMP-R10). `schemas/compat-matrix.schema.json` describes it."""
    return {
        "schema": SCHEMA,
        "rows": [{**row.__dict__, "tested": row.tested.isoformat()} for row in sorted(rows)],
    }


def _cell(row: Row | None) -> str:
    if row is None:
        return "not tested"
    return f"`{row.group}`" if row.result == "pass" else "**fails**"


def table(rows: list[Row], settings: dict[str, str]) -> list[list[str]]:
    """One line per client version: the default request under each profile, then the PQ setting."""
    lines: dict[tuple[str, str, str], dict[tuple[str, bool], Row]] = {}
    for row in sorted(rows, key=lambda r: (r.family, r.name, r.client, r.label, r.profile, r.pq)):
        lines.setdefault((row.family, row.client, row.label), {})[(row.profile, row.pq)] = row
    head = ["Family", "Client", "TLS library", "`compat`", "`pq-required`", "`cnsa`",
            "With the PQ setting, `pq-required`", "The PQ setting", "Error under `pq-required`",
            "Tested"]  # fmt: skip
    out = [head]
    for (family, client, _label), cells in lines.items():
        first = next(iter(cells.values()))
        strict = cells.get(("pq-required", False))
        with_setting = cells.get(("pq-required", True))
        out.append([
            family,
            first.version,
            first.tls_lib,
            _cell(cells.get(("compat", False))),
            _cell(strict),
            _cell(cells.get(("cnsa", False))),
            _cell(with_setting) if with_setting else "",
            settings.get(client, ""),
            strict.error if strict and strict.result == "fail" else "",
            max(cell.tested for cell in cells.values()).isoformat(),
        ])  # fmt: skip
    return out


def doc_block(rows: list[Row], settings: dict[str, str]) -> str:
    """The part of the docs page that the matrix file gives."""
    lines = table(rows, settings)
    text = ["| " + " | ".join(lines[0]) + " |", "|" + "---|" * len(lines[0])]
    text += [
        "| " + " | ".join(cell.replace("|", "\\|") for cell in line) + " |" for line in lines[1:]
    ]
    return "\n".join([DOC_START, "", *text, "", DOC_END])


def html_page(rows: list[Row], settings: dict[str, str]) -> str:
    """A static page with the same table. No script, and no request to another host."""
    lines = table(rows, settings)

    def cells(line: list[str], tag: str) -> str:
        shown = [html.escape(cell.replace("`", "").replace("**", "")) for cell in line]
        return "<tr>" + "".join(f"<{tag}>{cell}</{tag}>" for cell in shown) + "</tr>"

    body = "\n".join(cells(line, "td") for line in lines[1:])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PQTK client compatibility matrix</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; }}
table {{ border-collapse: collapse; font-size: 0.9rem; }}
th, td {{ border: 1px solid #999; padding: 0.3rem 0.5rem; text-align: left; vertical-align: top; }}
th {{ background: #eee; }}
</style>
</head>
<body>
<h1>Client compatibility matrix</h1>
<p>Each row is a real HTTPS request against {SERVER}. The group is from the server log.
A client that fails under pq-required offers no hybrid group. Made from compat-matrix.toml.</p>
<table>
{cells(lines[0], "th")}
{body}
</table>
</body>
</html>
"""


def update_docs(rows: list[Row] | None = None) -> None:
    """Put the current table into the docs page, and write the HTML page."""
    rows = load() if rows is None else rows
    settings = {client.directory: client.pq_setting for client in clients()}
    text = DOC_FILE.read_text()
    start, end = text.index(DOC_START), text.index(DOC_END) + len(DOC_END)
    DOC_FILE.write_text(text[:start] + doc_block(rows, settings) + text[end:])
    HTML_FILE.write_text(html_page(rows, settings))


if __name__ == "__main__":
    import json
    import sys

    if sys.argv[1:] == ["json"]:
        print(json.dumps(as_json(load()), indent=2))
    else:
        update_docs()
