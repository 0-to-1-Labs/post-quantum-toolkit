"""Reads the pinned image references from ``images/_shared/versions.env``."""

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSIONS_FILE = REPO_ROOT / "images" / "_shared" / "versions.env"
UNPINNED = "PQTK_UNPINNED"


def load_versions(path: Path = VERSIONS_FILE) -> dict[str, str]:
    """Return the ``KEY=value`` pairs of the versions file."""
    pins: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not value:
            raise ValueError(f"{path}: bad line: {raw!r}")
        if "@sha256:" not in value:
            raise ValueError(f"{path}: {key} is not pinned by digest")
        pins[key] = value
    return pins


def pinned(key: str) -> str:
    """Return one pinned image reference.

    With ``PQTK_UNPINNED=1`` the reference has no digest, so Docker pulls the
    current upstream image of the tag. Only the scheduled re-test sets it
    (GEN-R11). A release never does.
    """
    value = load_versions()[key]
    if os.environ.get(UNPINNED) == "1":
        return value.partition("@")[0]
    return value
