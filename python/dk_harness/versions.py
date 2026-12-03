"""Reads the pinned image references from ``images/_shared/versions.env``."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSIONS_FILE = REPO_ROOT / "images" / "_shared" / "versions.env"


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
    """Return one pinned image reference."""
    return load_versions()[key]
