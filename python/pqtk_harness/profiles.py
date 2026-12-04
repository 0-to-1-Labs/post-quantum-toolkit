"""Reads the group alias table of ``profiles.toml``.

Tools spell one group in different ways (``secp384r1``, ``SECP384R1``, ``P-384``).
The table maps each spelling to the canonical name. The match ignores case.
"""

from __future__ import annotations

import tomllib
from functools import cache

from pqtk_harness.versions import REPO_ROOT

PROFILES_FILE = REPO_ROOT / "profiles.toml"


@cache
def _spellings() -> dict[str, str]:
    data = tomllib.loads(PROFILES_FILE.read_text())
    table: dict[str, str] = {}
    for name, info in data["groups"].items():
        for spelling in [name, *info.get("aliases", [])]:
            table[spelling.lower()] = name
    return table


def canonical_group(spelling: str) -> str:
    """Return the canonical name of a group. Raise ``KeyError`` for an unknown spelling."""
    return _spellings()[spelling.lower()]
