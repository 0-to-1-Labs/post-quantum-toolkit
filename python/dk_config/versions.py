"""Version numbers and version ranges.

A version is the leading run of numbers and dots: ``3.3.19-0cd243e`` is
``(3, 3, 19)``. A range is a list of comparisons with commas: ``>=1.30.8,<2``.
``*`` matches every version.
"""

from __future__ import annotations

import re

_NUMBERS = re.compile(r"^v?(\d+(?:\.\d+)*)")
_COMPARISON = re.compile(r"^(>=|<=|==|>|<)\s*(\S+)$")


def parse_version(text: str) -> tuple[int, ...]:
    """Return the numbers of a version. Raise ``ValueError`` when it has none."""
    match = _NUMBERS.match(text.strip())
    if not match:
        raise ValueError(f"not a version number: {text!r}")
    return tuple(int(part) for part in match.group(1).split("."))


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    """Compare two versions. A missing part counts as zero: 3.5 equals 3.5.0."""
    size = max(len(left), len(right))
    a = left + (0,) * (size - len(left))
    b = right + (0,) * (size - len(right))
    return (a > b) - (a < b)


def at_least(version: str, minimum: str) -> bool:
    """True when ``version`` is ``minimum`` or later."""
    return _compare(parse_version(version), parse_version(minimum)) >= 0


def in_range(version: str, spec: str) -> bool:
    """True when ``version`` meets every comparison of ``spec``."""
    if spec.strip() == "*":
        return True
    value = parse_version(version)
    for part in spec.split(","):
        match = _COMPARISON.match(part.strip())
        if not match:
            raise ValueError(f"not a version range: {spec!r}")
        operator, bound = match.group(1), parse_version(match.group(2))
        order = _compare(value, bound)
        ok = {
            ">=": order >= 0,
            "<=": order <= 0,
            "==": order == 0,
            ">": order > 0,
            "<": order < 0,
        }[operator]
        if not ok:
            return False
    return True


def lowest(spec: str) -> str | None:
    """The lower bound of a range, for messages. ``None`` when the range has none."""
    for part in spec.split(","):
        match = _COMPARISON.match(part.strip())
        if match and match.group(1) in (">=", ">", "=="):
            return match.group(2)
    return None
