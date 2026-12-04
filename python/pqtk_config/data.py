"""Loads ``support.toml`` and ``profiles.toml``. No network; two local files."""

from __future__ import annotations

import datetime
import tomllib
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

from pqtk_config import versions

CONFIDENCE = ("tested", "primary")
SCHEMA = 1


class DataError(ValueError):
    """A data file breaks a rule."""


def _read(name: str) -> str:
    """Read a data file: from the installed package, or from the repository root."""
    packaged = resources.files("pqtk_config").joinpath("_data", name)
    if packaged.is_file():
        return packaged.read_text()
    return (Path(__file__).resolve().parents[2] / name).read_text()


@dataclass(frozen=True)
class Requirement:
    """One TLS library that a server can use."""

    lib: str
    versions: str
    minimum: str | None = None


@dataclass(frozen=True)
class Server:
    """One entry of the support matrix."""

    name: str
    display: str
    versions: str
    requires: tuple[Requirement, ...]
    cipher_names: str
    source: str
    verified: datetime.date
    confidence: str
    tier_separator: str | None = None
    tls13_ciphers: bool = True
    groups: dict[str, str] | None = None
    log_variable: str | None = None
    detect: bool = False

    def spell(self, canonical: str) -> str | None:
        """The server's spelling of a group, or ``None`` when it has no such group."""
        if self.groups is None:
            return canonical
        return self.groups.get(canonical)


@dataclass(frozen=True)
class Profile:
    """One profile of ``profiles.toml``."""

    name: str
    min_tls: str
    tiers: tuple[tuple[str, ...], ...]
    setting_tiers: tuple[bool, ...]
    ciphers: tuple[str, ...]
    aes128_waiver: bool = True
    note: str | None = None


@dataclass(frozen=True)
class Support:
    """Both data files, loaded and checked."""

    data_date: str
    servers: dict[str, Server]
    profiles: dict[str, Profile]
    group_class: dict[str, str]
    cipher_tls: dict[str, str]
    cipher_openssl: dict[str, str]
    explain: dict[str, str] = field(default_factory=dict)

    def server(self, name: str) -> Server:
        try:
            return self.servers[name]
        except KeyError:
            known = ", ".join(sorted(self.servers))
            raise DataError(f"unknown server: {name}. The servers are: {known}") from None

    def profile(self, name: str) -> Profile:
        try:
            return self.profiles[name]
        except KeyError:
            known = ", ".join(sorted(self.profiles))
            raise DataError(f"unknown profile: {name}. The profiles are: {known}") from None


def _server(raw: dict[str, Any], groups: dict[str, str]) -> Server:
    name = raw.get("name", "?")
    for key in ("name", "display", "versions", "requires", "cipher_names"):
        if key not in raw:
            raise DataError(f"server {name}: no {key}")
    # GEN-R3: every entry has a source, a date, and a confidence level.
    for key in ("source", "verified", "confidence"):
        if not raw.get(key):
            raise DataError(f"server {name}: no {key}")
    if raw["confidence"] not in CONFIDENCE:
        raise DataError(f"server {name}: confidence must be one of {', '.join(CONFIDENCE)}")
    try:
        verified = datetime.date.fromisoformat(str(raw["verified"]))
    except ValueError:
        raise DataError(f"server {name}: verified is not a date (YYYY-MM-DD)") from None
    if raw["cipher_names"] not in ("openssl", "iana"):
        raise DataError(f"server {name}: cipher_names must be openssl or iana")
    requires = []
    for item in raw["requires"]:
        requirement = Requirement(item["lib"], item["versions"], item.get("minimum"))
        versions.in_range("0", requirement.versions)  # the range must parse
        if requirement.minimum is not None:
            versions.parse_version(requirement.minimum)
        requires.append(requirement)
    if not requires:
        raise DataError(f"server {name}: requires is empty")
    versions.in_range("0", raw["versions"])
    table = raw.get("groups")
    if table is not None:
        for group in table:
            if group not in groups:
                raise DataError(f"server {name}: {group} is not a canonical group name")
    known = {
        "name", "display", "versions", "requires", "cipher_names", "source", "verified",
        "confidence", "tier_separator", "tls13_ciphers", "groups", "log_variable", "detect",
    }  # fmt: skip
    stray = set(raw) - known
    if stray:
        raise DataError(f"server {name}: unknown field {sorted(stray)[0]}")
    return Server(
        name=name,
        display=raw["display"],
        versions=raw["versions"],
        requires=tuple(requires),
        cipher_names=raw["cipher_names"],
        source=raw["source"],
        verified=verified,
        confidence=raw["confidence"],
        tier_separator=raw.get("tier_separator"),
        tls13_ciphers=raw.get("tls13_ciphers", True),
        groups=dict(table) if table is not None else None,
        log_variable=raw.get("log_variable"),
        detect=raw.get("detect", False),
    )


def parse(support_text: str, profiles_text: str) -> Support:
    """Check both data files and return their content."""
    support = tomllib.loads(support_text)
    profiles = tomllib.loads(profiles_text)
    if support.get("schema") != SCHEMA:
        raise DataError(f"support.toml: schema {support.get('schema')} is not supported")
    group_class = {name: info["class"] for name, info in profiles["groups"].items()}
    servers: dict[str, Server] = {}
    for raw in support.get("server", []):
        entry = _server(raw, group_class)
        if entry.name in servers:
            raise DataError(f"server {entry.name}: two entries")
        servers[entry.name] = entry
    if not servers:
        raise DataError("support.toml: no server")
    loaded_profiles = {
        name: Profile(
            name=name,
            min_tls=raw["min_tls"],
            tiers=tuple(tuple(tier["groups"]) for tier in raw["tiers"]),
            setting_tiers=tuple(bool(tier.get("setting", False)) for tier in raw["tiers"]),
            ciphers=tuple(raw["ciphers"]),
            aes128_waiver=raw.get("aes128_waiver", True),
            note=raw.get("note"),
        )
        for name, raw in profiles["profiles"].items()
    }
    return Support(
        data_date=str(support["data_date"]),
        servers=servers,
        profiles=loaded_profiles,
        group_class=group_class,
        cipher_tls={name: info["tls"] for name, info in profiles["ciphers"].items()},
        cipher_openssl={
            name: info.get("openssl", name) for name, info in profiles["ciphers"].items()
        },
        explain=dict(support.get("explain", {})),
    )


@cache
def load() -> Support:
    """The data files of this installation."""
    return parse(_read("support.toml"), _read("profiles.toml"))
