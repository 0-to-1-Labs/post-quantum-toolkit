"""Checks probe output against the published JSON Schema (PRB-R5)."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from pqtk_harness.versions import REPO_ROOT

PROBE_SCHEMA = REPO_ROOT / "schemas" / "probe-result-v1.schema.json"
ACCESS_LOG_SCHEMA = REPO_ROOT / "schemas" / "access-log.v1.json"


@cache
def _validator(path: Path) -> Draft202012Validator:
    schema = json.loads(path.read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_probe_result(document: dict[str, Any]) -> None:
    """Raise ``jsonschema.ValidationError`` when the document breaks the schema."""
    _validator(PROBE_SCHEMA).validate(document)


def validate_access_log(line: dict[str, Any]) -> None:
    """Raise ``jsonschema.ValidationError`` when an access log line breaks the schema."""
    _validator(ACCESS_LOG_SCHEMA).validate(line)
