"""Checks probe output against the published JSON Schema (PRB-R5)."""

from __future__ import annotations

import json
from functools import cache
from typing import Any

from jsonschema import Draft202012Validator

from dk_harness.versions import REPO_ROOT

PROBE_SCHEMA = REPO_ROOT / "schemas" / "probe-result-v1.schema.json"


@cache
def _validator() -> Draft202012Validator:
    schema = json.loads(PROBE_SCHEMA.read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_probe_result(document: dict[str, Any]) -> None:
    """Raise ``jsonschema.ValidationError`` when the document breaks the schema."""
    _validator().validate(document)
