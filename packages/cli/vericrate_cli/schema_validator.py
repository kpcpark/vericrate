"""Zero-dependency JSON Schema validator for VerifiedItem v1."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def default_schema_path() -> Path:
    """Locate schemas/verified-item.schema.json in repo root or bundled package data."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "schemas" / "verified-item.schema.json"
        if candidate.is_file():
            return candidate
    bundled = here.parent / "schemas" / "verified-item.schema.json"
    if bundled.is_file():
        return bundled
    raise FileNotFoundError("Could not locate schemas/verified-item.schema.json")


def load_schema(schema_path: Path | None = None) -> dict[str, Any]:
    path = schema_path or default_schema_path()
    return json.loads(path.read_text(encoding="utf-8"))


def _check_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "uri":
        parsed = urlparse(value)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc)
    if fmt == "date-time":
        candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            dt = datetime.fromisoformat(candidate)
            return dt.tzinfo is not None
        except ValueError:
            return False
    return True


def _normalize_schema_pattern(pattern: str) -> str:
    """Convert unescaped `$` anchors outside `[...]` classes to `\\Z` (ECMA-262 JSON Schema semantics)."""
    out: list[str] = []
    in_class = False
    class_pos = 0  # 0: right after `[`, 1: right after `[^`, 2: inside class body
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            out.append(pattern[i : i + 2])
            i += 2
            if in_class:
                class_pos = 2
            continue
        if in_class:
            out.append(ch)
            if ch == "^" and class_pos == 0:
                class_pos = 1
            elif ch == "]" and class_pos in (0, 1):
                class_pos = 2
            elif ch == "]":
                in_class = False
            else:
                class_pos = 2
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_pos = 0
            out.append(ch)
            i += 1
            continue
        if ch == "$":
            out.append(r"\Z")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def validate_against_schema(
    instance: Any,
    schema: dict[str, Any],
    path: str = "$",
) -> list[str]:
    """Validate an instance against a Draft 2020-12 JSON Schema subset."""
    errors: list[str] = []

    expected_type = schema.get("type")
    if expected_type is not None:
        allowed = [expected_type] if isinstance(expected_type, str) else list(expected_type)
        if not any(_check_type(instance, t) for t in allowed):
            errors.append(
                f"{path}: expected type {expected_type}, got {type(instance).__name__}"
            )
            return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in allowed enum {schema['enum']}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(
                f"{path}: length {len(instance)} < minLength {schema['minLength']}"
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(
                f"{path}: length {len(instance)} > maxLength {schema['maxLength']}"
            )
        if "pattern" in schema and re.search(_normalize_schema_pattern(schema["pattern"]), instance) is None:
            errors.append(
                f"{path}: value {instance!r} does not match pattern {schema['pattern']!r}"
            )
        if "format" in schema and not _check_format(instance, schema["format"]):
            errors.append(
                f"{path}: value {instance!r} failed format {schema['format']!r}"
            )

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(
                f"{path}: item count {len(instance)} < minItems {schema['minItems']}"
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(
                f"{path}: item count {len(instance)} > maxItems {schema['maxItems']}"
            )
        if schema.get("uniqueItems"):
            seen: list[str] = []
            for item in instance:
                encoded = json.dumps(item, sort_keys=True, ensure_ascii=False)
                if encoded in seen:
                    errors.append(f"{path}: duplicate item {item!r} violates uniqueItems")
                    break
                seen.append(encoded)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    validate_against_schema(item, item_schema, f"{path}[{idx}]")
                )

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, val in instance.items():
            if key in props:
                errors.extend(
                    validate_against_schema(val, props[key], f"{path}.{key}")
                )
            elif additional is False:
                errors.append(f"{path}: unexpected additional property {key!r}")
            elif isinstance(additional, dict):
                errors.extend(
                    validate_against_schema(val, additional, f"{path}.{key}")
                )

    return errors


def validate_verified_item(
    item: dict[str, Any],
    schema_path: Path | None = None,
) -> list[str]:
    schema = load_schema(schema_path)
    return validate_against_schema(item, schema, "$")
