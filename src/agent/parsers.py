from __future__ import annotations

import json
import re


class ParseError(Exception):
    pass


ALLOWED_STARTS = ("SELECT", "WITH", "EXPLAIN")
FORBIDDEN_KEYWORDS = ("DROP", "DELETE", "INSERT", "UPDATE", "ALTER", "CREATE", "TRUNCATE", "ATTACH")

_SQL_BLOCK_RE = re.compile(r"```sql\s*\n(.*?)```", re.DOTALL)
_JSON_BLOCK_RE = re.compile(r"```json\s*\n(.*?)```", re.DOTALL)
_GENERIC_BLOCK_RE = re.compile(r"```\s*\n?(.*?)```", re.DOTALL)

MAX_STEPS = 5


def extract_sql(text: str) -> str:
    text = text.strip()
    if not text:
        raise ParseError("Empty LLM response")

    sql = _try_sql_block(text) or _try_generic_block(text) or _try_raw_sql(text)

    if sql is None:
        raise ParseError(f"Could not extract SQL from LLM response: {text[:200]}")

    sql = sql.strip().rstrip(";").strip()
    _validate_sql(sql)
    return sql


def _try_sql_block(text: str) -> str | None:
    m = _SQL_BLOCK_RE.search(text)
    return m.group(1).strip() if m else None


def _try_generic_block(text: str) -> str | None:
    m = _GENERIC_BLOCK_RE.search(text)
    return m.group(1).strip() if m else None


def _try_raw_sql(text: str) -> str | None:
    upper = text.lstrip().upper()
    for keyword in ALLOWED_STARTS:
        if upper.startswith(keyword):
            return text.strip()
    return None


def _validate_sql(sql: str) -> None:
    upper = sql.upper()

    starts_ok = any(upper.startswith(kw) for kw in ALLOWED_STARTS)
    if not starts_ok:
        raise ParseError(f"SQL must start with one of {ALLOWED_STARTS}, got: {sql[:50]}")

    for forbidden in FORBIDDEN_KEYWORDS:
        pattern = rf"\b{forbidden}\b"
        if re.search(pattern, upper):
            raise ParseError(f"Forbidden SQL keyword detected: {forbidden}")


def extract_json(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        raise ParseError("Empty LLM response")

    raw = _try_json_block(text) or _try_generic_json_block(text) or _try_raw_json(text)

    if raw is None:
        raise ParseError(f"Could not extract JSON from LLM response: {text[:200]}")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ParseError(f"Invalid JSON: {e}") from e

    _validate_steps(data)

    steps = data[:MAX_STEPS]
    for i, step in enumerate(steps):
        step["step"] = i + 1
        step.setdefault("hint", "")

    return steps


def _try_json_block(text: str) -> str | None:
    m = _JSON_BLOCK_RE.search(text)
    return m.group(1).strip() if m else None


def _try_generic_json_block(text: str) -> str | None:
    m = _GENERIC_BLOCK_RE.search(text)
    if m:
        content = m.group(1).strip()
        if content.startswith("["):
            return content
    return None


def _try_raw_json(text: str) -> str | None:
    if text.lstrip().startswith("["):
        return text.strip()
    return None


def _validate_steps(data: object) -> None:
    if not isinstance(data, list):
        raise ParseError("Expected JSON array of steps")

    if len(data) == 0:
        raise ParseError("Empty steps array")

    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ParseError(f"Step {i} is not a JSON object")
        if "description" not in item or not isinstance(item["description"], str):
            raise ParseError(f"Step {i} missing 'description' string field")
