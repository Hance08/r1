from __future__ import annotations

import re


class ParseError(Exception):
    pass


ALLOWED_STARTS = ("SELECT", "WITH", "EXPLAIN")
FORBIDDEN_KEYWORDS = ("DROP", "DELETE", "INSERT", "UPDATE", "ALTER", "CREATE", "TRUNCATE", "ATTACH")

_SQL_BLOCK_RE = re.compile(r"```sql\s*\n(.*?)```", re.DOTALL)
_GENERIC_BLOCK_RE = re.compile(r"```\s*\n?(.*?)```", re.DOTALL)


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
