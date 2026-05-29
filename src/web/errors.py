"""Classify raw error strings into user-friendly messages."""

from __future__ import annotations

import re

_PATTERNS: list[tuple[str, dict[str, str]]] = [
    (
        r"(?i)(authenticationerror|401|invalid.api.key|api_key)",
        {
            "code": "auth_error",
            "title": "認證錯誤",
            "message": "API 金鑰無效，請檢查 ANTHROPIC_API_KEY 環境變數",
        },
    ),
    (
        r"(?i)(docker.*connect|cannot connect.*docker|connectionerror.*docker|docker.*connectionerror)",
        {
            "code": "docker_error",
            "title": "Docker 錯誤",
            "message": "Docker 未啟動，請先啟動 Docker 或使用 --local 模式",
        },
    ),
    (
        r"(?i)(timeout|timed?\s*out)",
        {
            "code": "timeout_error",
            "title": "逾時錯誤",
            "message": "LLM 回應超時，請稍後重試",
        },
    ),
]

_UNKNOWN: dict[str, str] = {
    "code": "unknown_error",
    "title": "執行錯誤",
    "message": "發生未預期的錯誤，請稍後重試",
}


def classify_error(error: str) -> dict[str, str]:
    """Match an error string against known patterns and return a user-friendly result.

    Returns a dict with keys: code, title, message.
    """
    for pattern, result in _PATTERNS:
        if re.search(pattern, error):
            return result
    return _UNKNOWN
