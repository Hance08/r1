"""Log file management: upload processing, format detection, file listing."""

from __future__ import annotations

import csv
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from src.preprocessing.parse_opnsense import CSV_HEADER, SYSLOG_RE, convert_file


def save_uploaded_file(
    data_dir: Path, filename: str, content: bytes
) -> dict[str, str | int]:
    """Detect format, process, and save an uploaded log file.

    Returns dict with keys: filename, rows, format.
    Raises ValueError for empty or unrecognised files.
    """
    if not content or not content.strip():
        raise ValueError("檔案為空")

    text = content.decode("utf-8", errors="replace")
    first_line = text.split("\n", 1)[0].strip()
    fmt = _detect_format(first_line)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_name = f"uploaded_{ts}.csv"
    out_path = data_dir / out_name

    if fmt == "syslog":
        rows = _save_syslog(text, out_path)
    elif fmt == "csv":
        rows = _save_csv(text, out_path)
    else:
        raise ValueError("無法辨識檔案格式，請上傳 OPNsense syslog 或 CSV 檔案")

    return {"filename": out_name, "rows": rows, "format": fmt}


def list_log_files(data_dir: Path) -> list[dict[str, str | int]]:
    """List CSV files in data_dir, sorted newest first."""
    data_dir = Path(data_dir)
    files = []
    for p in data_dir.glob("*.csv"):
        st = p.stat()
        files.append({
            "name": p.name,
            "size": st.st_size,
            "mtime": st.st_mtime,
        })
    files.sort(key=lambda f: f["mtime"], reverse=True)
    return files


def _detect_format(first_line: str) -> str:
    """Detect whether a file is syslog or CSV based on the first line."""
    if SYSLOG_RE.match(first_line):
        return "syslog"
    # Check for CSV header keywords
    lower = first_line.lower()
    if "timestamp" in lower and ("src_ip" in lower or "dst_ip" in lower):
        return "csv"
    return "unknown"


def _save_syslog(text: str, out_path: Path) -> int:
    """Parse syslog text via convert_file and save as CSV."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as tmp:
        tmp.write(text)
        tmp_path = Path(tmp.name)
    try:
        year = datetime.now(timezone.utc).year
        rows = convert_file(tmp_path, out_path, year=year)
    finally:
        tmp_path.unlink(missing_ok=True)
    if rows == 0:
        raise ValueError("無法辨識檔案格式，請上傳 OPNsense syslog 或 CSV 檔案")
    return rows


def _save_csv(text: str, out_path: Path) -> int:
    """Validate and save a CSV file, counting data rows."""
    lines = text.strip().split("\n")
    out_path.write_text(text.strip() + "\n")
    return max(len(lines) - 1, 0)  # subtract header row
