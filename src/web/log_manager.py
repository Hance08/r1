"""Log file management: upload processing, format detection, file listing."""

from __future__ import annotations

import csv
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from src.preprocessing.parse_opnsense import CSV_HEADER, convert_file, is_filterlog_line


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

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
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
    return [{"name": f["name"], "size": f["size"]} for f in files]


def _detect_format(first_line: str) -> str:
    """Detect whether a file is syslog or CSV based on the first line."""
    if is_filterlog_line(first_line):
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


# Field mapping: OPNsense API field name → CSV column name
_API_FIELD_MAP: dict[str, str] = {
    "__timestamp__": "timestamp",
    "action": "action",
    "interface": "interface",
    "dir": "direction",
    "ipversion": "ip_version",
    "proto": "protocol",
    "src": "src_ip",
    "dst": "dst_ip",
    "srcport": "src_port",
    "dstport": "dst_port",
    "tcpflags": "tcp_flags",
    "length": "packet_length",
    "ttl": "ttl",
    "rid": "rulenr",
    "label": "label",
}


def save_api_logs(
    data_dir: Path, rows: list[dict]
) -> dict[str, str | int]:
    """Convert OPNsense API response rows to CSV and save.

    Returns dict with keys: filename, rows.
    Raises ValueError if rows is empty.
    """
    if not rows:
        raise ValueError("沒有資料可儲存")

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    out_name = f"opnsense_{ts}.csv"
    out_path = data_dir / out_name

    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_HEADER)
        writer.writeheader()
        for api_row in rows:
            csv_row = _map_api_row(api_row)
            writer.writerow(csv_row)

    return {"filename": out_name, "rows": len(rows)}


def _map_api_row(api_row: dict) -> dict[str, str]:
    """Map a single OPNsense API row to CSV schema."""
    csv_row: dict[str, str] = {}
    for api_field, csv_col in _API_FIELD_MAP.items():
        csv_row[csv_col] = str(api_row.get(api_field, "") or "")
    # Fill remaining CSV columns with empty strings
    for col in CSV_HEADER:
        if col not in csv_row:
            csv_row[col] = ""
    return csv_row
