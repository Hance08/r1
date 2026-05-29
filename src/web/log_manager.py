"""Log file management: upload processing, format detection, file listing."""

from __future__ import annotations

import csv
import shutil
from datetime import datetime, timezone
from pathlib import Path

from src.preprocessing.parse_opnsense import CSV_HEADER, convert_file, is_filterlog_line


def save_uploaded_file(
    data_dir: Path, filename: str, file_path: Path
) -> dict[str, str | int]:
    """Detect format, process, and save an uploaded log file.

    file_path: Path to the uploaded file already saved on disk.
    Returns dict with keys: filename, rows, format.
    Raises ValueError for empty or unrecognised files.
    """
    file_path = Path(file_path)
    if not file_path.exists() or file_path.stat().st_size == 0:
        raise ValueError("檔案為空")

    # Read only the first line for format detection (constant memory)
    with open(file_path, errors="replace") as f:
        first_line = f.readline().strip()

    if not first_line:
        raise ValueError("檔案為空")

    fmt = _detect_format(first_line)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    out_name = f"uploaded_{ts}.csv"
    out_path = data_dir / out_name

    if fmt == "syslog":
        rows = _save_syslog(file_path, out_path)
    elif fmt == "csv":
        rows = _save_csv(file_path, out_path)
    else:
        raise ValueError("無法辨識檔案格式，請上傳 OPNsense syslog 或 CSV 檔案")

    return {"filename": out_name, "rows": rows, "format": fmt}


def list_log_files(data_dir: Path) -> list[dict]:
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
    return [
        {
            "name": f["name"],
            "size": f["size"],
            "display_name": _shorten_filename(f["name"]),
            "display_size": _format_size(f["size"]),
        }
        for f in files
    ]


def _shorten_filename(name: str, max_len: int = 20) -> str:
    """Shorten a filename for display, keeping extension."""
    if len(name) <= max_len:
        return name
    stem, _, ext = name.rpartition(".")
    avail = max_len - len(ext) - 2  # 2 for ".."
    return f"{stem[:avail]}..{ext}"


def _format_size(size_bytes: int) -> str:
    """Format file size with appropriate unit."""
    if size_bytes >= 1024 * 1024 * 1024:
        return f"{size_bytes / (1024**3):.1f} GB"
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024**2):.1f} MB"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes} B"


def _detect_format(first_line: str) -> str:
    """Detect whether a file is syslog or CSV based on the first line."""
    if is_filterlog_line(first_line):
        return "syslog"
    # Check for CSV header keywords
    lower = first_line.lower()
    if "timestamp" in lower and ("src_ip" in lower or "dst_ip" in lower):
        return "csv"
    return "unknown"


def _save_syslog(file_path: Path, out_path: Path) -> int:
    """Parse syslog file via convert_file and save as CSV (streaming, constant memory)."""
    year = datetime.now(timezone.utc).year
    rows = convert_file(file_path, out_path, year=year)
    if rows == 0:
        raise ValueError("無法辨識檔案格式，請上傳 OPNsense syslog 或 CSV 檔案")
    return rows


def _save_csv(file_path: Path, out_path: Path) -> int:
    """Copy CSV file and count data rows (streaming, constant memory)."""
    shutil.copy2(file_path, out_path)
    with open(out_path) as f:
        row_count = sum(1 for _ in f) - 1  # subtract header
    return max(row_count, 0)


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
