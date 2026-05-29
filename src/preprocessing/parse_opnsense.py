from __future__ import annotations

import csv
import re
from pathlib import Path

# Traditional BSD syslog: "Jan  5 12:00:01 fw filterlog[1234]: csv,data,..."
SYSLOG_RE = re.compile(
    r"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+filterlog\[\d+\]:\s+(.+)$"
)

# OPNsense WebUI export: "2026-05-29T13:41:05\tInformational\tfilterlog\tcsv,data,..."
WEBUI_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\s+\S+\s+filterlog\s+(.+)$"
)

MONTHS = {
    "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04",
    "May": "05", "Jun": "06", "Jul": "07", "Aug": "08",
    "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12",
}

CSV_HEADER = [
    "timestamp", "hostname", "rulenr", "subrulenr", "anchorname", "label",
    "interface", "reason", "action", "direction", "ip_version", "tos", "ttl",
    "packet_length", "protocol", "src_ip", "dst_ip", "src_port", "dst_port",
    "tcp_flags", "seq", "ack_number", "window", "icmp_type", "icmp_code",
]


def is_filterlog_line(line: str) -> bool:
    """Check if a line matches any known filterlog format."""
    line = line.strip()
    if not line:
        return False
    return bool(SYSLOG_RE.match(line) or WEBUI_RE.match(line))


def parse_filterlog_line(line: str, year: int = 2024) -> dict | None:
    line = line.strip()
    if not line:
        return None

    timestamp, hostname, csv_part = _extract_header(line, year)
    if csv_part is None:
        return None

    fields = csv_part.split(",")

    if len(fields) < 19:
        return None

    common = {
        "timestamp": timestamp,  # from _extract_header
        "hostname": hostname,    # from _extract_header
        "rulenr": _int_or_none(fields[0]),
        "subrulenr": fields[1] or None,
        "anchorname": fields[2] or None,
        "label": fields[3] or None,
        "interface": fields[4],
        "reason": fields[5],
        "action": fields[6],
        "direction": fields[7],
        "ip_version": _int_or_none(fields[8]),
    }

    # IPv4 fields layout:
    # 9: tos, 10: ecn, 11: ttl, 12: id, 13: offset, 14: flags,
    # 15: proto_num, 16: proto_name, 17: length, 18: src_ip, 19: dst_ip
    ipv4 = {
        "tos": fields[9] or None,
        "ttl": _int_or_none(fields[11]),
        "packet_length": _int_or_none(fields[17]),
        "protocol": fields[16],
    }

    src_ip = fields[18]
    dst_ip = fields[19]

    protocol = fields[16].lower()
    proto_fields = _parse_protocol_fields(protocol, fields, 20)

    return {**common, **ipv4, "src_ip": src_ip, "dst_ip": dst_ip, **proto_fields}


def _extract_header(line: str, year: int) -> tuple[str | None, str, str | None]:
    """Extract timestamp, hostname, and CSV part from a filterlog line.

    Tries BSD syslog format first, then WebUI export format.
    Returns (timestamp, hostname, csv_part) or (None, "", None) if no match.
    """
    # Try BSD syslog: "Jan  5 12:00:01 fw filterlog[1234]: csv..."
    m = SYSLOG_RE.match(line)
    if m:
        month_str, day, time_str, hostname, csv_part = m.groups()
        month = MONTHS.get(month_str)
        if month:
            timestamp = f"{year}-{month}-{int(day):02d}T{time_str}"
            return timestamp, hostname, csv_part

    # Try WebUI export: "2026-05-29T13:41:05\tInformational\tfilterlog\tcsv..."
    m = WEBUI_RE.match(line)
    if m:
        timestamp, csv_part = m.groups()
        return timestamp, "", csv_part

    return None, "", None


def _parse_protocol_fields(protocol: str, fields: list[str], offset: int) -> dict:
    if protocol == "tcp":
        return {
            "src_port": _int_or_none(fields[offset]) if len(fields) > offset else None,
            "dst_port": _int_or_none(fields[offset + 1]) if len(fields) > offset + 1 else None,
            "tcp_flags": fields[offset + 3] if len(fields) > offset + 3 else None,
            "seq": _int_or_none(fields[offset + 4]) if len(fields) > offset + 4 else None,
            "ack_number": fields[offset + 5] if len(fields) > offset + 5 and fields[offset + 5] else None,
            "window": _int_or_none(fields[offset + 6]) if len(fields) > offset + 6 else None,
            "icmp_type": None,
            "icmp_code": None,
        }
    elif protocol == "udp":
        return {
            "src_port": _int_or_none(fields[offset]) if len(fields) > offset else None,
            "dst_port": _int_or_none(fields[offset + 1]) if len(fields) > offset + 1 else None,
            "tcp_flags": None,
            "seq": None,
            "ack_number": None,
            "window": None,
            "icmp_type": None,
            "icmp_code": None,
        }
    elif protocol == "icmp":
        return {
            "src_port": None,
            "dst_port": None,
            "tcp_flags": None,
            "seq": None,
            "ack_number": None,
            "window": None,
            "icmp_type": _int_or_none(fields[offset]) if len(fields) > offset else None,
            "icmp_code": _int_or_none(fields[offset + 1]) if len(fields) > offset + 1 else None,
        }
    else:
        return {
            "src_port": None, "dst_port": None, "tcp_flags": None,
            "seq": None, "ack_number": None, "window": None,
            "icmp_type": None, "icmp_code": None,
        }


def _int_or_none(value: str) -> int | None:
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def convert_file(input_path: Path, output_path: Path, year: int = 2024) -> int:
    rows_written = 0
    with open(input_path) as fin, open(output_path, "w", newline="") as fout:
        writer = csv.DictWriter(fout, fieldnames=CSV_HEADER)
        writer.writeheader()
        for line in fin:
            row = parse_filterlog_line(line, year=year)
            if row is not None:
                writer.writerow({k: (row.get(k, "") or "") for k in CSV_HEADER})
                rows_written += 1
    return rows_written
