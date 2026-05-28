import csv
import json
from pathlib import Path

import pytest

# Import the function directly — no Docker needed for unit tests
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "sandbox"))
from run_query import run_query


def _write_sample_csv(path: Path):
    rows = [
        {
            "timestamp": "2024-01-15T10:30:00",
            "hostname": "OPNsense",
            "rulenr": "5",
            "subrulenr": "",
            "anchorname": "",
            "label": "",
            "interface": "igb0",
            "reason": "match",
            "action": "block",
            "direction": "in",
            "ip_version": "4",
            "tos": "0x0",
            "ttl": "64",
            "packet_length": "60",
            "protocol": "tcp",
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "src_port": "54321",
            "dst_port": "443",
            "tcp_flags": "S",
            "seq": "",
            "ack_number": "",
            "window": "65535",
            "icmp_type": "",
            "icmp_code": "",
        },
        {
            "timestamp": "2024-01-15T10:30:01",
            "hostname": "OPNsense",
            "rulenr": "5",
            "subrulenr": "",
            "anchorname": "",
            "label": "",
            "interface": "igb0",
            "reason": "match",
            "action": "block",
            "direction": "in",
            "ip_version": "4",
            "tos": "0x0",
            "ttl": "64",
            "packet_length": "60",
            "protocol": "tcp",
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.2",
            "src_port": "54322",
            "dst_port": "445",
            "tcp_flags": "S",
            "seq": "",
            "ack_number": "",
            "window": "65535",
            "icmp_type": "",
            "icmp_code": "",
        },
    ]
    header = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


class TestRunQuery:
    def test_successful_query(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip")

        result = run_query(str(tmp_path), str(query_file))

        assert result["columns"] == ["src_ip", "cnt"]
        assert result["row_count"] == 1
        assert result["rows"][0][0] == "192.168.1.100"
        assert result["rows"][0][1] == 2

    def test_enforces_row_limit(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT * FROM firewall_logs")

        result = run_query(str(tmp_path), str(query_file), row_limit=1)

        assert result["row_count"] == 1

    def test_raises_on_bad_sql(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT nonexistent FROM firewall_logs")

        with pytest.raises(Exception):
            run_query(str(tmp_path), str(query_file))

    def test_raises_on_no_csv(self, tmp_path):
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT 1")

        with pytest.raises(FileNotFoundError):
            run_query(str(tmp_path), str(query_file))

    def test_raises_on_empty_sql(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("")

        with pytest.raises(ValueError):
            run_query(str(tmp_path), str(query_file))

    def test_output_is_json_serializable(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT * FROM firewall_logs LIMIT 1")

        result = run_query(str(tmp_path), str(query_file))

        serialized = json.dumps(result)
        assert isinstance(serialized, str)
