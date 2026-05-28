import csv
from pathlib import Path

from src.agent.nodes.executor import make_executor_node


def _make_state(**overrides):
    base = {
        "user_query": "find lateral movement",
        "schema_context": "",
        "steps": [{"step": 1, "description": "find lateral movement", "hint": ""}],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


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


class TestExecutorNode:
    def test_executes_sql_and_returns_results(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        node = make_executor_node(str(tmp_path))
        state = _make_state(current_sql="SELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip")
        result = node(state)

        assert result["step_results"][0]["success"] is True
        assert len(result["step_results"][0]["data"]) == 1
        assert result["step_results"][0]["data"][0]["src_ip"] == "192.168.1.100"
        assert result["step_results"][0]["data"][0]["cnt"] == 2

    def test_returns_error_on_bad_sql(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        node = make_executor_node(str(tmp_path))
        state = _make_state(current_sql="SELECT nonexistent_column FROM firewall_logs")
        result = node(state)

        assert result["step_results"][0]["success"] is False
        assert result["step_results"][0]["error"] is not None

    def test_enforces_row_limit(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        node = make_executor_node(str(tmp_path), max_rows=1)
        state = _make_state(current_sql="SELECT * FROM firewall_logs")
        result = node(state)

        assert result["step_results"][0]["success"] is True
        assert len(result["step_results"][0]["data"]) <= 1
