from src.web.sse_format import format_sse


class TestFormatSse:
    def test_single_line_data(self):
        result = format_sse("steps", "<p>hello</p>")
        assert result == "event: steps\ndata: <p>hello</p>\n\n"

    def test_multi_line_data(self):
        html = "<div>\n  <p>line1</p>\n  <p>line2</p>\n</div>"
        result = format_sse("report", html)
        lines = result.split("\n")
        assert lines[0] == "event: report"
        assert lines[1] == "data: <div>"
        assert lines[2] == "data:   <p>line1</p>"
        assert lines[3] == "data:   <p>line2</p>"
        assert lines[4] == "data: </div>"
        assert lines[5] == ""
        assert lines[6] == ""

    def test_empty_data(self):
        result = format_sse("ping", "")
        assert result == "event: ping\ndata: \n\n"

    def test_preserves_event_name(self):
        result = format_sse("planner_done", "<p>ok</p>")
        assert result.startswith("event: planner_done\n")


import csv
import json
from pathlib import Path

from fastapi.testclient import TestClient
from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.web.app import create_app
from src.web.history import get_run


def _write_sample_csv(path: Path):
    """Write a minimal firewall log CSV for testing."""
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
    ]
    header = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


class TestSseEndpoint:
    def test_stream_emits_sse_events(self, tmp_path):
        csv_path = tmp_path / "logs" / "test.csv"
        csv_path.parent.mkdir()
        _write_sample_csv(csv_path)

        db_path = str(tmp_path / "test.db")
        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "find blocked IPs", "hint": "GROUP BY"}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```"
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Report\n\n**Risk Level:** Low\n\n### Summary\nDone."
        ])

        app = create_app(
            data_dir=str(tmp_path / "logs"),
            db_path=db_path,
            use_docker=False,
        )
        app.state.planner_llm = planner_llm
        app.state.sql_llm = sql_llm
        app.state.analyst_llm = analyst_llm

        client = TestClient(app)

        from src.web.history import create_run
        create_run(db_path, "test-run-1", "find blocked IPs")

        with client.stream("GET", "/stream/test-run-1") as response:
            assert response.status_code == 200
            content = response.read().decode()

        assert "event: steps" in content
        assert "event: report" in content
        assert "event: complete" in content

    def test_stream_saves_results_to_db(self, tmp_path):
        csv_path = tmp_path / "logs" / "test.csv"
        csv_path.parent.mkdir()
        _write_sample_csv(csv_path)

        db_path = str(tmp_path / "test.db")
        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "test step", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip FROM firewall_logs LIMIT 500\n```"
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Report\n\nDone."
        ])

        app = create_app(
            data_dir=str(tmp_path / "logs"),
            db_path=db_path,
            use_docker=False,
        )
        app.state.planner_llm = planner_llm
        app.state.sql_llm = sql_llm
        app.state.analyst_llm = analyst_llm

        client = TestClient(app)

        from src.web.history import create_run
        create_run(db_path, "test-run-2", "test query")

        with client.stream("GET", "/stream/test-run-2") as response:
            response.read()

        run = get_run(db_path, "test-run-2")
        assert run["status"] == "success"
        assert run["report_html"] is not None
        assert "Report" in run["report_html"]

    def test_stream_returns_404_for_missing_run(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        app = create_app(
            data_dir=str(tmp_path),
            db_path=db_path,
            use_docker=False,
        )
        client = TestClient(app)
        response = client.get("/stream/nonexistent")
        assert response.status_code == 404
