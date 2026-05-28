import csv
from pathlib import Path

from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.agent.graph import build_graph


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
        {
            "timestamp": "2024-01-15T10:30:02",
            "hostname": "OPNsense",
            "rulenr": "8",
            "subrulenr": "",
            "anchorname": "",
            "label": "",
            "interface": "igb1",
            "reason": "match",
            "action": "pass",
            "direction": "out",
            "ip_version": "4",
            "tos": "0x0",
            "ttl": "128",
            "packet_length": "76",
            "protocol": "udp",
            "src_ip": "10.0.0.5",
            "dst_ip": "8.8.8.8",
            "src_port": "12345",
            "dst_port": "53",
            "tcp_flags": "",
            "seq": "",
            "ack_number": "",
            "window": "",
            "icmp_type": "",
            "icmp_code": "",
        },
    ]
    header = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


def _initial_state(query="find blocked IPs"):
    return {
        "user_query": query,
        "schema_context": "",
        "steps": [],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "",
    }


class TestGraphEndToEnd:
    def test_full_pipeline_single_step(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "find most active blocked IPs", "hint": "GROUP BY src_ip"}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip ORDER BY cnt DESC LIMIT 500\n```"
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nIP 192.168.1.100 generated the most blocked traffic.\n\n### Findings\n1. 192.168.1.100 had 2 blocked connections.\n\n### Recommended Actions\n- Investigate 192.168.1.100."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("find the most active blocked IPs"))

        assert result["status"] == "success"
        assert "Threat Analysis Report" in result["report"]
        assert len(result["step_results"]) == 1
        assert result["step_results"][0]["success"] is True

    def test_handles_failed_sql_exhausts_retries(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "test query", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nQuery failed.\n\n### Recommended Actions\n- Retry with corrected query."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("test bad query"))

        assert result["status"] == "success"
        assert all(not sr["success"] for sr in result["step_results"])


class TestGraphRetryLoop:
    def test_retry_on_failure_then_success(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "find blocked IPs", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT nonexistent_col FROM firewall_logs\n```",
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nAnalysis complete."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("find blocked IPs"))

        assert result["status"] == "success"
        # retry_count is 0 because step_router resets it after success
        assert len(result["step_results"]) == 2
        assert result["step_results"][0]["success"] is False
        assert result["step_results"][1]["success"] is True

    def test_gives_up_after_max_retries(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "test retries", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT bad1 FROM firewall_logs\n```",
            "```sql\nSELECT bad2 FROM firewall_logs\n```",
            "```sql\nSELECT bad3 FROM firewall_logs\n```",
            "```sql\nSELECT bad4 FROM firewall_logs\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nAll queries failed."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("test max retries"))

        assert result["status"] == "success"
        assert result["retry_count"] >= 3
        assert all(not sr["success"] for sr in result["step_results"])


class TestGraphMultiStep:
    def test_two_step_success(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "count blocked by src_ip", "hint": "GROUP BY"}, {"description": "check port distribution", "hint": "GROUP BY dst_port"}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs WHERE action='block' GROUP BY src_ip LIMIT 500\n```",
            "```sql\nSELECT dst_port, COUNT(*) AS cnt FROM firewall_logs WHERE action='block' GROUP BY dst_port LIMIT 500\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nMulti-step analysis complete."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("analyze blocked traffic"))

        assert result["status"] == "success"
        assert len(result["step_results"]) == 2
        assert result["step_results"][0]["success"] is True
        assert result["step_results"][1]["success"] is True
        assert result["current_step_index"] == 2

    def test_second_step_fails_stops_pipeline(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "step one", "hint": ""}, {"description": "step two", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nStep 1 succeeded, step 2 failed."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("multi-step with failure"))

        assert result["status"] == "success"
        assert result["step_results"][0]["success"] is True
        failed_results = [sr for sr in result["step_results"] if not sr["success"]]
        assert len(failed_results) >= 1
