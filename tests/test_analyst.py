from langchain_core.language_models.fake_chat_models import FakeListChatModel
from src.agent.nodes.analyst import make_analyst_node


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


def _make_fake_analyst_llm():
    return FakeListChatModel(
        responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nIP 192.168.1.100 attempted connections to 8 distinct internal hosts.\n\n### Findings\n1. Source IP 192.168.1.100 targeted ports 445 and 3389.\n\n### Recommended Actions\n- Isolate 192.168.1.100 for investigation."
        ]
    )


class TestAnalystNode:
    def test_generates_report_from_results(self):
        state = _make_state(
            step_results=[
                {
                    "step": 1,
                    "sql": "SELECT src_ip FROM firewall_logs",
                    "success": True,
                    "data": [{"src_ip": "192.168.1.100", "targets": 8}],
                    "error": None,
                    "retries": 0,
                }
            ],
        )
        node = make_analyst_node(_make_fake_analyst_llm())
        result = node(state)

        assert "Threat Analysis Report" in result["report"]
        assert result["status"] == "success"

    def test_handles_empty_results(self):
        state = _make_state(
            step_results=[
                {
                    "step": 1,
                    "sql": "SELECT src_ip FROM firewall_logs WHERE 1=0",
                    "success": True,
                    "data": [],
                    "error": None,
                    "retries": 0,
                }
            ],
        )
        node = make_analyst_node(_make_fake_analyst_llm())
        result = node(state)
        assert result["status"] == "success"

    def test_handles_all_failed_steps(self):
        state = _make_state(
            step_results=[
                {
                    "step": 1,
                    "sql": "BAD SQL",
                    "success": False,
                    "data": None,
                    "error": "syntax error",
                    "retries": 3,
                }
            ],
        )
        node = make_analyst_node(_make_fake_analyst_llm())
        result = node(state)
        assert result["status"] == "success"
