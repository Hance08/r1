from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node


def _make_state(**overrides) -> AgentState:
    base: AgentState = {
        "user_query": "",
        "schema_context": "",
        "steps": [],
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


class TestIntakeNode:
    def test_injects_schema_context(self):
        state = _make_state(user_query="find port scans")
        result = intake_node(state)
        assert "firewall_logs" in result["schema_context"]
        assert "src_ip" in result["schema_context"]

    def test_creates_single_step_for_mvp(self):
        state = _make_state(user_query="find lateral movement")
        result = intake_node(state)
        assert len(result["steps"]) == 1
        assert result["steps"][0]["description"] == "find lateral movement"

    def test_sets_status_running(self):
        state = _make_state(user_query="test query")
        result = intake_node(state)
        assert result["status"] == "running"

    def test_rejects_empty_query(self):
        state = _make_state(user_query="")
        result = intake_node(state)
        assert result["status"] == "failed"
        assert "empty" in result["error_message"].lower()
