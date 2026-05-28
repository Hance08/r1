from src.agent.nodes.step_router import step_router_node


def _make_state(**overrides):
    base = {
        "user_query": "find threats",
        "schema_context": "",
        "steps": [
            {"step": 1, "description": "step one", "hint": ""},
            {"step": 2, "description": "step two", "hint": ""},
            {"step": 3, "description": "step three", "hint": ""},
        ],
        "current_step_index": 0,
        "current_sql": "SELECT src_ip FROM firewall_logs",
        "step_results": [{"step": 1, "sql": "...", "success": True, "data": [], "error": None, "retries": 0}],
        "error_message": "",
        "retry_count": 1,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


class TestStepRouterNode:
    def test_increments_step_index(self):
        state = _make_state(current_step_index=0)
        result = step_router_node(state)
        assert result["current_step_index"] == 1

    def test_resets_retry_count(self):
        state = _make_state(retry_count=2)
        result = step_router_node(state)
        assert result["retry_count"] == 0

    def test_clears_error_message(self):
        state = _make_state(error_message="some old error")
        result = step_router_node(state)
        assert result["error_message"] == ""

    def test_clears_current_sql(self):
        state = _make_state(current_sql="SELECT old FROM firewall_logs")
        result = step_router_node(state)
        assert result["current_sql"] == ""

    def test_increments_past_last_step(self):
        state = _make_state(current_step_index=2)
        result = step_router_node(state)
        assert result["current_step_index"] == 3
