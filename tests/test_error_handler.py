from src.agent.nodes.error_handler import error_handler_node


def _make_state(**overrides):
    base = {
        "user_query": "find lateral movement",
        "schema_context": "",
        "steps": [{"step": 1, "description": "find lateral movement", "hint": ""}],
        "current_step_index": 0,
        "current_sql": "SELECT bad FROM firewall_logs",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


class TestErrorHandlerNode:
    def test_increments_retry_count(self):
        state = _make_state(
            retry_count=0,
            step_results=[{
                "step": 1, "sql": "BAD SQL", "success": False,
                "data": None, "error": "column not found", "retries": 0,
            }],
        )
        result = error_handler_node(state)
        assert result["retry_count"] == 1

    def test_extracts_error_message(self):
        state = _make_state(
            step_results=[{
                "step": 1, "sql": "BAD SQL", "success": False,
                "data": None, "error": "Binder Error: column 'bad' not found", "retries": 0,
            }],
        )
        result = error_handler_node(state)
        assert "column" in result["error_message"].lower()

    def test_truncates_long_error(self):
        long_error = "\n".join([f"line {i}" for i in range(20)])
        state = _make_state(
            step_results=[{
                "step": 1, "sql": "BAD", "success": False,
                "data": None, "error": long_error, "retries": 0,
            }],
        )
        result = error_handler_node(state)
        lines = result["error_message"].strip().split("\n")
        assert len(lines) <= 5

    def test_handles_empty_step_results(self):
        state = _make_state(step_results=[])
        result = error_handler_node(state)
        assert result["retry_count"] == 1
        assert "No step results" in result["error_message"]

    def test_preserves_retry_count_accumulation(self):
        state = _make_state(
            retry_count=2,
            step_results=[{
                "step": 1, "sql": "BAD", "success": False,
                "data": None, "error": "some error", "retries": 2,
            }],
        )
        result = error_handler_node(state)
        assert result["retry_count"] == 3
