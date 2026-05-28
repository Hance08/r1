from src.agent.state import AgentState, QueryStep, StepResult


def test_agent_state_can_be_constructed():
    state: AgentState = {
        "user_query": "find lateral movement",
        "schema_context": "Table: firewall_logs ...",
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
    assert state["user_query"] == "find lateral movement"
    assert state["status"] == "running"


def test_query_step_structure():
    step: QueryStep = {
        "step": 1,
        "description": "Find IPs with many distinct destinations",
        "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)",
    }
    assert step["step"] == 1


def test_step_result_structure():
    result: StepResult = {
        "step": 1,
        "sql": "SELECT src_ip FROM firewall_logs",
        "success": True,
        "data": [{"src_ip": "192.168.1.100"}],
        "error": None,
        "retries": 0,
    }
    assert result["success"] is True
    assert result["data"] is not None
