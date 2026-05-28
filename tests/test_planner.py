from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.agent.nodes.planner import make_planner_node


def _make_state(**overrides):
    base = {
        "user_query": "find lateral movement",
        "schema_context": "Table: firewall_logs\nColumns: src_ip, dst_ip, ...",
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


VALID_2_STEP_RESPONSE = """\
```json
[
  {"step": 1, "description": "Find IPs connecting to many distinct internal hosts", "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)"},
  {"step": 2, "description": "Check time distribution of those connections", "hint": "DATE_TRUNC, time series"}
]
```"""

VALID_1_STEP_RESPONSE = """\
```json
[{"description": "Count blocked connections by source IP", "hint": "GROUP BY src_ip"}]
```"""

INVALID_JSON_RESPONSE = "I'll analyze the firewall logs for lateral movement patterns."


class TestPlannerNode:
    def test_creates_multi_step_plan(self):
        llm = FakeListChatModel(responses=[VALID_2_STEP_RESPONSE])
        node = make_planner_node(llm)
        result = node(_make_state())

        assert len(result["steps"]) == 2
        assert result["steps"][0]["step"] == 1
        assert result["steps"][1]["step"] == 2
        assert "IPs" in result["steps"][0]["description"]

    def test_creates_single_step_plan(self):
        llm = FakeListChatModel(responses=[VALID_1_STEP_RESPONSE])
        node = make_planner_node(llm)
        result = node(_make_state())

        assert len(result["steps"]) == 1
        assert result["steps"][0]["step"] == 1

    def test_fallback_on_invalid_json(self):
        llm = FakeListChatModel(responses=[INVALID_JSON_RESPONSE])
        node = make_planner_node(llm)
        state = _make_state(user_query="find port scans")
        result = node(state)

        assert len(result["steps"]) == 1
        assert result["steps"][0]["description"] == "find port scans"
        assert result["steps"][0]["hint"] == ""

    def test_renumbers_steps(self):
        response = '[{"step": 5, "description": "a"}, {"step": 10, "description": "b"}]'
        llm = FakeListChatModel(responses=[response])
        node = make_planner_node(llm)
        result = node(_make_state())

        assert result["steps"][0]["step"] == 1
        assert result["steps"][1]["step"] == 2

    def test_prompt_includes_schema_context(self):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[VALID_1_STEP_RESPONSE])
        node = make_planner_node(llm)
        node(_make_state())

        system_msg = captured_messages[0].content
        assert "firewall_logs" in system_msg

    def test_prompt_includes_user_query(self):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[VALID_1_STEP_RESPONSE])
        node = make_planner_node(llm)
        node(_make_state(user_query="detect C2 beaconing"))

        user_msg = captured_messages[-1].content
        assert "C2 beaconing" in user_msg
