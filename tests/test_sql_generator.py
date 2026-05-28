from langchain_core.language_models.fake_chat_models import FakeListChatModel
from src.agent.nodes.sql_generator import make_sql_generator_node


class TestSqlGeneratorNode:
    def test_generates_sql_and_stores_in_state(self, base_state, fake_sql_llm):
        node = make_sql_generator_node(fake_sql_llm)
        result = node(base_state)
        assert "SELECT" in result["current_sql"]
        assert "firewall_logs" in result["current_sql"]

    def test_sql_is_cleaned(self, base_state, fake_sql_llm):
        node = make_sql_generator_node(fake_sql_llm)
        result = node(base_state)
        assert not result["current_sql"].startswith("```")


class TestSqlGeneratorErrorRetry:
    def test_includes_error_context_in_prompt(self, base_state):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[
            "```sql\nSELECT src_ip FROM firewall_logs LIMIT 10\n```"
        ])

        state = {
            **base_state,
            "error_message": "Binder Error: column 'bad' not found",
            "current_sql": "SELECT bad FROM firewall_logs",
        }

        node = make_sql_generator_node(llm)
        result = node(state)

        user_msg = captured_messages[-1].content
        assert "previous SQL query failed" in user_msg
        assert "SELECT bad FROM firewall_logs" in user_msg
        assert "column" in user_msg.lower()

    def test_no_error_context_when_no_error(self, base_state):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[
            "```sql\nSELECT src_ip FROM firewall_logs LIMIT 10\n```"
        ])

        node = make_sql_generator_node(llm)
        result = node(base_state)

        user_msg = captured_messages[-1].content
        assert "previous SQL query failed" not in user_msg
