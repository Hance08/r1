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
