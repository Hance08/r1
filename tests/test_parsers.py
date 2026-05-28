import pytest
from src.agent.parsers import extract_sql, ParseError


class TestExtractSql:
    def test_extract_from_sql_code_block(self):
        text = "Here is the query:\n```sql\nSELECT * FROM firewall_logs LIMIT 10\n```\n"
        assert extract_sql(text) == "SELECT * FROM firewall_logs LIMIT 10"

    def test_extract_from_generic_code_block(self):
        text = "```\nSELECT COUNT(*) FROM firewall_logs\n```"
        assert extract_sql(text) == "SELECT COUNT(*) FROM firewall_logs"

    def test_extract_raw_sql_starting_with_select(self):
        text = "SELECT src_ip, COUNT(*) FROM firewall_logs GROUP BY src_ip"
        assert extract_sql(text) == text

    def test_extract_raw_sql_starting_with_with(self):
        text = "WITH cte AS (SELECT * FROM firewall_logs) SELECT * FROM cte"
        assert extract_sql(text) == text

    def test_multiline_sql_in_code_block(self):
        text = "```sql\nSELECT\n  src_ip,\n  COUNT(*) as cnt\nFROM firewall_logs\nGROUP BY src_ip\n```"
        result = extract_sql(text)
        assert result.startswith("SELECT")
        assert "GROUP BY" in result

    def test_rejects_non_sql_content(self):
        with pytest.raises(ParseError):
            extract_sql("I don't know how to answer that question.")

    def test_rejects_empty_string(self):
        with pytest.raises(ParseError):
            extract_sql("")

    def test_rejects_dangerous_keywords(self):
        with pytest.raises(ParseError):
            extract_sql("```sql\nDROP TABLE firewall_logs\n```")

    def test_rejects_insert_statement(self):
        with pytest.raises(ParseError):
            extract_sql("INSERT INTO firewall_logs VALUES (1,2,3)")

    def test_strips_trailing_semicolon(self):
        text = "```sql\nSELECT * FROM firewall_logs;\n```"
        assert extract_sql(text) == "SELECT * FROM firewall_logs"
