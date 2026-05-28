import pytest
from src.agent.parsers import extract_sql, extract_json, ParseError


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


class TestExtractJson:
    def test_extract_from_json_code_block(self):
        text = '```json\n[{"description": "find blocked IPs", "hint": "GROUP BY"}]\n```'
        result = extract_json(text)
        assert len(result) == 1
        assert result[0]["description"] == "find blocked IPs"
        assert result[0]["hint"] == "GROUP BY"

    def test_extract_from_generic_code_block(self):
        text = '```\n[{"description": "step one"}]\n```'
        result = extract_json(text)
        assert len(result) == 1
        assert result[0]["description"] == "step one"

    def test_extract_raw_json(self):
        text = '[{"description": "only step", "hint": ""}]'
        result = extract_json(text)
        assert len(result) == 1

    def test_renumbers_steps(self):
        text = '[{"step": 99, "description": "first"}, {"step": 99, "description": "second"}]'
        result = extract_json(text)
        assert result[0]["step"] == 1
        assert result[1]["step"] == 2

    def test_fills_missing_hint(self):
        text = '[{"description": "no hint step"}]'
        result = extract_json(text)
        assert result[0]["hint"] == ""

    def test_truncates_to_max_5_steps(self):
        import json
        steps = [{"description": f"step {i}"} for i in range(8)]
        text = json.dumps(steps)
        result = extract_json(text)
        assert len(result) == 5

    def test_rejects_non_array(self):
        with pytest.raises(ParseError):
            extract_json('{"description": "not an array"}')

    def test_rejects_missing_description(self):
        with pytest.raises(ParseError):
            extract_json('[{"hint": "no description field"}]')

    def test_rejects_empty_array(self):
        with pytest.raises(ParseError):
            extract_json('[]')

    def test_rejects_unparseable(self):
        with pytest.raises(ParseError):
            extract_json('This is not JSON at all')
