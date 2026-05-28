import pytest
from langchain_core.messages import AIMessage
from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.agent.state import AgentState


@pytest.fixture
def base_state() -> AgentState:
    return {
        "user_query": "find lateral movement",
        "schema_context": "Table: firewall_logs\nColumns: src_ip, dst_ip, ...",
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


@pytest.fixture
def fake_sql_llm():
    return FakeListChatModel(
        responses=[
            "```sql\nSELECT src_ip, COUNT(DISTINCT dst_ip) AS targets\nFROM firewall_logs\nWHERE action = 'block'\nGROUP BY src_ip\nHAVING targets > 5\nORDER BY targets DESC\nLIMIT 500\n```"
        ]
    )


@pytest.fixture
def fake_analyst_llm():
    return FakeListChatModel(
        responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nIP 192.168.1.100 attempted connections to 8 distinct internal hosts.\n\n### Findings\n1. Source IP 192.168.1.100 targeted ports 445 and 3389.\n\n### Recommended Actions\n- Isolate 192.168.1.100 for investigation."
        ]
    )


@pytest.fixture
def fake_planner_llm():
    return FakeListChatModel(
        responses=[
            '```json\n[{"description": "find lateral movement", "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)"}]\n```'
        ]
    )
