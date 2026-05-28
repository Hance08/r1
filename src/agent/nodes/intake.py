from __future__ import annotations

from src.agent.state import AgentState
from src.agent.prompts.sql_generator import SCHEMA_CONTEXT


def intake_node(state: AgentState) -> dict:
    query = state["user_query"].strip()

    if not query:
        return {
            "status": "failed",
            "error_message": "Empty query — please provide a threat hunting instruction.",
        }

    return {
        "schema_context": SCHEMA_CONTEXT,
        "steps": [{"step": 1, "description": query, "hint": ""}],
        "current_step_index": 0,
        "status": "running",
    }
