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

    # Combine static schema with auto-detected network topology
    network_ctx = state.get("network_context", "")
    if network_ctx:
        schema = f"{SCHEMA_CONTEXT}\n\n{network_ctx}"
    else:
        schema = SCHEMA_CONTEXT

    return {
        "schema_context": schema,
        "status": "running",
    }
