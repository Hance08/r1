from __future__ import annotations

from src.agent.state import AgentState


def step_router_node(state: AgentState) -> dict:
    return {
        "current_step_index": state["current_step_index"] + 1,
        "retry_count": 0,
        "error_message": "",
        "current_sql": "",
    }
