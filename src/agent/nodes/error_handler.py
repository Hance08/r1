from __future__ import annotations

from src.agent.state import AgentState

MAX_ERROR_LINES = 5


def error_handler_node(state: AgentState) -> dict:
    step_results = state["step_results"]

    if not step_results:
        return {
            "error_message": "No step results to handle",
            "retry_count": state["retry_count"] + 1,
        }

    latest = step_results[-1]
    error = latest.get("error") or "Unknown error"

    lines = error.strip().split("\n")
    truncated = "\n".join(lines[-MAX_ERROR_LINES:])

    return {
        "error_message": truncated,
        "retry_count": state["retry_count"] + 1,
    }
