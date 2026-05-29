from __future__ import annotations

import json

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.prompts.analyst import ANALYST_SYSTEM_PROMPT, ANALYST_USER_PROMPT


MAX_RESULT_CHARS = 8000


def make_analyst_node(llm: BaseChatModel):
    def node(state: AgentState) -> dict:
        results_text = _format_results(state["step_results"])

        network_ctx = state.get("network_context", "")
        user = ANALYST_USER_PROMPT.format(
            user_query=state["user_query"],
            network_context=network_ctx,
            query_results=results_text,
        )

        response = llm.invoke([
            SystemMessage(content=ANALYST_SYSTEM_PROMPT),
            HumanMessage(content=user),
        ])

        return {
            "report": response.content,
            "status": "success",
        }

    return node


def _format_results(step_results: list[dict]) -> str:
    parts = []
    for r in step_results:
        header = f"### Step {r['step']}"
        sql_line = f"SQL: {r['sql']}"

        if not r["success"]:
            parts.append(f"{header}\n{sql_line}\nStatus: FAILED — {r['error']}")
            continue

        data = r["data"] or []
        if not data:
            parts.append(f"{header}\n{sql_line}\nStatus: SUCCESS — 0 rows returned")
            continue

        data_str = json.dumps(data[:50], indent=2, default=str)
        if len(data_str) > MAX_RESULT_CHARS:
            data_str = data_str[:MAX_RESULT_CHARS] + "\n... (truncated)"

        row_count = len(data)
        parts.append(f"{header}\n{sql_line}\nStatus: SUCCESS — {row_count} rows\n\n{data_str}")

    return "\n\n".join(parts)
