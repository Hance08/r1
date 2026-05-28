from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.parsers import extract_sql, ParseError
from src.agent.prompts.sql_generator import (
    SQL_GENERATOR_SYSTEM_PROMPT,
    SQL_GENERATOR_USER_PROMPT,
    ERROR_CORRECTION_PROMPT,
)


def make_sql_generator_node(llm: BaseChatModel):
    def node(state: AgentState) -> dict:
        step = state["steps"][state["current_step_index"]]

        prior_context = ""
        if state["step_results"]:
            prior_lines = []
            for r in state["step_results"]:
                if r["success"] and r["data"]:
                    preview = str(r["data"][:5])
                    prior_lines.append(f"Step {r['step']} result (first 5 rows): {preview}")
            if prior_lines:
                prior_context = "Prior step results:\n" + "\n".join(prior_lines) + "\n\n"

        error_context = ""
        if state.get("error_message"):
            error_context = ERROR_CORRECTION_PROMPT.format(
                failed_sql=state["current_sql"],
                error_message=state["error_message"],
            )

        system = SQL_GENERATOR_SYSTEM_PROMPT.format(schema_context=state["schema_context"])
        user = SQL_GENERATOR_USER_PROMPT.format(
            task_description=step["description"],
            prior_context=prior_context,
            error_context=error_context,
        )

        response = llm.invoke([SystemMessage(content=system), HumanMessage(content=user)])

        try:
            sql = extract_sql(response.content)
        except ParseError as e:
            return {
                "current_sql": "",
                "error_message": f"SQL parse error: {e}",
                "status": "failed",
            }

        return {"current_sql": sql}

    return node
