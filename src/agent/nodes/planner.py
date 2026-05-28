from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.parsers import extract_json, ParseError
from src.agent.prompts.planner import PLANNER_SYSTEM_PROMPT, PLANNER_USER_PROMPT


def make_planner_node(llm: BaseChatModel):
    def node(state: AgentState) -> dict:
        system = PLANNER_SYSTEM_PROMPT.format(schema_context=state["schema_context"])
        user = PLANNER_USER_PROMPT.format(user_query=state["user_query"])

        response = llm.invoke([SystemMessage(content=system), HumanMessage(content=user)])

        try:
            steps = extract_json(response.content)
        except ParseError:
            steps = [{"step": 1, "description": state["user_query"], "hint": ""}]

        return {"steps": steps}

    return node
