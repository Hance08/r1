from __future__ import annotations

from langgraph.graph import StateGraph, END

from langchain_core.language_models import BaseChatModel

from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node
from src.agent.nodes.sql_generator import make_sql_generator_node
from src.agent.nodes.executor import make_executor_node
from src.agent.nodes.analyst import make_analyst_node


def build_graph(
    sql_llm: BaseChatModel,
    analyst_llm: BaseChatModel,
    data_dir: str,
    max_rows: int = 500,
):
    graph = StateGraph(AgentState)

    graph.add_node("intake", intake_node)
    graph.add_node("sql_generator", make_sql_generator_node(sql_llm))
    graph.add_node("executor", make_executor_node(data_dir, max_rows=max_rows))
    graph.add_node("analyst", make_analyst_node(analyst_llm))

    graph.set_entry_point("intake")

    graph.add_conditional_edges(
        "intake",
        _route_after_intake,
        {"continue": "sql_generator", "end": END},
    )
    graph.add_edge("sql_generator", "executor")
    graph.add_edge("executor", "analyst")
    graph.add_edge("analyst", END)

    return graph.compile()


def _route_after_intake(state: AgentState) -> str:
    if state.get("status") == "failed":
        return "end"
    return "continue"
