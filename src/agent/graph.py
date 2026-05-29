from __future__ import annotations

from langgraph.graph import StateGraph, END

from langchain_core.language_models import BaseChatModel

from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node
from src.agent.nodes.planner import make_planner_node
from src.agent.nodes.sql_generator import make_sql_generator_node
from src.agent.nodes.executor import make_executor_node
from src.agent.nodes.docker_executor import make_docker_executor_node
from src.agent.nodes.error_handler import error_handler_node
from src.agent.nodes.step_router import step_router_node
from src.agent.nodes.analyst import make_analyst_node


def build_graph(
    planner_llm: BaseChatModel,
    sql_llm: BaseChatModel,
    analyst_llm: BaseChatModel,
    data_dir: str,
    max_rows: int = 500,
    use_docker: bool = True,
    docker_image: str = "threat-hunter-sandbox",
    selected_files: list[str] | None = None,
):
    graph = StateGraph(AgentState)

    graph.add_node("intake", intake_node)
    graph.add_node("planner", make_planner_node(planner_llm))
    graph.add_node("sql_generator", make_sql_generator_node(sql_llm))

    if use_docker:
        graph.add_node("executor", make_docker_executor_node(
            data_dir, max_rows=max_rows, image=docker_image,
        ))
    else:
        graph.add_node("executor", make_executor_node(
            data_dir, max_rows=max_rows, selected_files=selected_files,
        ))

    graph.add_node("error_handler", error_handler_node)
    graph.add_node("step_router", step_router_node)
    graph.add_node("analyst", make_analyst_node(analyst_llm))

    graph.set_entry_point("intake")

    graph.add_conditional_edges(
        "intake",
        _route_after_intake,
        {"continue": "planner", "end": END},
    )
    graph.add_edge("planner", "sql_generator")
    graph.add_edge("sql_generator", "executor")
    graph.add_conditional_edges(
        "executor",
        _route_after_executor,
        {"success": "step_router", "failure": "error_handler"},
    )
    graph.add_conditional_edges(
        "error_handler",
        _route_after_error_handler,
        {"retry": "sql_generator", "give_up": "analyst"},
    )
    graph.add_conditional_edges(
        "step_router",
        _route_after_step_router,
        {"next_step": "sql_generator", "done": "analyst"},
    )
    graph.add_edge("analyst", END)

    return graph.compile()


def _route_after_intake(state: AgentState) -> str:
    if state.get("status") == "failed":
        return "end"
    return "continue"


def _route_after_executor(state: AgentState) -> str:
    if state["step_results"] and state["step_results"][-1]["success"]:
        return "success"
    return "failure"


def _route_after_error_handler(state: AgentState) -> str:
    if state["retry_count"] < state["max_retries"]:
        return "retry"
    return "give_up"


def _route_after_step_router(state: AgentState) -> str:
    if state["current_step_index"] >= len(state["steps"]):
        return "done"
    return "next_step"
