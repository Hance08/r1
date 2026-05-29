# src/web/sse.py
from __future__ import annotations

import asyncio
import json
import os
import threading
from typing import AsyncGenerator

import markdown
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from langchain_anthropic import ChatAnthropic
from langchain_core.language_models import BaseChatModel

from src.agent.graph import build_graph
from src.web.errors import classify_error
from src.web.history import get_run, finish_run
from src.web.sse_format import format_sse

router = APIRouter()

# Cancel registry: run_id -> threading.Event
_cancel_events: dict[str, threading.Event] = {}

# Selected files registry: run_id -> list of filenames
_run_selected_files: dict[str, list[str]] = {}


def set_run_selected_files(run_id: str, files: list[str]) -> None:
    """Store selected file names for a run."""
    _run_selected_files[run_id] = files


def cancel_run(run_id: str) -> bool:
    """Signal a running query to stop. Returns True if the run was found."""
    event = _cancel_events.get(run_id)
    if event is None:
        return False
    event.set()
    return True


def _make_initial_state(query: str, network_context: str = "") -> dict:
    """Create the initial LangGraph state for a query."""
    return {
        "user_query": query,
        "schema_context": "",
        "network_context": network_context,
        "steps": [],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "",
    }


def _get_llms(app_state) -> tuple[BaseChatModel, BaseChatModel, BaseChatModel]:
    """Get LLM instances — from app.state overrides (testing) or create new ones."""
    planner = getattr(app_state, "planner_llm", None)
    sql = getattr(app_state, "sql_llm", None)
    analyst = getattr(app_state, "analyst_llm", None)

    if planner and sql and analyst:
        return planner, sql, analyst

    if app_state.llm:
        return app_state.llm, app_state.llm, app_state.llm

    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    model = os.environ.get("HUNT_MODEL", "claude-sonnet-4-20250514")
    llm = ChatAnthropic(model=model, api_key=api_key, max_tokens=4096)
    return llm, llm, llm


def _render_step_list(templates, steps: list[dict]) -> str:
    """Render the step list partial as an HTML string."""
    template = templates.env.get_template("partials/step_list.html")
    return template.render(steps=steps)


def _render_report(templates, report_html: str) -> str:
    """Render the report partial as an HTML string."""
    template = templates.env.get_template("partials/report.html")
    return template.render(report_html=report_html)


def _render_error(templates, error_str: str) -> str:
    """Render the error banner partial as an HTML string."""
    info = classify_error(error_str)
    template = templates.env.get_template("partials/error_banner.html")
    return template.render(title=info["title"], message=info["message"])


@router.get("/stream/{run_id}")
async def stream(run_id: str, request: Request):
    """SSE endpoint that streams LangGraph pipeline progress."""
    db_path = request.app.state.db_path
    run = get_run(db_path, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")

    return StreamingResponse(
        _event_generator(run_id, request),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


async def _event_generator(run_id: str, request: Request) -> AsyncGenerator[str, None]:
    """Bridge graph.stream() from a thread into async SSE events."""
    app_state = request.app.state
    db_path = app_state.db_path
    run = get_run(db_path, run_id)
    query = run["query"]

    planner_llm, sql_llm, analyst_llm = _get_llms(app_state)

    selected_files = _run_selected_files.pop(run_id, None)

    # Auto-detect network topology for LLM context
    from src.agent.network_context import detect_network_context
    network_ctx = detect_network_context(app_state.data_dir, selected_files)

    graph = build_graph(
        planner_llm=planner_llm,
        sql_llm=sql_llm,
        analyst_llm=analyst_llm,
        data_dir=app_state.data_dir,
        use_docker=app_state.use_docker,
        selected_files=selected_files,
    )

    initial_state = _make_initial_state(query, network_context=network_ctx)
    templates = app_state.templates
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_event_loop()

    step_statuses: list[dict] = []

    cancel_event = threading.Event()
    _cancel_events[run_id] = cancel_event

    def run_and_enqueue():
        try:
            for chunk in graph.stream(initial_state, stream_mode="updates"):
                if cancel_event.is_set():
                    loop.call_soon_threadsafe(queue.put_nowait, ("cancelled", ""))
                    return
                loop.call_soon_threadsafe(queue.put_nowait, chunk)
            loop.call_soon_threadsafe(queue.put_nowait, None)
        except Exception as e:
            loop.call_soon_threadsafe(queue.put_nowait, ("error", str(e)))

    thread = threading.Thread(target=run_and_enqueue, daemon=True)
    thread.start()

    final_report = ""
    final_status = "success"
    final_results = []

    try:
        while True:
            item = await queue.get()

            if item is None:
                break

            if isinstance(item, tuple) and item[0] == "error":
                error_html = _render_error(templates, item[1])
                yield format_sse("error", error_html)
                final_status = "failed"
                break

            if isinstance(item, tuple) and item[0] == "cancelled":
                final_status = "cancelled"
                break

            # item is a dict like {"node_name": state_update}
            node_name, update = next(iter(item.items()))

            if node_name == "planner":
                steps = update.get("steps", [])
                step_statuses = [
                    {
                        "step": s["step"],
                        "description": s["description"],
                        "status": "pending",
                        "row_count": 0,
                        "error": "",
                        "retry_count": 0,
                    }
                    for s in steps
                ]
                html = _render_step_list(templates, step_statuses)
                yield format_sse("steps", html)

            elif node_name == "sql_generator":
                current_idx = _find_current_step_index(step_statuses)
                if current_idx is not None and current_idx < len(step_statuses):
                    step_statuses[current_idx]["status"] = "running"
                    html = _render_step_list(templates, step_statuses)
                    yield format_sse("steps", html)

            elif node_name == "executor":
                results = update.get("step_results", [])
                if results:
                    final_results = results
                    last = results[-1]
                    idx = last["step"] - 1
                    if idx < len(step_statuses):
                        if last["success"]:
                            step_statuses[idx]["status"] = "success"
                            step_statuses[idx]["row_count"] = len(last["data"] or [])
                        else:
                            step_statuses[idx]["status"] = "error"
                            step_statuses[idx]["error"] = last.get("error", "")
                        html = _render_step_list(templates, step_statuses)
                        yield format_sse("steps", html)

            elif node_name == "error_handler":
                retry_count = update.get("retry_count", 0)
                current_idx = _find_current_step_index(step_statuses, look_for="error")
                if current_idx is not None and current_idx < len(step_statuses):
                    step_statuses[current_idx]["status"] = "retrying"
                    step_statuses[current_idx]["retry_count"] = retry_count
                    html = _render_step_list(templates, step_statuses)
                    yield format_sse("steps", html)

            elif node_name == "step_router":
                pass  # internal bookkeeping, no SSE event

            elif node_name == "analyst":
                report_md = update.get("report", "")
                final_report = markdown.markdown(report_md)
                html = _render_report(templates, final_report)
                yield format_sse("report", html)

        # Save final results to SQLite
        steps_json = json.dumps(
            [{"step": s["step"], "description": s["description"], "status": s["status"],
              "row_count": s["row_count"]}
             for s in step_statuses]
        )
        results_json = json.dumps(final_results, default=str)
        finish_run(db_path, run_id, final_status, steps_json, results_json, final_report)

        yield format_sse("complete", "")
    finally:
        _cancel_events.pop(run_id, None)


def _find_current_step_index(step_statuses: list[dict], look_for: str = "pending") -> int | None:
    """Find the index of the first step with the given status."""
    for i, s in enumerate(step_statuses):
        if s["status"] == look_for:
            return i
    return None
