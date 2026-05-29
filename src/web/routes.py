from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import HTMLResponse

from src.web.history import create_run, delete_run, find_cached_run, get_run, list_runs, purge_runs
from src.web.template_library import TEMPLATES
from src.web.sse import cancel_run

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Render the dashboard page with query form and history sidebar."""
    db_path = request.app.state.db_path
    runs = list_runs(db_path)
    return request.app.state.templates.TemplateResponse(
        request,
        "index.html",
        {"runs": runs, "query_templates": TEMPLATES},
    )


@router.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request, query: str = Form(...)):
    """Create a new analysis run and return SSE connection partial, or cached result."""
    query = query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="Query cannot be empty")

    db_path = request.app.state.db_path

    # Check cache — return previous result if exact match exists
    cached = find_cached_run(db_path, query)
    if cached:
        import json
        steps = json.loads(cached["steps_json"]) if cached["steps_json"] else []
        return request.app.state.templates.TemplateResponse(
            request,
            "partials/history_detail.html",
            {"run": cached, "steps": steps, "cached": True},
        )

    run_id = str(uuid.uuid4())
    create_run(db_path, run_id, query)

    return request.app.state.templates.TemplateResponse(
        request,
        "partials/stream_connect.html",
        {"run_id": run_id},
    )


@router.get("/history/{run_id}", response_class=HTMLResponse)
async def history_detail(request: Request, run_id: str):
    """Return the report and step results for a past run."""
    db_path = request.app.state.db_path
    run = get_run(db_path, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")

    steps = json.loads(run["steps_json"]) if run["steps_json"] else []

    return request.app.state.templates.TemplateResponse(
        request,
        "partials/history_detail.html",
        {"run": run, "steps": steps},
    )


@router.post("/cancel/{run_id}", response_class=HTMLResponse)
async def cancel(request: Request, run_id: str):
    """Cancel a running analysis."""
    cancel_run(run_id)
    return HTMLResponse('<p class="cancel-notice">⏹ 查詢已取消</p>')


@router.post("/delete/{run_id}", response_class=HTMLResponse)
async def delete_history(request: Request, run_id: str):
    """Delete a single run and return updated sidebar."""
    db_path = request.app.state.db_path
    delete_run(db_path, run_id)
    runs = list_runs(db_path)
    return request.app.state.templates.TemplateResponse(
        request,
        "partials/history_sidebar.html",
        {"runs": runs},
    )


@router.post("/purge", response_class=HTMLResponse)
async def purge(request: Request):
    """Purge all query history and return updated sidebar."""
    db_path = request.app.state.db_path
    purge_runs(db_path, "9999-12-31T23:59:59")
    runs = list_runs(db_path)
    return request.app.state.templates.TemplateResponse(
        request,
        "partials/history_sidebar.html",
        {"runs": runs},
    )
