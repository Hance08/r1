from __future__ import annotations

import json
import uuid

from pathlib import Path

from fastapi import APIRouter, Request, Form, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse

from src.web.history import create_run, delete_run, find_cached_run, get_run, list_runs, purge_runs
from src.web.template_library import TEMPLATES
from src.web.sse import cancel_run, set_run_selected_files

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Render the dashboard page with query form and history sidebar."""
    from src.web.log_manager import list_log_files

    db_path = request.app.state.db_path
    data_dir = Path(request.app.state.data_dir)
    runs = list_runs(db_path)
    log_files = list_log_files(data_dir)
    return request.app.state.templates.TemplateResponse(
        request,
        "index.html",
        {
            "runs": runs,
            "query_templates": TEMPLATES,
            "log_files": log_files,
            "opnsense_configured": request.app.state.opnsense_configured,
            "upload_message": None,
            "upload_error": None,
        },
    )


@router.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request):
    """Create a new analysis run and return SSE connection partial, or cached result."""
    form = await request.form()
    query = (form.get("query") or "").strip()
    if not query:
        raise HTTPException(status_code=400, detail="Query cannot be empty")

    # Collect selected files (checkboxes with form="analyze-form")
    selected_files = form.getlist("selected_files")

    db_path = request.app.state.db_path

    # Check cache — return previous result if exact match exists (unless force re-run)
    force = form.get("force")
    cached = None if force else find_cached_run(db_path, query)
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

    # Store selected files for the SSE endpoint to use
    if selected_files:
        set_run_selected_files(run_id, list(selected_files))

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


@router.post("/upload", response_class=HTMLResponse)
async def upload_log(request: Request, file: UploadFile = File(...)):
    """Handle log file upload, process, and return updated log manager partial."""
    import tempfile
    from src.web.log_manager import save_uploaded_file, list_log_files

    data_dir = Path(request.app.state.data_dir)
    tmp_path = None
    try:
        # Stream upload to temp file (constant memory, ~1MB chunks)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".upload") as tmp:
            tmp_path = Path(tmp.name)
            while chunk := await file.read(1024 * 1024):
                tmp.write(chunk)

        result = save_uploaded_file(data_dir, file.filename or "upload", tmp_path)
        message = f"✅ 已載入 {result['rows']} 筆記錄（{result['format']}）"
        error = None
    except ValueError as e:
        message = None
        error = f"❌ 錯誤：{e}"
    finally:
        if tmp_path:
            tmp_path.unlink(missing_ok=True)

    files = list_log_files(data_dir)
    return request.app.state.templates.TemplateResponse(
        request,
        "partials/log_manager.html",
        {
            "log_files": files,
            "upload_message": message,
            "upload_error": error,
            "opnsense_configured": request.app.state.opnsense_configured,
        },
    )


@router.post("/fetch-logs", response_class=HTMLResponse)
async def fetch_logs(request: Request):
    """Fetch logs from OPNsense API and return updated log manager partial."""
    from src.web.log_manager import save_api_logs, list_log_files
    from src.web.opnsense_client import from_env as opnsense_from_env

    data_dir = Path(request.app.state.data_dir)

    client = opnsense_from_env()
    if client is None:
        files = list_log_files(data_dir)
        return request.app.state.templates.TemplateResponse(
            request,
            "partials/log_manager.html",
            {
                "log_files": files,
                "upload_message": None,
                "upload_error": "⚠️ OPNsense API 尚未設定，請設定環境變數 OPNSENSE_URL, OPNSENSE_API_KEY, OPNSENSE_API_SECRET",
                "opnsense_configured": False,
            },
        )

    try:
        rows = client.fetch_filterlog()
        result = save_api_logs(data_dir, rows)
        message = f"✅ 已從 OPNsense 載入 {result['rows']} 筆記錄"
        error = None
    except (ConnectionError, PermissionError, TimeoutError, ValueError) as e:
        message = None
        error = f"❌ {e}"

    files = list_log_files(data_dir)
    return request.app.state.templates.TemplateResponse(
        request,
        "partials/log_manager.html",
        {
            "log_files": files,
            "upload_message": message,
            "upload_error": error,
            "opnsense_configured": request.app.state.opnsense_configured,
        },
    )
