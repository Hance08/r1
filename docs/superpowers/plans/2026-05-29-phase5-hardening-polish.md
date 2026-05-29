# Phase 5: Hardening & Polish Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add polish features to the Threat Hunter web UI — query templates, result caching, error UX with cancel, prompt tuning, and history cleanup.

**Architecture:** Six independent features layered onto the existing FastAPI + HTMX + SSE web UI. Each feature is self-contained: template library is a static Python module; caching reuses the existing SQLite history table; error UX adds a new classifier module and SSE error events; cancel uses a `threading.Event` registry; prompt optimization edits existing prompt files; history cleanup adds a purge function with CLI and web triggers.

**Tech Stack:** Python 3.11+, FastAPI, HTMX, Jinja2, SQLite, Pico CSS, threading

---

## File Structure

| File | Responsibility |
|------|----------------|
| `src/web/template_library.py` | **New** — `TEMPLATES` list of dicts with `name`, `category`, `query` |
| `src/web/errors.py` | **New** — `classify_error(error_string) -> dict` maps exception text to user-friendly messages |
| `src/web/history.py` | **Modify** — add `find_cached_run()` and `purge_runs()` |
| `src/web/routes.py` | **Modify** — add cache check in `/analyze`, add `/cancel/{run_id}` and `/purge` routes, pass templates to index |
| `src/web/sse.py` | **Modify** — add cancel registry (`_cancel_events`), SSE error events, cancelled status |
| `src/web/serve.py` | **Modify** — add `--purge-days` CLI flag |
| `src/web/templates/index.html` | **Modify** — add template dropdown `<select>`, purge button in sidebar |
| `src/web/templates/partials/stream_connect.html` | **Modify** — add cancel button, error swap div |
| `src/web/templates/partials/error_banner.html` | **New** — styled error banner partial |
| `src/web/static/style.css` | **Modify** — styles for dropdown, error banner, cancel button, cache badge |
| `src/agent/prompts/planner.py` | **Modify** — add few-shot example, granularity guidance |
| `src/agent/prompts/sql_generator.py` | **Modify** — add OPNsense hints, column safety rule |
| `src/agent/prompts/analyst.py` | **Modify** — conditional IOC, step references, confidence guidance |
| `tests/test_template_library.py` | **New** — template data integrity tests |
| `tests/test_errors.py` | **New** — error classification tests |
| `tests/test_history.py` | **Modify** — tests for `find_cached_run`, `purge_runs` |
| `tests/test_web_routes.py` | **Modify** — tests for cache hit, cancel, purge routes |
| `tests/test_sse.py` | **Modify** — tests for cancel flow, error event |

---

### Task 1: Quick Template Library

**Files:**
- Create: `src/web/template_library.py`
- Create: `tests/test_template_library.py`

- [ ] **Step 1: Write the failing test for template data structure**

```python
# tests/test_template_library.py
from src.web.template_library import TEMPLATES


class TestTemplateLibrary:
    def test_templates_is_nonempty_list(self):
        assert isinstance(TEMPLATES, list)
        assert len(TEMPLATES) >= 1

    def test_each_template_has_required_keys(self):
        for t in TEMPLATES:
            assert "name" in t, f"Template missing 'name': {t}"
            assert "category" in t, f"Template missing 'category': {t}"
            assert "query" in t, f"Template missing 'query': {t}"

    def test_names_are_unique(self):
        names = [t["name"] for t in TEMPLATES]
        assert len(names) == len(set(names)), f"Duplicate template names: {names}"

    def test_queries_are_nonempty_strings(self):
        for t in TEMPLATES:
            assert isinstance(t["query"], str)
            assert len(t["query"].strip()) > 0, f"Empty query in template: {t['name']}"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_template_library.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'src.web.template_library'`

- [ ] **Step 3: Write the template library module**

```python
# src/web/template_library.py
"""Pre-defined threat hunting query templates."""

from __future__ import annotations

TEMPLATES: list[dict[str, str]] = [
    {
        "name": "Port Scan 偵測",
        "category": "Recon",
        "query": "找出在短時間內對大量不同 port 發起連線的來源 IP",
    },
    {
        "name": "網路掃描偵測",
        "category": "Recon",
        "query": "找出對大量不同目標 IP 發起連線的來源 IP",
    },
    {
        "name": "C2 Beacon 偵測",
        "category": "C2",
        "query": "找出以固定時間間隔重複連線到同一外部 IP 的內部主機",
    },
    {
        "name": "內網橫向移動",
        "category": "Lateral",
        "query": "分析內部 IP 之間的異常連線模式，找出可能的橫向移動",
    },
    {
        "name": "資料外洩偵測",
        "category": "Exfil",
        "query": "找出對外傳送異常大量流量或連線的內部 IP",
    },
    {
        "name": "被阻擋流量分析",
        "category": "Anomaly",
        "query": "分析被防火牆 block 的流量，找出最頻繁被阻擋的來源和目的",
    },
]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_template_library.py -v`
Expected: 4 passed

- [ ] **Step 5: Commit**

```bash
git add src/web/template_library.py tests/test_template_library.py
git commit -m "feat: add threat hunting query template library"
```

---

### Task 2: Template Dropdown in Web UI

**Files:**
- Modify: `src/web/routes.py:1-23` (index route)
- Modify: `src/web/templates/index.html`
- Modify: `src/web/static/style.css`

- [ ] **Step 1: Update index route to pass templates to Jinja2 context**

In `src/web/routes.py`, add the import and pass `templates` to the template context:

```python
# Add at top of file, after existing imports:
from src.web.template_library import TEMPLATES

# Change the index function to:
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
```

- [ ] **Step 2: Add template dropdown to index.html**

Replace the `<form>` block in `src/web/templates/index.html` (lines 25-30) with:

```html
    <form hx-post="/analyze" hx-target="#results" hx-swap="innerHTML">
      <div class="query-row">
        <select class="template-select" onchange="if(this.value) document.querySelector('.query-row input[name=query]').value = this.value; this.selectedIndex = 0;">
          <option value="">查詢模板...</option>
          {% for t in query_templates %}
          <option value="{{ t.query }}">{{ t.name }}</option>
          {% endfor %}
        </select>
        <input type="text" name="query" placeholder="輸入威脅獵捕查詢..." required autofocus>
        <button type="submit">分析</button>
      </div>
    </form>
```

- [ ] **Step 3: Add CSS styles for the template dropdown**

Append to `.query-row` section in `src/web/static/style.css`, right after the `.query-row button` block (after line 102):

```css
.template-select {
  width: auto;
  flex-shrink: 0;
  margin-bottom: 0;
  max-width: 180px;
  color: #e0e0e0;
  background-color: #23262d;
  border: 1px solid #4a4e57;
  font-size: 0.85rem;
  padding: 0.5rem;
}
```

- [ ] **Step 4: Run existing route tests to check nothing broke**

Run: `python -m pytest tests/test_web_routes.py -v`
Expected: All 8 tests pass

- [ ] **Step 5: Add test that index page contains template dropdown**

Add to `tests/test_web_routes.py` inside `TestGetIndex`:

```python
    def test_contains_template_dropdown(self, client):
        response = client.get("/")
        assert "template-select" in response.text
        assert "Port Scan" in response.text
```

- [ ] **Step 6: Run all route tests**

Run: `python -m pytest tests/test_web_routes.py -v`
Expected: 9 passed (8 existing + 1 new)

- [ ] **Step 7: Commit**

```bash
git add src/web/routes.py src/web/templates/index.html src/web/static/style.css tests/test_web_routes.py
git commit -m "feat: add query template dropdown to web UI"
```

---

### Task 3: Result Caching (history.py + routes.py)

**Files:**
- Modify: `src/web/history.py:54-69`
- Modify: `src/web/routes.py:26-41`
- Modify: `src/web/templates/partials/history_detail.html`
- Modify: `tests/test_history.py`
- Modify: `tests/test_web_routes.py`

- [ ] **Step 1: Write the failing test for find_cached_run**

Add to `tests/test_history.py`:

```python
from src.web.history import init_db, create_run, finish_run, get_run, list_runs, find_cached_run


class TestFindCachedRun:
    def test_returns_none_when_no_match(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        assert find_cached_run(db_path, "nonexistent query") is None

    def test_returns_successful_run_for_exact_match(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        finish_run(db_path, "run-1", "success", '[{"step": 1}]', "[]", "<p>Report</p>")

        cached = find_cached_run(db_path, "find blocked IPs")
        assert cached is not None
        assert cached["id"] == "run-1"
        assert cached["status"] == "success"

    def test_ignores_failed_runs(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        finish_run(db_path, "run-1", "failed", "[]", "[]", "")

        assert find_cached_run(db_path, "find blocked IPs") is None

    def test_ignores_running_runs(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        # Not finished — still 'running'

        assert find_cached_run(db_path, "find blocked IPs") is None

    def test_returns_most_recent_match(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-old", "find blocked IPs")
        finish_run(db_path, "run-old", "success", "[]", "[]", "<p>Old</p>")
        create_run(db_path, "run-new", "find blocked IPs")
        finish_run(db_path, "run-new", "success", "[]", "[]", "<p>New</p>")

        cached = find_cached_run(db_path, "find blocked IPs")
        assert cached["id"] == "run-new"
```

Also update the import line at the top of `tests/test_history.py` from:
```python
from src.web.history import init_db, create_run, finish_run, get_run, list_runs
```
to:
```python
from src.web.history import init_db, create_run, finish_run, get_run, list_runs, find_cached_run
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_history.py::TestFindCachedRun -v`
Expected: FAIL with `ImportError: cannot import name 'find_cached_run'`

- [ ] **Step 3: Implement find_cached_run in history.py**

Add to `src/web/history.py` after the `get_run` function (after line 59):

```python
def find_cached_run(db_path: str, query: str) -> dict | None:
    """Find the most recent successful run matching the exact query string."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM runs WHERE query = ? AND status = 'success' "
            "ORDER BY created_at DESC LIMIT 1",
            (query,),
        ).fetchone()
        return dict(row) if row else None
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_history.py -v`
Expected: 13 passed (8 existing + 5 new)

- [ ] **Step 5: Add cache badge to history_detail.html**

Modify `src/web/templates/partials/history_detail.html`. Add a `cached` variable check after the `<small>` tag on line 3:

```html
<div class="history-detail">
  <h3>{{ run.query }}</h3>
  <small>{{ run.created_at[:16] | replace("T", " ") }} · {{ run.status }}</small>
  {% if cached %}
  <span class="cache-badge">📋 來自快取</span>
  {% endif %}

  {% if steps %}
```

Everything else in the file stays the same.

- [ ] **Step 6: Add cache-badge CSS**

Append to `src/web/static/style.css` before the `/* Responsive */` section:

```css
/* Cache badge */
.cache-badge {
  display: inline-block;
  font-size: 0.75rem;
  padding: 0.2rem 0.5rem;
  margin-left: 0.5rem;
  border-radius: 4px;
  background: rgba(96, 165, 250, 0.15);
  color: #60a5fa;
}
```

- [ ] **Step 7: Update /analyze route with cache check**

In `src/web/routes.py`, add `find_cached_run` to the import and update the `analyze` function:

Update the import line from:
```python
from src.web.history import create_run, get_run, list_runs
```
to:
```python
from src.web.history import create_run, find_cached_run, get_run, list_runs
```

Replace the `analyze` function:

```python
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
```

- [ ] **Step 8: Write tests for cache hit in route**

Add to `tests/test_web_routes.py`:

```python
class TestAnalyzeCaching:
    def test_cache_hit_returns_history_detail(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-cached", "find port scans")
        finish_run(
            db_path, "run-cached", "success",
            json.dumps([{"step": 1, "description": "scan", "status": "success", "row_count": 3}]),
            "[]",
            "<h2>Cached Report</h2>",
        )

        client = TestClient(app)
        response = client.post("/analyze", data={"query": "find port scans"})
        assert response.status_code == 200
        assert "Cached Report" in response.text
        assert "來自快取" in response.text
        assert "sse-connect" not in response.text

    def test_cache_miss_returns_sse_connect(self, app):
        client = TestClient(app)
        response = client.post("/analyze", data={"query": "brand new query"})
        assert response.status_code == 200
        assert "sse-connect" in response.text
```

- [ ] **Step 9: Run all route tests**

Run: `python -m pytest tests/test_web_routes.py -v`
Expected: 11 passed (9 existing + 2 new)

- [ ] **Step 10: Commit**

```bash
git add src/web/history.py src/web/routes.py src/web/templates/partials/history_detail.html src/web/static/style.css tests/test_history.py tests/test_web_routes.py
git commit -m "feat: add exact-match result caching for repeated queries"
```

---

### Task 4: Error Classification Module

**Files:**
- Create: `src/web/errors.py`
- Create: `tests/test_errors.py`

- [ ] **Step 1: Write the failing tests for error classification**

```python
# tests/test_errors.py
from src.web.errors import classify_error


class TestClassifyError:
    def test_auth_error(self):
        result = classify_error("AuthenticationError: Invalid API key")
        assert result["code"] == "auth_error"
        assert "API" in result["message"]

    def test_auth_error_401(self):
        result = classify_error("Error code: 401 Unauthorized")
        assert result["code"] == "auth_error"

    def test_docker_connection_error(self):
        result = classify_error("ConnectionError: Cannot connect to docker daemon")
        assert result["code"] == "docker_error"
        assert "Docker" in result["message"]

    def test_timeout_error(self):
        result = classify_error("ReadTimeout: timed out waiting for response")
        assert result["code"] == "timeout_error"

    def test_generic_timeout(self):
        result = classify_error("Request timeout after 30s")
        assert result["code"] == "timeout_error"

    def test_unknown_error_returns_generic(self):
        result = classify_error("something completely unexpected happened")
        assert result["code"] == "unknown_error"
        assert "未預期" in result["message"]

    def test_result_has_all_keys(self):
        result = classify_error("any error")
        assert "code" in result
        assert "title" in result
        assert "message" in result
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_errors.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'src.web.errors'`

- [ ] **Step 3: Implement the error classifier**

```python
# src/web/errors.py
"""Classify raw error strings into user-friendly messages."""

from __future__ import annotations

import re

_PATTERNS: list[tuple[str, dict[str, str]]] = [
    (
        r"(?i)(authenticationerror|401|invalid.api.key|api_key)",
        {
            "code": "auth_error",
            "title": "認證錯誤",
            "message": "API 金鑰無效，請檢查 ANTHROPIC_API_KEY 環境變數",
        },
    ),
    (
        r"(?i)(docker.*connect|cannot connect.*docker|connectionerror.*docker|docker.*connectionerror)",
        {
            "code": "docker_error",
            "title": "Docker 錯誤",
            "message": "Docker 未啟動，請先啟動 Docker 或使用 --local 模式",
        },
    ),
    (
        r"(?i)(timeout|timed?\s*out)",
        {
            "code": "timeout_error",
            "title": "逾時錯誤",
            "message": "LLM 回應超時，請稍後重試",
        },
    ),
]

_UNKNOWN: dict[str, str] = {
    "code": "unknown_error",
    "title": "執行錯誤",
    "message": "發生未預期的錯誤，請稍後重試",
}


def classify_error(error: str) -> dict[str, str]:
    """Match an error string against known patterns and return a user-friendly result.

    Returns a dict with keys: code, title, message.
    """
    for pattern, result in _PATTERNS:
        if re.search(pattern, error):
            return result
    return _UNKNOWN
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_errors.py -v`
Expected: 7 passed

- [ ] **Step 5: Commit**

```bash
git add src/web/errors.py tests/test_errors.py
git commit -m "feat: add error classification module for user-friendly messages"
```

---

### Task 5: Error Banner Template + SSE Error Events

**Files:**
- Create: `src/web/templates/partials/error_banner.html`
- Modify: `src/web/templates/partials/stream_connect.html`
- Modify: `src/web/sse.py:88-207`
- Modify: `src/web/static/style.css`
- Modify: `tests/test_sse.py`

- [ ] **Step 1: Create the error banner partial**

```html
<!-- src/web/templates/partials/error_banner.html -->
<div class="error-banner">
  <span class="error-banner-icon">⚠️</span>
  <div class="error-banner-content">
    <strong>{{ title }}</strong>
    <p>{{ message }}</p>
  </div>
</div>
```

- [ ] **Step 2: Add error banner CSS**

Append to `src/web/static/style.css` before the `/* Responsive */` section:

```css
/* Error banner */
.error-banner {
  display: flex;
  align-items: flex-start;
  gap: 0.8rem;
  padding: 1rem 1.2rem;
  margin-bottom: 1rem;
  border-radius: 8px;
  border-left: 4px solid #f87171;
  background: rgba(248, 113, 113, 0.08);
}

.error-banner-icon {
  font-size: 1.3rem;
  flex-shrink: 0;
}

.error-banner-content strong {
  display: block;
  margin-bottom: 0.3rem;
  color: #fca5a5;
}

.error-banner-content p {
  margin: 0;
  font-size: 0.9rem;
  color: var(--pico-muted-color);
}
```

- [ ] **Step 3: Add error swap div to stream_connect.html**

Replace the full content of `src/web/templates/partials/stream_connect.html`:

```html
<div hx-ext="sse" sse-connect="/stream/{{ run_id }}" sse-close="complete" hx-swap="innerHTML">
  <div id="step-progress" sse-swap="steps" hx-swap="innerHTML">
    <p class="planning-indicator">⏳ 規劃分析步驟中...</p>
  </div>
  <div id="report-area" sse-swap="report" hx-swap="innerHTML"></div>
  <div id="error-area" sse-swap="error" hx-swap="innerHTML"></div>
  <div sse-swap="complete" hx-swap="none"></div>
</div>
```

- [ ] **Step 4: Update _event_generator in sse.py to send error SSE events**

In `src/web/sse.py`, add these imports at the top:

```python
from src.web.errors import classify_error
```

Add a new helper function after `_render_report` (after line 68):

```python
def _render_error(templates, error_str: str) -> str:
    """Render the error banner partial as an HTML string."""
    info = classify_error(error_str)
    template = templates.env.get_template("partials/error_banner.html")
    return template.render(title=info["title"], message=info["message"])
```

In the `_event_generator` function, change the error handling block. Replace lines 134-135:

```python
        if isinstance(item, tuple) and item[0] == "error":
            final_status = "failed"
            break
```

With:

```python
        if isinstance(item, tuple) and item[0] == "error":
            error_html = _render_error(templates, item[1])
            yield format_sse("error", error_html)
            final_status = "failed"
            break
```

- [ ] **Step 5: Run existing SSE tests to check nothing broke**

Run: `python -m pytest tests/test_sse.py -v`
Expected: All 7 tests pass

- [ ] **Step 6: Commit**

```bash
git add src/web/templates/partials/error_banner.html src/web/templates/partials/stream_connect.html src/web/sse.py src/web/static/style.css
git commit -m "feat: add error banner UI and SSE error events"
```

---

### Task 6: Cancel Running Query

**Files:**
- Modify: `src/web/sse.py`
- Modify: `src/web/routes.py`
- Modify: `src/web/templates/partials/stream_connect.html`
- Modify: `src/web/static/style.css`
- Modify: `tests/test_web_routes.py`

- [ ] **Step 1: Add cancel registry and update _event_generator in sse.py**

In `src/web/sse.py`, add the cancel registry after the existing `router = APIRouter()` line (after line 21):

```python
# Cancel registry: run_id -> threading.Event
_cancel_events: dict[str, threading.Event] = {}
```

Add a public function to set the cancel event (after the `_cancel_events` line):

```python
def cancel_run(run_id: str) -> bool:
    """Signal a running query to stop. Returns True if the run was found."""
    event = _cancel_events.get(run_id)
    if event is None:
        return False
    event.set()
    return True
```

In the `_event_generator` function, create and register the cancel event at the start (after `step_statuses: list[dict] = []` on line 111):

```python
    cancel_event = threading.Event()
    _cancel_events[run_id] = cancel_event
```

Replace the `run_and_enqueue` inner function (lines 113-119):

```python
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
```

In the `while True` loop, add a cancelled check after the error check (after the `if isinstance(item, tuple) and item[0] == "error":` block):

```python
        if isinstance(item, tuple) and item[0] == "cancelled":
            final_status = "cancelled"
            break
```

Add cleanup in a `try/finally` wrapper. Wrap from the `while True:` to the `yield format_sse("complete", "")` (lines 128-207) in:

```python
    try:
        while True:
            # ... existing loop body ...

        # Save final results to SQLite
        # ... existing save logic ...

        yield format_sse("complete", "")
    finally:
        _cancel_events.pop(run_id, None)
```

- [ ] **Step 2: Add cancel route to routes.py**

Add the import at the top of `src/web/routes.py`:

```python
from src.web.sse import cancel_run
```

Add the cancel endpoint after the `history_detail` function:

```python
@router.post("/cancel/{run_id}", response_class=HTMLResponse)
async def cancel(request: Request, run_id: str):
    """Cancel a running analysis."""
    cancel_run(run_id)
    return HTMLResponse('<p class="cancel-notice">⏹ 查詢已取消</p>')
```

- [ ] **Step 3: Add cancel button to stream_connect.html**

Replace the full content of `src/web/templates/partials/stream_connect.html`:

```html
<div hx-ext="sse" sse-connect="/stream/{{ run_id }}" sse-close="complete" hx-swap="innerHTML">
  <div id="step-progress" sse-swap="steps" hx-swap="innerHTML">
    <p class="planning-indicator">⏳ 規劃分析步驟中...</p>
  </div>
  <div id="report-area" sse-swap="report" hx-swap="innerHTML"></div>
  <div id="error-area" sse-swap="error" hx-swap="innerHTML"></div>
  <div id="cancel-area">
    <button class="cancel-btn" hx-post="/cancel/{{ run_id }}" hx-target="#cancel-area" hx-swap="innerHTML">⏹ 取消</button>
  </div>
  <div sse-swap="complete" hx-swap="none" hx-on::after-settle="document.getElementById('cancel-area')?.remove()"></div>
</div>
```

- [ ] **Step 4: Add cancel button and notice CSS**

Append to `src/web/static/style.css` before the `/* Responsive */` section:

```css
/* Cancel button */
.cancel-btn {
  width: auto;
  padding: 0.4rem 1.2rem;
  font-size: 0.85rem;
  background: transparent;
  border: 1px solid var(--pico-muted-border-color);
  color: var(--pico-muted-color);
  cursor: pointer;
  margin-top: 0.5rem;
}

.cancel-btn:hover {
  border-color: #f87171;
  color: #f87171;
}

.cancel-notice {
  color: var(--pico-muted-color);
  font-style: italic;
  font-size: 0.9rem;
  margin-top: 0.5rem;
}
```

- [ ] **Step 5: Write test for cancel route**

Add to `tests/test_web_routes.py`:

```python
class TestCancelRoute:
    def test_cancel_returns_notice(self, client):
        response = client.post("/cancel/some-run-id")
        assert response.status_code == 200
        assert "已取消" in response.text

    def test_cancel_nonexistent_run_still_200(self, client):
        response = client.post("/cancel/nonexistent")
        assert response.status_code == 200
```

- [ ] **Step 6: Run all tests**

Run: `python -m pytest tests/test_web_routes.py tests/test_sse.py -v`
Expected: All pass (11 route + 7 SSE = 18 total, plus 2 new cancel = 20)

- [ ] **Step 7: Commit**

```bash
git add src/web/sse.py src/web/routes.py src/web/templates/partials/stream_connect.html src/web/static/style.css tests/test_web_routes.py
git commit -m "feat: add cancel button for running queries"
```

---

### Task 7: Prompt Optimization

**Files:**
- Modify: `src/agent/prompts/planner.py`
- Modify: `src/agent/prompts/sql_generator.py`
- Modify: `src/agent/prompts/analyst.py`

- [ ] **Step 1: Update planner prompt with few-shot example and granularity guidance**

Replace the full content of `src/agent/prompts/planner.py`:

```python
PLANNER_SYSTEM_PROMPT = """\
You are a threat hunting analyst planning a multi-step investigation of firewall logs.

{schema_context}

Your task: given a threat hunting query, decompose it into 1-5 ordered analysis steps. \
Each step should produce a single SQL query against the firewall_logs table.

Rules:
1. Output ONLY a JSON array. No explanations before or after.
2. Each step is an object with "description" (what to query) and "hint" (SQL approach hint).
3. Steps execute in order. Later steps can reference results from earlier steps.
4. Prefer fewer steps (1-3) unless the query genuinely requires multi-step investigation.
5. Each step must answer ONE specific question. Do not repeat the original query as a step.
6. Make step descriptions concrete and SQL-actionable, not vague summaries.

Example — Query: "偵測可能的 port scan 行為"
Good decomposition:
```json
[
  {{"step": 1, "description": "找出在過去 24 小時內對超過 20 個不同 dst_port 發起連線的 src_ip", "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_port), HAVING"}},
  {{"step": 2, "description": "針對可疑 IP，分析其連線的時間分佈和目標 port 範圍", "hint": "DATE_TRUNC('minute', timestamp), filter by src_ip from step 1"}}
]
```

Output format:
```json
[
  {{"step": 1, "description": "what to find", "hint": "SQL approach"}},
  {{"step": 2, "description": "follow-up analysis", "hint": "SQL approach"}}
]
```
"""

PLANNER_USER_PROMPT = "{user_query}"
```

- [ ] **Step 2: Update sql_generator prompt with OPNsense hints and column safety**

In `src/agent/prompts/sql_generator.py`, replace `SCHEMA_CONTEXT` and `SQL_GENERATOR_SYSTEM_PROMPT`:

```python
SCHEMA_CONTEXT = """\
Table: firewall_logs
Key columns and typical values:
- timestamp (TIMESTAMP): log time
- action (VARCHAR): 'pass' | 'block' | 'reject'
- direction (VARCHAR): 'in' | 'out'
- interface (VARCHAR): network interface, e.g. 'igb0', 'em0', 'ovpns1'
- protocol (VARCHAR): 'tcp' | 'udp' | 'icmp'
- src_ip / dst_ip (VARCHAR): IP addresses
- src_port / dst_port (INTEGER): port numbers, NULL for ICMP
- tcp_flags (VARCHAR): TCP flags e.g. 'S'(SYN), 'SA'(SYN-ACK), 'R'(RST), 'PA'(PSH-ACK), 'FA'(FIN-ACK)
- rulenr (INTEGER): firewall rule number
- ip_version (INTEGER): 4 or 6
- ttl (INTEGER): time to live
- packet_length (INTEGER): packet size in bytes
- hostname (VARCHAR): firewall hostname
- icmp_type / icmp_code (INTEGER): ICMP type and code, NULL for non-ICMP

IMPORTANT: Only use columns listed above. Do not reference columns that are not in this schema.

OPNsense / network context:
- Internal IP ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  Use: src_ip LIKE '10.%' OR src_ip LIKE '172.16.%' ... OR src_ip LIKE '192.168.%'
- Common ports: 22=SSH, 53=DNS, 80=HTTP, 443=HTTPS, 3389=RDP, 25=SMTP, 8080=HTTP-alt

DuckDB syntax hints:
- Table is pre-loaded, query directly
- Time functions: EPOCH(timestamp), DATE_TRUNC('hour', timestamp), AGE(timestamp)
- Aggregation: COUNT(*), GROUP BY, HAVING
- Use HAVING COUNT(*) > threshold for anomaly detection
- Window functions: ROW_NUMBER() OVER, LAG() OVER for time-series anomaly detection
- String matching: LIKE, ILIKE, regexp_matches(col, pattern)
- Subqueries and CTEs (WITH) are supported
"""

SQL_GENERATOR_SYSTEM_PROMPT = """\
You are a DuckDB SQL expert specialized in firewall log analysis and threat hunting.

Your task: given a natural language description of what to look for in firewall logs, \
generate a single DuckDB SQL query to find it.

{schema_context}

Rules:
1. Output ONLY a SQL query inside a ```sql code block. No explanations before or after.
2. Only use SELECT statements. Never use DROP, DELETE, INSERT, UPDATE, ALTER, CREATE, or TRUNCATE.
3. Limit results to 500 rows maximum (add LIMIT 500 if needed).
4. Use meaningful column aliases for readability.
5. When looking for anomalies, prefer statistical approaches (COUNT, AVG, STDDEV, percentiles).
6. For time-based analysis, use DATE_TRUNC to bucket timestamps.
7. Always include relevant context columns (timestamp, src_ip, dst_ip, action) in output.
8. Only reference columns listed in the schema. Do not invent column names.
"""
```

Leave `SQL_GENERATOR_USER_PROMPT` and `ERROR_CORRECTION_PROMPT` unchanged.

- [ ] **Step 3: Update analyst prompt with conditional IOC and confidence guidance**

Replace the full content of `src/agent/prompts/analyst.py`:

```python
ANALYST_SYSTEM_PROMPT = """\
You are a senior cybersecurity analyst specializing in network threat hunting.

Your task: analyze firewall log query results and produce a concise threat assessment report.

Report format (Markdown):

## Threat Analysis Report

**Risk Level:** 🔴 High | 🟡 Medium | 🟢 Low

**Confidence:** Confirmed | Likely | Needs Investigation

### Summary
(1-2 sentence overview of findings)

### Findings
(Numbered list of specific observations with supporting data — IPs, ports, counts, patterns. \
Reference which step produced each finding, e.g. "Step 1 shows..." or "From Step 2...")

### Indicators of Compromise (IOCs)
(Only include this section if suspicious IPs, ports, or patterns were actually found. \
Omit entirely if there are no IOCs.)

### Recommended Actions
(Specific, actionable steps the security team should take)

Rules:
1. Be specific — cite exact IPs, port numbers, timestamps, and counts from the data.
2. Assign risk level based on the severity and confidence of findings.
3. If the data shows no anomalies, say so clearly, assign 🟢 Low risk, and omit the IOC section.
4. Never fabricate data that isn't in the query results.
5. Keep the report concise — under 500 words.
6. Distinguish between confirmed anomalies and patterns that need further investigation.
"""

ANALYST_USER_PROMPT = """\
Original hunting query: {user_query}

Query results:
{query_results}

Analyze these firewall log results and produce a threat assessment report.
"""
```

- [ ] **Step 4: Run all existing tests to check nothing broke**

Run: `python -m pytest -v`
Expected: All tests pass. Prompt changes don't break tests since tests use FakeListChatModel with canned responses.

- [ ] **Step 5: Commit**

```bash
git add src/agent/prompts/planner.py src/agent/prompts/sql_generator.py src/agent/prompts/analyst.py
git commit -m "feat: optimize prompts with few-shot examples and OPNsense context"
```

---

### Task 8: SQLite History Cleanup

**Files:**
- Modify: `src/web/history.py`
- Modify: `src/web/serve.py`
- Modify: `src/web/routes.py`
- Modify: `src/web/templates/index.html`
- Modify: `tests/test_history.py`
- Modify: `tests/test_web_routes.py`

- [ ] **Step 1: Write the failing test for purge_runs**

Add to `tests/test_history.py`. Update the import line to include `purge_runs`:

```python
from src.web.history import init_db, create_run, finish_run, get_run, list_runs, find_cached_run, purge_runs
```

Add the test class:

```python
class TestPurgeRuns:
    def test_deletes_runs_before_date(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        # Manually insert runs with known timestamps
        import sqlite3
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, ?, ?)",
                ("old-run", "old query", "success", "2026-01-01T00:00:00"),
            )
            conn.execute(
                "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, ?, ?)",
                ("new-run", "new query", "success", "2026-06-01T00:00:00"),
            )

        deleted = purge_runs(db_path, "2026-05-01T00:00:00")
        assert deleted == 1
        assert get_run(db_path, "old-run") is None
        assert get_run(db_path, "new-run") is not None

    def test_returns_zero_when_nothing_to_purge(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        deleted = purge_runs(db_path, "2020-01-01T00:00:00")
        assert deleted == 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_history.py::TestPurgeRuns -v`
Expected: FAIL with `ImportError: cannot import name 'purge_runs'`

- [ ] **Step 3: Implement purge_runs in history.py**

Add to `src/web/history.py` after `find_cached_run`:

```python
def purge_runs(db_path: str, before_date: str) -> int:
    """Delete runs created before the given ISO date string. Returns count of deleted rows."""
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM runs WHERE created_at < ?", (before_date,)
        )
        return cursor.rowcount
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_history.py -v`
Expected: 15 passed (13 existing + 2 new)

- [ ] **Step 5: Add --purge-days flag to serve.py**

In `src/web/serve.py`, add the argument after the `--local` argument (after line 41):

```python
    parser.add_argument(
        "--purge-days",
        type=int,
        default=None,
        metavar="N",
        help="Purge query history older than N days, then exit",
    )
```

Add the import and purge logic after `args = parser.parse_args()` and before the `api_key` check (after line 42, before line 44):

```python
    if args.purge_days is not None:
        from datetime import datetime, timezone, timedelta
        from src.web.history import init_db, purge_runs
        db_path = args.db
        init_db(db_path)
        cutoff = (datetime.now(timezone.utc) - timedelta(days=args.purge_days)).isoformat()
        deleted = purge_runs(db_path, cutoff)
        print(f"Purged {deleted} runs older than {args.purge_days} days")
        sys.exit(0)
```

- [ ] **Step 6: Add purge route to routes.py**

Add the import at the top of `src/web/routes.py`:

```python
from src.web.history import create_run, find_cached_run, get_run, list_runs, purge_runs
```

(Replace the existing `from src.web.history import ...` line to include `purge_runs`.)

Add the purge endpoint after the `cancel` function:

```python
@router.post("/purge", response_class=HTMLResponse)
async def purge(request: Request):
    """Purge query history older than 30 days and return updated sidebar."""
    from datetime import datetime, timezone, timedelta
    db_path = request.app.state.db_path
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    purge_runs(db_path, cutoff)
    runs = list_runs(db_path)
    return request.app.state.templates.TemplateResponse(
        request,
        "partials/history_sidebar.html",
        {"runs": runs},
    )
```

- [ ] **Step 7: Extract sidebar history into a reusable partial**

Create `src/web/templates/partials/history_sidebar.html`:

```html
{% for run in runs %}
<a class="history-item {% if run.status == 'running' %}history-running{% endif %}"
   hx-get="/history/{{ run.id }}"
   hx-target="#results"
   hx-swap="innerHTML">
  <strong>{{ run.query[:40] }}{% if run.query|length > 40 %}...{% endif %}</strong>
  <small>{{ run.created_at[:16] | replace("T", " ") }}</small>
</a>
{% endfor %}
{% if not runs %}
<p class="empty-history">尚無查詢紀錄</p>
{% endif %}
```

- [ ] **Step 8: Update index.html to use the partial and add purge button**

Replace the sidebar `<div id="history-list">` section in `src/web/templates/index.html` (lines 9-22):

```html
    <div id="history-list">
      {% include "partials/history_sidebar.html" %}
    </div>
    <div class="sidebar-footer">
      <a class="purge-link" hx-post="/purge" hx-target="#history-list" hx-swap="innerHTML"
         hx-confirm="確定要清除 30 天前的歷史紀錄嗎？">🗑 清理歷史</a>
    </div>
```

- [ ] **Step 9: Add purge link CSS**

Append to `src/web/static/style.css` before the `/* Responsive */` section:

```css
/* Sidebar footer */
.sidebar-footer {
  margin-top: 1rem;
  padding-top: 0.5rem;
  border-top: 1px solid var(--pico-muted-border-color);
}

.purge-link {
  display: block;
  font-size: 0.8rem;
  color: var(--pico-muted-color);
  text-decoration: none;
  cursor: pointer;
  padding: 0.3rem 0;
}

.purge-link:hover {
  color: #f87171;
}
```

- [ ] **Step 10: Write tests for purge route**

Add to `tests/test_web_routes.py`:

```python
class TestPurgeRoute:
    def test_purge_returns_updated_sidebar(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        # Insert an old run manually
        import sqlite3
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, ?, ?)",
                ("old-run", "old query", "success", "2020-01-01T00:00:00"),
            )
        create_run(db_path, "recent-run", "recent query")

        client = TestClient(app)
        response = client.post("/purge")
        assert response.status_code == 200
        assert "old query" not in response.text
        assert "recent query" in response.text
```

- [ ] **Step 11: Run all tests**

Run: `python -m pytest -v`
Expected: All tests pass

- [ ] **Step 12: Commit**

```bash
git add src/web/history.py src/web/serve.py src/web/routes.py src/web/templates/index.html src/web/templates/partials/history_sidebar.html src/web/static/style.css tests/test_history.py tests/test_web_routes.py
git commit -m "feat: add history cleanup via CLI --purge-days and web UI button"
```

---

### Task 9: Final Integration Test

**Files:**
- No new files — verify everything works together

- [ ] **Step 1: Run the full test suite**

Run: `python -m pytest -v`
Expected: All tests pass. Count should be approximately:
- `test_template_library.py`: 4
- `test_errors.py`: 7
- `test_history.py`: 15
- `test_web_routes.py`: ~16
- `test_sse.py`: 7
- Other existing test files: as before

- [ ] **Step 2: Verify no import errors in the app**

Run: `python -c "from src.web.app import create_app; print('OK')"`
Expected: `OK`

- [ ] **Step 3: Commit any final fixes if needed**

Only if Step 1 or 2 revealed issues. Otherwise skip.
