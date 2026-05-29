# Phase 4: Web UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a FastAPI web interface with real-time SSE streaming, HTMX-driven dashboard, and SQLite query history to the existing threat hunting pipeline.

**Architecture:** FastAPI serves Jinja2 templates styled with Pico CSS. When a user submits a query, the server creates a run record in SQLite and returns an HTMX partial that opens an SSE connection. The SSE endpoint runs `graph.stream()` in a background thread, pushing HTML fragments through an `asyncio.Queue` as each LangGraph node completes. HTMX's SSE extension swaps these fragments into the DOM.

**Tech Stack:** FastAPI, uvicorn, Jinja2, HTMX (CDN), Pico CSS (CDN), SSE, SQLite, markdown

---

## File Map

```
src/web/
├── __init__.py              # empty
├── app.py                   # FastAPI app factory
├── routes.py                # page routes (GET /, POST /analyze, GET /history/{id})
├── sse.py                   # SSE streaming endpoint + graph bridge
├── history.py               # SQLite CRUD for run records
├── serve.py                 # CLI entry point (hunt-web)
├── templates/
│   ├── base.html            # HTML skeleton (Pico CSS + HTMX CDN links)
│   ├── index.html           # Dashboard layout (sidebar + main)
│   └── partials/
│       ├── stream_connect.html  # SSE connection container + step placeholder
│       ├── step_list.html       # Step progress badges (re-rendered per update)
│       ├── report.html          # Rendered markdown report
│       └── history_detail.html  # Past run report view
└── static/
    └── style.css            # Sidebar grid + step badge styles

tests/
├── test_history.py          # SQLite CRUD unit tests
├── test_sse.py              # SSE formatting + event mapping tests
└── test_web_routes.py       # FastAPI route integration tests
```

---

### Task 1: Project Setup

**Files:**
- Modify: `pyproject.toml`
- Create: `src/web/__init__.py`

- [ ] **Step 1: Add web dependencies to pyproject.toml**

```toml
[project]
name = "threat-hunting-agent"
version = "0.1.0"
description = "LLM-powered threat hunting agent for OPNsense firewall logs"
requires-python = ">=3.11"
dependencies = [
    "langgraph>=0.3.0",
    "langchain-anthropic>=0.3.0",
    "langchain-core>=0.3.0",
    "duckdb>=1.1.0",
    "fastapi>=0.115.0",
    "uvicorn[standard]>=0.32.0",
    "jinja2>=3.1.0",
    "python-multipart>=0.0.9",
    "markdown>=3.7",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0",
    "httpx>=0.27.0",
    "pytest-asyncio>=0.24.0",
]

[project.scripts]
hunt = "src.cli:main"
hunt-web = "src.web.serve:main"

[build-system]
requires = ["setuptools>=75.0"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
include = ["src*"]

[tool.pytest.ini_options]
testpaths = ["tests"]
asyncio_mode = "auto"
```

- [ ] **Step 2: Create directory structure**

```bash
mkdir -p src/web/templates/partials src/web/static
touch src/web/__init__.py
```

- [ ] **Step 3: Install updated dependencies**

Run: `pip install -e ".[dev]"`
Expected: All new packages install successfully.

- [ ] **Step 4: Verify existing tests still pass**

Run: `pytest tests/ -q`
Expected: All 77 tests pass.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml src/web/__init__.py
git commit -m "feat: add web dependencies and src/web package scaffolding"
```

---

### Task 2: SQLite History CRUD

**Files:**
- Create: `src/web/history.py`
- Create: `tests/test_history.py`

- [ ] **Step 1: Write failing tests for history CRUD**

```python
# tests/test_history.py
import sqlite3
from pathlib import Path

from src.web.history import init_db, create_run, finish_run, get_run, list_runs


class TestInitDb:
    def test_creates_runs_table(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)

        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runs'"
        )
        assert cursor.fetchone() is not None
        conn.close()

    def test_idempotent(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        init_db(db_path)  # should not raise

        conn = sqlite3.connect(db_path)
        tables = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='runs'"
        ).fetchone()[0]
        assert tables == 1
        conn.close()


class TestCreateRun:
    def test_inserts_run_with_running_status(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")

        run = get_run(db_path, "run-1")
        assert run is not None
        assert run["id"] == "run-1"
        assert run["query"] == "find blocked IPs"
        assert run["status"] == "running"
        assert run["created_at"] is not None
        assert run["finished_at"] is None


class TestFinishRun:
    def test_updates_status_and_results(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        finish_run(
            db_path,
            run_id="run-1",
            status="success",
            steps_json='[{"step": 1}]',
            results_json='[{"success": true}]',
            report_html="<h2>Report</h2>",
        )

        run = get_run(db_path, "run-1")
        assert run["status"] == "success"
        assert run["report_html"] == "<h2>Report</h2>"
        assert run["finished_at"] is not None


class TestGetRun:
    def test_returns_none_for_missing_id(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        assert get_run(db_path, "nonexistent") is None


class TestListRuns:
    def test_returns_newest_first(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "first query")
        create_run(db_path, "run-2", "second query")
        create_run(db_path, "run-3", "third query")

        runs = list_runs(db_path)
        assert len(runs) == 3
        assert runs[0]["id"] == "run-3"
        assert runs[2]["id"] == "run-1"

    def test_respects_limit(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        for i in range(10):
            create_run(db_path, f"run-{i}", f"query {i}")

        runs = list_runs(db_path, limit=3)
        assert len(runs) == 3

    def test_empty_db_returns_empty_list(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        assert list_runs(db_path) == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_history.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'src.web.history'`

- [ ] **Step 3: Implement history.py**

```python
# src/web/history.py
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone


def init_db(db_path: str) -> None:
    """Create the runs table if it doesn't exist."""
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY,
                query TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                steps_json TEXT,
                results_json TEXT,
                report_html TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT
            )
        """)


def create_run(db_path: str, run_id: str, query: str) -> None:
    """Insert a new run with status='running'."""
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, 'running', ?)",
            (run_id, query, now),
        )


def finish_run(
    db_path: str,
    run_id: str,
    status: str,
    steps_json: str,
    results_json: str,
    report_html: str,
) -> None:
    """Update a run with final results."""
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """UPDATE runs
               SET status = ?, steps_json = ?, results_json = ?,
                   report_html = ?, finished_at = ?
               WHERE id = ?""",
            (status, steps_json, results_json, report_html, now, run_id),
        )


def get_run(db_path: str, run_id: str) -> dict | None:
    """Get a single run by ID. Returns None if not found."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return dict(row) if row else None


def list_runs(db_path: str, limit: int = 50) -> list[dict]:
    """List recent runs, newest first."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_history.py -v`
Expected: All 7 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/web/history.py tests/test_history.py
git commit -m "feat: SQLite history CRUD for query run records"
```

---

### Task 3: SSE Formatting Helper

**Files:**
- Create: `src/web/sse_format.py`
- Create: `tests/test_sse.py`

- [ ] **Step 1: Write failing tests for SSE formatting**

```python
# tests/test_sse.py
from src.web.sse_format import format_sse


class TestFormatSse:
    def test_single_line_data(self):
        result = format_sse("steps", "<p>hello</p>")
        assert result == "event: steps\ndata: <p>hello</p>\n\n"

    def test_multi_line_data(self):
        html = "<div>\n  <p>line1</p>\n  <p>line2</p>\n</div>"
        result = format_sse("report", html)
        lines = result.split("\n")
        assert lines[0] == "event: report"
        assert lines[1] == "data: <div>"
        assert lines[2] == "data:   <p>line1</p>"
        assert lines[3] == "data:   <p>line2</p>"
        assert lines[4] == "data: </div>"
        assert lines[5] == ""
        assert lines[6] == ""

    def test_empty_data(self):
        result = format_sse("ping", "")
        assert result == "event: ping\ndata: \n\n"

    def test_preserves_event_name(self):
        result = format_sse("planner_done", "<p>ok</p>")
        assert result.startswith("event: planner_done\n")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_sse.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'src.web.sse_format'`

- [ ] **Step 3: Implement sse_format.py**

```python
# src/web/sse_format.py
from __future__ import annotations


def format_sse(event: str, data: str) -> str:
    """Format an SSE event with named event type and HTML data.

    Each line of data is prefixed with 'data: ' per the SSE spec.
    The message ends with a blank line to signal completion.
    """
    lines = data.split("\n")
    data_section = "\n".join(f"data: {line}" for line in lines)
    return f"event: {event}\n{data_section}\n\n"
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_sse.py -v`
Expected: All 4 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/web/sse_format.py tests/test_sse.py
git commit -m "feat: SSE event formatting helper"
```

---

### Task 4: Templates + Static CSS

**Files:**
- Create: `src/web/templates/base.html`
- Create: `src/web/templates/index.html`
- Create: `src/web/templates/partials/stream_connect.html`
- Create: `src/web/templates/partials/step_list.html`
- Create: `src/web/templates/partials/report.html`
- Create: `src/web/templates/partials/history_detail.html`
- Create: `src/web/static/style.css`

- [ ] **Step 1: Create base.html**

```html
<!-- src/web/templates/base.html -->
<!DOCTYPE html>
<html lang="zh-TW" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Threat Hunter</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@picocss/pico@2/css/pico.min.css">
  <link rel="stylesheet" href="/static/style.css">
  <script src="https://unpkg.com/htmx.org@2.0.4"></script>
  <script src="https://unpkg.com/htmx-ext-sse@2.3.0/sse.js"></script>
</head>
<body>
  {% block content %}{% endblock %}
</body>
</html>
```

- [ ] **Step 2: Create index.html**

```html
<!-- src/web/templates/index.html -->
{% extends "base.html" %}
{% block content %}
<div class="dashboard">
  <aside class="sidebar">
    <div class="sidebar-header">
      <h2>🛡 Threat Hunter</h2>
    </div>
    <h3>查詢歷史</h3>
    <div id="history-list">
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
    </div>
  </aside>
  <main class="main-content">
    <form hx-post="/analyze" hx-target="#results" hx-swap="innerHTML">
      <div class="query-row">
        <input type="text" name="query" placeholder="輸入威脅獵捕查詢..." required autofocus>
        <button type="submit">分析</button>
      </div>
    </form>
    <div id="results"></div>
  </main>
</div>
{% endblock %}
```

- [ ] **Step 3: Create stream_connect.html partial**

```html
<!-- src/web/templates/partials/stream_connect.html -->
<div hx-ext="sse" sse-connect="/stream/{{ run_id }}" hx-swap="innerHTML">
  <div id="step-progress" sse-swap="steps" hx-swap="innerHTML">
    <p class="planning-indicator">⏳ 規劃分析步驟中...</p>
  </div>
  <div id="report-area" sse-swap="report" hx-swap="innerHTML"></div>
  <div sse-swap="complete" hx-swap="none"></div>
</div>
```

- [ ] **Step 4: Create step_list.html partial**

```html
<!-- src/web/templates/partials/step_list.html -->
<div class="step-list">
  {% for step in steps %}
  <div class="step-badge step-{{ step.status }}">
    <span class="step-icon">
      {% if step.status == "success" %}✅
      {% elif step.status == "error" %}❌
      {% elif step.status == "running" %}⏳
      {% elif step.status == "retrying" %}🔄
      {% else %}○{% endif %}
    </span>
    <span class="step-info">
      <strong>Step {{ step.step }}: {{ step.description }}</strong>
      {% if step.status == "success" %}
      <small>{{ step.row_count }} rows</small>
      {% elif step.status == "error" %}
      <small>{{ step.error[:60] }}{% if step.error|length > 60 %}...{% endif %}</small>
      {% elif step.status == "running" %}
      <small>執行 SQL 中...</small>
      {% elif step.status == "retrying" %}
      <small>重試中 (第 {{ step.retry_count }} 次)</small>
      {% endif %}
    </span>
  </div>
  {% endfor %}
</div>
```

- [ ] **Step 5: Create report.html partial**

```html
<!-- src/web/templates/partials/report.html -->
<article class="report">
  {{ report_html | safe }}
</article>
```

- [ ] **Step 6: Create history_detail.html partial**

```html
<!-- src/web/templates/partials/history_detail.html -->
<div class="history-detail">
  <h3>{{ run.query }}</h3>
  <small>{{ run.created_at[:16] | replace("T", " ") }} · {{ run.status }}</small>

  {% if steps %}
  <div class="step-list">
    {% for step in steps %}
    <div class="step-badge step-{{ step.status }}">
      <span class="step-icon">
        {% if step.status == "success" %}✅
        {% elif step.status == "error" %}❌
        {% else %}○{% endif %}
      </span>
      <span class="step-info">
        <strong>Step {{ step.step }}: {{ step.description }}</strong>
        {% if step.row_count is defined %}
        <small>{{ step.row_count }} rows</small>
        {% endif %}
      </span>
    </div>
    {% endfor %}
  </div>
  {% endif %}

  {% if run.report_html %}
  <article class="report">
    {{ run.report_html | safe }}
  </article>
  {% else %}
  <p>此查詢無報告資料。</p>
  {% endif %}
</div>
```

- [ ] **Step 7: Create style.css**

```css
/* src/web/static/style.css */

/* Dashboard layout */
.dashboard {
  display: grid;
  grid-template-columns: 250px 1fr;
  min-height: 100vh;
}

/* Sidebar */
.sidebar {
  background: var(--pico-card-background-color);
  border-right: 1px solid var(--pico-muted-border-color);
  padding: 1rem;
  overflow-y: auto;
  position: sticky;
  top: 0;
  height: 100vh;
}

.sidebar h2 {
  margin-bottom: 0.5rem;
  font-size: 1.3rem;
}

.sidebar h3 {
  font-size: 0.9rem;
  color: var(--pico-muted-color);
  text-transform: uppercase;
  margin-bottom: 0.5rem;
}

.history-item {
  display: block;
  padding: 0.6rem 0.8rem;
  margin-bottom: 0.3rem;
  border-radius: 6px;
  text-decoration: none;
  color: var(--pico-color);
  cursor: pointer;
  border-left: 3px solid transparent;
}

.history-item:hover {
  background: var(--pico-primary-focus);
  border-left-color: var(--pico-primary);
}

.history-item strong {
  display: block;
  font-size: 0.85rem;
  margin-bottom: 0.15rem;
}

.history-item small {
  color: var(--pico-muted-color);
  font-size: 0.75rem;
}

.history-running {
  border-left-color: var(--pico-primary);
  opacity: 0.7;
}

.empty-history {
  color: var(--pico-muted-color);
  font-size: 0.85rem;
  font-style: italic;
}

/* Main content */
.main-content {
  padding: 2rem;
  max-width: 900px;
}

/* Query input row */
.query-row {
  display: flex;
  gap: 0.5rem;
  margin-bottom: 1.5rem;
}

.query-row input {
  flex: 1;
  margin-bottom: 0;
}

.query-row button {
  white-space: nowrap;
  margin-bottom: 0;
}

/* Step progress */
.step-list {
  margin-bottom: 1.5rem;
}

.step-badge {
  display: flex;
  align-items: flex-start;
  gap: 0.6rem;
  padding: 0.5rem 0.8rem;
  margin-bottom: 0.3rem;
  border-radius: 6px;
  border-left: 3px solid var(--pico-muted-border-color);
}

.step-badge.step-success {
  border-left-color: #4ade80;
  background: rgba(74, 222, 128, 0.05);
}

.step-badge.step-error {
  border-left-color: #f87171;
  background: rgba(248, 113, 113, 0.05);
}

.step-badge.step-running {
  border-left-color: var(--pico-primary);
  background: rgba(96, 165, 250, 0.05);
}

.step-badge.step-retrying {
  border-left-color: #fbbf24;
  background: rgba(251, 191, 36, 0.05);
}

.step-icon {
  flex-shrink: 0;
  width: 1.5rem;
  text-align: center;
}

.step-info {
  flex: 1;
}

.step-info strong {
  display: block;
  font-size: 0.9rem;
}

.step-info small {
  color: var(--pico-muted-color);
  font-size: 0.8rem;
}

/* Report */
.report {
  margin-top: 1rem;
}

.planning-indicator {
  color: var(--pico-muted-color);
  font-style: italic;
}

/* Responsive: collapse sidebar on small screens */
@media (max-width: 768px) {
  .dashboard {
    grid-template-columns: 1fr;
  }
  .sidebar {
    position: static;
    height: auto;
    border-right: none;
    border-bottom: 1px solid var(--pico-muted-border-color);
  }
}
```

- [ ] **Step 8: Commit**

```bash
git add src/web/templates/ src/web/static/
git commit -m "feat: Jinja2 templates and static CSS for dashboard UI"
```

---

### Task 5: FastAPI App Factory + Page Routes

**Files:**
- Create: `src/web/app.py`
- Create: `src/web/routes.py`
- Create: `tests/test_web_routes.py`

- [ ] **Step 1: Write failing tests for routes**

```python
# tests/test_web_routes.py
import json

import pytest
from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web.history import init_db, create_run, finish_run


@pytest.fixture
def app(tmp_path):
    db_path = str(tmp_path / "test.db")
    data_dir = str(tmp_path / "logs")
    (tmp_path / "logs").mkdir()
    return create_app(data_dir=data_dir, db_path=db_path, use_docker=False)


@pytest.fixture
def client(app):
    return TestClient(app)


class TestGetIndex:
    def test_returns_200(self, client):
        response = client.get("/")
        assert response.status_code == 200

    def test_contains_query_form(self, client):
        response = client.get("/")
        assert 'name="query"' in response.text
        assert "hx-post" in response.text

    def test_shows_history_runs(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-abc", "find blocked IPs")
        finish_run(db_path, "run-abc", "success", "[]", "[]", "<p>Report</p>")

        client = TestClient(app)
        response = client.get("/")
        assert "find blocked IPs" in response.text


class TestPostAnalyze:
    def test_returns_sse_connect_partial(self, client):
        response = client.post("/analyze", data={"query": "find port scans"})
        assert response.status_code == 200
        assert "sse-connect" in response.text
        assert "/stream/" in response.text

    def test_rejects_empty_query(self, client):
        response = client.post("/analyze", data={"query": ""})
        assert response.status_code == 422 or "required" in response.text.lower() or response.status_code == 400

    def test_creates_run_in_db(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        client = TestClient(app)
        client.post("/analyze", data={"query": "test query"})

        from src.web.history import list_runs
        runs = list_runs(db_path)
        assert len(runs) == 1
        assert runs[0]["query"] == "test query"
        assert runs[0]["status"] == "running"


class TestGetHistory:
    def test_returns_run_report(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-xyz", "test history")
        finish_run(
            db_path, "run-xyz", "success",
            json.dumps([{"step": 1, "description": "step one", "status": "success", "row_count": 5}]),
            "[]",
            "<h2>Test Report</h2>",
        )

        client = TestClient(app)
        response = client.get("/history/run-xyz")
        assert response.status_code == 200
        assert "Test Report" in response.text

    def test_returns_404_for_missing_run(self, client):
        response = client.get("/history/nonexistent")
        assert response.status_code == 404
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_web_routes.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'src.web.app'`

- [ ] **Step 3: Implement app.py**

```python
# src/web/app.py
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from langchain_core.language_models import BaseChatModel

from src.web.history import init_db

_BASE_DIR = Path(__file__).parent


def create_app(
    data_dir: str,
    db_path: str,
    use_docker: bool = True,
    llm: BaseChatModel | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="Threat Hunter")

    # Configure templates and static files
    app.state.templates = Jinja2Templates(directory=str(_BASE_DIR / "templates"))
    app.mount("/static", StaticFiles(directory=str(_BASE_DIR / "static")), name="static")

    # Store config on app.state for access in route handlers
    app.state.data_dir = data_dir
    app.state.db_path = db_path
    app.state.use_docker = use_docker
    app.state.llm = llm

    # Initialize database
    init_db(db_path)

    # Register routes
    from src.web.routes import router as page_router
    app.include_router(page_router)

    return app
```

- [ ] **Step 4: Implement routes.py**

```python
# src/web/routes.py
from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import HTMLResponse

from src.web.history import create_run, get_run, list_runs

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Render the dashboard page with query form and history sidebar."""
    db_path = request.app.state.db_path
    runs = list_runs(db_path)
    return request.app.state.templates.TemplateResponse(
        "index.html",
        {"request": request, "runs": runs},
    )


@router.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request, query: str = Form(...)):
    """Create a new analysis run and return SSE connection partial."""
    query = query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="Query cannot be empty")

    db_path = request.app.state.db_path
    run_id = str(uuid.uuid4())
    create_run(db_path, run_id, query)

    return request.app.state.templates.TemplateResponse(
        "partials/stream_connect.html",
        {"request": request, "run_id": run_id},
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
        "partials/history_detail.html",
        {"request": request, "run": run, "steps": steps},
    )
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `pytest tests/test_web_routes.py -v`
Expected: All 7 tests PASS.

- [ ] **Step 6: Run all tests to check no regressions**

Run: `pytest tests/ -q`
Expected: All tests pass (77 existing + 7 new history + 4 SSE + 7 routes = 95).

- [ ] **Step 7: Commit**

```bash
git add src/web/app.py src/web/routes.py tests/test_web_routes.py
git commit -m "feat: FastAPI app factory and page routes with HTMX partials"
```

---

### Task 6: SSE Streaming Endpoint

**Files:**
- Create: `src/web/sse.py`
- Modify: `src/web/app.py` (register SSE router)
- Modify: `tests/test_sse.py` (add integration tests)

This is the most complex task. The SSE endpoint bridges the synchronous `graph.stream()` into an async SSE generator using a thread + `asyncio.Queue`.

- [ ] **Step 1: Write failing tests for SSE endpoint**

Add these tests to the existing `tests/test_sse.py`:

```python
# Append to tests/test_sse.py
import csv
import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.web.app import create_app
from src.web.history import get_run


def _write_sample_csv(path: Path):
    """Write a minimal firewall log CSV for testing."""
    rows = [
        {
            "timestamp": "2024-01-15T10:30:00",
            "hostname": "OPNsense",
            "rulenr": "5",
            "subrulenr": "",
            "anchorname": "",
            "label": "",
            "interface": "igb0",
            "reason": "match",
            "action": "block",
            "direction": "in",
            "ip_version": "4",
            "tos": "0x0",
            "ttl": "64",
            "packet_length": "60",
            "protocol": "tcp",
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "src_port": "54321",
            "dst_port": "443",
            "tcp_flags": "S",
            "seq": "",
            "ack_number": "",
            "window": "65535",
            "icmp_type": "",
            "icmp_code": "",
        },
    ]
    header = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


class TestSseEndpoint:
    def test_stream_emits_sse_events(self, tmp_path):
        csv_path = tmp_path / "logs" / "test.csv"
        csv_path.parent.mkdir()
        _write_sample_csv(csv_path)

        db_path = str(tmp_path / "test.db")
        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "find blocked IPs", "hint": "GROUP BY"}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```"
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Report\n\n**Risk Level:** Low\n\n### Summary\nDone."
        ])

        app = create_app(
            data_dir=str(tmp_path / "logs"),
            db_path=db_path,
            use_docker=False,
            llm=None,
        )
        # Override LLMs via app state for testing
        app.state.planner_llm = planner_llm
        app.state.sql_llm = sql_llm
        app.state.analyst_llm = analyst_llm

        client = TestClient(app)

        # Create run first (normally done by POST /analyze)
        from src.web.history import create_run
        create_run(db_path, "test-run-1", "find blocked IPs")

        # Stream SSE events
        with client.stream("GET", "/stream/test-run-1") as response:
            assert response.status_code == 200
            content = response.read().decode()

        # Verify SSE event types appear
        assert "event: steps" in content
        assert "event: report" in content
        assert "event: complete" in content

    def test_stream_saves_results_to_db(self, tmp_path):
        csv_path = tmp_path / "logs" / "test.csv"
        csv_path.parent.mkdir()
        _write_sample_csv(csv_path)

        db_path = str(tmp_path / "test.db")
        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "test step", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip FROM firewall_logs LIMIT 500\n```"
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Report\n\nDone."
        ])

        app = create_app(
            data_dir=str(tmp_path / "logs"),
            db_path=db_path,
            use_docker=False,
            llm=None,
        )
        app.state.planner_llm = planner_llm
        app.state.sql_llm = sql_llm
        app.state.analyst_llm = analyst_llm

        client = TestClient(app)

        from src.web.history import create_run
        create_run(db_path, "test-run-2", "test query")

        with client.stream("GET", "/stream/test-run-2") as response:
            response.read()

        run = get_run(db_path, "test-run-2")
        assert run["status"] == "success"
        assert run["report_html"] is not None
        assert "Report" in run["report_html"]

    def test_stream_returns_404_for_missing_run(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        app = create_app(
            data_dir=str(tmp_path),
            db_path=db_path,
            use_docker=False,
        )
        client = TestClient(app)
        response = client.get("/stream/nonexistent")
        assert response.status_code == 404
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_sse.py::TestSseEndpoint -v`
Expected: FAIL — SSE router not registered or endpoint not found.

- [ ] **Step 3: Implement sse.py**

```python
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
from src.web.history import get_run, finish_run
from src.web.sse_format import format_sse

router = APIRouter()


def _make_initial_state(query: str) -> dict:
    """Create the initial LangGraph state for a query."""
    return {
        "user_query": query,
        "schema_context": "",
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

    graph = build_graph(
        planner_llm=planner_llm,
        sql_llm=sql_llm,
        analyst_llm=analyst_llm,
        data_dir=app_state.data_dir,
        use_docker=app_state.use_docker,
    )

    initial_state = _make_initial_state(query)
    templates = app_state.templates
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_event_loop()

    # Track step statuses for re-rendering the step list
    step_statuses: list[dict] = []

    def run_and_enqueue():
        try:
            for chunk in graph.stream(initial_state, stream_mode="updates"):
                loop.call_soon_threadsafe(queue.put_nowait, chunk)
            loop.call_soon_threadsafe(queue.put_nowait, None)
        except Exception as e:
            loop.call_soon_threadsafe(queue.put_nowait, ("error", str(e)))

    thread = threading.Thread(target=run_and_enqueue, daemon=True)
    thread.start()

    final_report = ""
    final_status = "success"
    final_results = []

    while True:
        item = await queue.get()

        if item is None:
            break

        if isinstance(item, tuple) and item[0] == "error":
            final_status = "failed"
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
            # Mark current step as running
            step_results = update.get("step_results", [])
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


def _find_current_step_index(step_statuses: list[dict], look_for: str = "pending") -> int | None:
    """Find the index of the first step with the given status."""
    for i, s in enumerate(step_statuses):
        if s["status"] == look_for:
            return i
    return None
```

- [ ] **Step 4: Register SSE router in app.py**

Add this import and router registration to `src/web/app.py`, after the page router:

```python
    from src.web.routes import router as page_router
    from src.web.sse import router as sse_router
    app.include_router(page_router)
    app.include_router(sse_router)
```

The full `create_app` function becomes:

```python
def create_app(
    data_dir: str,
    db_path: str,
    use_docker: bool = True,
    llm: BaseChatModel | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="Threat Hunter")

    # Configure templates and static files
    app.state.templates = Jinja2Templates(directory=str(_BASE_DIR / "templates"))
    app.mount("/static", StaticFiles(directory=str(_BASE_DIR / "static")), name="static")

    # Store config on app.state for access in route handlers
    app.state.data_dir = data_dir
    app.state.db_path = db_path
    app.state.use_docker = use_docker
    app.state.llm = llm

    # Initialize database
    init_db(db_path)

    # Register routes
    from src.web.routes import router as page_router
    from src.web.sse import router as sse_router
    app.include_router(page_router)
    app.include_router(sse_router)

    return app
```

- [ ] **Step 5: Run SSE tests to verify they pass**

Run: `pytest tests/test_sse.py -v`
Expected: All 7 tests PASS (4 formatting + 3 endpoint).

- [ ] **Step 6: Run all tests**

Run: `pytest tests/ -q`
Expected: All tests pass.

- [ ] **Step 7: Commit**

```bash
git add src/web/sse.py src/web/app.py tests/test_sse.py
git commit -m "feat: SSE streaming endpoint with LangGraph graph.stream() bridge"
```

---

### Task 7: CLI Entry Point + Smoke Test

**Files:**
- Create: `src/web/serve.py`
- Modify: `pyproject.toml` (already done in Task 1, verify `hunt-web` entry)

- [ ] **Step 1: Implement serve.py**

```python
# src/web/serve.py
from __future__ import annotations

import argparse
import os
import sys

import uvicorn

from src.web.app import create_app


def main():
    parser = argparse.ArgumentParser(
        description="Threat Hunter Web UI — analyze firewall logs from your browser"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: 8000)",
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("HUNT_DATA_DIR", "data/logs"),
        help="Directory containing processed CSV log files (default: data/logs)",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("HUNT_DB_PATH", "data/history.db"),
        help="SQLite database path for query history (default: data/history.db)",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Use local DuckDB execution instead of Docker sandbox",
    )
    args = parser.parse_args()

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print("Error: set ANTHROPIC_API_KEY environment variable", file=sys.stderr)
        sys.exit(1)

    app = create_app(
        data_dir=args.data_dir,
        db_path=args.db,
        use_docker=not args.local,
    )

    mode = "local DuckDB" if args.local else "Docker sandbox"
    print(f"Threat Hunter Web UI")
    print(f"Data directory: {args.data_dir}")
    print(f"Execution mode: {mode}")
    print(f"Database: {args.db}")
    print(f"Starting server at http://{args.host}:{args.port}")
    print("-" * 50)

    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: Verify entry point resolves**

Run: `python -c "from src.web.serve import main; print('OK')"`
Expected: `OK`

- [ ] **Step 3: Run full test suite**

Run: `pytest tests/ -v`
Expected: All tests pass (77 original + new web tests).

- [ ] **Step 4: Install package and verify hunt-web command**

Run: `pip install -e ".[dev]" && hunt-web --help`
Expected: Shows usage with `--host`, `--port`, `--data-dir`, `--db`, `--local` options.

- [ ] **Step 5: Commit**

```bash
git add src/web/serve.py
git commit -m "feat: hunt-web CLI entry point for web UI server"
```

- [ ] **Step 6: Manual smoke test**

Run: `hunt-web --local --data-dir data/logs --port 8000`

Then open `http://localhost:8000` in a browser. Verify:
1. Dashboard loads with sidebar and query form
2. Submit a query → see step progress streaming
3. Report appears after analysis completes
4. Refresh page → see query in history sidebar
5. Click history item → see saved report

