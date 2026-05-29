# Phase 4: Web UI Design Spec

## Goal

Add a web interface to the threat hunting agent so users can submit queries, watch analysis progress in real time via SSE, and review past analyses — all from a browser.

## Context

Phases 1–3 are complete: LangGraph pipeline with multi-step planner, Docker sandbox executor, error retry loop, and CLI entry point. 77 tests passing. Phase 4 wraps this pipeline in a FastAPI web server with a sidebar dashboard UI.

## Constraints

- **Personal tool** — single user, no auth, runs locally or on internal network
- **Pure Python** — no Node.js / npm build step
- **Minimal frontend** — HTMX + Jinja2 + Pico CSS (CDN)
- **YAGNI** — no WebSocket, no real-time collaboration, no user accounts

## Architecture

```
Browser (HTMX + Pico CSS)
  │
  ├── GET /           → Jinja2 rendered dashboard (sidebar + query form)
  ├── POST /analyze   → create run, return SSE connection partial
  ├── GET /stream/{id}→ SSE: graph.stream() events per node
  ├── GET /history/{id}→ load past run report
  └── GET /static/    → custom CSS
  │
FastAPI (uvicorn)
  │
  ├── routes.py       → page routes + form handler
  ├── sse.py          → SSE endpoint wrapping graph.stream()
  ├── history.py      → SQLite CRUD for run records
  └── app.py          → app factory, mount templates + static
  │
Existing Pipeline (unchanged)
  └── build_graph() → planner → sql_generator → executor → analyst
```

## Components

### 1. FastAPI App Factory (`src/web/app.py`)

Creates the FastAPI application, configures Jinja2 templates, mounts static files, and includes route modules.

```python
def create_app(data_dir: str, db_path: str, use_docker: bool = True) -> FastAPI:
    app = FastAPI(title="Threat Hunter")
    # configure Jinja2Templates
    # mount /static
    # include routers from routes.py and sse.py
    # store config in app.state
    return app
```

### 2. Page Routes (`src/web/routes.py`)

| Route | Method | Description |
|-------|--------|-------------|
| `/` | GET | Dashboard page: sidebar with history list, main area with query form |
| `/analyze` | POST | Accept query string, create run in SQLite, return HTMX partial that initiates SSE connection |
| `/history/{run_id}` | GET | Return HTMX partial with past run's report and step results |

The POST `/analyze` handler:
1. Validates non-empty query
2. Creates a run record in SQLite (status=running)
3. Returns an HTML partial containing an `<div hx-ext="sse" sse-connect="/stream/{run_id}">` element
4. The browser automatically connects to SSE and swaps in updates

### 3. SSE Streaming Endpoint (`src/web/sse.py`)

```python
@router.get("/stream/{run_id}")
async def stream(run_id: str, request: Request):
    return StreamingResponse(
        event_generator(run_id, app_state),
        media_type="text/event-stream",
    )
```

The `event_generator` function:
1. Retrieves run config (query, data_dir, etc.)
2. Builds the LangGraph graph via `build_graph()`
3. Runs `graph.stream(initial_state)` in a thread executor (it's synchronous)
4. Maps each `(node_name, state_update)` to an SSE event
5. On completion, saves results to SQLite

**SSE Event Types:**

Each SSE event's `data` field contains an **HTML fragment** rendered by Jinja2 partials. HTMX's `sse-swap` inserts the fragment directly into the DOM.

| Event | Trigger | HTML Content |
|-------|---------|-------------|
| `planner_done` | After planner node | Step list with status badges (all pending) |
| `step_start` | After sql_generator node | Updated step badge: current step → "running" |
| `step_done` | After successful executor | Updated step badge: → "success" + row count |
| `step_error` | After failed executor | Updated step badge: → "error" + message |
| `step_retry` | After error_handler retry | Updated step badge: → "retrying" |
| `report_done` | After analyst node | Rendered markdown report as HTML |
| `complete` | Stream finished | Sidebar refresh trigger (add run to history list) |

**graph.stream() integration:**

LangGraph's `graph.stream()` yields `(node_name, state_update)` after each node completes. The mapping:

- `"planner"` → emit `planner_done` with step list
- `"sql_generator"` → emit `step_start` with current step info
- `"executor"` → emit `step_done` or `step_error` based on result
- `"error_handler"` → emit `step_retry`
- `"step_router"` → no event (internal bookkeeping)
- `"analyst"` → emit `report_done` with rendered markdown

Since `graph.stream()` is synchronous, use a thread + `asyncio.Queue` to bridge sync iteration into async SSE:

```python
async def event_generator(run_id, app_state):
    graph = build_graph(...)
    initial_state = make_initial_state(query)
    queue = asyncio.Queue()
    loop = asyncio.get_event_loop()

    def run_and_enqueue():
        for node_name, update in graph.stream(initial_state):
            loop.call_soon_threadsafe(queue.put_nowait, (node_name, update))
        loop.call_soon_threadsafe(queue.put_nowait, None)  # sentinel

    thread = threading.Thread(target=run_and_enqueue, daemon=True)
    thread.start()

    while True:
        item = await queue.get()
        if item is None:
            break
        node_name, update = item
        yield render_sse_event(node_name, update)  # returns HTML fragment
```

### 4. History Storage (`src/web/history.py`)

SQLite database with one table for run records.

**Schema:**

```sql
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    query TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    steps_json TEXT,
    results_json TEXT,
    report_html TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
```

**Functions:**

```python
def init_db(db_path: str) -> None:
    """Create table if not exists."""

def create_run(db_path: str, run_id: str, query: str) -> None:
    """Insert a new run with status='running'."""

def finish_run(db_path: str, run_id: str, status: str,
               steps_json: str, results_json: str, report_html: str) -> None:
    """Update run with final results."""

def get_run(db_path: str, run_id: str) -> dict | None:
    """Get a single run by ID."""

def list_runs(db_path: str, limit: int = 50) -> list[dict]:
    """List recent runs, newest first."""
```

All functions use short-lived connections (`with sqlite3.connect(db_path)`) — no connection pooling needed for single-user tool.

### 5. Jinja2 Templates

**`templates/base.html`** — HTML skeleton:
- Pico CSS from CDN (`<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@picocss/pico@2/css/pico.min.css">`)
- HTMX from CDN (`<script src="https://unpkg.com/htmx.org@2.0.4"></script>`)
- HTMX SSE extension (`<script src="https://unpkg.com/htmx-ext-sse@2.3.0/sse.js"></script>`)
- Custom CSS link
- `{% block content %}{% endblock %}`

**`templates/index.html`** — Dashboard page:
- Extends base
- Two-column layout: sidebar (history list) + main area (query form + results)
- Query form uses `hx-post="/analyze"` `hx-target="#results"` `hx-swap="innerHTML"`
- Sidebar history items use `hx-get="/history/{id}"` `hx-target="#results"`

**`templates/partials/stream_connect.html`** — Returned by POST /analyze:
- Contains `<div hx-ext="sse" sse-connect="/stream/{run_id}">`
- Step progress indicators with `sse-swap` targets
- Report area that gets filled by `report_done` event

**`templates/partials/history_detail.html`** — Returned by GET /history/{id}:
- Renders saved step results and report from SQLite

**`templates/partials/step_update.html`** — SSE partial for step progress:
- Individual step status badge (pending → running → success/failed)

### 6. Static Assets (`src/web/static/`)

**`style.css`** — Minimal custom CSS:
- Sidebar layout (CSS Grid: `grid-template-columns: 220px 1fr`)
- Step progress indicators (color-coded status badges)
- Active history item highlight
- Responsive: sidebar collapses on narrow viewports

No JavaScript files needed — HTMX + SSE extension handles all interactivity.

### 7. CLI Entry Point

Add a `serve` subcommand or separate entry point:

```python
# src/web/serve.py
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--data-dir", default="data/logs")
    parser.add_argument("--db", default="data/history.db")
    parser.add_argument("--local", action="store_true")
    args = parser.parse_args()

    app = create_app(
        data_dir=args.data_dir,
        db_path=args.db,
        use_docker=not args.local,
    )
    uvicorn.run(app, host=args.host, port=args.port)
```

Add to `pyproject.toml`:
```toml
[project.scripts]
hunt = "src.cli:main"
hunt-web = "src.web.serve:main"
```

## SSE + HTMX Integration Detail

HTMX's SSE extension listens for named events and swaps HTML into targeted elements:

```html
<div hx-ext="sse" sse-connect="/stream/abc123">
  <!-- Step progress area -->
  <div id="steps" sse-swap="planner_done">
    <!-- replaced with step list when planner completes -->
  </div>

  <!-- Individual step updates swap by OOB -->
  <div id="step-1" sse-swap="step_update">
    <!-- updated per step event -->
  </div>

  <!-- Final report -->
  <div id="report" sse-swap="report_done">
    <!-- replaced with rendered markdown report -->
  </div>
</div>
```

Each SSE event's `data` field contains an HTML fragment that HTMX swaps into the corresponding target element. The server renders these fragments using Jinja2 partials.

## Dependencies

Add to `pyproject.toml` dependencies:

```
fastapi>=0.115.0
uvicorn[standard]>=0.32.0
jinja2>=3.1.0
python-multipart>=0.0.9
markdown>=3.7
```

## File Map

```
src/web/
├── __init__.py
├── app.py              # FastAPI app factory
├── routes.py           # page routes (GET /, POST /analyze, GET /history/{id})
├── sse.py              # SSE streaming endpoint (GET /stream/{id})
├── history.py          # SQLite CRUD
├── serve.py            # CLI entry point (hunt-web)
├── templates/
│   ├── base.html       # HTML skeleton with Pico CSS + HTMX
│   ├── index.html      # Dashboard layout (sidebar + main)
│   └── partials/
│       ├── stream_connect.html   # SSE connection + progress UI
│       ├── history_detail.html   # Past run report view
│       ├── step_list.html        # Step progress indicators
│       └── step_update.html      # Individual step status badge
└── static/
    └── style.css       # Sidebar grid + step badge styles

tests/
├── test_history.py     # SQLite CRUD unit tests
├── test_sse.py         # SSE event formatting + stream tests
└── test_web_routes.py  # FastAPI route integration tests
```

## Testing Strategy

- **`test_history.py`** — Unit tests for SQLite CRUD: create_run, finish_run, get_run, list_runs, init_db idempotency. Uses `tmp_path` for isolated DB.
- **`test_sse.py`** — Unit tests for SSE event formatting functions. Integration test: mock graph.stream() output → verify SSE event sequence.
- **`test_web_routes.py`** — Uses `httpx.AsyncClient` with FastAPI's `TestClient`. Tests: GET / returns dashboard HTML, POST /analyze creates run and returns SSE partial, GET /history/{id} returns saved report, POST /analyze with empty query returns error.

No browser/Selenium tests — HTMX logic is declarative and server-side rendering is fully testable via HTTP.

## Out of Scope

- Authentication / authorization
- Multiple concurrent users (single-user tool)
- WebSocket (SSE is sufficient for one-way streaming)
- File upload for log files (use existing `data/logs` directory)
- Query editing / re-run (can re-type the query)
- Export to PDF/CSV
