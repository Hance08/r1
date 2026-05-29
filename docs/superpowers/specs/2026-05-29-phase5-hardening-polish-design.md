# Phase 5: Hardening & Polish — Design Spec

**Goal:** Add polish features to the Threat Hunter web UI — query templates, result caching, error UX, cancel functionality, prompt tuning, and history cleanup.

**Scope:** 5 features, all independent of each other. No architectural changes to the existing LangGraph pipeline or SSE streaming infrastructure.

---

## 1. Quick Template Library

### Overview

Pre-defined threat hunting query templates accessible via a dropdown menu in the web UI. Users select a template, the query auto-fills the input box, and they can optionally modify it before executing.

### Templates

Six templates covering common threat hunting scenarios:

| Category | Name | Query |
|----------|------|-------|
| Recon | Port Scan 偵測 | 找出在短時間內對大量不同 port 發起連線的來源 IP |
| Recon | 網路掃描偵測 | 找出對大量不同目標 IP 發起連線的來源 IP |
| C2 | C2 Beacon 偵測 | 找出以固定時間間隔重複連線到同一外部 IP 的內部主機 |
| Lateral | 內網橫向移動 | 分析內部 IP 之間的異常連線模式，找出可能的橫向移動 |
| Exfil | 資料外洩偵測 | 找出對外傳送異常大量流量或連線的內部 IP |
| Anomaly | 被阻擋流量分析 | 分析被防火牆 block 的流量，找出最頻繁被阻擋的來源和目的 |

### Architecture

- **`src/web/template_library.py`**: Python module defining `TEMPLATES` — a list of dicts with `name`, `category`, `query` fields.
- **`GET /`** route passes `TEMPLATES` to the Jinja2 template context.
- **`index.html`**: A `<select>` dropdown to the left of the query input. JavaScript `onchange` handler fills the input value with the selected template's query string.
- The first option is a placeholder: "選擇查詢模板..." with an empty value.

### Data Flow

1. Page loads → `GET /` reads `TEMPLATES` from Python module → passes to Jinja2
2. User selects template from dropdown → JS fills input box
3. User optionally edits query → clicks "分析" → existing flow

---

## 2. Result Caching

### Overview

Exact-match caching using existing SQLite history. If a previous successful run exists for the same query string, return the cached result immediately without calling the LLM.

### Architecture

- **`history.py`**: New function `find_cached_run(db_path, query) -> dict | None` — queries for the most recent run with `status='success'` and matching `query` string.
- **`POST /analyze`** route: Before creating a new run, call `find_cached_run()`.
  - **Cache hit**: Return `partials/history_detail.html` with a "📋 來自快取" badge. No new run, no SSE connection.
  - **Cache miss**: Proceed with existing flow (create run → SSE stream).
- Users can force a fresh analysis by slightly modifying the query (exact match only).

### Cache Invalidation

No automatic expiration. Purging history (Section 5) clears the cache. This is appropriate for a single-user tool where the user controls when log data changes.

---

## 3. Error UX Improvements

### Overview

Replace silent failures with user-friendly error messages displayed prominently in the UI.

### Error Classification

A mapping from exception patterns to user-friendly messages:

| Error Pattern | Friendly Message |
|---------------|------------------|
| `AuthenticationError` / 401 | API 金鑰無效，請檢查 ANTHROPIC_API_KEY 環境變數 |
| `docker` + `connect` / `ConnectionError` | Docker 未啟動，請先啟動 Docker 或使用 --local 模式 |
| `timeout` / `ReadTimeout` | LLM 回應超時，請稍後重試 |
| All steps failed | 所有分析步驟都失敗了，請嘗試更具體的查詢 |
| Catch-all | 發生未預期的錯誤，請稍後重試 |

### Architecture

- **`src/web/errors.py`**: New module with `classify_error(error: str) -> dict` function. Returns `{"code": str, "title": str, "message": str}`.
- **SSE error event**: In `_event_generator`, when catching an exception, send `format_sse("error", error_html)` before the `complete` event. The `error_html` is rendered from `partials/error_banner.html`.
- **`partials/error_banner.html`**: A styled error banner with icon, title, and message. Rendered inside `#results` via SSE swap.
- **`stream_connect.html`**: Add a new `<div sse-swap="error" hx-swap="innerHTML"></div>` to receive error events.
- **Non-SSE errors**: For errors during cache lookup or run creation (before SSE connects), the `/analyze` route returns `error_banner.html` directly as the HTMX response into `#results`.

---

## 4. Cancel Running Query

### Overview

Allow users to abort an in-progress analysis. A "取消" button appears during execution and triggers cancellation.

### Architecture

- **Cancel registry**: Module-level dict `_cancel_events: dict[str, threading.Event]` in `sse.py`.
- **`_event_generator`**: Creates a `threading.Event` for the run_id at start. The `run_and_enqueue` thread checks `cancel_event.is_set()` between graph stream chunks. If set, breaks the loop and enqueues a `("cancelled", "")` sentinel.
- **`POST /cancel/{run_id}`** route: Sets the cancel event for the given run_id. Returns a small HTML snippet confirming cancellation.
- **Frontend**: `stream_connect.html` includes a "取消" button that uses `hx-post="/cancel/{{ run_id }}"`. The button is hidden when the stream completes (via the `complete` event).
- **Cleanup**: Cancel events are removed from the registry when `_event_generator` finishes (in a `finally` block).
- **History status**: Cancelled runs are saved with `status='cancelled'`.

---

## 5. Prompt Optimization

### Overview

Improve the three LLM prompt templates based on patterns observed during real-world usage. No architectural changes — direct edits to `src/agent/prompts/`.

### Changes

**`planner.py` — PLANNER_SYSTEM_PROMPT:**
- Add step granularity guidance: each step should answer one specific question, not repeat the original query.
- Add a 2-step few-shot example showing good decomposition.
- Emphasize: prefer fewer steps (1-3) unless the query genuinely requires multi-step investigation.

**`sql_generator.py` — SQL_GENERATOR_SYSTEM_PROMPT:**
- Add OPNsense-specific hints: internal IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), common port-to-service mappings (22=SSH, 53=DNS, 80=HTTP, 443=HTTPS, 3389=RDP).
- Strengthen instruction: "Only reference columns listed in the schema. Do not invent columns."
- Add hint about using `HAVING COUNT(*) > threshold` for anomaly detection.

**`analyst.py` — ANALYST_SYSTEM_PROMPT:**
- Make IOC section conditional: "Only include the IOC section if suspicious indicators were found."
- Add instruction to reference step numbers when citing data.
- Add guidance for confidence level: distinguish between "confirmed anomaly" and "needs further investigation."

### Testing

Prompt changes are verified by running the existing test suite (which uses FakeListChatModel) to ensure no parsing regressions. Actual output quality is validated through manual testing with real log data.

---

## 6. SQLite History Cleanup

### Overview

Provide both CLI and web UI mechanisms to purge old query history records.

### Architecture

- **`history.py`**: New function `purge_runs(db_path, before_date: str) -> int` — deletes runs where `created_at < before_date`. Returns count of deleted rows.
- **CLI**: Add `--purge-days N` flag to `hunt-web` (`serve.py`). When provided, purge runs older than N days and exit (do not start the server).
- **Web UI**: A small "🗑 清理歷史" link at the bottom of the sidebar. Clicking it sends `hx-post="/purge"` which calls `purge_runs` with 30 days ago, then returns an updated sidebar history list via `hx-swap="innerHTML"` on `#history-list`.
- **`POST /purge`** route: Calls `purge_runs`, returns updated history list HTML partial.

---

## File Change Summary

| File | Change |
|------|--------|
| `src/web/template_library.py` | **New** — template definitions |
| `src/web/errors.py` | **New** — error classification |
| `src/web/history.py` | Add `find_cached_run()`, `purge_runs()` |
| `src/web/routes.py` | Add cache check in `/analyze`, add `/cancel/{run_id}`, `/purge` routes |
| `src/web/sse.py` | Add cancel registry, error event SSE, cancelled status |
| `src/web/serve.py` | Add `--purge-days` CLI flag |
| `src/web/templates/index.html` | Add template dropdown, purge button |
| `src/web/templates/partials/stream_connect.html` | Add cancel button, error div |
| `src/web/templates/partials/error_banner.html` | **New** — error display |
| `src/web/static/style.css` | Styles for dropdown, error banner, cancel button, cache badge |
| `src/agent/prompts/planner.py` | Prompt improvements |
| `src/agent/prompts/sql_generator.py` | Prompt improvements |
| `src/agent/prompts/analyst.py` | Prompt improvements |
| `tests/test_history.py` | Tests for `find_cached_run`, `purge_runs` |
| `tests/test_errors.py` | **New** — tests for error classification |
| `tests/test_template_library.py` | **New** — tests for template data integrity |
| `tests/test_web_routes.py` | Tests for cache hit, cancel, purge routes |
| `tests/test_sse.py` | Tests for cancel flow, error event |
