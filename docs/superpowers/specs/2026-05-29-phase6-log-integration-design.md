# Phase 6: Log Integration — Design Spec

**Goal:** Connect the Threat Hunter web UI to real firewall log data via two mechanisms: direct file upload and OPNsense API auto-fetch.

**Scope:** Two independent features sharing a common backend (file storage in `data_dir`). No changes to the existing LangGraph pipeline or query execution — both features produce CSV files that the existing DuckDB executor already reads via `read_csv_auto('data_dir/*.csv')`.

---

## 1. Web UI Log Upload

### Overview

Users upload firewall log files directly through the web UI. The system auto-detects the format (raw syslog text or pre-parsed CSV) and stores the processed CSV in the data directory.

### Supported Formats

1. **Raw syslog** (`.log`, `.txt`): Lines matching the OPNsense filterlog syslog pattern. Processed via existing `parse_opnsense.convert_file()`.
2. **Pre-parsed CSV** (`.csv`): Files with a header row containing expected columns (e.g., `timestamp`, `src_ip`, `dst_ip`). Stored as-is.

Format detection: read the first line. If it matches `SYSLOG_RE` from `parse_opnsense.py`, treat as raw syslog. Otherwise, check if it contains CSV header keywords. Fall back to error if neither.

### Architecture

- **`src/web/log_manager.py`**: New module with:
  - `save_uploaded_file(data_dir, filename, content_bytes) -> dict`: Detects format, converts if needed, saves to `data_dir/uploaded_YYYYMMDD_HHMMSS.csv`. Returns `{"filename": str, "rows": int, "format": str}`.
  - `list_log_files(data_dir) -> list[dict]`: Lists CSV files in `data_dir` with name and size.
- **`POST /upload`** route: Accepts `multipart/form-data` file upload. Calls `save_uploaded_file()`. Returns a status HTML snippet showing success/failure.
- **Frontend**: Sidebar above "查詢歷史" section. A collapsible "📂 資料管理" area with:
  - File input button for uploading
  - List of currently loaded log files with their sizes
  - Upload result feedback message

### Data Flow

1. User clicks upload button → selects file
2. `POST /upload` receives file → `log_manager.save_uploaded_file()` processes it
3. Syslog files get parsed via `convert_file()`, CSV files get validated and copied
4. Response shows "已載入 N 筆記錄" or error message
5. Next query automatically picks up the new CSV via DuckDB `read_csv_auto()`

---

## 2. OPNsense API Log Fetch

### Overview

One-click fetch of recent firewall logs directly from OPNsense via its REST API. Requires API credentials configured via environment variables.

### Configuration

Environment variables (set before starting the server):
- `OPNSENSE_URL`: Base URL, e.g., `https://192.168.1.1` (no trailing slash)
- `OPNSENSE_API_KEY`: API key from OPNsense user settings
- `OPNSENSE_API_SECRET`: API secret from OPNsense user settings

Optional:
- `OPNSENSE_VERIFY_SSL`: Set to `false` to skip TLS verification for self-signed certs (default: `false`, since most OPNsense use self-signed)

### OPNsense API Endpoint

`GET /api/diagnostics/firewall/log` — returns recent filterlog entries as JSON.

The response contains a `rows` array with objects. Each row has fields like `__timestamp__`, `action`, `interface`, `src`, `dst`, `srcport`, `dstport`, `proto`, `direction`, etc.

The API response format differs from raw syslog, so a dedicated parser maps OPNsense API JSON fields to our CSV schema.

### Architecture

- **`src/web/opnsense_client.py`**: New module with:
  - `OPNsenseClient(url, api_key, api_secret, verify_ssl)`: Simple HTTP client.
  - `fetch_filterlog(limit=2000) -> list[dict]`: Calls the diagnostics API, returns parsed rows.
  - `from_env() -> OPNsenseClient | None`: Factory that reads config from env vars. Returns None if not configured.
- **`src/web/log_manager.py`**: Add function:
  - `save_api_logs(data_dir, rows) -> dict`: Converts API response rows to CSV format, saves to `data_dir/opnsense_YYYYMMDD_HHMMSS.csv`. Returns `{"filename": str, "rows": int}`.
- **`POST /fetch-logs`** route: Creates OPNsenseClient from env, fetches logs, saves via `log_manager.save_api_logs()`. Returns status HTML.
- **Frontend**: In the "📂 資料管理" sidebar area, a "🔄 從 OPNsense 拉取" button (only shown if `OPNSENSE_URL` is configured). Clicking it triggers the fetch and shows result.
- **App state**: `app.state.opnsense_configured` boolean, set during `create_app()` by checking env vars.

### Field Mapping (OPNsense API → CSV Schema)

| OPNsense API field | CSV column |
|---------------------|------------|
| `__timestamp__` | `timestamp` |
| `action` | `action` |
| `interface` | `interface` |
| `dir` | `direction` |
| `ipversion` | `ip_version` |
| `proto` | `protocol` |
| `src` | `src_ip` |
| `dst` | `dst_ip` |
| `srcport` | `src_port` |
| `dstport` | `dst_port` |
| `tcpflags` | `tcp_flags` |
| `length` | `packet_length` |
| `ttl` | `ttl` |
| `rid` | `rulenr` |
| `label` | `label` |

Fields not available in API response (e.g., `seq`, `ack_number`, `window`) are set to empty.

### Error Handling

- API not configured → show setup instructions in the UI
- Connection refused → "無法連線到 OPNsense，請確認 URL 和網路"
- Auth failed (401/403) → "API 認證失敗，請檢查 API Key 和 Secret"
- Timeout → "連線逾時，請稍後重試"

---

## File Change Summary

| File | Change |
|------|--------|
| `src/web/log_manager.py` | **New** — upload processing, file listing, API log saving |
| `src/web/opnsense_client.py` | **New** — OPNsense REST API client |
| `src/web/routes.py` | Add `/upload`, `/fetch-logs`, `/log-files` routes |
| `src/web/app.py` | Check OPNsense env vars, set `app.state.opnsense_configured` |
| `src/web/templates/index.html` | Add data management section in sidebar |
| `src/web/templates/partials/log_manager.html` | **New** — upload form, file list, fetch button |
| `src/web/static/style.css` | Styles for upload area, file list |
| `tests/test_log_manager.py` | **New** — upload processing, format detection tests |
| `tests/test_opnsense_client.py` | **New** — API client tests (mocked HTTP) |
| `tests/test_web_routes.py` | Tests for upload, fetch-logs routes |
