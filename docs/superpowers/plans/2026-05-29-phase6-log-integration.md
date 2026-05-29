# Phase 6: Log Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect the Threat Hunter web UI to real firewall log data via file upload and OPNsense API auto-fetch.

**Architecture:** Two independent features — file upload and API fetch — share a common backend (`log_manager.py`) that writes CSV files to `data_dir`. A new `opnsense_client.py` wraps the OPNsense REST API. Both features surface in a new "📂 資料管理" sidebar section. The existing DuckDB executor automatically picks up new CSV files via `read_csv_auto('data_dir/*.csv')`.

**Tech Stack:** FastAPI (routes), httpx (OPNsense API client), python-multipart (file upload), Jinja2 + HTMX (frontend), existing `parse_opnsense.convert_file()` for syslog parsing.

---

## File Map

| File | Action | Responsibility |
|------|--------|----------------|
| `src/web/log_manager.py` | **Create** | Format detection, file saving (`save_uploaded_file`, `list_log_files`, `save_api_logs`) |
| `src/web/opnsense_client.py` | **Create** | OPNsense REST API client (`OPNsenseClient`, `from_env`, `fetch_filterlog`) |
| `src/web/routes.py` | **Modify** | Add `POST /upload`, `POST /fetch-logs` routes |
| `src/web/app.py` | **Modify** | Set `app.state.opnsense_configured` from env vars |
| `src/web/templates/index.html` | **Modify** | Add data management section in sidebar |
| `src/web/templates/partials/log_manager.html` | **Create** | Upload form, file list, fetch button partial |
| `src/web/static/style.css` | **Modify** | Styles for upload area and file list |
| `tests/test_log_manager.py` | **Create** | Upload processing, format detection, file listing, API log saving tests |
| `tests/test_opnsense_client.py` | **Create** | API client tests (mocked HTTP) |
| `tests/test_web_routes.py` | **Modify** | Add upload and fetch-logs route tests |
| `pyproject.toml` | **Modify** | Move httpx from dev to main deps |

---

### Task 1: Move httpx to main dependencies

**Files:**
- Modify: `pyproject.toml`

- [ ] **Step 1: Update pyproject.toml**

Move `httpx>=0.27.0` from `[project.optional-dependencies] dev` to `[project] dependencies`:

```toml
[project]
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
    "httpx>=0.27.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0",
    "pytest-asyncio>=0.24.0",
]
```

- [ ] **Step 2: Sync the venv**

Run: `cd /Users/hance/programming/r1 && uv sync`

- [ ] **Step 3: Verify existing tests still pass**

Run: `.venv/bin/pytest tests/ -q`
Expected: All 125 tests pass.

- [ ] **Step 4: Commit**

```bash
git add pyproject.toml uv.lock
git commit -m "build: move httpx from dev to main dependencies for OPNsense client"
```

---

### Task 2: Log manager — `save_uploaded_file` and `list_log_files`

**Files:**
- Create: `src/web/log_manager.py`
- Create: `tests/test_log_manager.py`

- [ ] **Step 1: Write failing tests for format detection and upload saving**

Create `tests/test_log_manager.py`:

```python
from __future__ import annotations

import csv
from pathlib import Path

import pytest

from src.web.log_manager import save_uploaded_file, list_log_files
from src.preprocessing.parse_opnsense import CSV_HEADER


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    return d


SAMPLE_SYSLOG = (
    "Jan  5 12:00:01 fw filterlog[1234]: "
    "6,,,1000000103,igb0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
    "192.168.1.100,10.0.0.1,54321,443,0,S,12345,,65535,,\n"
)


SAMPLE_CSV_CONTENT = (
    ",".join(CSV_HEADER) + "\n"
    "2024-01-05T12:00:01,fw,6,,,,igb0,match,block,in,4,0x0,64,60,tcp,"
    "192.168.1.100,10.0.0.1,54321,443,S,,,,,\n"
)


class TestSaveUploadedFile:
    def test_syslog_format_detected_and_converted(self, data_dir):
        content = SAMPLE_SYSLOG.encode("utf-8")
        result = save_uploaded_file(data_dir, "firewall.log", content)
        assert result["format"] == "syslog"
        assert result["rows"] >= 1
        assert (data_dir / result["filename"]).exists()

    def test_csv_format_detected_and_copied(self, data_dir):
        content = SAMPLE_CSV_CONTENT.encode("utf-8")
        result = save_uploaded_file(data_dir, "firewall.csv", content)
        assert result["format"] == "csv"
        assert result["rows"] >= 1
        assert (data_dir / result["filename"]).exists()

    def test_csv_output_has_correct_header(self, data_dir):
        content = SAMPLE_SYSLOG.encode("utf-8")
        result = save_uploaded_file(data_dir, "firewall.log", content)
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.reader(f)
            header = next(reader)
        assert header == CSV_HEADER

    def test_unknown_format_raises_error(self, data_dir):
        content = b"this is not a valid log format\nrandom text\n"
        with pytest.raises(ValueError, match="無法辨識"):
            save_uploaded_file(data_dir, "garbage.txt", content)

    def test_empty_file_raises_error(self, data_dir):
        with pytest.raises(ValueError, match="檔案為空"):
            save_uploaded_file(data_dir, "empty.log", b"")


class TestListLogFiles:
    def test_empty_dir(self, data_dir):
        assert list_log_files(data_dir) == []

    def test_lists_csv_files_with_size(self, data_dir):
        f = data_dir / "test.csv"
        f.write_text("a,b,c\n1,2,3\n")
        result = list_log_files(data_dir)
        assert len(result) == 1
        assert result[0]["name"] == "test.csv"
        assert result[0]["size"] > 0

    def test_ignores_non_csv_files(self, data_dir):
        (data_dir / "notes.txt").write_text("hello")
        (data_dir / "data.csv").write_text("a,b\n1,2\n")
        result = list_log_files(data_dir)
        assert len(result) == 1
        assert result[0]["name"] == "data.csv"

    def test_sorted_newest_first(self, data_dir):
        import time
        (data_dir / "old.csv").write_text("a\n1\n")
        time.sleep(0.05)
        (data_dir / "new.csv").write_text("a\n1\n")
        result = list_log_files(data_dir)
        assert result[0]["name"] == "new.csv"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/test_log_manager.py -v`
Expected: ImportError — `src.web.log_manager` does not exist.

- [ ] **Step 3: Implement log_manager.py**

Create `src/web/log_manager.py`:

```python
"""Log file management: upload processing, format detection, file listing."""

from __future__ import annotations

import csv
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from src.preprocessing.parse_opnsense import CSV_HEADER, SYSLOG_RE, convert_file


def save_uploaded_file(
    data_dir: Path, filename: str, content: bytes
) -> dict[str, str | int]:
    """Detect format, process, and save an uploaded log file.

    Returns dict with keys: filename, rows, format.
    Raises ValueError for empty or unrecognised files.
    """
    if not content or not content.strip():
        raise ValueError("檔案為空")

    text = content.decode("utf-8", errors="replace")
    first_line = text.split("\n", 1)[0].strip()
    fmt = _detect_format(first_line)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_name = f"uploaded_{ts}.csv"
    out_path = data_dir / out_name

    if fmt == "syslog":
        rows = _save_syslog(text, out_path)
    elif fmt == "csv":
        rows = _save_csv(text, out_path)
    else:
        raise ValueError("無法辨識檔案格式，請上傳 OPNsense syslog 或 CSV 檔案")

    return {"filename": out_name, "rows": rows, "format": fmt}


def list_log_files(data_dir: Path) -> list[dict[str, str | int]]:
    """List CSV files in data_dir, sorted newest first."""
    data_dir = Path(data_dir)
    files = []
    for p in data_dir.glob("*.csv"):
        files.append({
            "name": p.name,
            "size": p.stat().st_size,
        })
    files.sort(key=lambda f: f["name"], reverse=True)
    return files


def _detect_format(first_line: str) -> str:
    """Detect whether a file is syslog or CSV based on the first line."""
    if SYSLOG_RE.match(first_line):
        return "syslog"
    # Check for CSV header keywords
    lower = first_line.lower()
    if "timestamp" in lower and ("src_ip" in lower or "dst_ip" in lower):
        return "csv"
    return "unknown"


def _save_syslog(text: str, out_path: Path) -> int:
    """Parse syslog text via convert_file and save as CSV."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as tmp:
        tmp.write(text)
        tmp_path = Path(tmp.name)
    try:
        year = datetime.now(timezone.utc).year
        rows = convert_file(tmp_path, out_path, year=year)
    finally:
        tmp_path.unlink(missing_ok=True)
    if rows == 0:
        raise ValueError("無法辨識檔案格式，請上傳 OPNsense syslog 或 CSV 檔案")
    return rows


def _save_csv(text: str, out_path: Path) -> int:
    """Validate and save a CSV file, counting data rows."""
    lines = text.strip().split("\n")
    out_path.write_text(text.strip() + "\n")
    return max(len(lines) - 1, 0)  # subtract header row
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/test_log_manager.py -v`
Expected: All 10 tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/web/log_manager.py tests/test_log_manager.py
git commit -m "feat: add log_manager with upload processing and file listing"
```

---

### Task 3: Log manager — `save_api_logs`

**Files:**
- Modify: `src/web/log_manager.py`
- Modify: `tests/test_log_manager.py`

- [ ] **Step 1: Write failing tests for save_api_logs**

Append to `tests/test_log_manager.py`:

```python
from src.web.log_manager import save_api_logs


SAMPLE_API_ROW = {
    "__timestamp__": "2024-01-05T12:00:01",
    "action": "block",
    "interface": "igb0",
    "dir": "in",
    "ipversion": "4",
    "proto": "tcp",
    "src": "192.168.1.100",
    "dst": "10.0.0.1",
    "srcport": "54321",
    "dstport": "443",
    "tcpflags": "S",
    "length": "60",
    "ttl": "64",
    "rid": "6",
    "label": "Default deny",
}


class TestSaveApiLogs:
    def test_saves_rows_as_csv(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        assert result["rows"] == 1
        assert (data_dir / result["filename"]).exists()

    def test_csv_has_correct_header(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.reader(f)
            header = next(reader)
        assert header == CSV_HEADER

    def test_field_mapping(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.DictReader(f)
            row = next(reader)
        assert row["timestamp"] == "2024-01-05T12:00:01"
        assert row["src_ip"] == "192.168.1.100"
        assert row["dst_ip"] == "10.0.0.1"
        assert row["action"] == "block"
        assert row["protocol"] == "tcp"
        assert row["src_port"] == "54321"
        assert row["dst_port"] == "443"

    def test_empty_rows_raises(self, data_dir):
        with pytest.raises(ValueError, match="沒有資料"):
            save_api_logs(data_dir, [])

    def test_missing_fields_default_to_empty(self, data_dir):
        minimal_row = {"__timestamp__": "2024-01-05T12:00:01", "action": "pass"}
        result = save_api_logs(data_dir, [minimal_row])
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.DictReader(f)
            row = next(reader)
        assert row["src_ip"] == ""
        assert row["seq"] == ""
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/test_log_manager.py::TestSaveApiLogs -v`
Expected: ImportError — `save_api_logs` not importable.

- [ ] **Step 3: Implement save_api_logs**

Add to `src/web/log_manager.py`:

```python
# Field mapping: OPNsense API field name → CSV column name
_API_FIELD_MAP: dict[str, str] = {
    "__timestamp__": "timestamp",
    "action": "action",
    "interface": "interface",
    "dir": "direction",
    "ipversion": "ip_version",
    "proto": "protocol",
    "src": "src_ip",
    "dst": "dst_ip",
    "srcport": "src_port",
    "dstport": "dst_port",
    "tcpflags": "tcp_flags",
    "length": "packet_length",
    "ttl": "ttl",
    "rid": "rulenr",
    "label": "label",
}


def save_api_logs(
    data_dir: Path, rows: list[dict]
) -> dict[str, str | int]:
    """Convert OPNsense API response rows to CSV and save.

    Returns dict with keys: filename, rows.
    Raises ValueError if rows is empty.
    """
    if not rows:
        raise ValueError("沒有資料可儲存")

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_name = f"opnsense_{ts}.csv"
    out_path = data_dir / out_name

    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_HEADER)
        writer.writeheader()
        for api_row in rows:
            csv_row = _map_api_row(api_row)
            writer.writerow(csv_row)

    return {"filename": out_name, "rows": len(rows)}


def _map_api_row(api_row: dict) -> dict[str, str]:
    """Map a single OPNsense API row to CSV schema."""
    csv_row: dict[str, str] = {}
    for api_field, csv_col in _API_FIELD_MAP.items():
        csv_row[csv_col] = str(api_row.get(api_field, "") or "")
    # Fill remaining CSV columns with empty strings
    for col in CSV_HEADER:
        if col not in csv_row:
            csv_row[col] = ""
    return csv_row
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/test_log_manager.py -v`
Expected: All 15 tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/web/log_manager.py tests/test_log_manager.py
git commit -m "feat: add save_api_logs with OPNsense API field mapping"
```

---

### Task 4: OPNsense API client

**Files:**
- Create: `src/web/opnsense_client.py`
- Create: `tests/test_opnsense_client.py`

- [ ] **Step 1: Write failing tests for OPNsenseClient**

Create `tests/test_opnsense_client.py`:

```python
from __future__ import annotations

import os
from unittest.mock import AsyncMock, patch, MagicMock

import pytest

from src.web.opnsense_client import OPNsenseClient, from_env


class TestFromEnv:
    def test_returns_none_when_not_configured(self):
        with patch.dict(os.environ, {}, clear=True):
            assert from_env() is None

    def test_returns_none_when_partial_config(self):
        with patch.dict(os.environ, {"OPNSENSE_URL": "https://fw"}, clear=True):
            assert from_env() is None

    def test_returns_client_when_fully_configured(self):
        env = {
            "OPNSENSE_URL": "https://192.168.1.1",
            "OPNSENSE_API_KEY": "mykey",
            "OPNSENSE_API_SECRET": "mysecret",
        }
        with patch.dict(os.environ, env, clear=True):
            client = from_env()
            assert client is not None
            assert client.url == "https://192.168.1.1"

    def test_verify_ssl_defaults_to_false(self):
        env = {
            "OPNSENSE_URL": "https://fw",
            "OPNSENSE_API_KEY": "k",
            "OPNSENSE_API_SECRET": "s",
        }
        with patch.dict(os.environ, env, clear=True):
            client = from_env()
            assert client.verify_ssl is False

    def test_verify_ssl_true(self):
        env = {
            "OPNSENSE_URL": "https://fw",
            "OPNSENSE_API_KEY": "k",
            "OPNSENSE_API_SECRET": "s",
            "OPNSENSE_VERIFY_SSL": "true",
        }
        with patch.dict(os.environ, env, clear=True):
            client = from_env()
            assert client.verify_ssl is True


class TestFetchFilterlog:
    @pytest.fixture
    def client(self):
        return OPNsenseClient(
            url="https://192.168.1.1",
            api_key="testkey",
            api_secret="testsecret",
            verify_ssl=False,
        )

    def test_fetch_returns_rows(self, client):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "rows": [
                {"__timestamp__": "2024-01-05T12:00:01", "action": "block"},
                {"__timestamp__": "2024-01-05T12:00:02", "action": "pass"},
            ]
        }
        mock_response.raise_for_status = MagicMock()

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.return_value = mock_response

            rows = client.fetch_filterlog(limit=500)

        assert len(rows) == 2
        assert rows[0]["action"] == "block"

    def test_fetch_uses_basic_auth(self, client):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"rows": []}
        mock_response.raise_for_status = MagicMock()

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.return_value = mock_response

            client.fetch_filterlog()

            call_kwargs = MockClient.call_args[1]
            assert call_kwargs["auth"] == ("testkey", "testsecret")
            assert call_kwargs["verify"] is False

    def test_fetch_connection_error(self, client):
        import httpx

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.side_effect = httpx.ConnectError("refused")

            with pytest.raises(ConnectionError, match="無法連線"):
                client.fetch_filterlog()

    def test_fetch_auth_error(self, client):
        mock_response = MagicMock()
        mock_response.status_code = 401
        mock_response.raise_for_status.side_effect = Exception("401")
        import httpx
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            "401", request=MagicMock(), response=mock_response
        )

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.return_value = mock_response

            with pytest.raises(PermissionError, match="認證失敗"):
                client.fetch_filterlog()

    def test_fetch_timeout_error(self, client):
        import httpx

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.side_effect = httpx.TimeoutException("timeout")

            with pytest.raises(TimeoutError, match="連線逾時"):
                client.fetch_filterlog()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/test_opnsense_client.py -v`
Expected: ImportError — `src.web.opnsense_client` does not exist.

- [ ] **Step 3: Implement opnsense_client.py**

Create `src/web/opnsense_client.py`:

```python
"""OPNsense REST API client for fetching firewall logs."""

from __future__ import annotations

import os

import httpx


class OPNsenseClient:
    """Simple HTTP client for OPNsense diagnostics API."""

    def __init__(
        self,
        url: str,
        api_key: str,
        api_secret: str,
        verify_ssl: bool = False,
    ) -> None:
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.api_secret = api_secret
        self.verify_ssl = verify_ssl

    def fetch_filterlog(self, limit: int = 2000) -> list[dict]:
        """Fetch recent filterlog entries from OPNsense.

        Returns a list of row dicts from the API.
        Raises ConnectionError, PermissionError, or TimeoutError on failure.
        """
        endpoint = f"{self.url}/api/diagnostics/firewall/log"
        params = {"limit": limit}

        try:
            with httpx.Client(
                auth=(self.api_key, self.api_secret),
                verify=self.verify_ssl,
                timeout=30.0,
            ) as client:
                resp = client.get(endpoint, params=params)
                if resp.status_code in (401, 403):
                    raise PermissionError(
                        "API 認證失敗，請檢查 API Key 和 Secret"
                    )
                resp.raise_for_status()
                data = resp.json()
                return data.get("rows", [])
        except httpx.ConnectError:
            raise ConnectionError(
                "無法連線到 OPNsense，請確認 URL 和網路"
            )
        except httpx.TimeoutException:
            raise TimeoutError("連線逾時，請稍後重試")
        except PermissionError:
            raise  # re-raise our own PermissionError
        except httpx.HTTPStatusError:
            raise ConnectionError(
                "OPNsense API 回傳錯誤，請稍後重試"
            )


def from_env() -> OPNsenseClient | None:
    """Create an OPNsenseClient from environment variables.

    Returns None if required env vars are not set.
    Required: OPNSENSE_URL, OPNSENSE_API_KEY, OPNSENSE_API_SECRET
    Optional: OPNSENSE_VERIFY_SSL (default: false)
    """
    url = os.environ.get("OPNSENSE_URL")
    key = os.environ.get("OPNSENSE_API_KEY")
    secret = os.environ.get("OPNSENSE_API_SECRET")

    if not all([url, key, secret]):
        return None

    verify = os.environ.get("OPNSENSE_VERIFY_SSL", "false").lower() in (
        "true", "1", "yes",
    )

    return OPNsenseClient(
        url=url,
        api_key=key,
        api_secret=secret,
        verify_ssl=verify,
    )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/test_opnsense_client.py -v`
Expected: All 9 tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/web/opnsense_client.py tests/test_opnsense_client.py
git commit -m "feat: add OPNsense REST API client with error handling"
```

---

### Task 5: Upload and fetch-logs routes

**Files:**
- Modify: `src/web/routes.py`
- Modify: `src/web/app.py`
- Modify: `tests/test_web_routes.py`

- [ ] **Step 1: Write failing tests for the upload route**

Add to `tests/test_web_routes.py`:

```python
from src.preprocessing.parse_opnsense import CSV_HEADER


class TestUploadRoute:
    def test_upload_syslog_file(self, client, tmp_path):
        syslog_content = (
            "Jan  5 12:00:01 fw filterlog[1234]: "
            "6,,,1000000103,igb0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
            "192.168.1.100,10.0.0.1,54321,443,0,S,12345,,65535,,\n"
        )
        response = client.post(
            "/upload",
            files={"file": ("firewall.log", syslog_content.encode(), "text/plain")},
        )
        assert response.status_code == 200
        assert "已載入" in response.text

    def test_upload_csv_file(self, client, tmp_path):
        csv_content = ",".join(CSV_HEADER) + "\n" + ",".join(["v"] * len(CSV_HEADER)) + "\n"
        response = client.post(
            "/upload",
            files={"file": ("firewall.csv", csv_content.encode(), "text/csv")},
        )
        assert response.status_code == 200
        assert "已載入" in response.text

    def test_upload_invalid_file(self, client):
        response = client.post(
            "/upload",
            files={"file": ("garbage.txt", b"random nonsense\nmore junk\n", "text/plain")},
        )
        assert response.status_code == 200
        assert "錯誤" in response.text or "無法辨識" in response.text

    def test_upload_empty_file(self, client):
        response = client.post(
            "/upload",
            files={"file": ("empty.log", b"", "text/plain")},
        )
        assert response.status_code == 200
        assert "錯誤" in response.text or "為空" in response.text

    def test_upload_returns_updated_file_list(self, client, tmp_path):
        syslog_content = (
            "Jan  5 12:00:01 fw filterlog[1234]: "
            "6,,,1000000103,igb0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
            "192.168.1.100,10.0.0.1,54321,443,0,S,12345,,65535,,\n"
        )
        response = client.post(
            "/upload",
            files={"file": ("firewall.log", syslog_content.encode(), "text/plain")},
        )
        assert "uploaded_" in response.text


class TestFetchLogsRoute:
    def test_fetch_not_configured(self, client):
        response = client.post("/fetch-logs")
        assert response.status_code == 200
        assert "未設定" in response.text or "尚未設定" in response.text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/pytest tests/test_web_routes.py::TestUploadRoute -v`
Expected: 404 errors — routes don't exist yet.

- [ ] **Step 3: Add `app.state.opnsense_configured` to app.py**

In `src/web/app.py`, add after `app.state.llm = llm`:

```python
    # Check OPNsense configuration
    from src.web.opnsense_client import from_env as opnsense_from_env
    app.state.opnsense_configured = opnsense_from_env() is not None
```

- [ ] **Step 4: Add upload and fetch-logs routes to routes.py**

Add these imports at the top of `src/web/routes.py`:

```python
from pathlib import Path

from fastapi import UploadFile, File
```

Add these routes at the bottom of `src/web/routes.py`:

```python
@router.post("/upload", response_class=HTMLResponse)
async def upload_log(request: Request, file: UploadFile = File(...)):
    """Handle log file upload, process, and return updated log manager partial."""
    from src.web.log_manager import save_uploaded_file, list_log_files

    data_dir = Path(request.app.state.data_dir)
    try:
        content = await file.read()
        result = save_uploaded_file(data_dir, file.filename or "upload", content)
        message = f"✅ 已載入 {result['rows']} 筆記錄（{result['format']}）"
        error = None
    except ValueError as e:
        message = None
        error = f"❌ 錯誤：{e}"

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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `.venv/bin/pytest tests/test_web_routes.py -v`
Expected: Tests will fail because `partials/log_manager.html` doesn't exist yet. That's fine — we'll create it in Task 6. For now, verify the upload and fetch-logs route tests fail with a TemplateNotFound error (not 404).

- [ ] **Step 6: Commit routes and app changes**

```bash
git add src/web/routes.py src/web/app.py tests/test_web_routes.py
git commit -m "feat: add upload and fetch-logs routes with OPNsense config check"
```

---

### Task 6: Frontend — log manager partial and sidebar integration

**Files:**
- Create: `src/web/templates/partials/log_manager.html`
- Modify: `src/web/templates/index.html`
- Modify: `src/web/routes.py` (pass `log_files` and `opnsense_configured` to index)

- [ ] **Step 1: Create the log manager partial**

Create `src/web/templates/partials/log_manager.html`:

```html
{% if upload_message %}
<p class="upload-status upload-success">{{ upload_message }}</p>
{% endif %}
{% if upload_error %}
<p class="upload-status upload-error">{{ upload_error }}</p>
{% endif %}

<form class="upload-form" hx-post="/upload" hx-target="#log-manager" hx-swap="innerHTML" hx-encoding="multipart/form-data">
  <label class="upload-btn" role="button">
    📁 選擇檔案
    <input type="file" name="file" accept=".log,.txt,.csv" onchange="this.form.requestSubmit()" hidden>
  </label>
</form>

{% if opnsense_configured %}
<button class="fetch-btn" hx-post="/fetch-logs" hx-target="#log-manager" hx-swap="innerHTML">
  🔄 從 OPNsense 拉取
</button>
{% endif %}

{% if log_files %}
<ul class="file-list">
  {% for f in log_files %}
  <li>
    <span class="file-name">{{ f.name }}</span>
    <span class="file-size">{{ "%.1f"|format(f.size / 1024) }} KB</span>
  </li>
  {% endfor %}
</ul>
{% else %}
<p class="empty-history">尚無資料檔案</p>
{% endif %}
```

- [ ] **Step 2: Update index.html to include data management section**

In `src/web/templates/index.html`, add the "📂 資料管理" section above "查詢歷史" in the sidebar. The updated sidebar section should be:

```html
  <aside class="sidebar">
    <div class="sidebar-header">
      <h2>🛡 Threat Hunter</h2>
    </div>
    <h3>📂 資料管理</h3>
    <div id="log-manager">
      {% include "partials/log_manager.html" %}
    </div>
    <h3>查詢歷史</h3>
    <div id="history-list">
      {% include "partials/history_sidebar.html" %}
    </div>
    <div class="sidebar-footer">
      <a class="purge-link" hx-post="/purge" hx-target="#history-list" hx-swap="innerHTML"
         hx-confirm="確定要清除所有歷史紀錄嗎？">🗑 清除全部</a>
    </div>
  </aside>
```

- [ ] **Step 3: Update the index route to pass log manager context**

In `src/web/routes.py`, modify the `index` function to pass `log_files` and `opnsense_configured`:

```python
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
```

- [ ] **Step 4: Run all tests**

Run: `.venv/bin/pytest tests/ -q`
Expected: All tests pass (including the new upload and fetch route tests from Task 5).

- [ ] **Step 5: Commit**

```bash
git add src/web/templates/partials/log_manager.html src/web/templates/index.html src/web/routes.py
git commit -m "feat: add log manager UI with upload form and file list in sidebar"
```

---

### Task 7: CSS styles for log manager

**Files:**
- Modify: `src/web/static/style.css`

- [ ] **Step 1: Add log manager styles**

Add before the `/* Responsive */` media query section at the end of `src/web/static/style.css`:

```css
/* Log manager */
.upload-form {
  margin-bottom: 0.5rem;
}

.upload-btn {
  display: inline-block;
  font-size: 0.8rem;
  padding: 0.4rem 0.8rem;
  border-radius: 6px;
  background: var(--pico-primary-focus);
  color: var(--pico-color);
  cursor: pointer;
  text-align: center;
  width: 100%;
  box-sizing: border-box;
}

.upload-btn:hover {
  background: var(--pico-primary);
  color: #fff;
}

.fetch-btn {
  display: block;
  width: 100%;
  font-size: 0.8rem;
  padding: 0.4rem 0.8rem;
  margin-bottom: 0.5rem;
  border-radius: 6px;
  background: transparent;
  border: 1px solid var(--pico-muted-border-color);
  color: var(--pico-color);
  cursor: pointer;
  text-align: center;
}

.fetch-btn:hover {
  border-color: var(--pico-primary);
  color: var(--pico-primary);
}

.upload-status {
  font-size: 0.8rem;
  padding: 0.3rem 0.5rem;
  margin-bottom: 0.5rem;
  border-radius: 4px;
}

.upload-success {
  background: rgba(74, 222, 128, 0.1);
  color: #4ade80;
}

.upload-error {
  background: rgba(248, 113, 113, 0.1);
  color: #f87171;
}

.file-list {
  list-style: none;
  padding: 0;
  margin: 0.5rem 0;
}

.file-list li {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0.3rem 0.5rem;
  font-size: 0.75rem;
  border-bottom: 1px solid var(--pico-muted-border-color);
}

.file-list li:last-child {
  border-bottom: none;
}

.file-name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--pico-color);
}

.file-size {
  flex-shrink: 0;
  color: var(--pico-muted-color);
  margin-left: 0.5rem;
}
```

- [ ] **Step 2: Verify styles render properly**

Run the server manually and check the sidebar in the browser:

```bash
cd /Users/hance/programming/r1 && .venv/bin/python -m src.web.serve --local
```

Verify:
- "📂 資料管理" section appears above "查詢歷史"
- Upload button is visible and styled
- File list shows correctly after uploading a file

- [ ] **Step 3: Commit**

```bash
git add src/web/static/style.css
git commit -m "style: add CSS for log manager upload area and file list"
```

---

### Task 8: Integration tests for the full upload → query flow

**Files:**
- Modify: `tests/test_log_manager.py`

- [ ] **Step 1: Write integration test for end-to-end flow**

Add to `tests/test_log_manager.py`:

```python
class TestIntegration:
    def test_uploaded_file_appears_in_list(self, data_dir):
        content = SAMPLE_SYSLOG.encode("utf-8")
        result = save_uploaded_file(data_dir, "firewall.log", content)
        files = list_log_files(data_dir)
        assert any(f["name"] == result["filename"] for f in files)

    def test_api_saved_file_appears_in_list(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        files = list_log_files(data_dir)
        assert any(f["name"] == result["filename"] for f in files)

    def test_multiple_uploads_all_listed(self, data_dir):
        import time
        for i in range(3):
            content = SAMPLE_SYSLOG.encode("utf-8")
            save_uploaded_file(data_dir, f"fw{i}.log", content)
            time.sleep(1.1)  # ensure different timestamps
        files = list_log_files(data_dir)
        assert len(files) == 3
```

- [ ] **Step 2: Run all tests**

Run: `.venv/bin/pytest tests/ -q`
Expected: All tests pass.

- [ ] **Step 3: Commit**

```bash
git add tests/test_log_manager.py
git commit -m "test: add integration tests for log upload and listing flow"
```

---

### Task 9: Final verification and cleanup

- [ ] **Step 1: Run the full test suite**

Run: `.venv/bin/pytest tests/ -v`
Expected: All tests pass. Count should be approximately 140+.

- [ ] **Step 2: Verify no import errors**

Run: `.venv/bin/python -c "from src.web.log_manager import save_uploaded_file, list_log_files, save_api_logs; from src.web.opnsense_client import OPNsenseClient, from_env; print('All imports OK')"`
Expected: "All imports OK"

- [ ] **Step 3: Quick manual smoke test**

Start the server:
```bash
cd /Users/hance/programming/r1 && .venv/bin/python -m src.web.serve --local
```

Verify in browser:
1. Sidebar shows "📂 資料管理" section with upload button
2. Upload a syslog file → see success message and file in list
3. Upload a CSV file → see success message and file in list
4. Upload an invalid file → see error message
5. OPNsense fetch button only appears when env vars are set
6. Existing features (query, history, cache, cancel, delete, purge) still work

- [ ] **Step 4: Commit if any final changes**

```bash
git add -A
git commit -m "chore: Phase 6 log integration complete"
```
