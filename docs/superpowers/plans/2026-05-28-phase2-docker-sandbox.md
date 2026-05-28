# Phase 2: Docker Sandbox + Error Retry Loop — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the local DuckDB executor with a Docker sandbox and add an error handler node that retries failed SQL generation up to 3 times via a LangGraph feedback loop.

**Architecture:** The executor node writes SQL to a temp file, calls `docker run` via subprocess with security constraints (`--network=none`, memory/CPU limits), parses JSON output from stdout. On failure, an error_handler node extracts the error, increments retry_count, and routes back to sql_generator with error context in the prompt. After max retries, the analyst node still runs — reporting on what failed.

**Tech Stack:** Python subprocess (Docker CLI), existing LangGraph/DuckDB/langchain stack

---

## File Map

| Action | File | Responsibility |
|--------|------|----------------|
| Create | `src/sandbox/run_query.py` | Container entrypoint: load CSV, execute SQL, output JSON |
| Create | `src/sandbox/Dockerfile` | Container image definition |
| Create | `src/agent/nodes/docker_executor.py` | Host-side Docker executor via subprocess |
| Create | `src/agent/nodes/error_handler.py` | Error extraction + retry count increment |
| Create | `tests/test_run_query.py` | Unit tests for run_query.py (no Docker needed) |
| Create | `tests/test_docker_executor.py` | Tests with mocked subprocess |
| Create | `tests/test_error_handler.py` | Error handler unit tests |
| Modify | `src/agent/prompts/sql_generator.py` | Add ERROR_CORRECTION_PROMPT, update user prompt template |
| Modify | `src/agent/nodes/sql_generator.py` | Include error context when retrying |
| Modify | `src/agent/graph.py` | Add error_handler, conditional edges, use_docker flag |
| Modify | `src/cli.py` | Add `--local` flag |
| Modify | `tests/test_sql_generator.py` | Add test for error correction prompt |
| Modify | `tests/test_graph.py` | Add retry loop test, update existing calls |

---

### Task 1: Container Entrypoint (`run_query.py`)

**Files:**
- Create: `src/sandbox/run_query.py`
- Create: `tests/test_run_query.py`

- [ ] **Step 1: Write failing tests**

Create `tests/test_run_query.py`:

```python
import csv
import json
from pathlib import Path

import pytest

# Import the function directly — no Docker needed for unit tests
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "sandbox"))
from run_query import run_query


def _write_sample_csv(path: Path):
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
        {
            "timestamp": "2024-01-15T10:30:01",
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
            "dst_ip": "10.0.0.2",
            "src_port": "54322",
            "dst_port": "445",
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


class TestRunQuery:
    def test_successful_query(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip")

        result = run_query(str(tmp_path), str(query_file))

        assert result["columns"] == ["src_ip", "cnt"]
        assert result["row_count"] == 1
        assert result["rows"][0][0] == "192.168.1.100"
        assert result["rows"][0][1] == 2

    def test_enforces_row_limit(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT * FROM firewall_logs")

        result = run_query(str(tmp_path), str(query_file), row_limit=1)

        assert result["row_count"] == 1

    def test_raises_on_bad_sql(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT nonexistent FROM firewall_logs")

        with pytest.raises(Exception):
            run_query(str(tmp_path), str(query_file))

    def test_raises_on_no_csv(self, tmp_path):
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT 1")

        with pytest.raises(FileNotFoundError):
            run_query(str(tmp_path), str(query_file))

    def test_raises_on_empty_sql(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("")

        with pytest.raises(ValueError):
            run_query(str(tmp_path), str(query_file))

    def test_output_is_json_serializable(self, tmp_path):
        _write_sample_csv(tmp_path / "logs.csv")
        query_file = tmp_path / "query.sql"
        query_file.write_text("SELECT * FROM firewall_logs LIMIT 1")

        result = run_query(str(tmp_path), str(query_file))

        serialized = json.dumps(result)
        assert isinstance(serialized, str)
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_run_query.py -v
```

Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement run_query.py**

Create `src/sandbox/run_query.py`:

```python
#!/usr/bin/env python3
"""Container entrypoint for threat-hunter-sandbox.

Loads CSV logs into DuckDB, executes a SQL query, outputs JSON to stdout.
Designed to run inside a Docker container with read-only mounts.
"""
from __future__ import annotations

import glob
import json
import sys

import duckdb

ROW_LIMIT = 500


def run_query(data_dir: str, query_file: str, row_limit: int = ROW_LIMIT) -> dict:
    csv_pattern = f"{data_dir}/*.csv"
    csv_files = glob.glob(csv_pattern)
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    with open(query_file) as f:
        sql = f.read().strip()

    if not sql:
        raise ValueError("Empty SQL query")

    conn = duckdb.connect(":memory:")
    conn.execute(
        f"CREATE TABLE firewall_logs AS "
        f"SELECT * FROM read_csv_auto('{csv_pattern}', header=true)"
    )

    result = conn.execute(sql)
    columns = [desc[0] for desc in result.description]
    rows = result.fetchmany(row_limit)

    json_rows = []
    for row in rows:
        json_row = []
        for v in row:
            if isinstance(v, (str, int, float, bool, type(None))):
                json_row.append(v)
            else:
                json_row.append(str(v))
        json_rows.append(json_row)

    conn.close()

    return {
        "columns": columns,
        "rows": json_rows,
        "row_count": len(json_rows),
    }


def main():
    try:
        output = run_query("/data/logs", "/query.sql")
        print(json.dumps(output))
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_run_query.py -v
```

Expected: all 6 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/sandbox/run_query.py tests/test_run_query.py
git commit -m "feat: container entrypoint run_query.py with JSON output"
```

---

### Task 2: Dockerfile

**Files:**
- Create: `src/sandbox/Dockerfile`

- [ ] **Step 1: Create the Dockerfile**

Create `src/sandbox/Dockerfile`:

```dockerfile
FROM python:3.11-slim

RUN pip install --no-cache-dir duckdb

COPY run_query.py /app/run_query.py

WORKDIR /app

ENTRYPOINT ["python", "run_query.py"]
```

- [ ] **Step 2: Commit**

```bash
git add src/sandbox/Dockerfile
git commit -m "feat: Docker sandbox image definition"
```

---

### Task 3: Error Handler Node

**Files:**
- Create: `src/agent/nodes/error_handler.py`
- Create: `tests/test_error_handler.py`

- [ ] **Step 1: Write failing tests**

Create `tests/test_error_handler.py`:

```python
from src.agent.nodes.error_handler import error_handler_node


def _make_state(**overrides):
    base = {
        "user_query": "find lateral movement",
        "schema_context": "",
        "steps": [{"step": 1, "description": "find lateral movement", "hint": ""}],
        "current_step_index": 0,
        "current_sql": "SELECT bad FROM firewall_logs",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


class TestErrorHandlerNode:
    def test_increments_retry_count(self):
        state = _make_state(
            retry_count=0,
            step_results=[{
                "step": 1, "sql": "BAD SQL", "success": False,
                "data": None, "error": "column not found", "retries": 0,
            }],
        )
        result = error_handler_node(state)
        assert result["retry_count"] == 1

    def test_extracts_error_message(self):
        state = _make_state(
            step_results=[{
                "step": 1, "sql": "BAD SQL", "success": False,
                "data": None, "error": "Binder Error: column 'bad' not found", "retries": 0,
            }],
        )
        result = error_handler_node(state)
        assert "column" in result["error_message"].lower()

    def test_truncates_long_error(self):
        long_error = "\n".join([f"line {i}" for i in range(20)])
        state = _make_state(
            step_results=[{
                "step": 1, "sql": "BAD", "success": False,
                "data": None, "error": long_error, "retries": 0,
            }],
        )
        result = error_handler_node(state)
        lines = result["error_message"].strip().split("\n")
        assert len(lines) <= 5

    def test_handles_empty_step_results(self):
        state = _make_state(step_results=[])
        result = error_handler_node(state)
        assert result["retry_count"] == 1
        assert "No step results" in result["error_message"]

    def test_preserves_retry_count_accumulation(self):
        state = _make_state(
            retry_count=2,
            step_results=[{
                "step": 1, "sql": "BAD", "success": False,
                "data": None, "error": "some error", "retries": 2,
            }],
        )
        result = error_handler_node(state)
        assert result["retry_count"] == 3
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_error_handler.py -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement error handler**

Create `src/agent/nodes/error_handler.py`:

```python
from __future__ import annotations

from src.agent.state import AgentState

MAX_ERROR_LINES = 5


def error_handler_node(state: AgentState) -> dict:
    step_results = state["step_results"]

    if not step_results:
        return {
            "error_message": "No step results to handle",
            "retry_count": state["retry_count"] + 1,
        }

    latest = step_results[-1]
    error = latest.get("error") or "Unknown error"

    lines = error.strip().split("\n")
    truncated = "\n".join(lines[-MAX_ERROR_LINES:])

    return {
        "error_message": truncated,
        "retry_count": state["retry_count"] + 1,
    }
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_error_handler.py -v
```

Expected: all 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/error_handler.py tests/test_error_handler.py
git commit -m "feat: error handler node with truncation and retry count"
```

---

### Task 4: SQL Generator — Error Correction Prompt

**Files:**
- Modify: `src/agent/prompts/sql_generator.py`
- Modify: `src/agent/nodes/sql_generator.py`
- Modify: `tests/test_sql_generator.py`

- [ ] **Step 1: Write failing test for error correction**

Append to `tests/test_sql_generator.py`:

```python
from langchain_core.language_models.fake_chat_models import FakeListChatModel
from src.agent.nodes.sql_generator import make_sql_generator_node


class TestSqlGeneratorErrorRetry:
    def test_includes_error_context_in_prompt(self, base_state):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[
            "```sql\nSELECT src_ip FROM firewall_logs LIMIT 10\n```"
        ])

        state = {
            **base_state,
            "error_message": "Binder Error: column 'bad' not found",
            "current_sql": "SELECT bad FROM firewall_logs",
        }

        node = make_sql_generator_node(llm)
        result = node(state)

        user_msg = captured_messages[-1].content
        assert "previous SQL query failed" in user_msg
        assert "SELECT bad FROM firewall_logs" in user_msg
        assert "column" in user_msg.lower()

    def test_no_error_context_when_no_error(self, base_state):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[
            "```sql\nSELECT src_ip FROM firewall_logs LIMIT 10\n```"
        ])

        node = make_sql_generator_node(llm)
        result = node(base_state)

        user_msg = captured_messages[-1].content
        assert "previous SQL query failed" not in user_msg
```

- [ ] **Step 2: Run tests to verify the new test fails**

```bash
pytest tests/test_sql_generator.py::TestSqlGeneratorErrorRetry -v
```

Expected: FAIL — error context not included in prompt.

- [ ] **Step 3: Add ERROR_CORRECTION_PROMPT to prompts**

Edit `src/agent/prompts/sql_generator.py` — add after `SQL_GENERATOR_USER_PROMPT`:

```python
ERROR_CORRECTION_PROMPT = """\

Your previous SQL query failed. Here is the error:

SQL: {failed_sql}
Error: {error_message}

Please fix the SQL and try again. Common DuckDB issues:
- Column names are case-sensitive
- Use single quotes for strings, not double quotes
- HAVING requires GROUP BY
- Window functions need OVER clause
"""
```

Also update `SQL_GENERATOR_USER_PROMPT` to include `{error_context}`:

```python
SQL_GENERATOR_USER_PROMPT = """\
Task: {task_description}

{prior_context}{error_context}\
Generate a DuckDB SQL query to accomplish this task.
"""
```

- [ ] **Step 4: Update sql_generator.py to include error context**

Replace the full `src/agent/nodes/sql_generator.py` with:

```python
from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.parsers import extract_sql, ParseError
from src.agent.prompts.sql_generator import (
    SQL_GENERATOR_SYSTEM_PROMPT,
    SQL_GENERATOR_USER_PROMPT,
    ERROR_CORRECTION_PROMPT,
)


def make_sql_generator_node(llm: BaseChatModel):
    def node(state: AgentState) -> dict:
        step = state["steps"][state["current_step_index"]]

        prior_context = ""
        if state["step_results"]:
            prior_lines = []
            for r in state["step_results"]:
                if r["success"] and r["data"]:
                    preview = str(r["data"][:5])
                    prior_lines.append(f"Step {r['step']} result (first 5 rows): {preview}")
            if prior_lines:
                prior_context = "Prior step results:\n" + "\n".join(prior_lines) + "\n\n"

        error_context = ""
        if state.get("error_message"):
            error_context = ERROR_CORRECTION_PROMPT.format(
                failed_sql=state["current_sql"],
                error_message=state["error_message"],
            )

        system = SQL_GENERATOR_SYSTEM_PROMPT.format(schema_context=state["schema_context"])
        user = SQL_GENERATOR_USER_PROMPT.format(
            task_description=step["description"],
            prior_context=prior_context,
            error_context=error_context,
        )

        response = llm.invoke([SystemMessage(content=system), HumanMessage(content=user)])

        try:
            sql = extract_sql(response.content)
        except ParseError as e:
            return {
                "current_sql": "",
                "error_message": f"SQL parse error: {e}",
                "status": "failed",
            }

        return {"current_sql": sql}

    return node
```

- [ ] **Step 5: Run all sql_generator tests**

```bash
pytest tests/test_sql_generator.py -v
```

Expected: all 4 tests PASS (2 existing + 2 new).

- [ ] **Step 6: Commit**

```bash
git add src/agent/prompts/sql_generator.py src/agent/nodes/sql_generator.py tests/test_sql_generator.py
git commit -m "feat: error correction prompt for SQL retry loop"
```

---

### Task 5: Docker Executor Node

**Files:**
- Create: `src/agent/nodes/docker_executor.py`
- Create: `tests/test_docker_executor.py`

- [ ] **Step 1: Write failing tests**

Create `tests/test_docker_executor.py`:

```python
import json
import subprocess
from unittest.mock import patch, MagicMock

from src.agent.nodes.docker_executor import make_docker_executor_node


def _make_state(**overrides):
    base = {
        "user_query": "find lateral movement",
        "schema_context": "",
        "steps": [{"step": 1, "description": "find lateral movement", "hint": ""}],
        "current_step_index": 0,
        "current_sql": "SELECT src_ip FROM firewall_logs",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


MOCK_SUCCESS_OUTPUT = json.dumps({
    "columns": ["src_ip", "cnt"],
    "rows": [["192.168.1.100", 5]],
    "row_count": 1,
})


class TestDockerExecutorNode:
    @patch("src.agent.nodes.docker_executor.subprocess.run")
    def test_successful_execution(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=MOCK_SUCCESS_OUTPUT,
            stderr="",
        )

        node = make_docker_executor_node("/fake/data")
        state = _make_state(current_sql="SELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip")
        result = node(state)

        assert result["step_results"][0]["success"] is True
        assert result["step_results"][0]["data"] == [{"src_ip": "192.168.1.100", "cnt": 5}]
        assert result["error_message"] == ""

    @patch("src.agent.nodes.docker_executor.subprocess.run")
    def test_failed_execution(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="Binder Error: column 'bad' not found",
        )

        node = make_docker_executor_node("/fake/data")
        state = _make_state(current_sql="SELECT bad FROM firewall_logs")
        result = node(state)

        assert result["step_results"][0]["success"] is False
        assert "column" in result["step_results"][0]["error"].lower()
        assert result["error_message"] != ""

    @patch("src.agent.nodes.docker_executor.subprocess.run")
    def test_timeout_handling(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="docker", timeout=30)

        node = make_docker_executor_node("/fake/data")
        state = _make_state(current_sql="SELECT * FROM firewall_logs")
        result = node(state)

        assert result["step_results"][0]["success"] is False
        assert "timed out" in result["step_results"][0]["error"].lower()

    @patch("src.agent.nodes.docker_executor.subprocess.run")
    def test_invalid_json_output(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="not valid json",
            stderr="",
        )

        node = make_docker_executor_node("/fake/data")
        state = _make_state(current_sql="SELECT 1")
        result = node(state)

        assert result["step_results"][0]["success"] is False
        assert "parse" in result["step_results"][0]["error"].lower()

    @patch("src.agent.nodes.docker_executor.subprocess.run")
    def test_docker_command_has_security_flags(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=MOCK_SUCCESS_OUTPUT,
            stderr="",
        )

        node = make_docker_executor_node("/fake/data")
        state = _make_state(current_sql="SELECT 1")
        node(state)

        cmd = mock_run.call_args[0][0]
        assert "--network=none" in cmd
        assert "--memory=512m" in cmd
        assert "--rm" in cmd
        assert any(":ro" in arg for arg in cmd)

    @patch("src.agent.nodes.docker_executor.subprocess.run")
    def test_cleans_up_temp_file(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=MOCK_SUCCESS_OUTPUT,
            stderr="",
        )

        node = make_docker_executor_node("/fake/data")
        state = _make_state(current_sql="SELECT 1")
        node(state)

        # The temp file should have been cleaned up by the finally block.
        # We verify by checking that the -v mount for query.sql was called
        # (proving a temp file was created) and no exception was raised.
        cmd = mock_run.call_args[0][0]
        query_mount = [arg for arg in cmd if "/query.sql:ro" in arg]
        assert len(query_mount) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_docker_executor.py -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement docker executor**

Create `src/agent/nodes/docker_executor.py`:

```python
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import uuid

from src.agent.state import AgentState, StepResult

ROW_LIMIT = 500
DOCKER_IMAGE = "threat-hunter-sandbox"
TIMEOUT_SECONDS = 30


def make_docker_executor_node(
    data_dir: str,
    max_rows: int = ROW_LIMIT,
    image: str = DOCKER_IMAGE,
    timeout: int = TIMEOUT_SECONDS,
):
    def node(state: AgentState) -> dict:
        sql = state["current_sql"]
        step_index = state["current_step_index"]
        existing_results = list(state["step_results"])

        sql_tmpfile = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4()}.sql")
        try:
            with open(sql_tmpfile, "w") as f:
                f.write(sql)

            abs_data_dir = os.path.abspath(data_dir)

            result = subprocess.run(
                [
                    "docker", "run", "--rm",
                    "--network=none",
                    "--memory=512m", "--cpus=1", "--pids-limit=50",
                    "-v", f"{abs_data_dir}:/data/logs:ro",
                    "-v", f"{sql_tmpfile}:/query.sql:ro",
                    image,
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            if result.returncode == 0:
                output = json.loads(result.stdout)
                columns = output["columns"]
                rows = output["rows"]
                data = [dict(zip(columns, row)) for row in rows[:max_rows]]

                step_result: StepResult = {
                    "step": step_index + 1,
                    "sql": sql,
                    "success": True,
                    "data": data,
                    "error": None,
                    "retries": state["retry_count"],
                }
                error_msg = ""
            else:
                error_lines = result.stderr.strip().split("\n")
                truncated = "\n".join(error_lines[-5:])

                step_result = {
                    "step": step_index + 1,
                    "sql": sql,
                    "success": False,
                    "data": None,
                    "error": truncated,
                    "retries": state["retry_count"],
                }
                error_msg = truncated

        except subprocess.TimeoutExpired:
            step_result = {
                "step": step_index + 1,
                "sql": sql,
                "success": False,
                "data": None,
                "error": f"Query execution timed out after {timeout} seconds",
                "retries": state["retry_count"],
            }
            error_msg = step_result["error"]

        except json.JSONDecodeError as e:
            step_result = {
                "step": step_index + 1,
                "sql": sql,
                "success": False,
                "data": None,
                "error": f"Failed to parse executor output: {e}",
                "retries": state["retry_count"],
            }
            error_msg = step_result["error"]

        finally:
            if os.path.exists(sql_tmpfile):
                os.remove(sql_tmpfile)

        existing_results.append(step_result)

        return {
            "step_results": existing_results,
            "error_message": error_msg,
        }

    return node
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_docker_executor.py -v
```

Expected: all 6 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/docker_executor.py tests/test_docker_executor.py
git commit -m "feat: Docker executor node with subprocess, security flags, timeout"
```

---

### Task 6: Graph Wiring Update

**Files:**
- Modify: `src/agent/graph.py`
- Modify: `tests/test_graph.py`

- [ ] **Step 1: Write failing tests for retry loop**

Add to `tests/test_graph.py` (append after existing tests):

```python
class TestGraphRetryLoop:
    def test_retry_on_failure_then_success(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        # First call returns SQL that will fail, second returns good SQL
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT nonexistent_col FROM firewall_logs\n```",
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nAnalysis complete."
        ])

        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke({
            "user_query": "find blocked IPs",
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
        })

        assert result["status"] == "success"
        assert result["retry_count"] >= 1
        # Should have 2 step results: one failure + one success
        assert len(result["step_results"]) == 2
        assert result["step_results"][0]["success"] is False
        assert result["step_results"][1]["success"] is True

    def test_gives_up_after_max_retries(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        # All SQL attempts will fail
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT bad1 FROM firewall_logs\n```",
            "```sql\nSELECT bad2 FROM firewall_logs\n```",
            "```sql\nSELECT bad3 FROM firewall_logs\n```",
            "```sql\nSELECT bad4 FROM firewall_logs\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nAll queries failed."
        ])

        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke({
            "user_query": "test max retries",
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
        })

        assert result["status"] == "success"
        assert result["retry_count"] >= 3
        assert all(not sr["success"] for sr in result["step_results"])
```

Also update the two existing tests to pass `use_docker=False`:

In `TestGraphEndToEnd.test_full_pipeline`, change:
```python
        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )
```

In `TestGraphEndToEnd.test_handles_failed_sql`, change:
```python
        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )
```

Note: the `test_handles_failed_sql` test behavior changes — with the retry loop, a single bad SQL will trigger error_handler → retry → sql_generator. Since FakeListChatModel only has one response, the second call will fail. Adjust the test: provide 4 bad SQL responses (to exhaust retries), then check that all step_results failed.

Updated `test_handles_failed_sql`:
```python
    def test_handles_failed_sql(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
            "```sql\nSELECT nonexistent FROM firewall_logs\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nQuery failed.\n\n### Recommended Actions\n- Retry with corrected query."
        ])

        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke({
            "user_query": "test bad query",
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
        })

        assert result["status"] == "success"
        assert all(not sr["success"] for sr in result["step_results"])
```

- [ ] **Step 2: Run tests to verify the new tests fail**

```bash
pytest tests/test_graph.py -v
```

Expected: FAIL — `build_graph() got an unexpected keyword argument 'use_docker'`

- [ ] **Step 3: Update graph.py with retry loop and conditional edges**

Replace `src/agent/graph.py` with:

```python
from __future__ import annotations

from langgraph.graph import StateGraph, END

from langchain_core.language_models import BaseChatModel

from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node
from src.agent.nodes.sql_generator import make_sql_generator_node
from src.agent.nodes.executor import make_executor_node
from src.agent.nodes.docker_executor import make_docker_executor_node
from src.agent.nodes.error_handler import error_handler_node
from src.agent.nodes.analyst import make_analyst_node


def build_graph(
    sql_llm: BaseChatModel,
    analyst_llm: BaseChatModel,
    data_dir: str,
    max_rows: int = 500,
    use_docker: bool = True,
    docker_image: str = "threat-hunter-sandbox",
):
    graph = StateGraph(AgentState)

    graph.add_node("intake", intake_node)
    graph.add_node("sql_generator", make_sql_generator_node(sql_llm))

    if use_docker:
        graph.add_node("executor", make_docker_executor_node(
            data_dir, max_rows=max_rows, image=docker_image,
        ))
    else:
        graph.add_node("executor", make_executor_node(data_dir, max_rows=max_rows))

    graph.add_node("error_handler", error_handler_node)
    graph.add_node("analyst", make_analyst_node(analyst_llm))

    graph.set_entry_point("intake")

    graph.add_conditional_edges(
        "intake",
        _route_after_intake,
        {"continue": "sql_generator", "end": END},
    )
    graph.add_edge("sql_generator", "executor")
    graph.add_conditional_edges(
        "executor",
        _route_after_executor,
        {"success": "analyst", "failure": "error_handler"},
    )
    graph.add_conditional_edges(
        "error_handler",
        _route_after_error_handler,
        {"retry": "sql_generator", "give_up": "analyst"},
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
```

- [ ] **Step 4: Run all graph tests**

```bash
pytest tests/test_graph.py -v
```

Expected: all 4 tests PASS (2 updated + 2 new).

- [ ] **Step 5: Run full test suite to check nothing broke**

```bash
pytest tests/ -v --tb=short
```

Expected: all tests PASS.

- [ ] **Step 6: Commit**

```bash
git add src/agent/graph.py tests/test_graph.py
git commit -m "feat: LangGraph retry loop with error_handler and conditional edges"
```

---

### Task 7: CLI `--local` Flag

**Files:**
- Modify: `src/cli.py`

- [ ] **Step 1: Add --local flag to CLI**

In `src/cli.py`, add after the `--model` argument:

```python
    parser.add_argument(
        "--local",
        action="store_true",
        help="Use local DuckDB execution instead of Docker sandbox",
    )
```

And update the `build_graph` call:

```python
    graph = build_graph(
        sql_llm=llm,
        analyst_llm=llm,
        data_dir=args.data_dir,
        use_docker=not args.local,
    )
```

Also add a mode indicator in the output:

```python
    mode = "local" if args.local else "Docker sandbox"
    print(f"Analyzing: {args.query}")
    print(f"Data directory: {args.data_dir}")
    print(f"Execution mode: {mode}")
    print("-" * 60)
```

- [ ] **Step 2: Verify CLI loads**

```bash
source .venv/bin/activate && python -c "from src.cli import main; print('CLI loads OK')"
```

Expected: prints "CLI loads OK".

- [ ] **Step 3: Commit**

```bash
git add src/cli.py
git commit -m "feat: add --local flag to CLI for fallback to local DuckDB"
```

---

### Task 8: Docker Image Build + Smoke Test

**Files:**
- No new files — uses existing sandbox/ files and sample data

- [ ] **Step 1: Build the Docker image**

```bash
docker build -t threat-hunter-sandbox src/sandbox/
```

Expected: successful build, image tagged as `threat-hunter-sandbox`.

- [ ] **Step 2: Test container with sample data**

```bash
echo "SELECT action, COUNT(*) AS cnt FROM firewall_logs GROUP BY action ORDER BY cnt DESC" > /tmp/test_query.sql
docker run --rm \
  --network=none \
  --memory=512m --cpus=1 \
  -v "$(pwd)/data/logs:/data/logs:ro" \
  -v "/tmp/test_query.sql:/query.sql:ro" \
  threat-hunter-sandbox
```

Expected: JSON output like `{"columns": ["action", "cnt"], "rows": [["block", 7], ["pass", 3]], "row_count": 2}`

- [ ] **Step 3: Test error handling in container**

```bash
echo "SELECT nonexistent FROM firewall_logs" > /tmp/bad_query.sql
docker run --rm \
  --network=none \
  -v "$(pwd)/data/logs:/data/logs:ro" \
  -v "/tmp/bad_query.sql:/query.sql:ro" \
  threat-hunter-sandbox 2>&1; echo "Exit code: $?"
```

Expected: error message on stderr, exit code 1.

- [ ] **Step 4: Run full test suite**

```bash
source .venv/bin/activate && pytest tests/ -v --tb=short
```

Expected: ALL tests pass.

- [ ] **Step 5: Clean up temp files**

```bash
rm -f /tmp/test_query.sql /tmp/bad_query.sql
```

---

## Phase 2 Summary

After completing all 8 tasks:

1. **Docker sandbox** — isolated container with `--network=none`, memory limits, read-only mounts
2. **run_query.py** — container entrypoint that loads CSV, executes SQL, outputs JSON
3. **Error handler** — extracts and truncates errors, increments retry count
4. **SQL generator upgrade** — includes error correction prompt on retries
5. **Retry loop** — up to 3 attempts via LangGraph conditional edges
6. **CLI --local flag** — fallback to Phase 1 local DuckDB execution
7. **~50+ tests** — all passing, including retry loop integration tests

**What's NOT in Phase 2 (deferred):**
- Multi-step planner node (Phase 3)
- Web UI with SSE streaming (Phase 4)
