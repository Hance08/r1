# Phase 2: Docker Sandbox + Error Retry Loop — Design Spec

## Overview

Replace the Phase 1 local DuckDB executor with a Docker-based sandbox and add an error handler node with retry loop to the LangGraph pipeline. This improves security (isolated execution) and robustness (LLM self-corrects failed SQL).

## Graph Flow Change

Phase 1 (current):
```
intake → sql_generator → executor → analyst → END
```

Phase 2 (new):
```
intake → sql_generator → docker_executor
                              │
                      ┌───────┴───────┐
                   failure          success
                      │                │
               error_handler      analyst → END
                      │
                retry < 3?
                yes → sql_generator (with error context)
                no  → analyst → END (with failure record)
```

## Docker Sandbox

### Container Image (`src/sandbox/Dockerfile`)

- Base: `python:3.11-slim`
- Install: `duckdb` via pip
- Copy: `run_query.py` entrypoint
- No network, no shell — single-purpose SQL execution container

### Container Entrypoint (`src/sandbox/run_query.py`)

Execution flow:
1. Load all CSV files from `/data/logs/*.csv` into DuckDB in-memory table `firewall_logs`
2. Read SQL from `/query.sql`
3. Execute SQL, enforce 500-row limit
4. Output: JSON array to stdout on success, error message to stderr on failure
5. Exit code: 0 = success, 1 = error

Output format (stdout):
```json
{"columns": ["src_ip", "cnt"], "rows": [["192.168.1.100", 5]], "row_count": 1}
```

### Host-Side Invocation (`docker_executor.py`)

```python
subprocess.run(
    [
        "docker", "run", "--rm",
        "--network=none",
        "--memory=512m", "--cpus=1", "--pids-limit=50",
        "-v", f"{data_dir}:/data/logs:ro",
        "-v", f"{sql_tmpfile}:/query.sql:ro",
        "threat-hunter-sandbox",
    ],
    capture_output=True, text=True, timeout=30,
)
```

Flow:
1. Write LLM-generated SQL to temp file (`/tmp/{uuid}.sql`)
2. `docker run` with read-only mounts for logs + SQL
3. Parse stdout as JSON (success) or capture stderr (failure)
4. Handle `subprocess.TimeoutExpired` as timeout error
5. Clean up temp SQL file

### Security Controls

| Threat | Mitigation |
|--------|-----------|
| Data modification | Logs mounted read-only, DuckDB is in-memory |
| Network escape | `--network=none` |
| Resource exhaustion | `--memory=512m --cpus=1 --pids-limit=50` |
| Infinite query | 30s subprocess timeout, container killed |
| Non-SQL execution | `run_query.py` only reads SQL file, no shell |

## Error Handler Node

### Node: `error_handler`

Input: state with failed `step_results[-1]`

Logic:
1. Extract error message from the latest failed step result
2. Truncate to last 5 lines (avoid overloading LLM context)
3. Increment `retry_count`
4. Store condensed error in `error_message` for sql_generator

Output: updated `retry_count` and `error_message`

### SQL Generator Modification

When `state["error_message"]` is non-empty, the user prompt appends an error correction section:

```
Your previous SQL query failed. Here is the error:

SQL: {failed_sql}
Error: {error_message}

Please fix the SQL and try again. Common DuckDB issues:
- Column names are case-sensitive
- Use single quotes for strings, not double quotes
- HAVING requires GROUP BY
- Window functions need OVER clause
```

### Conditional Routing

| Source Node | Condition | Target |
|-------------|-----------|--------|
| `docker_executor` | `step_results[-1].success == True` | `analyst` |
| `docker_executor` | `step_results[-1].success == False` | `error_handler` |
| `error_handler` | `retry_count < max_retries (3)` | `sql_generator` |
| `error_handler` | `retry_count >= max_retries` | `analyst` |

### Design Decisions

1. Max retries exceeded → go to analyst (not END). Analyst reports on what failed and why.
2. Each retry clears previous error_message — only the latest error is passed to LLM.
3. Failed step_results are preserved — analyst sees full history of attempts.

## Files Changed

| Action | File | Change |
|--------|------|--------|
| Create | `src/sandbox/Dockerfile` | Container image definition |
| Create | `src/sandbox/run_query.py` | Container entrypoint script |
| Create | `src/agent/nodes/docker_executor.py` | Docker-based executor node |
| Create | `src/agent/nodes/error_handler.py` | Error handler node |
| Modify | `src/agent/nodes/sql_generator.py` | Add error correction prompt when retrying |
| Modify | `src/agent/graph.py` | Add error_handler, conditional edges, retry loop |
| Modify | `src/cli.py` | Add `--local` flag to keep Phase 1 executor as fallback |
| Modify | `pyproject.toml` | No new Python deps (subprocess is stdlib) |

## State Schema

No changes needed. Phase 1 already defined: `retry_count`, `error_message`, `max_retries`.

## Testing Strategy

- `docker_executor.py`: mock `subprocess.run` to simulate success, failure, timeout
- `error_handler.py`: unit test with various error states
- `graph.py`: integration test with mock Docker executor to verify retry loop
- `run_query.py`: standalone test inside Docker container
- Manual: build image, run real query, verify JSON output
