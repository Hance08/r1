# Threat Hunting Agent - Design Spec

## Overview

A web-based threat hunting system that analyzes OPNsense firewall logs using LLM-generated SQL queries. The LLM (Claude) does not read raw logs directly — instead it generates DuckDB SQL queries executed in an isolated Docker sandbox, then synthesizes results into human-readable threat analysis reports.

## Architecture

### System Components

```
Web UI (FastAPI + HTMX + Tailwind)
  │
  ▼
FastAPI Backend (API + SSE streaming)
  │
  ▼
LangGraph Orchestrator (3-stage pipeline)
  │
  ├──▶ Claude API (Anthropic) — Planner / SQL Generator / Analyst
  │
  └──▶ Docker Sandbox (DuckDB + read-only log mount)
```

### Tech Stack

| Component | Technology | Rationale |
|-----------|-----------|-----------|
| Orchestrator | LangGraph (Python) | State machine with feedback loops |
| Data Backend | DuckDB (in Docker) | Fast analytical SQL on CSV files |
| Sandbox | Docker (local) | `--network=none`, read-only mount, 30s timeout |
| LLM | Claude (Anthropic API) | Via `langchain-anthropic` |
| Web Backend | FastAPI | Async, SSE, Python full-stack |
| Web Frontend | HTMX + Tailwind CSS (CDN) | No JS framework, fast MVP |
| Report Rendering | Markdown → HTML (marked.js) | LLM outputs Markdown natively |
| Query History | SQLite | Lightweight persistence |

## LangGraph Workflow (3-Stage Pipeline)

### Nodes

| Node | Input | Output | Role |
|------|-------|--------|------|
| `intake` | User query (natural language) | Query + schema context | Validate input, inject OPNsense schema definition and DuckDB syntax hints |
| `planner` | Query + schema | List of sub-query steps (max 5) | Claude decomposes complex requests into ordered sub-queries. Simple queries produce 1 step |
| `sql_generator` | Current step description + schema + prior results | DuckDB SQL string | Claude generates SQL. Prompt includes DuckDB dialect hints |
| `executor` | SQL string | Query result JSON or error | Execute in Docker container, 30s timeout, 500-row result limit |
| `error_handler` | Error message + original SQL | Condensed error summary | Extract last 5 lines of traceback + error type to avoid overloading LLM context |
| `analyst` | All sub-query results | Markdown threat report | Claude synthesizes findings, assigns risk levels, flags suspicious IPs, recommends actions |

### Edges & Conditional Routing

```
intake → planner → sql_generator → executor
                                      │
                              ┌───────┴───────┐
                           failure          success
                              │                │
                       error_handler    result_collector
                              │                │
                        retry < 3?      more steps?
                        yes → sql_generator    yes → sql_generator (next step)
                        no  → END (fail)       no  → analyst → END
```

### Safety Guards

| Guard | Value | Purpose |
|-------|-------|---------|
| Max retries per step | 3 | Prevent infinite LLM retry loops |
| Max sub-query steps | 5 | Prevent over-decomposition |
| Executor timeout | 30 seconds | Kill runaway queries |
| Result row limit | 500 rows | Prevent LLM context overflow |
| Error message truncation | Last 5 lines | Avoid feeding full tracebacks to LLM |

## OPNsense Log Schema

### DuckDB Table Definition

```sql
CREATE TABLE firewall_logs (
    timestamp       TIMESTAMP,
    hostname        VARCHAR,
    rulenr          INTEGER,
    subrulenr       VARCHAR,
    anchorname      VARCHAR,
    label           VARCHAR,
    interface       VARCHAR,
    reason          VARCHAR,
    action          VARCHAR,
    direction       VARCHAR,
    ip_version      INTEGER,
    tos             VARCHAR,
    ttl             INTEGER,
    packet_length   INTEGER,
    protocol        VARCHAR,
    src_ip          VARCHAR,
    dst_ip          VARCHAR,
    src_port        INTEGER,
    dst_port        INTEGER,
    tcp_flags       VARCHAR,
    seq             BIGINT,
    ack_number      BIGINT,
    window          INTEGER,
    icmp_type       INTEGER,
    icmp_code       INTEGER
);
```

### Schema Context for LLM (injected in system prompt)

```
Table: firewall_logs
Key columns and typical values:
- timestamp (TIMESTAMP): log time
- action (VARCHAR): 'pass' | 'block' | 'reject'
- direction (VARCHAR): 'in' | 'out'
- interface (VARCHAR): network interface, e.g. 'igb0', 'em0', 'ovpns1'
- protocol (VARCHAR): 'tcp' | 'udp' | 'icmp'
- src_ip / dst_ip (VARCHAR): IP addresses
- src_port / dst_port (INTEGER): port numbers, NULL for ICMP
- tcp_flags (VARCHAR): TCP flags e.g. 'S'(SYN), 'SA'(SYN-ACK), 'R'(RST)

DuckDB syntax hints:
- Table is pre-loaded, query directly
- Time functions: EPOCH(timestamp), DATE_TRUNC('hour', timestamp)
- Aggregation: COUNT(*), GROUP BY, HAVING
- Window functions: ROW_NUMBER() OVER, LAG() OVER for time-series anomaly detection
```

### Data Loading

A Python preprocessor script converts raw OPNsense filterlog (which varies by protocol) into a unified CSV format matching the schema above. The Docker container loads this via:

```sql
CREATE TABLE firewall_logs AS
SELECT * FROM read_csv_auto('/data/logs/*.csv', header=true, timestampformat='%Y-%m-%dT%H:%M:%S');
```

## Docker Sandbox

### Execution Model

1. Host writes LLM-generated SQL to temp file `/tmp/{uuid}.sql`
2. `docker run --rm --network=none -v /path/to/logs:/data/logs:ro -v /tmp/{uuid}.sql:/query.sql:ro --memory=512m --cpus=1 --pids-limit=50 threat-hunter-sandbox`
3. Container: start DuckDB in-memory → load CSV → execute SQL → output JSON to stdout
4. Host captures stdout (results) and stderr (errors), checks exit code
5. Temp SQL file cleaned up

### Container Image

- Base: `python:3.11-slim`
- Packages: `duckdb`
- Entrypoint: `run_query.py` — loads CSV, executes SQL, outputs JSON. Does not execute shell commands.

### Security Controls

| Threat | Mitigation |
|--------|-----------|
| Data modification via SQL injection | Logs mounted read-only, DuckDB is in-memory |
| Code escape from container | `--network=none` + container isolation |
| Resource exhaustion | `--memory=512m --cpus=1 --pids-limit=50` |
| Infinite query | 30s timeout, `docker kill` |
| LLM attempts non-SQL execution | `run_query.py` only accepts SQL input |

## Web UI

### Pages & Components

1. **Query Input**: text area + submit button + quick template buttons (lateral movement detection, port scan analysis, C2 communication analysis)
2. **Execution Progress**: real-time step-by-step progress via SSE (step name, status, elapsed time)
3. **Analysis Report**: Markdown-rendered threat report with risk level, findings, recommended actions. Expandable section showing raw SQL queries.
4. **Query History**: past queries and results, persisted in SQLite

### Interaction Flow

1. User enters natural language query → POST `/api/analyze`
2. Backend starts LangGraph, streams progress via SSE
3. Each step completion pushes: step name, status (success/fail/retry), elapsed time
4. Final push: complete Markdown report
5. Frontend updates DOM via HTMX `hx-ext="sse"`

### API Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/analyze` | Start analysis, returns SSE stream |
| GET | `/api/history` | List past queries |
| GET | `/api/history/{id}` | Get specific query result |
| GET | `/` | Main UI page |

## LLM Output Parsing

### SQL Extraction

LLM is prompted to return SQL inside markdown code blocks. Parser strategy:

1. Try extracting content from ` ```sql ... ``` ` blocks
2. Fallback: extract content from ` ``` ... ``` ` blocks
3. Fallback: treat entire response as SQL if it starts with SELECT/WITH/CREATE
4. Validation: basic syntax check (must start with allowed keywords: SELECT, WITH, EXPLAIN)
5. Rejection: if none of the above match, return parse error to error_handler

### Planner Output

LLM returns a JSON array of step objects:

```json
[
  {"step": 1, "description": "Find IPs with connections to >10 distinct internal hosts", "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)"},
  {"step": 2, "description": "Analyze port distribution for those IPs", "hint": "Filter by IPs from step 1, GROUP BY dst_port"}
]
```

Parsed with `json.loads()`. On parse failure, retry with error feedback.

### Analyst Output

Free-form Markdown. No parsing needed — passed directly to frontend for rendering.

## Project Structure

```
r1/
├── docs/
│   └── superpowers/specs/
├── src/
│   ├── agent/
│   │   ├── graph.py          # LangGraph definition (nodes + edges)
│   │   ├── state.py          # TypedDict state schema
│   │   ├── nodes/
│   │   │   ├── intake.py
│   │   │   ├── planner.py
│   │   │   ├── sql_generator.py
│   │   │   ├── executor.py
│   │   │   ├── error_handler.py
│   │   │   └── analyst.py
│   │   └── prompts/
│   │       ├── planner.py
│   │       ├── sql_generator.py
│   │       └── analyst.py
│   ├── sandbox/
│   │   ├── Dockerfile
│   │   ├── run_query.py      # Container entrypoint
│   │   └── init.sql          # CSV loading script
│   ├── preprocessing/
│   │   └── parse_opnsense.py # Raw filterlog → unified CSV
│   ├── web/
│   │   ├── app.py            # FastAPI application
│   │   ├── routes.py         # API endpoints
│   │   └── templates/
│   │       └── index.html    # HTMX + Tailwind UI
│   └── db/
│       └── history.py        # SQLite query history
├── data/
│   └── logs/                 # Processed CSV logs (git-ignored)
├── tests/
├── pyproject.toml
└── README.md
```

## Phased Roadmap

### Phase 1: Foundation (MVP Core)
- Project scaffolding (pyproject.toml, directory structure)
- OPNsense log preprocessor (raw filterlog → unified CSV)
- LangGraph state schema and basic graph wiring
- Single-step flow: intake → sql_generator → executor → analyst (skip planner, treat as 1 step)
- Local DuckDB execution (no Docker yet, direct Python subprocess)
- CLI-based testing interface

### Phase 2: Docker Sandbox + Feedback Loop
- Docker image build (python:3.11-slim + duckdb)
- `run_query.py` container entrypoint
- Replace local execution with Docker execution
- Error handler node + retry loop (max 3)
- Error message truncation logic
- SQL output parsing with fallback chain

### Phase 3: Multi-Step Planner
- Planner node implementation
- JSON output parsing for step decomposition
- Step iteration logic in LangGraph (current_step tracking)
- Cross-step context passing (prior results available to next step)

### Phase 4: Web UI
- FastAPI application skeleton
- SSE streaming endpoint
- HTMX frontend with Tailwind
- Progress panel, report rendering, query history
- SQLite history persistence

### Phase 5: Hardening & Polish
- Quick template library (lateral movement, port scan, C2, exfiltration)
- Prompt optimization based on real-world testing
- Result caching for repeated queries
- Log rotation / data management
- Error UX (user-friendly failure messages)
