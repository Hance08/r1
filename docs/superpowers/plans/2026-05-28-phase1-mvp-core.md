# Phase 1: MVP Core — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a working CLI-based threat hunting agent that accepts natural language queries, generates DuckDB SQL via Claude, executes it locally against OPNsense firewall logs, and returns a Markdown threat analysis report.

**Architecture:** Single-step LangGraph pipeline (`intake → sql_generator → executor → analyst`) with local DuckDB execution. No Docker sandbox (Phase 2), no planner (Phase 3), no error handler (Phase 2) — this is the minimal viable end-to-end flow.

**Tech Stack:** Python 3.11+, LangGraph, langchain-anthropic, langchain-core, DuckDB, pytest

---

## File Map

| Action | File | Responsibility |
|--------|------|----------------|
| Create | `pyproject.toml` | Project config, dependencies, CLI entry point |
| Create | `.gitignore` | Ignore data/logs/, __pycache__, .env, *.db |
| Create | `src/__init__.py` | Package root |
| Create | `src/agent/__init__.py` | Agent subpackage |
| Create | `src/agent/state.py` | TypedDict state schema for LangGraph |
| Create | `src/agent/parsers.py` | Extract SQL from LLM markdown output |
| Create | `src/agent/graph.py` | LangGraph graph definition (nodes + edges) |
| Create | `src/agent/nodes/__init__.py` | Nodes subpackage |
| Create | `src/agent/nodes/intake.py` | Validate query, inject schema context |
| Create | `src/agent/nodes/sql_generator.py` | Claude generates DuckDB SQL |
| Create | `src/agent/nodes/executor.py` | Execute SQL via local DuckDB |
| Create | `src/agent/nodes/analyst.py` | Claude generates threat report |
| Create | `src/agent/prompts/__init__.py` | Prompts subpackage |
| Create | `src/agent/prompts/sql_generator.py` | System prompt for SQL generation |
| Create | `src/agent/prompts/analyst.py` | System prompt for analysis |
| Create | `src/preprocessing/__init__.py` | Preprocessing subpackage |
| Create | `src/preprocessing/parse_opnsense.py` | Raw OPNsense filterlog → unified CSV |
| Create | `src/cli.py` | CLI entry point |
| Create | `tests/__init__.py` | Test package |
| Create | `tests/conftest.py` | Shared fixtures (sample data, fake LLM) |
| Create | `tests/test_parsers.py` | SQL parser tests |
| Create | `tests/test_preprocessing.py` | Log preprocessor tests |
| Create | `tests/test_nodes.py` | Individual node unit tests |
| Create | `tests/test_graph.py` | End-to-end graph integration test |
| Create | `data/sample/raw_filterlog.txt` | Sample raw OPNsense syslog lines |
| Create | `data/sample/expected_output.csv` | Expected preprocessor output |

---

### Task 1: Project Scaffolding

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: all `__init__.py` files
- Create: `data/sample/raw_filterlog.txt`
- Create: `data/sample/expected_output.csv`

- [ ] **Step 1: Create `pyproject.toml`**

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
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0",
]

[project.scripts]
hunt = "src.cli:main"

[build-system]
requires = ["setuptools>=75.0"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
include = ["src*"]

[tool.pytest.ini_options]
testpaths = ["tests"]
```

- [ ] **Step 2: Create `.gitignore`**

```gitignore
__pycache__/
*.pyc
*.egg-info/
dist/
build/
.env
*.db
data/logs/
.venv/
```

- [ ] **Step 3: Create all `__init__.py` files**

Create empty `__init__.py` in each of these directories:
- `src/`
- `src/agent/`
- `src/agent/nodes/`
- `src/agent/prompts/`
- `src/preprocessing/`
- `tests/`

- [ ] **Step 4: Create sample raw OPNsense filterlog data**

Create `data/sample/raw_filterlog.txt` — these are realistic OPNsense BSD syslog filterlog lines covering TCP, UDP, and ICMP:

```text
Jan 15 10:30:00 OPNsense filterlog[21039]: 5,,,01000000103,igb0,match,block,in,4,0x0,,64,12345,0,none,6,tcp,60,192.168.1.100,10.0.0.1,54321,443,0,S,1234567890,,65535,,mss
Jan 15 10:30:01 OPNsense filterlog[21039]: 5,,,01000000103,igb0,match,block,in,4,0x0,,64,12346,0,none,6,tcp,60,192.168.1.100,10.0.0.2,54322,445,0,S,1234567891,,65535,,mss
Jan 15 10:30:02 OPNsense filterlog[21039]: 8,,,01000000105,igb1,match,pass,out,4,0x0,,128,23456,0,none,17,udp,76,10.0.0.5,8.8.8.8,12345,53,48
Jan 15 10:30:03 OPNsense filterlog[21039]: 3,,,01000000101,igb0,match,block,in,4,0x0,,64,34567,0,none,1,icmp,84,192.168.1.200,10.0.0.1,8,0
Jan 15 10:30:04 OPNsense filterlog[21039]: 5,,,01000000103,igb0,match,block,in,4,0x0,,64,12347,0,none,6,tcp,60,192.168.1.100,10.0.0.3,54323,445,0,S,1234567892,,65535,,mss
Jan 15 10:30:05 OPNsense filterlog[21039]: 5,,,01000000103,igb0,match,pass,in,4,0x0,,64,12348,0,none,6,tcp,60,192.168.1.50,10.0.0.1,8080,443,0,SA,9876543210,,65535,,mss
Jan 15 10:30:06 OPNsense filterlog[21039]: 8,,,01000000105,igb1,match,pass,out,4,0x0,,128,23457,0,none,17,udp,120,10.0.0.5,1.1.1.1,54000,53,92
Jan 15 10:30:07 OPNsense filterlog[21039]: 5,,,01000000103,igb0,match,block,in,4,0x0,,64,12349,0,none,6,tcp,60,192.168.1.100,10.0.0.4,54324,3389,0,S,1234567893,,65535,,mss
Jan 15 10:30:08 OPNsense filterlog[21039]: 5,,,01000000103,igb0,match,block,in,4,0x0,,64,12350,0,none,6,tcp,60,192.168.1.100,10.0.0.5,54325,22,0,S,1234567894,,65535,,mss
Jan 15 10:30:09 OPNsense filterlog[21039]: 3,,,01000000101,igb0,match,block,in,4,0x0,,64,34568,0,none,1,icmp,84,192.168.1.200,10.0.0.2,8,0
```

- [ ] **Step 5: Create expected preprocessor output**

Create `data/sample/expected_output.csv`:

```csv
timestamp,hostname,rulenr,subrulenr,anchorname,label,interface,reason,action,direction,ip_version,tos,ttl,packet_length,protocol,src_ip,dst_ip,src_port,dst_port,tcp_flags,seq,ack_number,window,icmp_type,icmp_code
2024-01-15T10:30:00,OPNsense,5,,,01000000103,igb0,match,block,in,4,0x0,64,60,tcp,192.168.1.100,10.0.0.1,54321,443,S,1234567890,,65535,,
2024-01-15T10:30:01,OPNsense,5,,,01000000103,igb0,match,block,in,4,0x0,64,60,tcp,192.168.1.100,10.0.0.2,54322,445,S,1234567891,,65535,,
2024-01-15T10:30:02,OPNsense,8,,,01000000105,igb1,match,pass,out,4,0x0,128,76,udp,10.0.0.5,8.8.8.8,12345,53,,,,,
2024-01-15T10:30:03,OPNsense,3,,,01000000101,igb0,match,block,in,4,0x0,64,84,icmp,192.168.1.200,10.0.0.1,,,,,,,8,0
2024-01-15T10:30:04,OPNsense,5,,,01000000103,igb0,match,block,in,4,0x0,64,60,tcp,192.168.1.100,10.0.0.3,54323,445,S,1234567892,,65535,,
2024-01-15T10:30:05,OPNsense,5,,,01000000103,igb0,match,pass,in,4,0x0,64,60,tcp,192.168.1.50,10.0.0.1,8080,443,SA,9876543210,,65535,,
2024-01-15T10:30:06,OPNsense,8,,,01000000105,igb1,match,pass,out,4,0x0,128,120,udp,10.0.0.5,1.1.1.1,54000,53,,,,,
2024-01-15T10:30:07,OPNsense,5,,,01000000103,igb0,match,block,in,4,0x0,64,60,tcp,192.168.1.100,10.0.0.4,54324,3389,S,1234567893,,65535,,
2024-01-15T10:30:08,OPNsense,5,,,01000000103,igb0,match,block,in,4,0x0,64,60,tcp,192.168.1.100,10.0.0.5,54325,22,S,1234567894,,65535,,
2024-01-15T10:30:09,OPNsense,3,,,01000000101,igb0,match,block,in,4,0x0,64,84,icmp,192.168.1.200,10.0.0.2,,,,,,,8,0
```

- [ ] **Step 6: Install project in dev mode and verify**

```bash
cd /Users/hance/programming/r1
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest --co  # collect tests (should find 0 tests, no errors)
```

Expected: clean install, `pytest` reports "no tests ran".

- [ ] **Step 7: Commit**

```bash
git add pyproject.toml .gitignore src/ tests/__init__.py data/sample/
git commit -m "chore: project scaffolding with dependencies and sample data"
```

---

### Task 2: OPNsense Log Preprocessor

**Files:**
- Create: `src/preprocessing/parse_opnsense.py`
- Create: `tests/test_preprocessing.py`

- [ ] **Step 1: Write failing tests for the preprocessor**

Create `tests/test_preprocessing.py`:

```python
import csv
import io
from pathlib import Path

from src.preprocessing.parse_opnsense import parse_filterlog_line, convert_file


SAMPLE_TCP_LINE = (
    'Jan 15 10:30:00 OPNsense filterlog[21039]: '
    '5,,,01000000103,igb0,match,block,in,4,0x0,,64,12345,0,none,6,tcp,60,'
    '192.168.1.100,10.0.0.1,54321,443,0,S,1234567890,,65535,,mss'
)

SAMPLE_UDP_LINE = (
    'Jan 15 10:30:02 OPNsense filterlog[21039]: '
    '8,,,01000000105,igb1,match,pass,out,4,0x0,,128,23456,0,none,17,udp,76,'
    '10.0.0.5,8.8.8.8,12345,53,48'
)

SAMPLE_ICMP_LINE = (
    'Jan 15 10:30:03 OPNsense filterlog[21039]: '
    '3,,,01000000101,igb0,match,block,in,4,0x0,,64,34567,0,none,1,icmp,84,'
    '192.168.1.200,10.0.0.1,8,0'
)


class TestParseFilterlogLine:
    def test_tcp_line(self):
        row = parse_filterlog_line(SAMPLE_TCP_LINE, year=2024)
        assert row["src_ip"] == "192.168.1.100"
        assert row["dst_ip"] == "10.0.0.1"
        assert row["src_port"] == 54321
        assert row["dst_port"] == 443
        assert row["protocol"] == "tcp"
        assert row["action"] == "block"
        assert row["direction"] == "in"
        assert row["tcp_flags"] == "S"
        assert row["interface"] == "igb0"
        assert row["timestamp"] == "2024-01-15T10:30:00"

    def test_udp_line(self):
        row = parse_filterlog_line(SAMPLE_UDP_LINE, year=2024)
        assert row["src_ip"] == "10.0.0.5"
        assert row["dst_ip"] == "8.8.8.8"
        assert row["src_port"] == 12345
        assert row["dst_port"] == 53
        assert row["protocol"] == "udp"
        assert row["action"] == "pass"
        assert row["tcp_flags"] is None
        assert row["icmp_type"] is None

    def test_icmp_line(self):
        row = parse_filterlog_line(SAMPLE_ICMP_LINE, year=2024)
        assert row["src_ip"] == "192.168.1.200"
        assert row["dst_ip"] == "10.0.0.1"
        assert row["protocol"] == "icmp"
        assert row["icmp_type"] == 8
        assert row["icmp_code"] == 0
        assert row["src_port"] is None
        assert row["dst_port"] is None

    def test_malformed_line_returns_none(self):
        result = parse_filterlog_line("this is not a filterlog line", year=2024)
        assert result is None

    def test_empty_line_returns_none(self):
        result = parse_filterlog_line("", year=2024)
        assert result is None


class TestConvertFile:
    def test_convert_sample_file(self, tmp_path: Path):
        sample_input = tmp_path / "input.txt"
        sample_output = tmp_path / "output.csv"

        sample_input.write_text(
            SAMPLE_TCP_LINE + "\n" + SAMPLE_UDP_LINE + "\n" + SAMPLE_ICMP_LINE + "\n"
        )

        convert_file(sample_input, sample_output, year=2024)

        reader = csv.DictReader(sample_output.open())
        rows = list(reader)
        assert len(rows) == 3
        assert rows[0]["protocol"] == "tcp"
        assert rows[1]["protocol"] == "udp"
        assert rows[2]["protocol"] == "icmp"
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_preprocessing.py -v
```

Expected: FAIL — `ImportError: cannot import name 'parse_filterlog_line' from 'src.preprocessing.parse_opnsense'`

- [ ] **Step 3: Implement the preprocessor**

Create `src/preprocessing/parse_opnsense.py`:

```python
from __future__ import annotations

import csv
import re
from pathlib import Path

SYSLOG_RE = re.compile(
    r"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+filterlog\[\d+\]:\s+(.+)$"
)

MONTHS = {
    "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04",
    "May": "05", "Jun": "06", "Jul": "07", "Aug": "08",
    "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12",
}

CSV_HEADER = [
    "timestamp", "hostname", "rulenr", "subrulenr", "anchorname", "label",
    "interface", "reason", "action", "direction", "ip_version", "tos", "ttl",
    "packet_length", "protocol", "src_ip", "dst_ip", "src_port", "dst_port",
    "tcp_flags", "seq", "ack_number", "window", "icmp_type", "icmp_code",
]


def parse_filterlog_line(line: str, year: int = 2024) -> dict | None:
    line = line.strip()
    if not line:
        return None

    m = SYSLOG_RE.match(line)
    if not m:
        return None

    month_str, day, time_str, hostname, csv_part = m.groups()
    month = MONTHS.get(month_str)
    if not month:
        return None

    timestamp = f"{year}-{month}-{int(day):02d}T{time_str}"
    fields = csv_part.split(",")

    if len(fields) < 19:
        return None

    common = {
        "timestamp": timestamp,
        "hostname": hostname,
        "rulenr": _int_or_none(fields[0]),
        "subrulenr": fields[1] or None,
        "anchorname": fields[2] or None,
        "label": fields[3] or None,
        "interface": fields[4],
        "reason": fields[5],
        "action": fields[6],
        "direction": fields[7],
        "ip_version": _int_or_none(fields[8]),
    }

    # IPv4 fields: indices 9..18
    ipv4 = {
        "tos": fields[9] or None,
        "ttl": _int_or_none(fields[12]),
        "packet_length": _int_or_none(fields[18]),
        "protocol": fields[17],
    }

    src_ip = fields[19]
    dst_ip = fields[20]

    protocol = fields[17].lower()
    proto_fields = _parse_protocol_fields(protocol, fields, 21)

    return {**common, **ipv4, "src_ip": src_ip, "dst_ip": dst_ip, **proto_fields}


def _parse_protocol_fields(protocol: str, fields: list[str], offset: int) -> dict:
    if protocol == "tcp":
        return {
            "src_port": _int_or_none(fields[offset]) if len(fields) > offset else None,
            "dst_port": _int_or_none(fields[offset + 1]) if len(fields) > offset + 1 else None,
            "tcp_flags": fields[offset + 3] if len(fields) > offset + 3 else None,
            "seq": _int_or_none(fields[offset + 4]) if len(fields) > offset + 4 else None,
            "ack_number": fields[offset + 5] if len(fields) > offset + 5 and fields[offset + 5] else None,
            "window": _int_or_none(fields[offset + 6]) if len(fields) > offset + 6 else None,
            "icmp_type": None,
            "icmp_code": None,
        }
    elif protocol == "udp":
        return {
            "src_port": _int_or_none(fields[offset]) if len(fields) > offset else None,
            "dst_port": _int_or_none(fields[offset + 1]) if len(fields) > offset + 1 else None,
            "tcp_flags": None,
            "seq": None,
            "ack_number": None,
            "window": None,
            "icmp_type": None,
            "icmp_code": None,
        }
    elif protocol == "icmp":
        return {
            "src_port": None,
            "dst_port": None,
            "tcp_flags": None,
            "seq": None,
            "ack_number": None,
            "window": None,
            "icmp_type": _int_or_none(fields[offset]) if len(fields) > offset else None,
            "icmp_code": _int_or_none(fields[offset + 1]) if len(fields) > offset + 1 else None,
        }
    else:
        return {
            "src_port": None, "dst_port": None, "tcp_flags": None,
            "seq": None, "ack_number": None, "window": None,
            "icmp_type": None, "icmp_code": None,
        }


def _int_or_none(value: str) -> int | None:
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def convert_file(input_path: Path, output_path: Path, year: int = 2024) -> int:
    rows_written = 0
    with open(input_path) as fin, open(output_path, "w", newline="") as fout:
        writer = csv.DictWriter(fout, fieldnames=CSV_HEADER)
        writer.writeheader()
        for line in fin:
            row = parse_filterlog_line(line, year=year)
            if row is not None:
                writer.writerow({k: (row.get(k, "") or "") for k in CSV_HEADER})
                rows_written += 1
    return rows_written
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_preprocessing.py -v
```

Expected: all 6 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/preprocessing/parse_opnsense.py tests/test_preprocessing.py
git commit -m "feat: OPNsense filterlog preprocessor with TCP/UDP/ICMP support"
```

---

### Task 3: LangGraph State Schema

**Files:**
- Create: `src/agent/state.py`
- Create: `tests/test_state.py`

- [ ] **Step 1: Write failing test for state schema**

Create `tests/test_state.py`:

```python
from src.agent.state import AgentState, QueryStep, StepResult


def test_agent_state_can_be_constructed():
    state: AgentState = {
        "user_query": "find lateral movement",
        "schema_context": "Table: firewall_logs ...",
        "steps": [],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    assert state["user_query"] == "find lateral movement"
    assert state["status"] == "running"


def test_query_step_structure():
    step: QueryStep = {
        "step": 1,
        "description": "Find IPs with many distinct destinations",
        "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)",
    }
    assert step["step"] == 1


def test_step_result_structure():
    result: StepResult = {
        "step": 1,
        "sql": "SELECT src_ip FROM firewall_logs",
        "success": True,
        "data": [{"src_ip": "192.168.1.100"}],
        "error": None,
        "retries": 0,
    }
    assert result["success"] is True
    assert result["data"] is not None
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_state.py -v
```

Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement state schema**

Create `src/agent/state.py`:

```python
from __future__ import annotations

from typing import TypedDict


class QueryStep(TypedDict):
    step: int
    description: str
    hint: str


class StepResult(TypedDict):
    step: int
    sql: str
    success: bool
    data: list[dict] | None
    error: str | None
    retries: int


class AgentState(TypedDict):
    user_query: str
    schema_context: str
    steps: list[QueryStep]
    current_step_index: int
    current_sql: str
    step_results: list[StepResult]
    error_message: str
    retry_count: int
    max_retries: int
    report: str
    status: str
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_state.py -v
```

Expected: all 3 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/state.py tests/test_state.py
git commit -m "feat: LangGraph TypedDict state schema"
```

---

### Task 4: SQL Output Parser

**Files:**
- Create: `src/agent/parsers.py`
- Create: `tests/test_parsers.py`

- [ ] **Step 1: Write failing tests**

Create `tests/test_parsers.py`:

```python
import pytest
from src.agent.parsers import extract_sql, ParseError


class TestExtractSql:
    def test_extract_from_sql_code_block(self):
        text = "Here is the query:\n```sql\nSELECT * FROM firewall_logs LIMIT 10\n```\n"
        assert extract_sql(text) == "SELECT * FROM firewall_logs LIMIT 10"

    def test_extract_from_generic_code_block(self):
        text = "```\nSELECT COUNT(*) FROM firewall_logs\n```"
        assert extract_sql(text) == "SELECT COUNT(*) FROM firewall_logs"

    def test_extract_raw_sql_starting_with_select(self):
        text = "SELECT src_ip, COUNT(*) FROM firewall_logs GROUP BY src_ip"
        assert extract_sql(text) == text

    def test_extract_raw_sql_starting_with_with(self):
        text = "WITH cte AS (SELECT * FROM firewall_logs) SELECT * FROM cte"
        assert extract_sql(text) == text

    def test_multiline_sql_in_code_block(self):
        text = "```sql\nSELECT\n  src_ip,\n  COUNT(*) as cnt\nFROM firewall_logs\nGROUP BY src_ip\n```"
        result = extract_sql(text)
        assert result.startswith("SELECT")
        assert "GROUP BY" in result

    def test_rejects_non_sql_content(self):
        with pytest.raises(ParseError):
            extract_sql("I don't know how to answer that question.")

    def test_rejects_empty_string(self):
        with pytest.raises(ParseError):
            extract_sql("")

    def test_rejects_dangerous_keywords(self):
        with pytest.raises(ParseError):
            extract_sql("```sql\nDROP TABLE firewall_logs\n```")

    def test_rejects_insert_statement(self):
        with pytest.raises(ParseError):
            extract_sql("INSERT INTO firewall_logs VALUES (1,2,3)")

    def test_strips_trailing_semicolon(self):
        text = "```sql\nSELECT * FROM firewall_logs;\n```"
        assert extract_sql(text) == "SELECT * FROM firewall_logs"
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_parsers.py -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement the SQL parser**

Create `src/agent/parsers.py`:

```python
from __future__ import annotations

import re


class ParseError(Exception):
    pass


ALLOWED_STARTS = ("SELECT", "WITH", "EXPLAIN")
FORBIDDEN_KEYWORDS = ("DROP", "DELETE", "INSERT", "UPDATE", "ALTER", "CREATE", "TRUNCATE", "ATTACH")

_SQL_BLOCK_RE = re.compile(r"```sql\s*\n(.*?)```", re.DOTALL)
_GENERIC_BLOCK_RE = re.compile(r"```\s*\n?(.*?)```", re.DOTALL)


def extract_sql(text: str) -> str:
    text = text.strip()
    if not text:
        raise ParseError("Empty LLM response")

    sql = _try_sql_block(text) or _try_generic_block(text) or _try_raw_sql(text)

    if sql is None:
        raise ParseError(f"Could not extract SQL from LLM response: {text[:200]}")

    sql = sql.strip().rstrip(";").strip()
    _validate_sql(sql)
    return sql


def _try_sql_block(text: str) -> str | None:
    m = _SQL_BLOCK_RE.search(text)
    return m.group(1).strip() if m else None


def _try_generic_block(text: str) -> str | None:
    m = _GENERIC_BLOCK_RE.search(text)
    return m.group(1).strip() if m else None


def _try_raw_sql(text: str) -> str | None:
    upper = text.lstrip().upper()
    for keyword in ALLOWED_STARTS:
        if upper.startswith(keyword):
            return text.strip()
    return None


def _validate_sql(sql: str) -> None:
    upper = sql.upper()

    starts_ok = any(upper.startswith(kw) for kw in ALLOWED_STARTS)
    if not starts_ok:
        raise ParseError(f"SQL must start with one of {ALLOWED_STARTS}, got: {sql[:50]}")

    for forbidden in FORBIDDEN_KEYWORDS:
        pattern = rf"\b{forbidden}\b"
        if re.search(pattern, upper):
            raise ParseError(f"Forbidden SQL keyword detected: {forbidden}")
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_parsers.py -v
```

Expected: all 10 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/parsers.py tests/test_parsers.py
git commit -m "feat: SQL extraction parser with validation and fallback chain"
```

---

### Task 5: Prompt Templates

**Files:**
- Create: `src/agent/prompts/sql_generator.py`
- Create: `src/agent/prompts/analyst.py`

- [ ] **Step 1: Create SQL generator prompt**

Create `src/agent/prompts/sql_generator.py`:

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

DuckDB syntax hints:
- Table is pre-loaded, query directly
- Time functions: EPOCH(timestamp), DATE_TRUNC('hour', timestamp), AGE(timestamp)
- Aggregation: COUNT(*), GROUP BY, HAVING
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
"""

SQL_GENERATOR_USER_PROMPT = """\
Task: {task_description}

{prior_context}\
Generate a DuckDB SQL query to accomplish this task.
"""
```

- [ ] **Step 2: Create analyst prompt**

Create `src/agent/prompts/analyst.py`:

```python
ANALYST_SYSTEM_PROMPT = """\
You are a senior cybersecurity analyst specializing in network threat hunting.

Your task: analyze firewall log query results and produce a concise threat assessment report.

Report format (Markdown):

## Threat Analysis Report

**Risk Level:** 🔴 High | 🟡 Medium | 🟢 Low

### Summary
(1-2 sentence overview of findings)

### Findings
(Numbered list of specific observations with supporting data — IPs, ports, counts, patterns)

### Indicators of Compromise (IOCs)
(Suspicious IPs, ports, or patterns found, if any)

### Recommended Actions
(Specific, actionable steps the security team should take)

Rules:
1. Be specific — cite exact IPs, port numbers, timestamps, and counts from the data.
2. Assign risk level based on the severity and confidence of findings.
3. If the data shows no anomalies, say so clearly and assign 🟢 Low risk.
4. Never fabricate data that isn't in the query results.
5. Keep the report concise — under 500 words.
"""

ANALYST_USER_PROMPT = """\
Original hunting query: {user_query}

Query results:
{query_results}

Analyze these firewall log results and produce a threat assessment report.
"""
```

- [ ] **Step 3: Commit**

```bash
git add src/agent/prompts/sql_generator.py src/agent/prompts/analyst.py
git commit -m "feat: system prompts for SQL generator and analyst"
```

---

### Task 6: Intake Node

**Files:**
- Create: `src/agent/nodes/intake.py`
- Create: `tests/test_nodes.py`

- [ ] **Step 1: Write failing test**

Create `tests/test_nodes.py`:

```python
from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node


def _make_state(**overrides) -> AgentState:
    base: AgentState = {
        "user_query": "",
        "schema_context": "",
        "steps": [],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


class TestIntakeNode:
    def test_injects_schema_context(self):
        state = _make_state(user_query="find port scans")
        result = intake_node(state)
        assert "firewall_logs" in result["schema_context"]
        assert "src_ip" in result["schema_context"]

    def test_creates_single_step_for_mvp(self):
        state = _make_state(user_query="find lateral movement")
        result = intake_node(state)
        assert len(result["steps"]) == 1
        assert result["steps"][0]["description"] == "find lateral movement"

    def test_sets_status_running(self):
        state = _make_state(user_query="test query")
        result = intake_node(state)
        assert result["status"] == "running"

    def test_rejects_empty_query(self):
        state = _make_state(user_query="")
        result = intake_node(state)
        assert result["status"] == "failed"
        assert "empty" in result["error_message"].lower()
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_nodes.py::TestIntakeNode -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement intake node**

Create `src/agent/nodes/intake.py`:

```python
from __future__ import annotations

from src.agent.state import AgentState
from src.agent.prompts.sql_generator import SCHEMA_CONTEXT


def intake_node(state: AgentState) -> dict:
    query = state["user_query"].strip()

    if not query:
        return {
            "status": "failed",
            "error_message": "Empty query — please provide a threat hunting instruction.",
        }

    return {
        "schema_context": SCHEMA_CONTEXT,
        "steps": [{"step": 1, "description": query, "hint": ""}],
        "current_step_index": 0,
        "status": "running",
    }
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_nodes.py::TestIntakeNode -v
```

Expected: all 4 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/intake.py tests/test_nodes.py
git commit -m "feat: intake node with schema injection"
```

---

### Task 7: SQL Generator Node

**Files:**
- Create: `src/agent/nodes/sql_generator.py`
- Modify: `tests/test_nodes.py` (append new test class)
- Create: `tests/conftest.py`

- [ ] **Step 1: Create shared test fixtures**

Create `tests/conftest.py`:

```python
import pytest
from langchain_core.messages import AIMessage
from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.agent.state import AgentState


@pytest.fixture
def base_state() -> AgentState:
    return {
        "user_query": "find lateral movement",
        "schema_context": "Table: firewall_logs\nColumns: src_ip, dst_ip, ...",
        "steps": [{"step": 1, "description": "find lateral movement", "hint": ""}],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }


@pytest.fixture
def fake_sql_llm():
    return FakeListChatModel(
        responses=[
            "```sql\nSELECT src_ip, COUNT(DISTINCT dst_ip) AS targets\nFROM firewall_logs\nWHERE action = 'block'\nGROUP BY src_ip\nHAVING targets > 5\nORDER BY targets DESC\nLIMIT 500\n```"
        ]
    )


@pytest.fixture
def fake_analyst_llm():
    return FakeListChatModel(
        responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nIP 192.168.1.100 attempted connections to 8 distinct internal hosts.\n\n### Findings\n1. Source IP 192.168.1.100 targeted ports 445 and 3389.\n\n### Recommended Actions\n- Isolate 192.168.1.100 for investigation."
        ]
    )
```

- [ ] **Step 2: Write failing test for sql_generator node**

Append to `tests/test_nodes.py`:

```python
from src.agent.nodes.sql_generator import make_sql_generator_node


class TestSqlGeneratorNode:
    def test_generates_sql_and_stores_in_state(self, base_state, fake_sql_llm):
        node = make_sql_generator_node(fake_sql_llm)
        result = node(base_state)
        assert "SELECT" in result["current_sql"]
        assert "firewall_logs" in result["current_sql"]

    def test_sql_is_cleaned(self, base_state, fake_sql_llm):
        node = make_sql_generator_node(fake_sql_llm)
        result = node(base_state)
        assert not result["current_sql"].startswith("```")
```

- [ ] **Step 3: Run tests to verify they fail**

```bash
pytest tests/test_nodes.py::TestSqlGeneratorNode -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 4: Implement sql_generator node**

Create `src/agent/nodes/sql_generator.py`:

```python
from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.parsers import extract_sql, ParseError
from src.agent.prompts.sql_generator import (
    SQL_GENERATOR_SYSTEM_PROMPT,
    SQL_GENERATOR_USER_PROMPT,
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

        system = SQL_GENERATOR_SYSTEM_PROMPT.format(schema_context=state["schema_context"])
        user = SQL_GENERATOR_USER_PROMPT.format(
            task_description=step["description"],
            prior_context=prior_context,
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

- [ ] **Step 5: Run tests to verify they pass**

```bash
pytest tests/test_nodes.py::TestSqlGeneratorNode -v
```

Expected: all 2 tests PASS.

- [ ] **Step 6: Commit**

```bash
git add src/agent/nodes/sql_generator.py tests/test_nodes.py tests/conftest.py
git commit -m "feat: SQL generator node with LLM integration and output parsing"
```

---

### Task 8: Local DuckDB Executor Node

**Files:**
- Create: `src/agent/nodes/executor.py`
- Modify: `tests/test_nodes.py` (append new test class)

- [ ] **Step 1: Write failing tests**

Append to `tests/test_nodes.py`:

```python
import csv
from pathlib import Path

from src.agent.nodes.executor import make_executor_node


class TestExecutorNode:
    def _write_sample_csv(self, path: Path):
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

    def test_executes_sql_and_returns_results(self, base_state, tmp_path):
        csv_path = tmp_path / "logs.csv"
        self._write_sample_csv(csv_path)

        node = make_executor_node(str(tmp_path))
        state = {**base_state, "current_sql": "SELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip"}
        result = node(state)

        assert result["step_results"][0]["success"] is True
        assert len(result["step_results"][0]["data"]) == 1
        assert result["step_results"][0]["data"][0]["src_ip"] == "192.168.1.100"
        assert result["step_results"][0]["data"][0]["cnt"] == 2

    def test_returns_error_on_bad_sql(self, base_state, tmp_path):
        csv_path = tmp_path / "logs.csv"
        self._write_sample_csv(csv_path)

        node = make_executor_node(str(tmp_path))
        state = {**base_state, "current_sql": "SELECT nonexistent_column FROM firewall_logs"}
        result = node(state)

        assert result["step_results"][0]["success"] is False
        assert result["step_results"][0]["error"] is not None

    def test_enforces_row_limit(self, base_state, tmp_path):
        csv_path = tmp_path / "logs.csv"
        self._write_sample_csv(csv_path)

        node = make_executor_node(str(tmp_path), max_rows=1)
        state = {**base_state, "current_sql": "SELECT * FROM firewall_logs"}
        result = node(state)

        assert result["step_results"][0]["success"] is True
        assert len(result["step_results"][0]["data"]) <= 1
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_nodes.py::TestExecutorNode -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement executor node**

Create `src/agent/nodes/executor.py`:

```python
from __future__ import annotations

import json
import duckdb

from src.agent.state import AgentState, StepResult


ROW_LIMIT = 500


def make_executor_node(data_dir: str, max_rows: int = ROW_LIMIT):
    def node(state: AgentState) -> dict:
        sql = state["current_sql"]
        step_index = state["current_step_index"]
        existing_results = list(state["step_results"])

        try:
            conn = duckdb.connect(":memory:")
            conn.execute(f"""
                CREATE TABLE firewall_logs AS
                SELECT * FROM read_csv_auto('{data_dir}/*.csv', header=true)
            """)

            result = conn.execute(sql)
            columns = [desc[0] for desc in result.description]
            rows = result.fetchmany(max_rows)
            data = [dict(zip(columns, row)) for row in rows]

            for record in data:
                for k, v in record.items():
                    if not isinstance(v, (str, int, float, bool, type(None))):
                        record[k] = str(v)

            conn.close()

            step_result: StepResult = {
                "step": step_index + 1,
                "sql": sql,
                "success": True,
                "data": data,
                "error": None,
                "retries": state["retry_count"],
            }
            existing_results.append(step_result)

            return {
                "step_results": existing_results,
                "error_message": "",
            }

        except Exception as e:
            error_lines = str(e).strip().split("\n")
            truncated = "\n".join(error_lines[-5:])

            step_result: StepResult = {
                "step": step_index + 1,
                "sql": sql,
                "success": False,
                "data": None,
                "error": truncated,
                "retries": state["retry_count"],
            }
            existing_results.append(step_result)

            return {
                "step_results": existing_results,
                "error_message": truncated,
            }

    return node
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_nodes.py::TestExecutorNode -v
```

Expected: all 3 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/executor.py tests/test_nodes.py
git commit -m "feat: local DuckDB executor node with error handling and row limit"
```

---

### Task 9: Analyst Node

**Files:**
- Create: `src/agent/nodes/analyst.py`
- Modify: `tests/test_nodes.py` (append new test class)

- [ ] **Step 1: Write failing tests**

Append to `tests/test_nodes.py`:

```python
from src.agent.nodes.analyst import make_analyst_node


class TestAnalystNode:
    def test_generates_report_from_results(self, base_state, fake_analyst_llm):
        state = {
            **base_state,
            "step_results": [
                {
                    "step": 1,
                    "sql": "SELECT src_ip FROM firewall_logs",
                    "success": True,
                    "data": [{"src_ip": "192.168.1.100", "targets": 8}],
                    "error": None,
                    "retries": 0,
                }
            ],
        }
        node = make_analyst_node(fake_analyst_llm)
        result = node(state)

        assert "Threat Analysis Report" in result["report"]
        assert result["status"] == "success"

    def test_handles_empty_results(self, base_state, fake_analyst_llm):
        state = {
            **base_state,
            "step_results": [
                {
                    "step": 1,
                    "sql": "SELECT src_ip FROM firewall_logs WHERE 1=0",
                    "success": True,
                    "data": [],
                    "error": None,
                    "retries": 0,
                }
            ],
        }
        node = make_analyst_node(fake_analyst_llm)
        result = node(state)
        assert result["status"] == "success"

    def test_handles_all_failed_steps(self, base_state, fake_analyst_llm):
        state = {
            **base_state,
            "step_results": [
                {
                    "step": 1,
                    "sql": "BAD SQL",
                    "success": False,
                    "data": None,
                    "error": "syntax error",
                    "retries": 3,
                }
            ],
        }
        node = make_analyst_node(fake_analyst_llm)
        result = node(state)
        assert result["status"] == "success"
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_nodes.py::TestAnalystNode -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement analyst node**

Create `src/agent/nodes/analyst.py`:

```python
from __future__ import annotations

import json

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.prompts.analyst import ANALYST_SYSTEM_PROMPT, ANALYST_USER_PROMPT


MAX_RESULT_CHARS = 8000


def make_analyst_node(llm: BaseChatModel):
    def node(state: AgentState) -> dict:
        results_text = _format_results(state["step_results"])

        user = ANALYST_USER_PROMPT.format(
            user_query=state["user_query"],
            query_results=results_text,
        )

        response = llm.invoke([
            SystemMessage(content=ANALYST_SYSTEM_PROMPT),
            HumanMessage(content=user),
        ])

        return {
            "report": response.content,
            "status": "success",
        }

    return node


def _format_results(step_results: list[dict]) -> str:
    parts = []
    for r in step_results:
        header = f"### Step {r['step']}"
        sql_line = f"SQL: {r['sql']}"

        if not r["success"]:
            parts.append(f"{header}\n{sql_line}\nStatus: FAILED — {r['error']}")
            continue

        data = r["data"] or []
        if not data:
            parts.append(f"{header}\n{sql_line}\nStatus: SUCCESS — 0 rows returned")
            continue

        data_str = json.dumps(data[:50], indent=2, default=str)
        if len(data_str) > MAX_RESULT_CHARS:
            data_str = data_str[:MAX_RESULT_CHARS] + "\n... (truncated)"

        row_count = len(data)
        parts.append(f"{header}\n{sql_line}\nStatus: SUCCESS — {row_count} rows\n\n{data_str}")

    return "\n\n".join(parts)
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_nodes.py::TestAnalystNode -v
```

Expected: all 3 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/analyst.py tests/test_nodes.py
git commit -m "feat: analyst node generates threat reports from query results"
```

---

### Task 10: LangGraph Graph Wiring

**Files:**
- Create: `src/agent/graph.py`
- Create: `tests/test_graph.py`

- [ ] **Step 1: Write failing integration test**

Create `tests/test_graph.py`:

```python
import csv
from pathlib import Path

from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.agent.graph import build_graph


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
        {
            "timestamp": "2024-01-15T10:30:02",
            "hostname": "OPNsense",
            "rulenr": "8",
            "subrulenr": "",
            "anchorname": "",
            "label": "",
            "interface": "igb1",
            "reason": "match",
            "action": "pass",
            "direction": "out",
            "ip_version": "4",
            "tos": "0x0",
            "ttl": "128",
            "packet_length": "76",
            "protocol": "udp",
            "src_ip": "10.0.0.5",
            "dst_ip": "8.8.8.8",
            "src_port": "12345",
            "dst_port": "53",
            "tcp_flags": "",
            "seq": "",
            "ack_number": "",
            "window": "",
            "icmp_type": "",
            "icmp_code": "",
        },
    ]
    header = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


class TestGraphEndToEnd:
    def test_full_pipeline(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        sql_llm = FakeListChatModel(
            responses=[
                "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip ORDER BY cnt DESC LIMIT 500\n```"
            ]
        )
        analyst_llm = FakeListChatModel(
            responses=[
                "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nIP 192.168.1.100 generated the most blocked traffic.\n\n### Findings\n1. 192.168.1.100 had 2 blocked connections.\n\n### Recommended Actions\n- Investigate 192.168.1.100."
            ]
        )

        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
        )

        result = graph.invoke({
            "user_query": "find the most active blocked IPs",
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
        assert "Threat Analysis Report" in result["report"]
        assert len(result["step_results"]) == 1
        assert result["step_results"][0]["success"] is True

    def test_handles_failed_sql(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        sql_llm = FakeListChatModel(
            responses=["```sql\nSELECT nonexistent FROM firewall_logs\n```"]
        )
        analyst_llm = FakeListChatModel(
            responses=["## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nQuery failed.\n\n### Recommended Actions\n- Retry with corrected query."]
        )

        graph = build_graph(
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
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
        assert result["step_results"][0]["success"] is False
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_graph.py -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement graph wiring**

Create `src/agent/graph.py`:

```python
from __future__ import annotations

from langgraph.graph import StateGraph, END

from langchain_core.language_models import BaseChatModel

from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node
from src.agent.nodes.sql_generator import make_sql_generator_node
from src.agent.nodes.executor import make_executor_node
from src.agent.nodes.analyst import make_analyst_node


def build_graph(
    sql_llm: BaseChatModel,
    analyst_llm: BaseChatModel,
    data_dir: str,
    max_rows: int = 500,
):
    graph = StateGraph(AgentState)

    graph.add_node("intake", intake_node)
    graph.add_node("sql_generator", make_sql_generator_node(sql_llm))
    graph.add_node("executor", make_executor_node(data_dir, max_rows=max_rows))
    graph.add_node("analyst", make_analyst_node(analyst_llm))

    graph.set_entry_point("intake")

    graph.add_conditional_edges(
        "intake",
        _route_after_intake,
        {"continue": "sql_generator", "end": END},
    )
    graph.add_edge("sql_generator", "executor")
    graph.add_edge("executor", "analyst")
    graph.add_edge("analyst", END)

    return graph.compile()


def _route_after_intake(state: AgentState) -> str:
    if state.get("status") == "failed":
        return "end"
    return "continue"
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_graph.py -v
```

Expected: all 2 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/graph.py tests/test_graph.py
git commit -m "feat: LangGraph pipeline wiring (intake → sql_gen → executor → analyst)"
```

---

### Task 11: CLI Interface

**Files:**
- Create: `src/cli.py`

- [ ] **Step 1: Implement CLI**

Create `src/cli.py`:

```python
from __future__ import annotations

import argparse
import os
import sys

from langchain_anthropic import ChatAnthropic

from src.agent.graph import build_graph


def main():
    parser = argparse.ArgumentParser(
        description="Threat Hunting Agent — analyze OPNsense firewall logs with AI"
    )
    parser.add_argument("query", nargs="?", help="Natural language threat hunting query")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("HUNT_DATA_DIR", "data/logs"),
        help="Directory containing processed CSV log files (default: data/logs)",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("HUNT_MODEL", "claude-sonnet-4-20250514"),
        help="Claude model to use (default: claude-sonnet-4-20250514)",
    )
    args = parser.parse_args()

    if not args.query:
        args.query = input("Enter threat hunting query: ").strip()
        if not args.query:
            print("Error: empty query", file=sys.stderr)
            sys.exit(1)

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print("Error: set ANTHROPIC_API_KEY environment variable", file=sys.stderr)
        sys.exit(1)

    llm = ChatAnthropic(model=args.model, api_key=api_key, max_tokens=4096)

    graph = build_graph(
        sql_llm=llm,
        analyst_llm=llm,
        data_dir=args.data_dir,
    )

    print(f"Analyzing: {args.query}")
    print(f"Data directory: {args.data_dir}")
    print("-" * 60)

    initial_state = {
        "user_query": args.query,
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

    result = graph.invoke(initial_state)

    if result["status"] == "failed":
        print(f"\nAnalysis failed: {result['error_message']}", file=sys.stderr)
        sys.exit(1)

    for sr in result["step_results"]:
        status = "OK" if sr["success"] else "FAILED"
        print(f"\nStep {sr['step']}: {status}")
        print(f"  SQL: {sr['sql'][:100]}...")
        if sr["success"]:
            print(f"  Rows returned: {len(sr['data'] or [])}")
        else:
            print(f"  Error: {sr['error']}")

    print("\n" + "=" * 60)
    print(result["report"])


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: Verify CLI loads without errors (no API key needed)**

```bash
python -c "from src.cli import main; print('CLI module loads OK')"
```

Expected: prints "CLI module loads OK"

- [ ] **Step 3: Run full test suite**

```bash
pytest tests/ -v
```

Expected: ALL tests pass (preprocessing: 6, state: 3, parsers: 10, nodes: 12, graph: 2 = ~33 tests).

- [ ] **Step 4: Commit**

```bash
git add src/cli.py
git commit -m "feat: CLI entry point for threat hunting agent"
```

---

### Task 12: End-to-End Smoke Test with Sample Data

**Files:**
- No new files — uses existing sample data and preprocessor

- [ ] **Step 1: Preprocess sample data to CSV**

```bash
python -c "
from src.preprocessing.parse_opnsense import convert_file
from pathlib import Path
Path('data/logs').mkdir(parents=True, exist_ok=True)
n = convert_file(Path('data/sample/raw_filterlog.txt'), Path('data/logs/sample.csv'), year=2024)
print(f'Converted {n} rows to data/logs/sample.csv')
"
```

Expected: `Converted 10 rows to data/logs/sample.csv`

- [ ] **Step 2: Verify DuckDB can load the CSV**

```bash
python -c "
import duckdb
conn = duckdb.connect(':memory:')
conn.execute(\"CREATE TABLE firewall_logs AS SELECT * FROM read_csv_auto('data/logs/*.csv', header=true)\")
result = conn.execute('SELECT COUNT(*) FROM firewall_logs').fetchone()
print(f'Loaded {result[0]} rows into DuckDB')
result2 = conn.execute('SELECT action, COUNT(*) as cnt FROM firewall_logs GROUP BY action').fetchall()
for row in result2:
    print(f'  {row[0]}: {row[1]}')
"
```

Expected:
```
Loaded 10 rows into DuckDB
  block: 7
  pass: 3
```

- [ ] **Step 3: Run full test suite one final time**

```bash
pytest tests/ -v --tb=short
```

Expected: ALL tests pass.

- [ ] **Step 4: Final commit**

Note: `data/logs/` is in `.gitignore` (generated output). Only the raw sample data in `data/sample/` is tracked in git. No additional commit needed — Phase 1 MVP is complete.

---

## Phase 1 Summary

After completing all 12 tasks, you have:

1. **OPNsense log preprocessor** — converts raw filterlog syslog to unified CSV
2. **LangGraph state schema** — TypedDict with all fields for the full pipeline
3. **SQL output parser** — extracts and validates SQL from LLM markdown responses
4. **4 pipeline nodes** — intake, sql_generator, executor (local DuckDB), analyst
5. **LangGraph wiring** — linear flow: intake → sql_generator → executor → analyst
6. **CLI interface** — `hunt "find lateral movement"` runs the full pipeline
7. **33+ unit and integration tests** — all passing

**What's NOT in Phase 1 (deferred to later phases):**
- Docker sandbox execution (Phase 2)
- Error handler + retry feedback loop (Phase 2)
- Multi-step planner node (Phase 3)
- Web UI with SSE streaming (Phase 4)

**Next:** Create Phase 2 plan for Docker sandbox integration and the error handling feedback loop.
