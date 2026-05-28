# Phase 3: Multi-Step Planner — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a planner node that decomposes complex threat hunting queries into 1-5 analysis steps, with step iteration logic so each step gets its own SQL generation + execution cycle.

**Architecture:** A new planner node (LLM call) sits between intake and sql_generator, producing a `steps` list via JSON parsing. After each executor success, a step_router node increments the step index and resets retry state, routing back to sql_generator for the next step. Only after all steps complete does the analyst run.

**Tech Stack:** LangGraph conditional edges, existing FakeListChatModel for testing, JSON parsing

---

## File Map

| Action | File | Responsibility |
|--------|------|----------------|
| Modify | `src/agent/parsers.py` | Add `extract_json()` function |
| Create | `src/agent/prompts/planner.py` | Planner system + user prompts |
| Create | `src/agent/nodes/planner.py` | Planner node — LLM decomposes query into steps |
| Create | `src/agent/nodes/step_router.py` | Step router — increment index, reset retry state |
| Modify | `src/agent/nodes/intake.py` | Remove step creation (planner takes over) |
| Modify | `src/agent/graph.py` | Add planner, step_router, update routing |
| Modify | `tests/test_parsers.py` | Add extract_json tests |
| Create | `tests/test_planner.py` | Planner node tests |
| Create | `tests/test_step_router.py` | Step router tests |
| Modify | `tests/test_nodes.py` | Update intake tests (no step creation) |
| Modify | `tests/test_graph.py` | Add planner_llm, multi-step integration tests |
| Modify | `tests/conftest.py` | Add fake_planner_llm fixture |

---

### Task 1: JSON Parser (`extract_json`)

**Files:**
- Modify: `src/agent/parsers.py`
- Modify: `tests/test_parsers.py`

- [ ] **Step 1: Write failing tests**

Append to `tests/test_parsers.py`:

```python
from src.agent.parsers import extract_json


class TestExtractJson:
    def test_extract_from_json_code_block(self):
        text = '```json\n[{"description": "find blocked IPs", "hint": "GROUP BY"}]\n```'
        result = extract_json(text)
        assert len(result) == 1
        assert result[0]["description"] == "find blocked IPs"
        assert result[0]["hint"] == "GROUP BY"

    def test_extract_from_generic_code_block(self):
        text = '```\n[{"description": "step one"}]\n```'
        result = extract_json(text)
        assert len(result) == 1
        assert result[0]["description"] == "step one"

    def test_extract_raw_json(self):
        text = '[{"description": "only step", "hint": ""}]'
        result = extract_json(text)
        assert len(result) == 1

    def test_renumbers_steps(self):
        text = '[{"step": 99, "description": "first"}, {"step": 99, "description": "second"}]'
        result = extract_json(text)
        assert result[0]["step"] == 1
        assert result[1]["step"] == 2

    def test_fills_missing_hint(self):
        text = '[{"description": "no hint step"}]'
        result = extract_json(text)
        assert result[0]["hint"] == ""

    def test_truncates_to_max_5_steps(self):
        steps = [{"description": f"step {i}"} for i in range(8)]
        import json
        text = json.dumps(steps)
        result = extract_json(text)
        assert len(result) == 5

    def test_rejects_non_array(self):
        with pytest.raises(ParseError):
            extract_json('{"description": "not an array"}')

    def test_rejects_missing_description(self):
        with pytest.raises(ParseError):
            extract_json('[{"hint": "no description field"}]')

    def test_rejects_empty_array(self):
        with pytest.raises(ParseError):
            extract_json('[]')

    def test_rejects_unparseable(self):
        with pytest.raises(ParseError):
            extract_json('This is not JSON at all')
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_parsers.py::TestExtractJson -v
```

Expected: FAIL — `ImportError: cannot import name 'extract_json'`

- [ ] **Step 3: Implement extract_json**

Add to `src/agent/parsers.py` after the existing imports:

```python
import json

_JSON_BLOCK_RE = re.compile(r"```json\s*\n(.*?)```", re.DOTALL)

MAX_STEPS = 5
```

Add after `_validate_sql`:

```python
def extract_json(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        raise ParseError("Empty LLM response")

    raw = _try_json_block(text) or _try_generic_json_block(text) or _try_raw_json(text)

    if raw is None:
        raise ParseError(f"Could not extract JSON from LLM response: {text[:200]}")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ParseError(f"Invalid JSON: {e}") from e

    _validate_steps(data)

    steps = data[:MAX_STEPS]
    for i, step in enumerate(steps):
        step["step"] = i + 1
        step.setdefault("hint", "")

    return steps


def _try_json_block(text: str) -> str | None:
    m = _JSON_BLOCK_RE.search(text)
    return m.group(1).strip() if m else None


def _try_generic_json_block(text: str) -> str | None:
    m = _GENERIC_BLOCK_RE.search(text)
    if m:
        content = m.group(1).strip()
        if content.startswith("["):
            return content
    return None


def _try_raw_json(text: str) -> str | None:
    if text.lstrip().startswith("["):
        return text.strip()
    return None


def _validate_steps(data: object) -> None:
    if not isinstance(data, list):
        raise ParseError("Expected JSON array of steps")

    if len(data) == 0:
        raise ParseError("Empty steps array")

    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ParseError(f"Step {i} is not a JSON object")
        if "description" not in item or not isinstance(item["description"], str):
            raise ParseError(f"Step {i} missing 'description' string field")
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_parsers.py -v
```

Expected: all tests PASS (10 existing + 10 new = 20).

- [ ] **Step 5: Commit**

```bash
git add src/agent/parsers.py tests/test_parsers.py
git commit -m "feat: extract_json parser for planner step decomposition"
```

---

### Task 2: Planner Prompts + Node

**Files:**
- Create: `src/agent/prompts/planner.py`
- Create: `src/agent/nodes/planner.py`
- Create: `tests/test_planner.py`

- [ ] **Step 1: Write failing tests**

Create `tests/test_planner.py`:

```python
from langchain_core.language_models.fake_chat_models import FakeListChatModel

from src.agent.nodes.planner import make_planner_node


def _make_state(**overrides):
    base = {
        "user_query": "find lateral movement",
        "schema_context": "Table: firewall_logs\nColumns: src_ip, dst_ip, ...",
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


VALID_2_STEP_RESPONSE = """\
```json
[
  {"step": 1, "description": "Find IPs connecting to many distinct internal hosts", "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)"},
  {"step": 2, "description": "Check time distribution of those connections", "hint": "DATE_TRUNC, time series"}
]
```"""

VALID_1_STEP_RESPONSE = """\
```json
[{"description": "Count blocked connections by source IP", "hint": "GROUP BY src_ip"}]
```"""

INVALID_JSON_RESPONSE = "I'll analyze the firewall logs for lateral movement patterns."


class TestPlannerNode:
    def test_creates_multi_step_plan(self):
        llm = FakeListChatModel(responses=[VALID_2_STEP_RESPONSE])
        node = make_planner_node(llm)
        result = node(_make_state())

        assert len(result["steps"]) == 2
        assert result["steps"][0]["step"] == 1
        assert result["steps"][1]["step"] == 2
        assert "IPs" in result["steps"][0]["description"]

    def test_creates_single_step_plan(self):
        llm = FakeListChatModel(responses=[VALID_1_STEP_RESPONSE])
        node = make_planner_node(llm)
        result = node(_make_state())

        assert len(result["steps"]) == 1
        assert result["steps"][0]["step"] == 1

    def test_fallback_on_invalid_json(self):
        llm = FakeListChatModel(responses=[INVALID_JSON_RESPONSE])
        node = make_planner_node(llm)
        state = _make_state(user_query="find port scans")
        result = node(state)

        assert len(result["steps"]) == 1
        assert result["steps"][0]["description"] == "find port scans"
        assert result["steps"][0]["hint"] == ""

    def test_renumbers_steps(self):
        response = '[{"step": 5, "description": "a"}, {"step": 10, "description": "b"}]'
        llm = FakeListChatModel(responses=[response])
        node = make_planner_node(llm)
        result = node(_make_state())

        assert result["steps"][0]["step"] == 1
        assert result["steps"][1]["step"] == 2

    def test_prompt_includes_schema_context(self):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[VALID_1_STEP_RESPONSE])
        node = make_planner_node(llm)
        node(_make_state())

        system_msg = captured_messages[0].content
        assert "firewall_logs" in system_msg

    def test_prompt_includes_user_query(self):
        captured_messages = []

        class CaptureLLM(FakeListChatModel):
            def invoke(self, messages, **kwargs):
                captured_messages.extend(messages)
                return super().invoke(messages, **kwargs)

        llm = CaptureLLM(responses=[VALID_1_STEP_RESPONSE])
        node = make_planner_node(llm)
        node(_make_state(user_query="detect C2 beaconing"))

        user_msg = captured_messages[-1].content
        assert "C2 beaconing" in user_msg
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_planner.py -v
```

Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create planner prompts**

Create `src/agent/prompts/planner.py`:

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
4. Keep it focused — 1-3 steps for simple queries, up to 5 for complex investigations.
5. Each step should answer a specific question that builds toward the overall analysis.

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

- [ ] **Step 4: Create planner node**

Create `src/agent/nodes/planner.py`:

```python
from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from src.agent.state import AgentState
from src.agent.parsers import extract_json, ParseError
from src.agent.prompts.planner import PLANNER_SYSTEM_PROMPT, PLANNER_USER_PROMPT


def make_planner_node(llm: BaseChatModel):
    def node(state: AgentState) -> dict:
        system = PLANNER_SYSTEM_PROMPT.format(schema_context=state["schema_context"])
        user = PLANNER_USER_PROMPT.format(user_query=state["user_query"])

        response = llm.invoke([SystemMessage(content=system), HumanMessage(content=user)])

        try:
            steps = extract_json(response.content)
        except ParseError:
            steps = [{"step": 1, "description": state["user_query"], "hint": ""}]

        return {"steps": steps}

    return node
```

- [ ] **Step 5: Run tests to verify they pass**

```bash
pytest tests/test_planner.py -v
```

Expected: all 6 tests PASS.

- [ ] **Step 6: Commit**

```bash
git add src/agent/prompts/planner.py src/agent/nodes/planner.py tests/test_planner.py
git commit -m "feat: planner node with LLM step decomposition and fallback"
```

---

### Task 3: Step Router

**Files:**
- Create: `src/agent/nodes/step_router.py`
- Create: `tests/test_step_router.py`

- [ ] **Step 1: Write failing tests**

Create `tests/test_step_router.py`:

```python
from src.agent.nodes.step_router import step_router_node


def _make_state(**overrides):
    base = {
        "user_query": "find threats",
        "schema_context": "",
        "steps": [
            {"step": 1, "description": "step one", "hint": ""},
            {"step": 2, "description": "step two", "hint": ""},
            {"step": 3, "description": "step three", "hint": ""},
        ],
        "current_step_index": 0,
        "current_sql": "SELECT src_ip FROM firewall_logs",
        "step_results": [{"step": 1, "sql": "...", "success": True, "data": [], "error": None, "retries": 0}],
        "error_message": "",
        "retry_count": 1,
        "max_retries": 3,
        "report": "",
        "status": "running",
    }
    base.update(overrides)
    return base


class TestStepRouterNode:
    def test_increments_step_index(self):
        state = _make_state(current_step_index=0)
        result = step_router_node(state)
        assert result["current_step_index"] == 1

    def test_resets_retry_count(self):
        state = _make_state(retry_count=2)
        result = step_router_node(state)
        assert result["retry_count"] == 0

    def test_clears_error_message(self):
        state = _make_state(error_message="some old error")
        result = step_router_node(state)
        assert result["error_message"] == ""

    def test_clears_current_sql(self):
        state = _make_state(current_sql="SELECT old FROM firewall_logs")
        result = step_router_node(state)
        assert result["current_sql"] == ""

    def test_increments_past_last_step(self):
        state = _make_state(current_step_index=2)  # 3 steps, index 2 is last
        result = step_router_node(state)
        assert result["current_step_index"] == 3  # past end — routing sends to analyst
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_step_router.py -v
```

Expected: FAIL — `ImportError`

- [ ] **Step 3: Implement step router**

Create `src/agent/nodes/step_router.py`:

```python
from __future__ import annotations

from src.agent.state import AgentState


def step_router_node(state: AgentState) -> dict:
    return {
        "current_step_index": state["current_step_index"] + 1,
        "retry_count": 0,
        "error_message": "",
        "current_sql": "",
    }
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_step_router.py -v
```

Expected: all 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/step_router.py tests/test_step_router.py
git commit -m "feat: step router node for multi-step iteration"
```

---

### Task 4: Intake Node Update

**Files:**
- Modify: `src/agent/nodes/intake.py`
- Modify: `tests/test_nodes.py`

- [ ] **Step 1: Update intake tests**

Replace the full content of `tests/test_nodes.py` with:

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

    def test_does_not_create_steps(self):
        state = _make_state(user_query="find lateral movement")
        result = intake_node(state)
        assert "steps" not in result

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

- [ ] **Step 2: Run tests to see which fail**

```bash
pytest tests/test_nodes.py -v
```

Expected: `test_does_not_create_steps` FAILS (intake still creates steps); others pass.

- [ ] **Step 3: Update intake node**

Replace `src/agent/nodes/intake.py` with:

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
        "status": "running",
    }
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_nodes.py -v
```

Expected: all 4 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/agent/nodes/intake.py tests/test_nodes.py
git commit -m "refactor: intake no longer creates steps (planner takes over)"
```

---

### Task 5: Graph Wiring + Integration Tests

**Files:**
- Modify: `src/agent/graph.py`
- Modify: `tests/test_graph.py`
- Modify: `tests/conftest.py`

- [ ] **Step 1: Add fake_planner_llm fixture**

Append to `tests/conftest.py`:

```python
@pytest.fixture
def fake_planner_llm():
    return FakeListChatModel(
        responses=[
            '```json\n[{"description": "find lateral movement", "hint": "GROUP BY src_ip, COUNT(DISTINCT dst_ip)"}]\n```'
        ]
    )
```

- [ ] **Step 2: Update existing graph tests and add multi-step tests**

Replace `tests/test_graph.py` with:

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


def _initial_state(query="find blocked IPs"):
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


class TestGraphEndToEnd:
    def test_full_pipeline_single_step(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "find most active blocked IPs", "hint": "GROUP BY src_ip"}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip ORDER BY cnt DESC LIMIT 500\n```"
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nIP 192.168.1.100 generated the most blocked traffic.\n\n### Findings\n1. 192.168.1.100 had 2 blocked connections.\n\n### Recommended Actions\n- Investigate 192.168.1.100."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("find the most active blocked IPs"))

        assert result["status"] == "success"
        assert "Threat Analysis Report" in result["report"]
        assert len(result["step_results"]) == 1
        assert result["step_results"][0]["success"] is True

    def test_handles_failed_sql_exhausts_retries(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "test query", "hint": ""}]\n```'
        ])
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
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("test bad query"))

        assert result["status"] == "success"
        assert all(not sr["success"] for sr in result["step_results"])


class TestGraphRetryLoop:
    def test_retry_on_failure_then_success(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "find blocked IPs", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT nonexistent_col FROM firewall_logs\n```",
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nAnalysis complete."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("find blocked IPs"))

        assert result["status"] == "success"
        assert result["retry_count"] >= 1
        assert len(result["step_results"]) == 2
        assert result["step_results"][0]["success"] is False
        assert result["step_results"][1]["success"] is True

    def test_gives_up_after_max_retries(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "test retries", "hint": ""}]\n```'
        ])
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
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("test max retries"))

        assert result["status"] == "success"
        assert result["retry_count"] >= 3
        assert all(not sr["success"] for sr in result["step_results"])


class TestGraphMultiStep:
    def test_two_step_success(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "count blocked by src_ip", "hint": "GROUP BY"}, {"description": "check port distribution", "hint": "GROUP BY dst_port"}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs WHERE action='block' GROUP BY src_ip LIMIT 500\n```",
            "```sql\nSELECT dst_port, COUNT(*) AS cnt FROM firewall_logs WHERE action='block' GROUP BY dst_port LIMIT 500\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟡 Medium\n\n### Summary\nMulti-step analysis complete."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("analyze blocked traffic"))

        assert result["status"] == "success"
        assert len(result["step_results"]) == 2
        assert result["step_results"][0]["success"] is True
        assert result["step_results"][1]["success"] is True
        assert result["current_step_index"] == 2

    def test_second_step_fails_stops_pipeline(self, tmp_path):
        csv_path = tmp_path / "logs.csv"
        _write_sample_csv(csv_path)

        planner_llm = FakeListChatModel(responses=[
            '```json\n[{"description": "step one", "hint": ""}, {"description": "step two", "hint": ""}]\n```'
        ])
        sql_llm = FakeListChatModel(responses=[
            "```sql\nSELECT src_ip, COUNT(*) AS cnt FROM firewall_logs GROUP BY src_ip LIMIT 500\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
            "```sql\nSELECT bad_col FROM firewall_logs\n```",
        ])
        analyst_llm = FakeListChatModel(responses=[
            "## Threat Analysis Report\n\n**Risk Level:** 🟢 Low\n\n### Summary\nStep 1 succeeded, step 2 failed."
        ])

        graph = build_graph(
            planner_llm=planner_llm,
            sql_llm=sql_llm,
            analyst_llm=analyst_llm,
            data_dir=str(tmp_path),
            use_docker=False,
        )

        result = graph.invoke(_initial_state("multi-step with failure"))

        assert result["status"] == "success"
        assert result["step_results"][0]["success"] is True
        # Step 2 failed after retries — analyst still runs
        failed_results = [sr for sr in result["step_results"] if not sr["success"]]
        assert len(failed_results) >= 1
```

- [ ] **Step 3: Run tests to see them fail**

```bash
pytest tests/test_graph.py -v
```

Expected: FAIL — `build_graph() got an unexpected keyword argument 'planner_llm'`

- [ ] **Step 4: Update graph.py**

Replace `src/agent/graph.py` with:

```python
from __future__ import annotations

from langgraph.graph import StateGraph, END

from langchain_core.language_models import BaseChatModel

from src.agent.state import AgentState
from src.agent.nodes.intake import intake_node
from src.agent.nodes.planner import make_planner_node
from src.agent.nodes.sql_generator import make_sql_generator_node
from src.agent.nodes.executor import make_executor_node
from src.agent.nodes.docker_executor import make_docker_executor_node
from src.agent.nodes.error_handler import error_handler_node
from src.agent.nodes.step_router import step_router_node
from src.agent.nodes.analyst import make_analyst_node


def build_graph(
    planner_llm: BaseChatModel,
    sql_llm: BaseChatModel,
    analyst_llm: BaseChatModel,
    data_dir: str,
    max_rows: int = 500,
    use_docker: bool = True,
    docker_image: str = "threat-hunter-sandbox",
):
    graph = StateGraph(AgentState)

    graph.add_node("intake", intake_node)
    graph.add_node("planner", make_planner_node(planner_llm))
    graph.add_node("sql_generator", make_sql_generator_node(sql_llm))

    if use_docker:
        graph.add_node("executor", make_docker_executor_node(
            data_dir, max_rows=max_rows, image=docker_image,
        ))
    else:
        graph.add_node("executor", make_executor_node(data_dir, max_rows=max_rows))

    graph.add_node("error_handler", error_handler_node)
    graph.add_node("step_router", step_router_node)
    graph.add_node("analyst", make_analyst_node(analyst_llm))

    graph.set_entry_point("intake")

    graph.add_conditional_edges(
        "intake",
        _route_after_intake,
        {"continue": "planner", "end": END},
    )
    graph.add_edge("planner", "sql_generator")
    graph.add_edge("sql_generator", "executor")
    graph.add_conditional_edges(
        "executor",
        _route_after_executor,
        {"success": "step_router", "failure": "error_handler"},
    )
    graph.add_conditional_edges(
        "error_handler",
        _route_after_error_handler,
        {"retry": "sql_generator", "give_up": "analyst"},
    )
    graph.add_conditional_edges(
        "step_router",
        _route_after_step_router,
        {"next_step": "sql_generator", "done": "analyst"},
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


def _route_after_step_router(state: AgentState) -> str:
    if state["current_step_index"] >= len(state["steps"]):
        return "done"
    return "next_step"
```

- [ ] **Step 5: Update CLI to pass planner_llm**

In `src/cli.py`, update the `build_graph` call:

```python
    graph = build_graph(
        planner_llm=llm,
        sql_llm=llm,
        analyst_llm=llm,
        data_dir=args.data_dir,
        use_docker=not args.local,
    )
```

- [ ] **Step 6: Run all graph tests**

```bash
pytest tests/test_graph.py -v
```

Expected: all 6 tests PASS.

- [ ] **Step 7: Run full test suite**

```bash
pytest tests/ -v --tb=short
```

Expected: all tests PASS.

- [ ] **Step 8: Commit**

```bash
git add src/agent/graph.py src/cli.py tests/test_graph.py tests/conftest.py
git commit -m "feat: multi-step planner + step router in LangGraph pipeline"
```

---

## Phase 3 Summary

After completing all 5 tasks:

1. **JSON Parser** — `extract_json()` with fallback chain and validation
2. **Planner Node** — LLM decomposes queries into 1-5 steps, fallback to single step on failure
3. **Step Router** — increments step index, resets retry state between steps
4. **Intake Update** — no longer creates steps (planner owns this)
5. **Graph Wiring** — planner after intake, step_router after executor success, multi-step iteration loop

**What's NOT in Phase 3 (deferred):**
- Web UI with SSE streaming (Phase 4)
- Template library and prompt optimization (Phase 5)
