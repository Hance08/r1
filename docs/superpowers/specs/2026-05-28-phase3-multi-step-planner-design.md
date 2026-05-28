# Phase 3: Multi-Step Planner — Design Spec

## Overview

Add a planner node that decomposes complex threat hunting queries into 1-5 analysis steps, with step iteration logic in the LangGraph pipeline. Each step gets its own SQL generation + execution cycle, with prior step results available as context.

## Graph Flow Change

Phase 2 (current):
```
intake → sql_generator → executor
                              │
                      ┌───────┴───────┐
                   failure          success
                      │                │
               error_handler      analyst → END
                      │
                retry < 3?
                yes → sql_generator
                no  → analyst → END
```

Phase 3 (new):
```
intake → planner → sql_generator → executor
                        ↑                │
                        │         success / failure
                        │              │        │
                   step_router    error_handler
                        │          (retry loop — unchanged)
                  ┌─────┴─────┐
              more steps    all done
                  │              │
            (reset retry,    analyst → END
             next index)
```

## Planner Node

### Node: `planner`

Factory: `make_planner_node(llm)` — consistent with existing node pattern.

Input: `state["user_query"]` + `state["schema_context"]`

LLM call: system prompt describes table schema and SQL analysis capabilities, instructs LLM to decompose the query into 1-5 ordered analysis steps as a JSON array.

Output format (LLM returns):
```json
[
  {"step": 1, "description": "Find source IPs with most blocked connections", "hint": "GROUP BY src_ip, COUNT, ORDER BY DESC"},
  {"step": 2, "description": "Analyze target port distribution for those IPs", "hint": "WHERE src_ip IN (...) GROUP BY dst_port"}
]
```

Node logic:
1. Format planner system + user prompts
2. Invoke LLM
3. Extract JSON from response via `extract_json()`
4. Validate: must be array, each item has `description`, length 1-5
5. Re-number `step` field (don't trust LLM numbering)
6. Fill missing `hint` with empty string
7. Return `{"steps": steps}`

### Fallback on Parse Failure

If JSON extraction or validation fails, fall back to a single step using the original query:
```python
[{"step": 1, "description": state["user_query"], "hint": ""}]
```
This matches Phase 1/2 behavior — no interruption to the pipeline.

### Planner Prompts (`src/agent/prompts/planner.py`)

System prompt provides:
- Table schema (same `SCHEMA_CONTEXT` used by sql_generator)
- Instructions to decompose into ordered analysis steps
- JSON output format specification
- Constraint: 1-5 steps maximum
- Guidance: each step should produce a single SQL query, later steps can reference prior results

User prompt: `{user_query}`

## JSON Parser (`extract_json`)

Add `extract_json()` to `src/agent/parsers.py`.

Extraction fallback chain (similar to `extract_sql`):
1. ` ```json ` code block
2. Generic ` ``` ` code block containing `[`
3. Raw text starting with `[`
4. Raise `ParseError`

Validation rules:
- Must be a JSON array
- Each item must have a `description` string
- Array length 1-5 (truncate if > 5)
- `hint` field optional, default to `""`

## Step Router

### Node: `step_router`

Pure function (no LLM call).

Input: current state after successful executor run.

Logic — always increment index, reset retry state:
```python
return {
    "current_step_index": state["current_step_index"] + 1,
    "retry_count": 0,
    "error_message": "",
    "current_sql": "",
}
```

### Routing Function

After step_router increments the index, routing checks if it's still in bounds:
```python
def _route_after_step_router(state):
    if state["current_step_index"] >= len(state["steps"]):
        return "done"
    return "next_step"
```

- New index in bounds → `"next_step"` → sql_generator
- New index past end → `"done"` → analyst

## Conditional Routing Changes

| Source Node | Condition | Target |
|-------------|-----------|--------|
| `intake` | `status == "failed"` | `END` |
| `intake` | otherwise | `planner` |
| `planner` | always | `sql_generator` |
| `executor` | `step_results[-1].success == True` | `step_router` |
| `executor` | `step_results[-1].success == False` | `error_handler` |
| `error_handler` | `retry_count < max_retries` | `sql_generator` |
| `error_handler` | `retry_count >= max_retries` | `analyst` |
| `step_router` | `current_step_index >= len(steps)` | `analyst` |
| `step_router` | `current_step_index < len(steps)` | `sql_generator` |

## Intake Node Change

Remove step creation from intake. Intake only does:
1. Validate non-empty query
2. Inject `SCHEMA_CONTEXT`
3. Set `status: "running"`

The planner node now owns step creation.

## Cross-Step Context

No changes needed. `sql_generator` already iterates all successful `step_results` and builds `prior_context`. When step 2 runs, it sees step 1's results. When step 3 runs, it sees steps 1 and 2.

## Retry Behavior Across Steps

- Each step gets fresh retries (`retry_count` reset to 0 by step_router)
- If any step exhausts all retries → error_handler routes to analyst → pipeline ends
- Analyst sees full `step_results` history (completed steps + failed step)
- `max_retries` is global (3), not per-step configurable

## Files Changed

| Action | File | Change |
|--------|------|--------|
| Create | `src/agent/nodes/planner.py` | Planner node with LLM call |
| Create | `src/agent/prompts/planner.py` | Planner system + user prompts |
| Create | `tests/test_planner.py` | Planner node tests |
| Modify | `src/agent/parsers.py` | Add `extract_json()` function |
| Modify | `src/agent/nodes/intake.py` | Remove step creation |
| Modify | `src/agent/graph.py` | Add planner, step_router, update routing |
| Modify | `tests/test_parsers.py` | Add extract_json tests |
| Modify | `tests/test_nodes.py` | Update intake tests |
| Modify | `tests/test_graph.py` | Add multi-step integration tests |

## State Schema

No changes. Phase 1 already defined all needed fields: `steps`, `current_step_index`, `retry_count`, `error_message`.

## Testing Strategy

- `extract_json()`: ```json block, generic block, raw JSON, invalid JSON, oversized array truncation, missing description field
- `planner_node`: FakeListChatModel mock — valid multi-step output, single-step output, JSON parse failure fallback
- `step_router`: pure function — has next step (increments + resets), final step (increments past end)
- `graph.py` integration: 2-step success flow, step 2 failure flow (analyst sees partial results)
