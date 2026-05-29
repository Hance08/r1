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
    network_context: str
    steps: list[QueryStep]
    current_step_index: int
    current_sql: str
    step_results: list[StepResult]
    error_message: str
    retry_count: int
    max_retries: int
    report: str
    status: str
