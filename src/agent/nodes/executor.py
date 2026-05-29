from __future__ import annotations

import duckdb

from src.agent.state import AgentState, StepResult


ROW_LIMIT = 500


def _build_csv_source(data_dir: str, selected_files: list[str] | None) -> str:
    """Build the DuckDB read_csv_auto source expression.

    If selected_files is provided, use an explicit file list.
    Otherwise, use the glob pattern for all CSV files.
    """
    if selected_files:
        paths = [f"'{data_dir}/{f}'" for f in selected_files]
        return f"[{', '.join(paths)}]"
    return f"'{data_dir}/*.csv'"


def make_executor_node(
    data_dir: str,
    max_rows: int = ROW_LIMIT,
    selected_files: list[str] | None = None,
):
    csv_source = _build_csv_source(data_dir, selected_files)

    def node(state: AgentState) -> dict:
        sql = state["current_sql"]
        step_index = state["current_step_index"]
        existing_results = list(state["step_results"])

        try:
            conn = duckdb.connect(":memory:")
            conn.execute(f"""
                CREATE TABLE firewall_logs AS
                SELECT * FROM read_csv_auto({csv_source}, header=true)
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
