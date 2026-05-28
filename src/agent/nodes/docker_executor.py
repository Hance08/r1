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
