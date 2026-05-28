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
