from src.web.errors import classify_error


class TestClassifyError:
    def test_auth_error(self):
        result = classify_error("AuthenticationError: Invalid API key")
        assert result["code"] == "auth_error"
        assert "API" in result["message"]

    def test_auth_error_401(self):
        result = classify_error("Error code: 401 Unauthorized")
        assert result["code"] == "auth_error"

    def test_docker_connection_error(self):
        result = classify_error("ConnectionError: Cannot connect to docker daemon")
        assert result["code"] == "docker_error"
        assert "Docker" in result["message"]

    def test_timeout_error(self):
        result = classify_error("ReadTimeout: timed out waiting for response")
        assert result["code"] == "timeout_error"

    def test_generic_timeout(self):
        result = classify_error("Request timeout after 30s")
        assert result["code"] == "timeout_error"

    def test_unknown_error_returns_generic(self):
        result = classify_error("something completely unexpected happened")
        assert result["code"] == "unknown_error"
        assert "未預期" in result["message"]

    def test_result_has_all_keys(self):
        result = classify_error("any error")
        assert "code" in result
        assert "title" in result
        assert "message" in result
