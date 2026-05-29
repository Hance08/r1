from __future__ import annotations

import os
from unittest.mock import AsyncMock, patch, MagicMock

import pytest

from src.web.opnsense_client import OPNsenseClient, from_env


class TestFromEnv:
    def test_returns_none_when_not_configured(self):
        with patch.dict(os.environ, {}, clear=True):
            assert from_env() is None

    def test_returns_none_when_partial_config(self):
        with patch.dict(os.environ, {"OPNSENSE_URL": "https://fw"}, clear=True):
            assert from_env() is None

    def test_returns_client_when_fully_configured(self):
        env = {
            "OPNSENSE_URL": "https://192.168.1.1",
            "OPNSENSE_API_KEY": "mykey",
            "OPNSENSE_API_SECRET": "mysecret",
        }
        with patch.dict(os.environ, env, clear=True):
            client = from_env()
            assert client is not None
            assert client.url == "https://192.168.1.1"

    def test_verify_ssl_defaults_to_false(self):
        env = {
            "OPNSENSE_URL": "https://fw",
            "OPNSENSE_API_KEY": "k",
            "OPNSENSE_API_SECRET": "s",
        }
        with patch.dict(os.environ, env, clear=True):
            client = from_env()
            assert client.verify_ssl is False

    def test_verify_ssl_true(self):
        env = {
            "OPNSENSE_URL": "https://fw",
            "OPNSENSE_API_KEY": "k",
            "OPNSENSE_API_SECRET": "s",
            "OPNSENSE_VERIFY_SSL": "true",
        }
        with patch.dict(os.environ, env, clear=True):
            client = from_env()
            assert client.verify_ssl is True


class TestFetchFilterlog:
    @pytest.fixture
    def client(self):
        return OPNsenseClient(
            url="https://192.168.1.1",
            api_key="testkey",
            api_secret="testsecret",
            verify_ssl=False,
        )

    def test_fetch_returns_rows(self, client):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "rows": [
                {"__timestamp__": "2024-01-05T12:00:01", "action": "block"},
                {"__timestamp__": "2024-01-05T12:00:02", "action": "pass"},
            ]
        }
        mock_response.raise_for_status = MagicMock()

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.return_value = mock_response

            rows = client.fetch_filterlog(limit=500)

        assert len(rows) == 2
        assert rows[0]["action"] == "block"

    def test_fetch_uses_basic_auth(self, client):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"rows": []}
        mock_response.raise_for_status = MagicMock()

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.return_value = mock_response

            client.fetch_filterlog()

            call_kwargs = MockClient.call_args[1]
            assert call_kwargs["auth"] == ("testkey", "testsecret")
            assert call_kwargs["verify"] is False

    def test_fetch_connection_error(self, client):
        import httpx

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.side_effect = httpx.ConnectError("refused")

            with pytest.raises(ConnectionError, match="無法連線"):
                client.fetch_filterlog()

    def test_fetch_auth_error(self, client):
        mock_response = MagicMock()
        mock_response.status_code = 401
        import httpx
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            "401", request=MagicMock(), response=mock_response
        )

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.return_value = mock_response

            with pytest.raises(PermissionError, match="認證失敗"):
                client.fetch_filterlog()

    def test_fetch_timeout_error(self, client):
        import httpx

        with patch("httpx.Client") as MockClient:
            mock_http = MagicMock()
            MockClient.return_value.__enter__ = MagicMock(return_value=mock_http)
            MockClient.return_value.__exit__ = MagicMock(return_value=False)
            mock_http.get.side_effect = httpx.TimeoutException("timeout")

            with pytest.raises(TimeoutError, match="連線逾時"):
                client.fetch_filterlog()
