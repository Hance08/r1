"""OPNsense REST API client for fetching firewall logs."""

from __future__ import annotations

import os

import httpx


class OPNsenseClient:
    """Simple HTTP client for OPNsense diagnostics API."""

    def __init__(
        self,
        url: str,
        api_key: str,
        api_secret: str,
        verify_ssl: bool = False,
    ) -> None:
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.api_secret = api_secret
        self.verify_ssl = verify_ssl

    def fetch_filterlog(self, limit: int = 2000) -> list[dict]:
        """Fetch recent filterlog entries from OPNsense.

        Returns a list of row dicts from the API.
        Raises ConnectionError, PermissionError, or TimeoutError on failure.
        """
        endpoint = f"{self.url}/api/diagnostics/firewall/log"
        params = {"limit": limit}

        try:
            with httpx.Client(
                auth=(self.api_key, self.api_secret),
                verify=self.verify_ssl,
                timeout=30.0,
            ) as client:
                resp = client.get(endpoint, params=params)
                if resp.status_code in (401, 403):
                    raise PermissionError(
                        "API 認證失敗，請檢查 API Key 和 Secret"
                    )
                resp.raise_for_status()
                data = resp.json()
                return data.get("rows", [])
        except httpx.ConnectError:
            raise ConnectionError(
                "無法連線到 OPNsense，請確認 URL 和網路"
            )
        except httpx.TimeoutException:
            raise TimeoutError("連線逾時，請稍後重試")
        except PermissionError:
            raise  # re-raise our own PermissionError
        except httpx.HTTPStatusError:
            raise ConnectionError(
                "OPNsense API 回傳錯誤，請稍後重試"
            )


def from_env() -> OPNsenseClient | None:
    """Create an OPNsenseClient from environment variables.

    Returns None if required env vars are not set.
    Required: OPNSENSE_URL, OPNSENSE_API_KEY, OPNSENSE_API_SECRET
    Optional: OPNSENSE_VERIFY_SSL (default: false)
    """
    url = os.environ.get("OPNSENSE_URL")
    key = os.environ.get("OPNSENSE_API_KEY")
    secret = os.environ.get("OPNSENSE_API_SECRET")

    if not all([url, key, secret]):
        return None

    verify = os.environ.get("OPNSENSE_VERIFY_SSL", "false").lower() in (
        "true", "1", "yes",
    )

    return OPNsenseClient(
        url=url,
        api_key=key,
        api_secret=secret,
        verify_ssl=verify,
    )
