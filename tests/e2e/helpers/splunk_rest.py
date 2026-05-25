"""Thin wrappers around requests.Session for the splunk REST endpoints
the e2e suite drives. All endpoints are accessed via the app's REST
namespace (`/servicesNS/nobody/Splunk_TA_armortext_gateway/...`) or core
endpoints (`/services/...`).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class SplunkREST:
    base: str  # e.g. "https://localhost:8089"
    session: requests.Session

    # Localhost-against-docker. If a call takes >3s something is wrong, not slow.
    DEFAULT_TIMEOUT = 3

    @classmethod
    def login(cls, base: str, username: str, password: str) -> "SplunkREST":
        s = requests.Session()
        s.verify = False
        r = s.post(
            f"{base}/services/auth/login",
            data={"username": username, "password": password, "output_mode": "json"},
            timeout=cls.DEFAULT_TIMEOUT,
        )
        r.raise_for_status()
        token = r.json()["sessionKey"]
        s.headers["Authorization"] = f"Splunk {token}"
        s.headers["X-Splunk-Form-Key"] = "skip"
        return cls(base=base, session=s)

    def get(self, path: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.DEFAULT_TIMEOUT)
        return self.session.get(f"{self.base}{path}", **kwargs)

    def post(self, path: str, data: Any = None, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.DEFAULT_TIMEOUT)
        return self.session.post(f"{self.base}{path}", data=data, **kwargs)

    def post_json(self, path: str, json: Any = None, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.DEFAULT_TIMEOUT)
        return self.session.post(f"{self.base}{path}", json=json, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.DEFAULT_TIMEOUT)
        return self.session.delete(f"{self.base}{path}", **kwargs)

    def wait_ready(self, timeout: float = 600.0, interval: float = 5.0) -> None:
        """Poll /services/server/info until 200 or timeout (default 10min)."""
        deadline = time.time() + timeout
        last_err: str = "not attempted"
        while time.time() < deadline:
            try:
                r = self.session.get(
                    f"{self.base}/services/server/info?output_mode=json", timeout=5
                )
                if r.status_code == 200:
                    return
                last_err = f"{r.status_code} {r.text[:200]}"
            except requests.RequestException as e:
                last_err = str(e)
            time.sleep(interval)
        raise TimeoutError(f"splunk REST not ready after {timeout}s; last: {last_err}")
