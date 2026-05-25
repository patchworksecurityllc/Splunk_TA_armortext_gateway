"""Health-tier e2e tests: stack is up, app is installed, gateway responds."""
from __future__ import annotations

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def test_splunk_rest_reachable(admin_session) -> None:
    r = admin_session.get("/services/server/info?output_mode=json")
    assert r.status_code == 200
    version = r.json()["entry"][0]["content"]["version"]
    assert version.startswith("9.4"), f"expected splunk 9.4.x, got {version}"


def test_gateway_health(gateway_base: str) -> None:
    r = requests.get(f"{gateway_base}/health", verify=False, timeout=5)
    assert r.status_code == 200
    body = r.json()
    assert body.get("status") == "ok"
    assert body.get("version"), f"no version in /health response: {body}"


def test_app_installed_and_configured(admin_session) -> None:
    r = admin_session.get(
        "/servicesNS/nobody/system/apps/local/Splunk_TA_armortext_gateway"
        "?output_mode=json"
    )
    assert r.status_code == 200
    content = r.json()["entry"][0]["content"]
    assert content.get("disabled") in (False, "0", 0), f"app disabled: {content.get('disabled')}"
