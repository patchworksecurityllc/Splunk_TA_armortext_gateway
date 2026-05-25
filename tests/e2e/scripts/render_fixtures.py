#!/usr/bin/env python3
"""Render templated e2e fixtures from .env.test.

Renders:
  - tests/e2e/fixtures/local/splunk_ta_armortext_gateway_account.conf.tmpl
    -> tests/e2e/fixtures/local/splunk_ta_armortext_gateway_account.conf
    (gitignored; clear-text gets encrypted by splunkd on first read)

Usage:
    python tests/e2e/scripts/render_fixtures.py
"""
from __future__ import annotations

import base64
import os
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEMPLATE = ROOT / "tests/e2e/fixtures/local/splunk_ta_armortext_gateway_account.conf.tmpl"
RENDERED = ROOT / "tests/e2e/fixtures/local/splunk_ta_armortext_gateway_account.conf"
ENV_FILE = ROOT / ".env.test"

REQUIRED = ("AT_GW_USER", "AT_GW_PASSWORD", "GATEWAY_API_KEY")


def load_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        sys.exit(f"ERROR: {path} not found. Copy from .env.test.example.")
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def decode_ca_cert(b64: str) -> str:
    if not b64:
        return ""
    try:
        return base64.b64decode(b64).decode("utf-8").rstrip()
    except Exception as e:
        sys.exit(f"ERROR: AT_GATEWAY_CA_CERT_B64 is not valid base64: {e}")


def main() -> int:
    env = load_env_file(ENV_FILE)
    for key in REQUIRED:
        if not env.get(key):
            sys.exit(f"ERROR: {key} is empty in {ENV_FILE}")

    ca_pem = decode_ca_cert(env.get("AT_GATEWAY_CA_CERT_B64", ""))

    tmpl_vars = {
        "AT_BASE_URL": env.get("AT_BASE_URL", "https://app.armortext.co"),
        "AT_GW_USER": env["AT_GW_USER"],
        "AT_GW_PASSWORD": env["AT_GW_PASSWORD"],
        "GATEWAY_API_KEY": env["GATEWAY_API_KEY"],
        "AT_GATEWAY_CA_CERT_PEM": ca_pem,
    }

    template = string.Template(TEMPLATE.read_text())
    RENDERED.write_text(template.substitute(tmpl_vars))
    RENDERED.chmod(0o600)
    print(f"rendered: {RENDERED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
