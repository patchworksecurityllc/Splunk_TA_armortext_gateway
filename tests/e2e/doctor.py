"""E2E pre-flight checks.

Verifies the host can run the e2e suite. Run standalone:

    python -m tests.e2e.doctor

Or automatically as an autouse session fixture (see tests/e2e/conftest.py).
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = ROOT / ".env.test"
GITIGNORE = ROOT / ".gitignore"
BUILD_MARKER = ROOT / "output/Splunk_TA_armortext_gateway/default/app.conf"

REQUIRED_ENV_VARS = (
    "SPLUNK_PASSWORD",
    "GATEWAY_API_KEY",
    "AT_GW_USER",
    "AT_GW_PASSWORD",
    "AT_TEST_CONVERSATION_ID",
)

PORTS_TO_CHECK = (
    ("E2E_SPLUNKWEB_PORT", 8000),
    ("E2E_SPLUNKD_PORT", 8089),
    ("E2E_GATEWAY_PORT", 3443),
)


class Doctor:
    def __init__(self, in_session: bool = False) -> None:
        """Pre-flight checks.

        in_session=False (default): pre-`docker compose up` mode. Verifies
        host ports are free. Used by `make test-e2e-up` and the
        `python -m tests.e2e.doctor` CLI.

        in_session=True: post-up mode (called from conftest.py autouse
        fixture). Skips the port-free check because the running stack is
        EXPECTED to be holding those ports; instead asserts both expected
        containers are healthy.
        """
        self.failures: list[str] = []
        self.in_session = in_session

    def check(self, label: str, ok: bool, remediation: str = "") -> None:
        prefix = "[OK]  " if ok else "[FAIL]"
        print(f"{prefix} {label}")
        if not ok:
            self.failures.append(label)
            if remediation:
                print(f"       remediation: {remediation}")

    def cmd_ok(self, *args: str) -> bool:
        try:
            return subprocess.run(args, capture_output=True, check=False).returncode == 0
        except FileNotFoundError:
            return False

    def port_free(self, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex(("127.0.0.1", port)) != 0

    def read_env_file(self) -> dict[str, str]:
        if not ENV_FILE.exists():
            return {}
        out: dict[str, str] = {}
        for line in ENV_FILE.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"').strip("'")
        return out

    def run(self) -> int:
        print("=== e2e doctor ===")

        # 1. Docker daemon
        self.check("docker daemon", self.cmd_ok("docker", "info"),
                   "Install Docker Desktop / docker-engine, ensure daemon is running")

        # 2. docker compose v2
        self.check("docker compose v2", self.cmd_ok("docker", "compose", "version"),
                   "Install docker compose plugin (v2)")

        # 3. .env.test exists
        self.check(f"{ENV_FILE.relative_to(ROOT)} exists", ENV_FILE.exists(),
                   "cp .env.test.example .env.test  # then fill in values")

        # 4. .env.test is gitignored
        gitignored = False
        if GITIGNORE.exists():
            gitignored = ".env.test" in GITIGNORE.read_text()
        self.check(".env.test is gitignored", gitignored,
                   "Add `.env.test` to .gitignore")

        # 5. Required env vars set
        env = self.read_env_file()
        for var in REQUIRED_ENV_VARS:
            self.check(f"{var} is set", bool(env.get(var)),
                       f"Set {var}=<value> in .env.test")

        # 6. TA built
        self.check("output/Splunk_TA_armortext_gateway built", BUILD_MARKER.exists(),
                   "make build")

        if self.in_session:
            for container in ("armortext-e2e-splunk", "armortext-e2e-gateway"):
                state = subprocess.run(
                    ["docker", "inspect", "-f", "{{.State.Health.Status}}", container],
                    capture_output=True, text=True, check=False,
                ).stdout.strip()
                self.check(
                    f"container {container} healthy (current: {state or 'missing'})",
                    state == "healthy",
                    f"`make test-e2e-up` to bring the stack up before running tests",
                )
        else:
            for env_var, default_port in PORTS_TO_CHECK:
                port = int(env.get(env_var, default_port))
                self.check(f"host port {port} ({env_var}) free", self.port_free(port),
                           f"Stop whatever is on :{port} or set {env_var} in .env.test")

        self.check("uv is installed", shutil.which("uv") is not None,
                   "curl -LsSf https://astral.sh/uv/install.sh | sh")

        print()
        if self.failures:
            phase = "tests" if self.in_session else "`make test-e2e-up`"
            print(f"FAIL: {len(self.failures)} check(s) need attention before {phase}")
            return 1
        next_step = "`make test-e2e`" if self.in_session else "`make test-e2e-up`"
        print(f"OK: all checks passed; ready to run {next_step}")
        return 0


def main() -> int:
    return Doctor().run()


if __name__ == "__main__":
    sys.exit(main())
