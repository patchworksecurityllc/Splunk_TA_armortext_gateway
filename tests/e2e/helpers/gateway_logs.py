"""Helpers for reading the gateway container's docker logs in tests.

Background
==========
Earlier attachment-flow tests used a relative-time slice::

    pre = docker logs --since 1s   # almost always empty stdout
    # ... run test ...
    post = docker logs --since 2m  # includes prior 2 minutes of suite traffic
    new_lines = post.stdout[len(pre.stdout):]

That works only when ``pre`` is run against a quiet gateway (the empty
stdout case). When the gateway already produced log lines in the past
2m (e.g. earlier tests in the same suite ran real sends), the byte
offset is wrong and the slice either skips our new entries or includes
stale entries that pass the assertion for the wrong reason.

Fix: anchor on an explicit timestamp captured BEFORE the test action,
then ask docker for all lines since that exact instant. ``docker logs
--since=<RFC3339>`` is interpreted by the daemon which shares the
host's clock, so there's no host/container clock-skew concern.

Usage::

    from tests.e2e.helpers.gateway_logs import (
        gateway_log_entries_since, now_for_docker_logs,
    )

    start = now_for_docker_logs()
    # ... dispatch alert + wait for audit event ...
    entries = gateway_log_entries_since(start)
    matching = [e for e in entries if e.get("url") == "/api/v1/message"]
    assert matching, ...
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone

GATEWAY_CONTAINER = "armortext-e2e-gateway"


def now_for_docker_logs() -> str:
    """Capture a UTC timestamp suitable for ``docker logs --since=<ts>``.

    Returns an RFC3339 / ISO 8601 string ending in ``Z`` (UTC). Microsecond
    precision; docker resolves to seconds internally but the extra digits
    are harmless and disambiguate fast successive calls.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def gateway_log_entries_since(since: str, *, timeout: float = 3.0) -> list[dict]:
    """Return parsed JSON entries from gateway docker logs since ``since``.

    Non-JSON lines (entrypoint banners, openssl validation traces, fatal
    errors, etc.) are silently skipped. Caller filters the returned list
    by ``url`` / ``status`` / ``attachment_count`` etc.

    ``timeout`` bounds the ``docker logs`` call itself; a hung daemon
    here would otherwise stall the whole test. 3s is plenty for a few
    KB of logs.
    """
    r = subprocess.run(
        ["docker", "logs", "--since", since, GATEWAY_CONTAINER],
        capture_output=True, text=True, check=False, timeout=timeout,
    )
    entries: list[dict] = []
    for line in r.stdout.splitlines():
        try:
            parsed = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed, dict):
            entries.append(parsed)
    return entries


def gateway_log_bytes_since(since: str, *, timeout: float = 3.0) -> int:
    """Count raw bytes in gateway docker logs since ``since``.

    Used by tests that just need a "gateway saw activity" signal without
    caring about content (e.g. ``test_real_send_reaches_gateway``).
    Returns total stdout length, not line count.
    """
    r = subprocess.run(
        ["docker", "logs", "--since", since, GATEWAY_CONTAINER],
        capture_output=True, text=True, check=False, timeout=timeout,
    )
    return len(r.stdout)
