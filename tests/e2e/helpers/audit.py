"""Oneshot search helper for verifying armortext audit events land in _internal.

Audit events flow through the app's solnlib logger (writes
``$SPLUNK_HOME/var/log/splunk/splunk_ta_armortext_gateway.log``) which
splunkd's built-in monitor input picks up into ``index=_internal`` with
sourcetype ``splunk_ta_armortext_gateway:log``. Events written by
``armortext_send_lib._write_audit_event`` carry the ``armortext_audit=1``
key=value tag for filtering. Indexer latency is typically <2s but can
spike; caller controls retry.
"""
from __future__ import annotations

import time
from typing import Any

from .splunk_rest import SplunkREST


def oneshot_search(
    rest: SplunkREST,
    spl: str,
    earliest: str = "-1m",
    latest: str = "now",
) -> list[dict[str, Any]]:
    """Run a oneshot search and return parsed result rows."""
    r = rest.post(
        "/services/search/jobs/oneshot",
        data={
            "search": spl,
            "earliest_time": earliest,
            "latest_time": latest,
            "output_mode": "json",
            "count": 0,
        },
    )
    r.raise_for_status()
    return r.json().get("results", [])


def search_with_retry(
    rest: SplunkREST,
    spl: str,
    earliest: str = "-1m",
    timeout: float = 5.0,
    interval: float = 0.5,
) -> list[dict[str, Any]]:
    """Re-run a oneshot every `interval` seconds until results are non-empty
    or `timeout` elapses. Absorbs splunkd indexing latency."""
    deadline = time.time() + timeout
    while True:
        results = oneshot_search(rest, spl, earliest=earliest)
        if results or time.time() >= deadline:
            return results
        time.sleep(interval)
