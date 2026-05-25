"""Conversation-sync e2e tests.

Covers:
    - armortext_conversation_sync returns ok=True and a gateway_keys list
    - Sync is idempotent (second run appends 0 new rows)
    - KV store has ≥1 row after sync
    - The AT_TEST_CONVERSATION_ID from .env.test is present in the KV store
"""
from __future__ import annotations

import json

import pytest

from tests.e2e.helpers.kv_store import COLLECTION_PATH, list_rows
from tests.e2e.helpers.splunk_rest import SplunkREST

SYNC_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_conversation_sync"
    "?output_mode=json"
)


def _run_sync(admin_session: SplunkREST) -> dict:
    """POST to armortext_conversation_sync and return the parsed payload dict.

    UCC SingleModel endpoints require a `name` form field (it gets passed to
    the handler as the singleton config-stanza name but our trigger handler
    doesn't actually use it). The "run" sentinel mirrors the JS UI which
    POSTs the same shape. UCC returns 201 Created on the first POST and 200
    on subsequent runs, so accept both.

    Uses a 60s timeout (vs the 3s class default) to absorb the gateway's
    rate-limit retry chain. When the full e2e suite runs back-to-back
    conversation syncs, the 5th+ call can trip AT's OAuth /login rate
    limit; the gateway retries with up to 30s of backoff. The Splunk
    handler holds the HTTP connection open across that retry, so the
    test client must wait at least that long for a verdict.
    """
    r = admin_session.post(SYNC_PATH, data={"name": "run"}, timeout=60)
    assert r.status_code in (200, 201), f"sync returned {r.status_code}: {r.text[:400]}"

    body = r.json()
    # The custom endpoint wraps output in entry[0].content
    entries = body.get("entry", [])
    assert entries, f"no entry in sync response: {body}"
    content = entries[0].get("content", {})

    # content may be a nested JSON string
    if isinstance(content, str):
        content = json.loads(content)

    # Some endpoints nest under a "payload" key
    payload = content.get("payload", content)
    if isinstance(payload, str):
        payload = json.loads(payload)

    return payload


def test_conversation_sync_returns_ok(admin_session: SplunkREST) -> None:
    payload = _run_sync(admin_session)
    assert payload.get("ok") is True, f"expected ok=True, got: {payload}"
    gateway_keys = payload.get("gateway_keys")
    assert isinstance(gateway_keys, list), (
        f"expected gateway_keys to be a list, got {type(gateway_keys)}: {payload}"
    )


def test_conversation_sync_is_idempotent(admin_session: SplunkREST) -> None:
    first = _run_sync(admin_session)
    second = _run_sync(admin_session)

    first_appended = first.get("appended", 0)
    second_appended = second.get("appended", 0)
    second_unchanged = second.get("unchanged", 0)

    assert second_appended == 0, (
        f"expected 0 new rows on second sync, got appended={second_appended}"
    )
    assert second_unchanged >= first_appended, (
        f"expected unchanged ({second_unchanged}) >= first.appended ({first_appended})"
    )


def test_kv_store_populated_after_sync(admin_session: SplunkREST) -> None:
    _run_sync(admin_session)
    rows = list_rows(admin_session)
    assert len(rows) >= 1, (
        f"expected ≥1 row in KV store after sync, got {len(rows)}"
    )


def test_allowlisted_conversation_present_in_kv(
    admin_session: SplunkREST,
    conversation_id: str,
) -> None:
    _run_sync(admin_session)
    rows = list_rows(admin_session)
    cids = [row.get("conversation_id") for row in rows]
    assert conversation_id in cids, (
        f"AT_TEST_CONVERSATION_ID {conversation_id!r} not found in KV store. "
        f"Found: {cids[:10]}"
    )
