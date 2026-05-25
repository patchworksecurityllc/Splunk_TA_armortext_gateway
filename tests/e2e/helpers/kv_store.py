"""KV store CRUD for the armortext_conversation_acl collection.

The collection key path is:
    /servicesNS/nobody/Splunk_TA_armortext_gateway/storage/collections/data/armortext_conversation_acl

Rows in this collection have these fields (per transforms.conf):
    _key, conversation_id, conversation_name, classification, allowed_roles
"""
from __future__ import annotations

import json
import uuid
from typing import Any

from .splunk_rest import SplunkREST

COLLECTION_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/collections/data"
    "/armortext_conversation_acl"
)


def make_e2e_key(conversation_id: str) -> str:
    """Return `conversation_id` as the row's `_key`.

    The handler's `lookup_acl(conversation_id)` does a keyed GET by
    conversation_id, so the `_key` MUST equal the conversation_id or the
    lookup always 404s and non-admin users get
    "conversation_id not registered in KV ACL". Earlier UUID-tagged keys
    (`e2e_<uuid>_<conversation_id>`) only worked for admin cells because
    of the admin-bypass that skips the KV check entirely.

    Per-test isolation is handled by the test_acl_row fixture's teardown
    (delete by this exact key); session-end wipe is targeted on the
    configured AT_TEST_CONVERSATION_ID instead of a key-prefix match.
    """
    return conversation_id


def list_rows(rest: SplunkREST) -> list[dict[str, Any]]:
    r = rest.get(f"{COLLECTION_PATH}?output_mode=json")
    r.raise_for_status()
    return r.json() if r.headers.get("Content-Type", "").startswith("application/json") else []


def upsert_row(rest: SplunkREST, row: dict[str, Any]) -> dict[str, Any]:
    """Idempotent upsert. POST to /<key> updates an existing row; if the row
    doesn't exist yet splunk returns 404, so we fall through to POSTing the
    collection base (with _key in body) which creates."""
    key = row.get("_key")
    payload = json.dumps(row)
    if key:
        r = rest.session.post(
            f"{rest.base}{COLLECTION_PATH}/{key}",
            headers={"Content-Type": "application/json"},
            data=payload,
            timeout=3,
            verify=False,
        )
        if r.status_code != 404:
            r.raise_for_status()
            return r.json() if r.text else {"_key": key}
    r = rest.session.post(
        f"{rest.base}{COLLECTION_PATH}",
        headers={"Content-Type": "application/json"},
        data=payload,
        timeout=3,
        verify=False,
    )
    r.raise_for_status()
    return r.json() if r.text else {"_key": key}


def delete_row(rest: SplunkREST, key: str) -> bool:
    r = rest.delete(f"{COLLECTION_PATH}/{key}")
    return r.status_code in (200, 404)


def wipe_e2e_rows(rest: SplunkREST, conversation_ids: list[str] | None = None) -> int:
    """Delete test rows.

    With the post-fix scheme where `_key == conversation_id`, the safe wipe
    set is exactly the configured test conversation_id(s) — wiping every row
    in the collection would be destructive if the suite ever pointed at a
    shared splunk. Pass the conversation_ids that belong to e2e tests
    (typically `[AT_TEST_CONVERSATION_ID]`). Legacy `e2e_*`-prefixed rows
    (created before the key-strategy change) are also cleaned up for
    backwards compat.
    """
    rows = list_rows(rest)
    target = set(conversation_ids or [])
    deleted = 0
    for row in rows:
        key = row.get("_key", "")
        if key in target or key.startswith("e2e_"):
            if delete_row(rest, key):
                deleted += 1
    return deleted
