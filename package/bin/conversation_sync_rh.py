"""UCC-registered EAI REST handler: sync conversation ACL from gateway.

Registered via globalConfig.json `options.restHandlers` (NOT as a tab entity)
so that UCC's auto-generated wrapper does not impose RestField argument
validation on a parameter-less trigger endpoint. The sync is a write action
guarded by the armortext_gateway_admin capability.

Discovers conversation IDs/names via the gateway_ops EAI, then merges them
into the armortext_conversation_acl KV collection without disturbing existing
ACL fields. Re-uses the KV helpers from conversation_acl_rh.
"""

from __future__ import annotations

import contextlib
import json
import logging  # noqa: F401 -- used by the `__main__` NullHandler boilerplate below
import urllib.parse
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import import_declare_test  # noqa: F401
from armortext_logging import apply_log_level, logger
from armortext_send_lib import (
    ADDON_NAME,
    SPLUNK_LOCAL_URI,
    _splunk_request,
    _splunk_ssl_context,
    resolve_primary_account,
)
from conversation_acl_rh import _iso_now, _kv_list, _kv_upsert
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from splunktaucclib.rest_handler.endpoint import RestModel, SingleModel, field
from splunktaucclib.rest_handler.error import RestError

util.remove_http_proxy_env_vars()


fields = [
    field.RestField("payload", required=False, default=None, validator=None),
]
model = RestModel(fields, name=None)
endpoint = SingleModel("conversation_sync", model, config_name="conversation_sync")


def _fetch_gateway_conversations(session_key: str, account: str) -> list[dict]:
    """Call the gateway_ops EAI to list conversations for an account.

    Returns the parsed list from the payload, e.g. [{"_id": "...", "subject": "..."}, ...].
    Empty list on any failure; every silent-empty branch logs a WARNING with
    enough context that the dedicated app log file shows which case hit
    without redeploying for more instrumentation.
    """
    url = (
        f"{SPLUNK_LOCAL_URI}/servicesNS/nobody/{ADDON_NAME}"
        f"/{ADDON_NAME}/armortext_gateway_ops"
        f"?output_mode=json&count=0&action=conversations"
        f"&account={urllib.parse.quote(account, safe='')}"
    )
    logger.info('action="gateway_fetch_start", account="%s", url="%s"', account, url)
    req = _splunk_request(session_key, url)
    ctx = _splunk_ssl_context()
    # 90s ceiling accommodates the gateway's worst-case rate-limit retry
    # path (up to ~33s of waits when AT's OAuth /login throttles bursty
    # callers) with safety margin. The splunkd-internal hop to
    # armortext_gateway_ops then adds the actual TLS round-trip to AT.
    # Lower timeouts (30s) would race the retry chain and produce
    # spurious gateway_fetch_failed logs even when the gateway recovers.
    try:
        with urlopen(req, timeout=90, context=ctx) as resp:
            if resp.status != 200:
                logger.warning(
                    'action="gateway_fetch_non_200", account="%s", status=%s',
                    account,
                    resp.status,
                )
                return []
            data = json.loads(resp.read().decode("utf-8"))
    except HTTPError as e:
        body = ""
        with contextlib.suppress(Exception):
            body = e.read().decode("utf-8", errors="replace")[:500]
        logger.error(
            'action="gateway_fetch_failed", account="%s", error_type="HTTPError", status=%s, error="%s", body="%s"',
            account,
            e.code,
            e,
            body.replace('"', "'"),
        )
        return []
    except URLError as e:
        logger.error(
            'action="gateway_fetch_failed", account="%s", error_type="URLError", error="%s"',
            account,
            e,
        )
        return []

    entries = data.get("entry", [])
    if not entries:
        logger.warning('action="gateway_fetch_no_entries", account="%s"', account)
        return []

    for entry in entries:
        content = entry.get("content", {})
        payload_raw = content.get("payload", "")
        if not payload_raw:
            logger.warning(
                'action="gateway_fetch_empty_payload", account="%s", entry_name="%s"',
                account,
                entry.get("name", ""),
            )
            continue
        try:
            payload = json.loads(payload_raw)
        except json.JSONDecodeError as e:
            logger.error(
                'action="gateway_fetch_bad_json", account="%s", error="%s", payload_preview="%s"',
                account,
                e,
                payload_raw[:200].replace('"', "'"),
            )
            continue
        conversations = payload.get("conversations", []) or []
        logger.info(
            'action="gateway_fetch_ok", account="%s", conversations_count=%d',
            account,
            len(conversations),
        )
        return conversations

    logger.warning('action="gateway_fetch_no_payload_match", account="%s"', account)
    return []


def _do_sync(session_key: str) -> dict:
    """Run the gateway -> KV sync. Returns a counts/result dict."""
    primary = resolve_primary_account(session_key)
    if not primary:
        raise RestError(
            400,
            "No primary account configured. Mark one account as Primary on the Accounts tab before syncing.",
        )

    gateway_convos = _fetch_gateway_conversations(session_key, primary)
    existing_rows = {r.get("_key", ""): r for r in _kv_list(session_key)}

    appended = 0
    updated = 0
    unchanged = 0
    now = _iso_now()

    seen_keys: set[str] = set()
    for convo in gateway_convos:
        cid = convo.get("_id", "")
        if not cid:
            continue
        seen_keys.add(cid)
        subject = convo.get("subject", "") or ""

        if cid in existing_rows:
            row = dict(existing_rows[cid])
            row.pop("_key", None)
            old_name = row.get("conversation_name", "")
            if subject and subject != old_name:
                row["conversation_name"] = subject
                changed = True
            else:
                changed = False
            row["gateway_last_seen"] = now
            _kv_upsert(session_key, cid, row)
            if changed:
                updated += 1
            else:
                unchanged += 1
        else:
            row = {
                "conversation_name": subject or "(unnamed)",
                "classification": "internal",
                "allowed_roles": "",
                "notes": "",
                "updated_by": "gateway_sync",
                "updated_at": now,
                "gateway_last_seen": now,
            }
            _kv_upsert(session_key, cid, row)
            appended += 1

    return {
        "ok": True,
        "primary_account": primary,
        "appended": appended,
        "updated": updated,
        "unchanged": unchanged,
        "gateway_keys": sorted(seen_keys),
    }


class ConversationSyncRestHandler(AdminExternalHandler):
    def __init__(self, *args, **kwargs):  # pragma: no cover
        AdminExternalHandler.__init__(self, *args, **kwargs)
        apply_log_level(self.getSessionKey())

    def handleCreate(self, confInfo):
        result = _do_sync(self.getSessionKey())
        confInfo["result"].append("payload", json.dumps(result))

    def handleList(self, confInfo):
        raise RestError(405, "GET not supported; use POST")

    def handleEdit(self, confInfo):
        raise RestError(405, "edit not supported")

    def handleRemove(self, confInfo):
        raise RestError(405, "delete not supported")


if __name__ == "__main__":  # pragma: no cover
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(endpoint, handler=ConversationSyncRestHandler)
