"""UCC REST handler for the ArmorText Conversations tab.

Backs UCC's table+modal UI with the armortext_conversation_acl KV
collection. The _key of each KV row is the ArmorText conversation_id.

The "Sync now" gateway-discovery action lives in a separate handler
(conversation_sync_rh) so UCC's auto-generated entity wrapper doesn't
reject its parameter-less trigger. The KV helpers below are exported
for reuse by conversation_sync_rh.
"""

from __future__ import annotations

import json
import logging  # noqa: F401 -- used by the `__main__` NullHandler boilerplate below
import urllib.parse
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import import_declare_test  # noqa: F401
from armortext_logging import apply_log_level, logger
from armortext_send_lib import (
    ACL_COLLECTION,
    ADDON_NAME,
    SPLUNK_LOCAL_URI,
    _splunk_request,
    _splunk_ssl_context,
)
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from splunktaucclib.rest_handler.endpoint import RestModel, SingleModel, field
from splunktaucclib.rest_handler.error import RestError

util.remove_http_proxy_env_vars()


fields = [
    field.RestField("conversation_name", required=False),
    field.RestField("classification", required=False, default="internal"),
    field.RestField("allowed_roles", required=False, default=""),
    field.RestField("notes", required=False, default=""),
    field.RestField("updated_by", required=False),
    field.RestField("updated_at", required=False),
    field.RestField("gateway_last_seen", required=False),
]
model = RestModel(fields, name=None)
endpoint = SingleModel("conversation_acl", model, config_name="conversation_acl")


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _kv_url(key: str | None = None) -> str:
    base = f"{SPLUNK_LOCAL_URI}/servicesNS/nobody/{ADDON_NAME}/storage/collections/data/{ACL_COLLECTION}"
    if key is None:
        return base + "?output_mode=json"
    return f"{base}/{urllib.parse.quote(key, safe='')}?output_mode=json"


def _kv_list(session_key: str) -> list[dict]:
    req = _splunk_request(session_key, _kv_url())
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=15, context=ctx) as resp:
            if resp.status != 200:
                return []
            return json.loads(resp.read().decode("utf-8")) or []
    except (HTTPError, URLError) as e:
        logger.error('action="kv_list_failed", error="%s"', e)
        return []


def _kv_upsert(session_key: str, key: str, row: dict) -> None:
    """Upsert by direct PUT-style POST to /<collection>/<_key>.

    If the row doesn't exist, splunkd returns 200 with _key on the response;
    we don't introspect it.
    """
    payload = dict(row)
    payload["_key"] = key
    body = json.dumps(payload).encode()
    url = _kv_url(key).split("?")[0]
    req = _splunk_request(session_key, url, method="POST", data=body)
    req.add_header("Content-Type", "application/json")
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=15, context=ctx) as resp:
            if resp.status not in (200, 201):
                raise RestError(500, f"KV upsert failed: HTTP {resp.status}")
    except HTTPError as e:
        if e.code == 404:
            # POSTing to /<key> on a missing _key returns 404 on some
            # Splunk versions; fall back to collection-root POST with _key
            # in the body.
            root_url = _kv_url().split("?")[0]
            req2 = _splunk_request(session_key, root_url, method="POST", data=body)
            req2.add_header("Content-Type", "application/json")
            with urlopen(req2, timeout=15, context=ctx) as resp2:
                if resp2.status not in (200, 201):
                    raise RestError(500, f"KV upsert fallback failed: HTTP {resp2.status}") from e
        else:
            raise RestError(500, f"KV upsert failed: HTTP {e.code}") from e
    except URLError as e:
        raise RestError(500, f"KV upsert unreachable: {e.reason}") from e


def _kv_delete(session_key: str, key: str) -> None:
    url = _kv_url(key).split("?")[0]
    req = _splunk_request(session_key, url, method="DELETE")
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=15, context=ctx) as resp:
            if resp.status not in (200, 204):
                raise RestError(500, f"KV delete failed: HTTP {resp.status}")
    except HTTPError as e:
        if e.code != 404:  # idempotent: 404 is fine
            raise RestError(500, f"KV delete failed: HTTP {e.code}") from e
    except URLError as e:
        raise RestError(500, f"KV delete unreachable: {e.reason}") from e


def _row_to_stanza_fields(row: dict) -> dict:
    return {
        "conversation_name": row.get("conversation_name", ""),
        "classification": row.get("classification", "internal"),
        "allowed_roles": row.get("allowed_roles", ""),
        "notes": row.get("notes", ""),
        "updated_by": row.get("updated_by", ""),
        "updated_at": row.get("updated_at", ""),
        "gateway_last_seen": row.get("gateway_last_seen", ""),
    }


class ConversationAclRestHandler(AdminExternalHandler):
    def __init__(self, *args, **kwargs):  # pragma: no cover
        AdminExternalHandler.__init__(self, *args, **kwargs)
        apply_log_level(self.getSessionKey())

    def handleList(self, confInfo):
        for row in _kv_list(self.getSessionKey()):
            key = row.get("_key", "")
            if not key:
                continue
            confInfo[key]  # ensure stanza exists
            for f, v in _row_to_stanza_fields(row).items():
                confInfo[key].append(f, v)

    def handleCreate(self, confInfo):
        key = self.callerArgs.id
        if not key:
            raise RestError(400, "conversation_id (name) is required")
        user = (getattr(self, "request", {}) or {}).get("user", "unknown")
        row = {
            "conversation_name": self.payload.get("conversation_name", ""),
            "classification": self.payload.get("classification", "internal"),
            "allowed_roles": self.payload.get("allowed_roles", ""),
            "notes": self.payload.get("notes", ""),
            "updated_by": user,
            "updated_at": _iso_now(),
            "gateway_last_seen": self.payload.get("gateway_last_seen", ""),
        }
        _kv_upsert(self.getSessionKey(), key, row)
        AdminExternalHandler.handleCreate(self, confInfo)

    def handleEdit(self, confInfo):
        key = self.callerArgs.id
        user = (getattr(self, "request", {}) or {}).get("user", "unknown")
        row = {
            "conversation_name": self.payload.get("conversation_name", ""),
            "classification": self.payload.get("classification", "internal"),
            "allowed_roles": self.payload.get("allowed_roles", ""),
            "notes": self.payload.get("notes", ""),
            "updated_by": user,
            "updated_at": _iso_now(),
            "gateway_last_seen": self.payload.get("gateway_last_seen", ""),
        }
        _kv_upsert(self.getSessionKey(), key, row)
        AdminExternalHandler.handleEdit(self, confInfo)

    def handleRemove(self, confInfo):
        key = self.callerArgs.id
        _kv_delete(self.getSessionKey(), key)
        AdminExternalHandler.handleRemove(self, confInfo)


if __name__ == "__main__":  # pragma: no cover
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(endpoint, handler=ConversationAclRestHandler)
