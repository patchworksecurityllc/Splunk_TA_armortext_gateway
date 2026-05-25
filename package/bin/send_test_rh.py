"""UCC REST handler for the admin 'Send Test' tab.

POST-only endpoint that builds a SendRequest, calls armortext_send_lib.send_one,
and serializes the SendResult into a single response stanza.
"""

from __future__ import annotations

import json
import logging  # noqa: F401 -- used by the `__main__` NullHandler boilerplate below
from dataclasses import asdict

import import_declare_test  # noqa: F401
from armortext_logging import apply_log_level
from armortext_send_lib import (
    SendRequest,
    get_current_user,
    resolve_primary_account,
    send_one,
)
from solnlib.utils import is_true
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from splunktaucclib.rest_handler.endpoint import RestModel, SingleModel, field
from splunktaucclib.rest_handler.error import RestError

util.remove_http_proxy_env_vars()


fields = [
    field.RestField("account", required=False),
    field.RestField("conversation_id", required=True),
    field.RestField("message", required=True),
    field.RestField("dry_run", required=False),
]
model = RestModel(fields, name=None)
endpoint = SingleModel("send_test", model, config_name="send_test")


def _coerce_optional_bool(v: object | None) -> bool | None:
    """Tri-state dry_run coercion: None passes through (let send_one fall back
    to per-account default); otherwise apply solnlib.utils.is_true."""
    if v is None:
        return None
    return is_true(v)


class SendTestRestHandler(AdminExternalHandler):
    def __init__(self, *args, **kwargs):
        AdminExternalHandler.__init__(self, *args, **kwargs)
        apply_log_level(self.getSessionKey())

    def handleCreate(self, confInfo):
        conversation_id = (self.payload.get("conversation_id") or "").strip()
        message = (self.payload.get("message") or "").strip()
        if not conversation_id:
            raise RestError(400, "conversation_id is required")
        if not message:
            raise RestError(400, "message is required")

        session_key = self.getSessionKey()
        explicit_account = (self.payload.get("account") or "").strip()
        if explicit_account:
            account_name = explicit_account
        else:
            primary = resolve_primary_account(session_key)
            if not primary:
                body = {
                    "ok": False,
                    "audit_action": "error",
                    "conversation_id": conversation_id,
                    "conversation_name": "",
                    "classification": "",
                    "gateway_status": None,
                    "gateway_latency_ms": None,
                    "gateway_response_summary": "",
                    "error": "No primary account configured. Mark one account as Primary on the Accounts tab.",
                }
                confInfo["result"].append("payload", json.dumps(body))
                return
            account_name = primary

        dry_run = _coerce_optional_bool(self.payload.get("dry_run"))

        # The calling user is NOT available via self.userName (that's the URL
        # path's /servicesNS/<userName>/... segment, always "nobody" for our
        # endpoints) and NOT on a hypothetical self.request (no such attribute
        # on AdminExternalHandler). Use the session_key + current-context
        # round-trip, which is the documented way to map a session to an
        # authenticated user. Falling back to a sentinel that ACL evaluation
        # will reject is safer than letting `owner=""` slip through and
        # accidentally pass an `allowed_roles=""` check.
        user = get_current_user(session_key) or "unknown-user"
        req = SendRequest(
            session_key=session_key,
            account_name=account_name,
            conversation_id=conversation_id,
            message_text=message,
            owner=user,
            source="send_test_tab",
            dry_run_override=dry_run,
        )
        result = send_one(req)
        confInfo["result"].append("payload", json.dumps(asdict(result)))

    def handleList(self, confInfo):
        raise RestError(405, "GET not supported; use POST")

    def handleEdit(self, confInfo):
        raise RestError(405, "edit not supported")

    def handleRemove(self, confInfo):
        raise RestError(405, "delete not supported")


if __name__ == "__main__":
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(endpoint, handler=SendTestRestHandler)
