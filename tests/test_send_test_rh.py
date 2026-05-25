"""Unit tests for SendTestRestHandler."""

from __future__ import annotations

import importlib
import json
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def send_test_rh():
    return importlib.import_module("send_test_rh")


def _good_result():
    from armortext_send_lib import SendResult

    return SendResult(
        ok=True,
        audit_action="sent",
        conversation_id="abc",
        conversation_name="IR",
        classification="internal",
        gateway_status=200,
        gateway_latency_ms=42,
        gateway_response_summary="ok",
        error=None,
    )


def _bad_result(action="error", err="boom"):
    from armortext_send_lib import SendResult

    return SendResult(
        ok=False,
        audit_action=action,
        conversation_id="abc",
        conversation_name="",
        classification="",
        gateway_status=None,
        gateway_latency_ms=None,
        gateway_response_summary="",
        error=err,
    )


def _handler(send_test_rh, payload):
    h = send_test_rh.SendTestRestHandler.__new__(send_test_rh.SendTestRestHandler)
    h.sessionKey = "sk"
    h.payload = payload
    h.callerArgs = MagicMock()
    return h


class TestSendTestRestHandler:
    def test_explicit_account_used(self, send_test_rh):
        handler = _handler(
            send_test_rh,
            {
                "account": "alt_acct",
                "conversation_id": "abc",
                "message": "hi",
            },
        )
        with (
            patch.object(send_test_rh, "send_one", return_value=_good_result()) as call,
            patch.object(send_test_rh, "resolve_primary_account") as rpa,
            patch.object(send_test_rh, "get_current_user", return_value="dwl"),
        ):
            stanza = MagicMock()
            handler.handleCreate({"result": stanza})

            rpa.assert_not_called()
            req = call.call_args[0][0]
            assert req.account_name == "alt_acct"
            assert req.source == "send_test_tab"

    def test_omitted_account_resolves_primary(self, send_test_rh):
        handler = _handler(
            send_test_rh,
            {
                "conversation_id": "abc",
                "message": "hi",
            },
        )
        with (
            patch.object(send_test_rh, "send_one", return_value=_good_result()) as call,
            patch.object(send_test_rh, "resolve_primary_account", return_value="primary_acct"),
            patch.object(send_test_rh, "get_current_user", return_value="dwl"),
        ):
            handler.handleCreate({"result": MagicMock()})
            req = call.call_args[0][0]
            assert req.account_name == "primary_acct"

    def test_no_primary_returns_clean_error(self, send_test_rh):
        handler = _handler(
            send_test_rh,
            {
                "conversation_id": "abc",
                "message": "hi",
            },
        )
        with (
            patch.object(send_test_rh, "resolve_primary_account", return_value=None),
            patch.object(send_test_rh, "send_one") as call,
            patch.object(send_test_rh, "get_current_user", return_value="dwl"),
        ):
            stanza = MagicMock()
            handler.handleCreate({"result": stanza})

            call.assert_not_called()
            # response stanza should still get appended with ok=False
            args = {c[0][0]: c[0][1] for c in stanza.append.call_args_list}
            body = json.loads(args["payload"])
            assert body["ok"] is False
            assert "primary" in body["error"].lower()

    def test_propagates_gateway_failure(self, send_test_rh):
        handler = _handler(
            send_test_rh,
            {
                "account": "acct",
                "conversation_id": "abc",
                "message": "hi",
            },
        )
        with (
            patch.object(send_test_rh, "send_one", return_value=_bad_result(action="error", err="gateway 502")),
            patch.object(send_test_rh, "get_current_user", return_value="dwl"),
        ):
            stanza = MagicMock()
            handler.handleCreate({"result": stanza})

            args = {c[0][0]: c[0][1] for c in stanza.append.call_args_list}
            body = json.loads(args["payload"])
            assert body["ok"] is False
            assert body["audit_action"] == "error"
            assert "502" in body["error"]

    def test_dry_run_override_passed_through(self, send_test_rh):
        handler = _handler(
            send_test_rh,
            {
                "account": "acct",
                "conversation_id": "abc",
                "message": "hi",
                "dry_run": "1",
            },
        )
        with (
            patch.object(send_test_rh, "send_one", return_value=_good_result()) as call,
            patch.object(send_test_rh, "get_current_user", return_value="dwl"),
        ):
            handler.handleCreate({"result": MagicMock()})
            req = call.call_args[0][0]
            assert req.dry_run_override is True


class TestSendTestOwnerAttribution:
    """Regression tests for the 2026-05-13 'owner roles [] not in allowed_roles' bug.

    The old code read `self.request.user`, but AdminExternalHandler doesn't
    expose `request`, so the handler always sent `owner="unknown"` -- which
    made `_get_owner_roles` fall through to [] and produced a confusing
    deny even when the caller was admin. The fix is to round-trip the
    session_key through `/services/authentication/current-context`.
    """

    def test_owner_pulled_from_current_context(self, send_test_rh):
        handler = _handler(
            send_test_rh,
            {"account": "acct", "conversation_id": "abc", "message": "hi"},
        )
        with (
            patch.object(send_test_rh, "send_one", return_value=_good_result()) as call,
            patch.object(send_test_rh, "get_current_user", return_value="real_user"),
        ):
            handler.handleCreate({"result": MagicMock()})
            req = call.call_args[0][0]
            assert req.owner == "real_user"

    def test_owner_falls_back_to_sentinel_when_lookup_fails(self, send_test_rh):
        # current-context can fail (transient splunkd hiccup, network blip).
        # Fall back to a sentinel that ACL evaluation will REJECT rather
        # than send "" which previously matched allowed_roles="".
        handler = _handler(
            send_test_rh,
            {"account": "acct", "conversation_id": "abc", "message": "hi"},
        )
        with (
            patch.object(send_test_rh, "send_one", return_value=_good_result()) as call,
            patch.object(send_test_rh, "get_current_user", return_value=""),
        ):
            handler.handleCreate({"result": MagicMock()})
            req = call.call_args[0][0]
            assert req.owner == "unknown-user"
            assert req.owner != ""
