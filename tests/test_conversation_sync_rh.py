"""Unit tests for ConversationSyncRestHandler (gateway -> KV ACL sync).

This handler is a standalone EAI registered under `options.restHandlers`
in globalConfig.json. It exposes POST only (handleCreate) and bypasses
UCC's entity-schema argument validation.
"""

from __future__ import annotations

import importlib
import json
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import pytest


@pytest.fixture
def conversation_sync_rh():
    return importlib.import_module("conversation_sync_rh")


def _make_urlopen_cm(status: int, body: bytes) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = body
    resp.__enter__ = lambda s: s
    resp.__exit__ = MagicMock(return_value=False)
    return resp


def _make_handler(conversation_sync_rh):
    handler = conversation_sync_rh.ConversationSyncRestHandler.__new__(conversation_sync_rh.ConversationSyncRestHandler)
    handler.sessionKey = "sk"
    return handler


class TestHandleCreateSync:
    def test_appends_new_rows_preserves_existing(self, conversation_sync_rh):
        handler = _make_handler(conversation_sync_rh)

        existing_rows = [
            {
                "_key": "abc",
                "conversation_name": "OLD NAME",
                "classification": "internal",
                "allowed_roles": "role_a",
                "notes": "n",
                "updated_by": "dwl",
                "updated_at": "2026-01-01T00:00:00Z",
                "gateway_last_seen": "",
            }
        ]
        gateway_conversations = [
            {"_id": "abc", "subject": "Refreshed Name"},
            {"_id": "newconv", "subject": "Brand New"},
        ]

        with (
            patch.object(conversation_sync_rh, "resolve_primary_account", return_value="primary_acct"),
            patch.object(conversation_sync_rh, "_fetch_gateway_conversations", return_value=gateway_conversations),
            patch.object(conversation_sync_rh, "_kv_list", return_value=existing_rows),
            patch.object(conversation_sync_rh, "_kv_upsert") as upsert,
        ):
            stanza = MagicMock()
            stanza.append = MagicMock()
            handler.handleCreate({"result": stanza})

        keys_upserted = [c[0][1] for c in upsert.call_args_list]
        assert "abc" in keys_upserted
        assert "newconv" in keys_upserted

        abc_row = next(c[0][2] for c in upsert.call_args_list if c[0][1] == "abc")
        assert abc_row["conversation_name"] == "Refreshed Name"
        assert abc_row["allowed_roles"] == "role_a"
        assert abc_row["notes"] == "n"
        assert abc_row["updated_by"] == "dwl"
        assert abc_row["updated_at"] == "2026-01-01T00:00:00Z"
        assert abc_row["gateway_last_seen"]

        new_row = next(c[0][2] for c in upsert.call_args_list if c[0][1] == "newconv")
        assert new_row["allowed_roles"] == ""
        assert new_row["classification"] == "internal"
        assert new_row["notes"] == ""
        assert new_row["updated_by"] == "gateway_sync"

        appends = {c[0][0]: c[0][1] for c in stanza.append.call_args_list}
        payload = json.loads(appends["payload"])
        assert payload["appended"] == 1
        assert payload["updated"] == 1
        assert payload["primary_account"] == "primary_acct"
        assert payload["ok"] is True

    def test_unchanged_branch(self, conversation_sync_rh):
        handler = _make_handler(conversation_sync_rh)

        existing_rows = [
            {
                "_key": "abc",
                "conversation_name": "Same Name",
                "classification": "internal",
                "allowed_roles": "",
                "notes": "",
                "updated_by": "dwl",
                "updated_at": "2026-01-01T00:00:00Z",
                "gateway_last_seen": "",
            }
        ]
        gateway_conversations = [{"_id": "abc", "subject": "Same Name"}]

        with (
            patch.object(conversation_sync_rh, "resolve_primary_account", return_value="primary_acct"),
            patch.object(conversation_sync_rh, "_fetch_gateway_conversations", return_value=gateway_conversations),
            patch.object(conversation_sync_rh, "_kv_list", return_value=existing_rows),
            patch.object(conversation_sync_rh, "_kv_upsert"),
        ):
            stanza = MagicMock()
            stanza.append = MagicMock()
            handler.handleCreate({"result": stanza})

        appends = {c[0][0]: c[0][1] for c in stanza.append.call_args_list}
        payload = json.loads(appends["payload"])
        assert payload["unchanged"] == 1
        assert payload["updated"] == 0
        assert payload["appended"] == 0

    def test_skips_entries_without_id(self, conversation_sync_rh):
        handler = _make_handler(conversation_sync_rh)
        gateway_conversations = [{"_id": "", "subject": "No ID"}]

        with (
            patch.object(conversation_sync_rh, "resolve_primary_account", return_value="primary_acct"),
            patch.object(conversation_sync_rh, "_fetch_gateway_conversations", return_value=gateway_conversations),
            patch.object(conversation_sync_rh, "_kv_list", return_value=[]),
            patch.object(conversation_sync_rh, "_kv_upsert") as upsert,
        ):
            stanza = MagicMock()
            stanza.append = MagicMock()
            handler.handleCreate({"result": stanza})

        upsert.assert_not_called()

    def test_no_primary_returns_error(self, conversation_sync_rh):
        from splunktaucclib.rest_handler.error import RestError

        handler = _make_handler(conversation_sync_rh)

        with (
            patch.object(conversation_sync_rh, "resolve_primary_account", return_value=None),
            pytest.raises(RestError) as exc,
        ):
            handler.handleCreate({"result": MagicMock()})

        assert exc.value.status == 400
        assert "primary" in exc.value.message.lower()


class TestUnsupportedActions:
    def test_get_rejected(self, conversation_sync_rh):
        from splunktaucclib.rest_handler.error import RestError

        handler = _make_handler(conversation_sync_rh)
        with pytest.raises(RestError) as exc:
            handler.handleList(MagicMock())
        assert exc.value.status == 405

    def test_edit_rejected(self, conversation_sync_rh):
        from splunktaucclib.rest_handler.error import RestError

        handler = _make_handler(conversation_sync_rh)
        with pytest.raises(RestError) as exc:
            handler.handleEdit(MagicMock())
        assert exc.value.status == 405

    def test_delete_rejected(self, conversation_sync_rh):
        from splunktaucclib.rest_handler.error import RestError

        handler = _make_handler(conversation_sync_rh)
        with pytest.raises(RestError) as exc:
            handler.handleRemove(MagicMock())
        assert exc.value.status == 405


class TestFetchGatewayConversations:
    @patch("conversation_sync_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_sync_rh._splunk_request", return_value=MagicMock())
    def test_success_returns_conversations(self, _req, _ctx, conversation_sync_rh):
        conversations = [{"_id": "c1", "subject": "Test"}]
        payload_raw = json.dumps({"conversations": conversations})
        data = {"entry": [{"content": {"payload": payload_raw}}]}
        resp = _make_urlopen_cm(200, json.dumps(data).encode())
        with patch("conversation_sync_rh.urlopen", return_value=resp):
            result = conversation_sync_rh._fetch_gateway_conversations("sk", "acct")
        assert result == conversations

    @patch("conversation_sync_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_sync_rh._splunk_request", return_value=MagicMock())
    def test_non200_returns_empty(self, _req, _ctx, conversation_sync_rh):
        resp = _make_urlopen_cm(500, b"")
        with patch("conversation_sync_rh.urlopen", return_value=resp):
            result = conversation_sync_rh._fetch_gateway_conversations("sk", "acct")
        assert result == []

    @patch("conversation_sync_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_sync_rh._splunk_request", return_value=MagicMock())
    def test_url_error_returns_empty(self, _req, _ctx, conversation_sync_rh):
        with patch("conversation_sync_rh.urlopen", side_effect=URLError("refused")):
            result = conversation_sync_rh._fetch_gateway_conversations("sk", "acct")
        assert result == []

    @patch("conversation_sync_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_sync_rh._splunk_request", return_value=MagicMock())
    def test_entry_with_empty_payload_skips(self, _req, _ctx, conversation_sync_rh):
        data = {"entry": [{"content": {"payload": ""}}]}
        resp = _make_urlopen_cm(200, json.dumps(data).encode())
        with patch("conversation_sync_rh.urlopen", return_value=resp):
            result = conversation_sync_rh._fetch_gateway_conversations("sk", "acct")
        assert result == []
