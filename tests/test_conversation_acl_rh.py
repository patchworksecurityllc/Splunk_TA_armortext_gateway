"""Unit tests for ConversationAclRestHandler (KV CRUD).

Sync-from-gateway logic lives in conversation_sync_rh; see
test_conversation_sync_rh.py.
"""

from __future__ import annotations

import importlib
import json
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import pytest


@pytest.fixture
def conversation_acl_rh():
    return importlib.import_module("conversation_acl_rh")


def _kv_rows(rows):
    """Mimic the KV REST response for /storage/collections/data/<coll>."""
    return json.dumps(rows).encode()


class TestHandleList:
    def test_returns_one_stanza_per_kv_row(self, conversation_acl_rh):
        handler = conversation_acl_rh.ConversationAclRestHandler.__new__(conversation_acl_rh.ConversationAclRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = {}

        rows = [
            {
                "_key": "abc",
                "conversation_name": "IR",
                "classification": "internal",
                "allowed_roles": "role_a",
                "notes": "",
                "updated_by": "dwl",
                "updated_at": "2026-05-13T00:00:00Z",
                "gateway_last_seen": "2026-05-13T00:00:00Z",
            },
            {
                "_key": "xyz",
                "conversation_name": "Exec",
                "classification": "external",
                "allowed_roles": "role_armortext_admin",
                "notes": "",
                "updated_by": "dwl",
                "updated_at": "2026-05-13T00:00:00Z",
                "gateway_last_seen": "",
            },
        ]
        with patch.object(conversation_acl_rh, "_kv_list", return_value=rows):
            stanzas: dict = {}

            class _Stanza:
                def __init__(self):
                    self.fields: dict = {}

                def append(self, key, val):
                    self.fields[key] = val

            def _add(name):
                s = _Stanza()
                stanzas[name] = s
                return s

            conf_info = MagicMock()
            conf_info.__setitem__.side_effect = lambda k, v: stanzas.__setitem__(k, v)
            conf_info.__getitem__.side_effect = lambda k: stanzas.setdefault(k, _Stanza())

            handler.handleList(conf_info)

        assert "abc" in stanzas
        assert stanzas["abc"].fields["conversation_name"] == "IR"
        assert stanzas["abc"].fields["allowed_roles"] == "role_a"
        assert stanzas["xyz"].fields["classification"] == "external"


class TestHandleCreate:
    def test_upserts_row_by_key(self, conversation_acl_rh):
        handler = conversation_acl_rh.ConversationAclRestHandler.__new__(conversation_acl_rh.ConversationAclRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="newconv")
        handler.payload = {
            "conversation_name": "New",
            "classification": "internal",
            "allowed_roles": "role_a,role_b",
            "notes": "test",
        }
        handler.request = {"user": "dwl"}

        with (
            patch.object(conversation_acl_rh, "_kv_upsert") as upsert,
            patch.object(conversation_acl_rh.AdminExternalHandler, "handleCreate"),
        ):
            handler.handleCreate(MagicMock())

            upsert.assert_called_once()
            call_args = upsert.call_args
            assert call_args[0][0] == "sk"
            assert call_args[0][1] == "newconv"
            row = call_args[0][2]
            assert row["conversation_name"] == "New"
            assert row["updated_by"] == "dwl"
            assert row["updated_at"]  # iso-8601 string, non-empty


class TestHandleRemove:
    def test_deletes_by_key(self, conversation_acl_rh):
        handler = conversation_acl_rh.ConversationAclRestHandler.__new__(conversation_acl_rh.ConversationAclRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="oldconv")

        with (
            patch.object(conversation_acl_rh, "_kv_delete") as deleter,
            patch.object(conversation_acl_rh.AdminExternalHandler, "handleRemove"),
        ):
            handler.handleRemove(MagicMock())
            deleter.assert_called_once_with("sk", "oldconv")


class TestHandleEdit:
    def test_upserts_row_and_calls_super(self, conversation_acl_rh):
        handler = conversation_acl_rh.ConversationAclRestHandler.__new__(conversation_acl_rh.ConversationAclRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="editconv")
        handler.payload = {
            "conversation_name": "Edited",
            "classification": "external",
            "allowed_roles": "role_a",
            "notes": "updated note",
        }
        handler.request = {"user": "dwl"}

        with (
            patch.object(conversation_acl_rh, "_kv_upsert") as upsert,
            patch.object(conversation_acl_rh.AdminExternalHandler, "handleEdit"),
        ):
            handler.handleEdit(MagicMock())

        upsert.assert_called_once()
        row = upsert.call_args[0][2]
        assert row["conversation_name"] == "Edited"
        assert row["classification"] == "external"
        assert row["updated_by"] == "dwl"


class TestHandleCreateEmptyKey:
    def test_empty_key_raises_rest_error(self, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        handler = conversation_acl_rh.ConversationAclRestHandler.__new__(conversation_acl_rh.ConversationAclRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="")
        handler.payload = {}

        with pytest.raises(RestError) as exc:
            handler.handleCreate(MagicMock())
        assert exc.value.status == 400


class TestHandleListRowNoKey:
    def test_row_without_key_is_skipped(self, conversation_acl_rh):
        handler = conversation_acl_rh.ConversationAclRestHandler.__new__(conversation_acl_rh.ConversationAclRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = {}

        rows = [
            {"conversation_name": "No Key Row"},
            {"_key": "good", "conversation_name": "Has Key"},
        ]
        with patch.object(conversation_acl_rh, "_kv_list", return_value=rows):
            stanzas: dict = {}

            class _Stanza:
                def __init__(self):
                    self.fields: dict = {}

                def append(self, key, val):
                    self.fields[key] = val

            conf_info = MagicMock()
            conf_info.__getitem__.side_effect = lambda k: stanzas.setdefault(k, _Stanza())
            handler.handleList(conf_info)

        assert "good" in stanzas
        assert "" not in stanzas


def _make_urlopen_cm(status: int, body: bytes) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = body
    resp.__enter__ = lambda s: s
    resp.__exit__ = MagicMock(return_value=False)
    return resp


def _make_http_error(code: int) -> HTTPError:
    return HTTPError(url="http://x", code=code, msg="err", hdrs=None, fp=None)


class TestKvList:
    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_success_returns_list(self, _req, _ctx, conversation_acl_rh):
        rows = [{"_key": "a"}, {"_key": "b"}]
        resp = _make_urlopen_cm(200, json.dumps(rows).encode())
        with patch("conversation_acl_rh.urlopen", return_value=resp):
            result = conversation_acl_rh._kv_list("sk")
        assert result == rows

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_non200_returns_empty(self, _req, _ctx, conversation_acl_rh):
        resp = _make_urlopen_cm(500, b"")
        with patch("conversation_acl_rh.urlopen", return_value=resp):
            result = conversation_acl_rh._kv_list("sk")
        assert result == []

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_url_error_returns_empty(self, _req, _ctx, conversation_acl_rh):
        with patch("conversation_acl_rh.urlopen", side_effect=URLError("refused")):
            result = conversation_acl_rh._kv_list("sk")
        assert result == []


class TestKvUpsert:
    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_success_200(self, _req, _ctx, conversation_acl_rh):
        resp = _make_urlopen_cm(200, b'{"_key": "a"}')
        with patch("conversation_acl_rh.urlopen", return_value=resp):
            conversation_acl_rh._kv_upsert("sk", "a", {"conversation_name": "Test"})

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_non200_raises_rest_error(self, _req, _ctx, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        resp = _make_urlopen_cm(409, b"")
        with patch("conversation_acl_rh.urlopen", return_value=resp), pytest.raises(RestError):
            conversation_acl_rh._kv_upsert("sk", "a", {})

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_http_404_falls_back_to_root_post(self, _req, _ctx, conversation_acl_rh):
        fallback_resp = _make_urlopen_cm(200, b'{"_key": "a"}')
        with patch("conversation_acl_rh.urlopen", side_effect=[_make_http_error(404), fallback_resp]):
            conversation_acl_rh._kv_upsert("sk", "a", {"conversation_name": "x"})

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_http_error_non404_raises_rest_error(self, _req, _ctx, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        with patch("conversation_acl_rh.urlopen", side_effect=_make_http_error(500)), pytest.raises(RestError):
            conversation_acl_rh._kv_upsert("sk", "a", {})

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_url_error_raises_rest_error(self, _req, _ctx, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        with patch("conversation_acl_rh.urlopen", side_effect=URLError("unreachable")), pytest.raises(RestError):
            conversation_acl_rh._kv_upsert("sk", "a", {})


class TestKvDelete:
    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_success_200(self, _req, _ctx, conversation_acl_rh):
        resp = _make_urlopen_cm(200, b"")
        with patch("conversation_acl_rh.urlopen", return_value=resp):
            conversation_acl_rh._kv_delete("sk", "a")

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_non200_raises_rest_error(self, _req, _ctx, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        resp = _make_urlopen_cm(409, b"")
        with patch("conversation_acl_rh.urlopen", return_value=resp), pytest.raises(RestError):
            conversation_acl_rh._kv_delete("sk", "a")

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_http_404_is_idempotent(self, _req, _ctx, conversation_acl_rh):
        with patch("conversation_acl_rh.urlopen", side_effect=_make_http_error(404)):
            conversation_acl_rh._kv_delete("sk", "a")  # should not raise

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_http_error_non404_raises_rest_error(self, _req, _ctx, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        with patch("conversation_acl_rh.urlopen", side_effect=_make_http_error(500)), pytest.raises(RestError):
            conversation_acl_rh._kv_delete("sk", "a")

    @patch("conversation_acl_rh._splunk_ssl_context", return_value=None)
    @patch("conversation_acl_rh._splunk_request", return_value=MagicMock())
    def test_url_error_raises_rest_error(self, _req, _ctx, conversation_acl_rh):
        from splunktaucclib.rest_handler.error import RestError

        with patch("conversation_acl_rh.urlopen", side_effect=URLError("unreachable")), pytest.raises(RestError):
            conversation_acl_rh._kv_delete("sk", "a")
