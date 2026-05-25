"""Unit tests for AccountRestHandler (is_primary single-flag enforcement)."""

from __future__ import annotations

import importlib
import json
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import pytest


@pytest.fixture
def account_rh():
    return importlib.import_module("account_rh")


def _accounts_response(accounts):
    return json.dumps(
        {"entry": [{"name": a["name"], "content": {k: v for k, v in a.items() if k != "name"}} for a in accounts]}
    ).encode()


class TestAccountRestHandlerHandleEdit:
    def test_setting_primary_true_flips_siblings(self, account_rh):
        handler = account_rh.AccountRestHandler.__new__(account_rh.AccountRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock()
        handler.callerArgs.id = "beta"
        handler.payload = {"is_primary": "1"}

        with (
            patch.object(
                account_rh,
                "_list_accounts",
                return_value=[
                    {"name": "alpha", "is_primary": "1"},
                    {"name": "gamma", "is_primary": "0"},
                ],
            ),
            patch.object(account_rh, "_set_is_primary") as setter,
            patch.object(account_rh.AdminExternalHandler, "handleEdit") as super_edit,
        ):
            handler.handleEdit({})

            setter.assert_called_once_with("sk", "alpha", False)
            super_edit.assert_called_once()

    def test_setting_primary_flips_all_existing_primaries(self, account_rh):
        """Multi-primary regression: even if two stanzas had is_primary=1
        somehow (manual config edit, broken pre-bump migration, SHC
        replication lag), saving a new primary must flip ALL of them, not
        just the first found. The loop in `_flip_siblings_if_primary`
        iterates every account; this asserts the loop's contract."""
        handler = account_rh.AccountRestHandler.__new__(account_rh.AccountRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="gamma")
        handler.payload = {"is_primary": "1"}

        with (
            patch.object(
                account_rh,
                "_list_accounts",
                return_value=[
                    {"name": "alpha", "is_primary": "1"},
                    {"name": "beta", "is_primary": "1"},
                    {"name": "delta", "is_primary": "0"},
                ],
            ),
            patch.object(account_rh, "_set_is_primary") as setter,
            patch.object(account_rh.AdminExternalHandler, "handleEdit"),
        ):
            handler.handleEdit({})

            flipped = {call.args[1] for call in setter.call_args_list}
            assert flipped == {"alpha", "beta"}, f"expected alpha + beta to flip; got {flipped}"
            # No flip call should target gamma itself or the already-non-primary
            # delta — only existing primaries get demoted.
            assert "gamma" not in flipped
            assert "delta" not in flipped
            for call in setter.call_args_list:
                assert call.args[2] is False, "expected sibling flip to set is_primary=False"

    def test_setting_primary_false_does_nothing_to_siblings(self, account_rh):
        handler = account_rh.AccountRestHandler.__new__(account_rh.AccountRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="beta")
        handler.payload = {"is_primary": "0"}

        with (
            patch.object(account_rh, "_list_accounts") as listed,
            patch.object(account_rh, "_set_is_primary") as setter,
            patch.object(account_rh.AdminExternalHandler, "handleEdit") as super_edit,
        ):
            handler.handleEdit({})

            listed.assert_not_called()
            setter.assert_not_called()
            super_edit.assert_called_once()


class TestAccountRestHandlerHandleCreate:
    def test_first_account_with_primary_succeeds(self, account_rh):
        handler = account_rh.AccountRestHandler.__new__(account_rh.AccountRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="alpha")
        handler.payload = {"is_primary": "1"}

        with (
            patch.object(account_rh, "_list_accounts", return_value=[]),
            patch.object(account_rh, "_set_is_primary") as setter,
            patch.object(account_rh, "_mark_app_configured") as mark,
            patch.object(account_rh.AdminExternalHandler, "handleCreate") as super_create,
        ):
            handler.handleCreate({})

            setter.assert_not_called()
            super_create.assert_called_once()
            mark.assert_called_once_with("sk")

    def test_handle_create_marks_app_configured_even_without_primary(self, account_rh):
        """Every successful account save clears the 'Set up' banner, primary or not."""
        handler = account_rh.AccountRestHandler.__new__(account_rh.AccountRestHandler)
        handler.sessionKey = "sk"
        handler.callerArgs = MagicMock(id="beta")
        handler.payload = {"is_primary": "0"}

        with (
            patch.object(account_rh, "_list_accounts") as listed,
            patch.object(account_rh, "_mark_app_configured") as mark,
            patch.object(account_rh.AdminExternalHandler, "handleCreate") as super_create,
        ):
            handler.handleCreate({})

            listed.assert_not_called()
            super_create.assert_called_once()
            mark.assert_called_once_with("sk")


class TestMarkAppConfiguredFunction:
    @patch("account_rh._splunk_ssl_context", return_value=None)
    @patch("account_rh._splunk_request", return_value=MagicMock())
    def test_success_200(self, _mock_req, _mock_ctx, account_rh):
        resp = _make_urlopen_ctx_mock(200, b"ok")
        with patch("account_rh.urlopen", return_value=resp):
            account_rh._mark_app_configured("session")

    @patch("account_rh._splunk_ssl_context", return_value=None)
    @patch("account_rh._splunk_request", return_value=MagicMock())
    def test_non200_logs_and_does_not_raise(self, _mock_req, _mock_ctx, account_rh):
        resp = _make_urlopen_ctx_mock(500, b"")
        with patch("account_rh.urlopen", return_value=resp):
            account_rh._mark_app_configured("session")

    @patch("account_rh._splunk_ssl_context", return_value=None)
    @patch("account_rh._splunk_request", return_value=MagicMock())
    def test_url_error_logs_and_does_not_raise(self, _mock_req, _mock_ctx, account_rh):
        with patch("account_rh.urlopen", side_effect=URLError("network")):
            account_rh._mark_app_configured("session")


def _make_urlopen_ctx_mock(status: int, body: bytes) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = body
    resp.__enter__ = lambda s: s
    resp.__exit__ = MagicMock(return_value=False)
    return resp


class TestListAccountsFunction:
    """_list_accounts now delegates to armortext_send_lib.list_account_stanzas
    (canonical solnlib.conf_manager pattern). Reserved-stanza filtering
    is exercised in TestListAccountStanzas in test_armortext_send_lib.py."""

    def test_projects_name_and_is_primary_columns(self, account_rh):
        with patch.object(
            account_rh,
            "list_account_stanzas",
            return_value={
                "alpha": {"is_primary": "1", "username": "u1", "password": "p1"},
                "beta": {"is_primary": "0", "username": "u2"},
            },
        ):
            result = account_rh._list_accounts("session")

        assert {r["name"] for r in result} == {"alpha", "beta"}
        assert {r["is_primary"] for r in result} == {"1", "0"}
        # Should project ONLY the two columns the sibling-flipper needs.
        assert all(set(r.keys()) == {"name", "is_primary"} for r in result)

    def test_default_is_primary_zero_when_field_absent(self, account_rh):
        with patch.object(
            account_rh,
            "list_account_stanzas",
            return_value={"alpha": {"username": "u1"}},
        ):
            result = account_rh._list_accounts("session")
        assert result == [{"name": "alpha", "is_primary": "0"}]

    def test_empty_when_no_stanzas(self, account_rh):
        with patch.object(account_rh, "list_account_stanzas", return_value={}):
            result = account_rh._list_accounts("session")
        assert result == []


class TestSetIsPrimaryFunction:
    @patch("account_rh._splunk_ssl_context", return_value=None)
    @patch("account_rh._splunk_request", return_value=MagicMock())
    def test_success_200(self, _mock_req, _mock_ctx, account_rh):
        resp = _make_urlopen_ctx_mock(200, b"ok")
        with patch("account_rh.urlopen", return_value=resp):
            account_rh._set_is_primary("session", "alpha", True)

    @patch("account_rh._splunk_ssl_context", return_value=None)
    @patch("account_rh._splunk_request", return_value=MagicMock())
    def test_non200_logs_and_does_not_raise(self, _mock_req, _mock_ctx, account_rh):
        resp = _make_urlopen_ctx_mock(500, b"")
        with patch("account_rh.urlopen", return_value=resp):
            account_rh._set_is_primary("session", "alpha", False)

    @patch("account_rh._splunk_ssl_context", return_value=None)
    @patch("account_rh._splunk_request", return_value=MagicMock())
    def test_url_error_logs_and_does_not_raise(self, _mock_req, _mock_ctx, account_rh):
        with patch("account_rh.urlopen", side_effect=URLError("network")):
            account_rh._set_is_primary("session", "alpha", True)
