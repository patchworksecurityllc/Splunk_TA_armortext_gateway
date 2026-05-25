"""Smoke tests for GatewayOpsRestHandler.

Stubs for splunktaucclib + import_declare_test are installed by
``tests/conftest.py``. Credentials are supplied by a fixture that patches
``armortext_send_lib.get_account_credentials`` at the real import location
(``gateway_ops_rh.handleList`` imports it from ``armortext_send_lib``).
"""

from __future__ import annotations

import importlib
import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from splunktaucclib.rest_handler.error import RestError


@pytest.fixture(scope="module")
def gateway_ops_rh():
    """Import gateway_ops_rh once after stubs are installed."""
    return importlib.import_module("gateway_ops_rh")


@pytest.fixture
def minimal_creds() -> dict[str, Any]:
    return {
        "base_url": "https://app.armortext.co",
        "username": "",
        "password": "",
        "gateway_url": "https://gateway.test:3443",
        "gateway_api_key": "test-key",
        "gateway_ca_cert": "",
    }


@pytest.fixture
def fake_armortext_send_helper(minimal_creds):
    """Patch get_account_credentials at its real import location.

    Previously this fixture installed a fake `armortext_send_helper._get_account_credentials`,
    which silently masked a production bug where gateway_ops_rh.py imported a name
    that doesn't exist in armortext_send_helper. The function actually lives in
    armortext_send_lib. Patching the real location catches future drift.
    """
    with patch(
        "armortext_send_lib.get_account_credentials",
        return_value=minimal_creds,
    ):
        yield


class TestGatewayOpsRestHandlerHandleList:
    def test_health_appends_payload_with_tls_reachable(
        self,
        gateway_ops_rh,
        fake_armortext_send_helper,
        minimal_creds,
    ):
        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        handler.callerArgs = {"action": ["health"], "account": ["lab_acct"]}
        handler.sessionKey = "dummy-session"

        stanza = MagicMock()
        conf_info = {"gateway_status": stanza}

        with patch.object(gateway_ops_rh, "probe_gateway_tls", return_value=True):
            handler.handleList(conf_info)

        stanza.append.assert_called_once()
        key, val = stanza.append.call_args[0]
        assert key == "payload"
        body = json.loads(val)
        assert "tls_reachable" in body
        assert body["tls_reachable"] is True
        assert body["account"] == "lab_acct"
        assert body["gateway_url"] == minimal_creds["gateway_url"]

    def test_bad_action_raises_rest_error_400(self, gateway_ops_rh):
        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        handler.callerArgs = {"action": ["not_a_real_action"], "account": ["x"]}
        handler.sessionKey = "dummy-session"
        stanza = MagicMock()
        conf_info = {"gateway_status": stanza}

        with pytest.raises(RestError) as excinfo:
            handler.handleList(conf_info)

        assert excinfo.value.status == 400
        stanza.append.assert_not_called()

    def test_conversations_action_returns_list(
        self,
        gateway_ops_rh,
        fake_armortext_send_helper,
        minimal_creds,
    ):
        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        handler.callerArgs = {"action": ["conversations"], "account": ["lab_acct"]}
        handler.sessionKey = "dummy-session"

        stanza = MagicMock()
        conf_info = {"gateway_status": stanza}

        mock_client = MagicMock()
        mock_client.list_conversations.return_value = [{"_id": "c1"}]

        with patch(
            "armortext_client.ArmorTextClient",
            return_value=mock_client,
        ):
            handler.handleList(conf_info)

        stanza.append.assert_called_once()
        key, val = stanza.append.call_args[0]
        assert key == "payload"
        body = json.loads(val)
        assert body["conversations"] == [{"_id": "c1"}]

    def test_conversations_gateway_error_raises_502(
        self,
        gateway_ops_rh,
        fake_armortext_send_helper,
        minimal_creds,
    ):
        from armortext_client import ArmorTextError

        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        handler.callerArgs = {"action": ["conversations"], "account": ["lab_acct"]}
        handler.sessionKey = "dummy-session"

        mock_client = MagicMock()
        mock_client.list_conversations.side_effect = ArmorTextError("gateway down")

        with patch("armortext_client.ArmorTextClient", return_value=mock_client), pytest.raises(RestError) as exc:
            handler.handleList({"gateway_status": MagicMock()})

        assert exc.value.status == 502


class TestGatewayOpsSetupRegistration:
    """Regression tests for the setup() override that registers query args.

    The bug: splunktaucclib's stock AdminExternalHandler.setup() only walks
    the RestField list for ACTION_CREATE / ACTION_EDIT. For ACTION_LIST it
    adds only the internal --cred-- flag and returns early, so unregistered
    query args (?action= / ?account=) get rejected by splunkd with
    'Argument 'account' is not supported by this handler.' before
    handleList runs. GatewayOpsRestHandler.setup() must explicitly register
    them via supportedArgs.addReqArg.
    """

    def _build_handler(self, gateway_ops_rh, action: str):
        from splunktaucclib.rest_handler.admin_external import _SupportedArgsStub

        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        handler.requestedAction = action
        handler.supportedArgs = _SupportedArgsStub()
        return handler

    def test_setup_registers_action_and_account_for_list(self, gateway_ops_rh):
        handler = self._build_handler(gateway_ops_rh, action="list")
        handler.setup()
        assert "action" in handler.supportedArgs.required
        assert "account" in handler.supportedArgs.required
        # parent's setup() must still run -- it adds the internal --cred-- flag
        assert "--cred--" in handler.supportedArgs.optional

    def test_setup_does_not_register_list_args_for_create(self, gateway_ops_rh):
        handler = self._build_handler(gateway_ops_rh, action="create")
        handler.setup()
        # CREATE goes through the RestField list (just `payload` here);
        # action/account belong to LIST and must NOT leak into CREATE.
        assert "action" not in handler.supportedArgs.required
        assert "account" not in handler.supportedArgs.required


class TestGatewayOpsRestHandlerUnsupportedActions:
    def test_handle_create_raises_405(self, gateway_ops_rh):
        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        with pytest.raises(RestError) as exc:
            handler.handleCreate(MagicMock())
        assert exc.value.status == 405

    def test_handle_edit_raises_405(self, gateway_ops_rh):
        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        with pytest.raises(RestError) as exc:
            handler.handleEdit(MagicMock())
        assert exc.value.status == 405

    def test_handle_remove_raises_405(self, gateway_ops_rh):
        handler = gateway_ops_rh.GatewayOpsRestHandler.__new__(
            gateway_ops_rh.GatewayOpsRestHandler,
        )
        with pytest.raises(RestError) as exc:
            handler.handleRemove(MagicMock())
        assert exc.value.status == 405
