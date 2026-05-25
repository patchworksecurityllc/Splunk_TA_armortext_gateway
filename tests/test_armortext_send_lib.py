"""Unit tests for the shared armortext_send_lib module.

This module is the new home for ACL evaluation, credential lookup,
audit write, and gateway send orchestration. Splunk-only imports are
stubbed via tests/conftest.py.

Renamed from ``armortext_send`` so it no longer collides with the
alert action stanza name (UCC generates ``bin/armortext_send.py`` as
the ``ModularAlertBase`` wrapper). See ``armortext_send_helper.py``
for the full rationale.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import pytest

# ----- dataclass shape ---------------------------------------------------


class TestSplunkSslContext:
    """Regression guard for the cacert/hostname trap that broke every
    server-to-server splunkd call in production:

        SSL: CERTIFICATE_VERIFY_FAILED -- certificate is not valid for 'localhost'

    Splunkd's TLS cert CN/SAN matches the host's FQDN (configured at install
    time), not 'localhost'. Every internal HTTP call we make goes through
    https://localhost:8089/, so hostname verification must be disabled
    regardless of whether the CA cert is present."""

    def test_hostname_check_disabled_when_no_ca(self):
        """No CA file -> CERT_NONE + check_hostname=False (dev/test fallback)."""
        import ssl  # noqa: PLC0415

        from armortext_send_lib import _splunk_ssl_context

        with patch("armortext_send_lib._splunk_ca_cert", return_value=False):
            ctx = _splunk_ssl_context()
        assert ctx.check_hostname is False
        assert ctx.verify_mode == ssl.CERT_NONE

    def test_hostname_check_disabled_when_ca_present(self, tmp_path):
        """With cacert.pem (production): chain is validated but hostname check
        stays OFF so https://localhost:8089/ doesn't trip the SAN mismatch."""
        import ssl  # noqa: PLC0415

        from armortext_send_lib import _splunk_ssl_context

        # Generate a minimal valid PEM that load_verify_locations will accept.
        # We don't need a real cert for the test; an empty file would fail to
        # load, so use Python's own system CA bundle path which always exists.
        ca_path = ssl.get_default_verify_paths().cafile or str(tmp_path / "ca.pem")
        if not ssl.get_default_verify_paths().cafile:
            # Write a valid-ish PEM stub if the runner has no system bundle.
            ca_path = str(tmp_path / "ca.pem")
            (tmp_path / "ca.pem").write_text(
                "-----BEGIN CERTIFICATE-----\n"
                + "MIIBhDCCASqgAwIBAgIUO3J0YfHO+UPwfaaWvDXPiPo5L+kwCgYIKoZIzj0EAwIw\n"
                + "-----END CERTIFICATE-----\n"
            )

        with patch("armortext_send_lib._splunk_ca_cert", return_value=ca_path):
            ctx = _splunk_ssl_context()
        # The whole point of this regression test: check_hostname MUST be False
        # even when we have a CA file. The previous code only disabled
        # check_hostname in the else-branch, so production (which had cacert.pem)
        # hit "Hostname mismatch" on every internal call.
        assert ctx.check_hostname is False
        # verify_mode stays at CERT_REQUIRED (the default) when we have a CA.
        assert ctx.verify_mode == ssl.CERT_REQUIRED


class TestSendRequestDataclass:
    def test_required_fields(self):
        from armortext_send_lib import SendRequest

        req = SendRequest(
            session_key="sk",
            account_name="primary",
            conversation_id="abc",
            message_text="hi",
            owner="dwl",
            source="alert_action",
        )
        assert req.attachments == []
        assert req.dry_run_override is None

    def test_attachments_independent_per_instance(self):
        from armortext_send_lib import SendRequest

        a = SendRequest("sk", "a", "x", "m", "u", "alert_action")
        b = SendRequest("sk", "a", "x", "m", "u", "alert_action")
        a.attachments.append("/tmp/x.csv") if not isinstance(a.attachments, tuple) else None
        assert b.attachments == []


class TestSendResultDataclass:
    def test_success_shape(self):
        from armortext_send_lib import SendResult

        r = SendResult(
            ok=True,
            audit_action="sent",
            conversation_id="abc",
            conversation_name="IR",
            classification="internal",
            gateway_status=200,
            gateway_latency_ms=120,
            gateway_response_summary="ok",
            error=None,
        )
        assert r.ok is True
        assert r.error is None


# ----- ACL authorization (moved from test_acl.py) ------------------------


class TestCheckAuthorization:
    def test_admin_always_authorized(self):
        from armortext_send_lib import ADMIN_ROLES, _check_authorization

        for role in ADMIN_ROLES:
            assert _check_authorization([role], {}) is True

    def test_admin_with_any_acl(self):
        from armortext_send_lib import _check_authorization

        assert _check_authorization(["admin"], {"allowed_roles": "role_sender"}) is True

    def test_empty_acl_denies_non_admin(self):
        from armortext_send_lib import _check_authorization

        assert _check_authorization(["user"], {}) is False

    def test_wildcard_allows_anyone(self):
        from armortext_send_lib import _check_authorization

        assert _check_authorization(["user"], {"allowed_roles": "*"}) is True

    def test_wildcard_with_whitespace(self):
        from armortext_send_lib import _check_authorization

        assert _check_authorization(["user"], {"allowed_roles": " * "}) is True

    def test_matching_role(self):
        from armortext_send_lib import _check_authorization

        acl = {"allowed_roles": "role_armortext_sender, role_armortext_member_comms"}
        assert _check_authorization(["role_armortext_sender"], acl) is True

    def test_no_matching_role(self):
        from armortext_send_lib import _check_authorization

        acl = {"allowed_roles": "role_armortext_member_comms"}
        assert _check_authorization(["user", "power"], acl) is False

    def test_empty_allowed_roles_denies(self):
        from armortext_send_lib import _check_authorization

        assert _check_authorization(["user"], {"allowed_roles": ""}) is False

    def test_csv_with_whitespace(self):
        from armortext_send_lib import _check_authorization

        acl = {"allowed_roles": "  role_a , role_b , role_c  "}
        assert _check_authorization(["role_b"], acl) is True
        assert _check_authorization(["role_d"], acl) is False


# ----- KV value escaping -------------------------------------------------


class TestEscapeKv:
    def test_no_special_chars(self):
        from armortext_send_lib import _escape_kv

        assert _escape_kv("hello") == "hello"

    def test_escapes_double_quotes(self):
        from armortext_send_lib import _escape_kv

        assert _escape_kv('say "hi"') == 'say \\"hi\\"'

    def test_escapes_backslashes(self):
        from armortext_send_lib import _escape_kv

        assert _escape_kv("path\\file") == "path\\\\file"

    def test_non_string_input(self):
        from armortext_send_lib import _escape_kv

        assert _escape_kv(42) == "42"


# ----- lookup_acl direct _key GET ----------------------------------------


class TestLookupAcl:
    def test_returns_row_on_200(self):
        from armortext_send_lib import lookup_acl

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(
            {
                "_key": "abc",
                "conversation_name": "IR",
                "allowed_roles": "role_a",
            }
        ).encode()
        with patch("armortext_send_lib.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value = mock_resp
            row = lookup_acl("sk", "abc")

        assert row["conversation_name"] == "IR"

    def test_returns_none_on_404(self):
        from armortext_send_lib import lookup_acl

        err = HTTPError("http://x", 404, "Not Found", {}, None)
        with patch("armortext_send_lib.urlopen", side_effect=err):
            assert lookup_acl("sk", "missing") is None

    def test_raises_on_500(self):
        from armortext_send_lib import ArmorTextSendError, lookup_acl

        err = HTTPError("http://x", 500, "ISE", {}, None)
        with patch("armortext_send_lib.urlopen", side_effect=err), pytest.raises(ArmorTextSendError):
            lookup_acl("sk", "abc")


# ----- list_account_stanzas + resolve_primary_account --------------------


def _mock_conf_manager(stanzas: dict):
    """Helper: build a conf_manager.ConfManager mock returning ``stanzas`` from .get_all()."""
    mock_conf = MagicMock()
    mock_conf.get_all.return_value = stanzas
    mock_cm = MagicMock()
    mock_cm.get_conf.return_value = mock_conf
    return mock_cm


class TestListAccountStanzas:
    def test_filters_reserved_default_stanza(self):
        from armortext_send_lib import list_account_stanzas

        all_stanzas = {
            "default": {"is_primary": "1"},
            "primary": {"is_primary": "1", "username": "u"},
            "secondary": {"is_primary": "0"},
        }
        mock_cm = _mock_conf_manager(all_stanzas)
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            result = list_account_stanzas("sk")
        assert "default" not in result
        assert result["primary"]["is_primary"] == "1"
        assert result["secondary"]["is_primary"] == "0"

    def test_filters_all_reserved_names(self):
        from armortext_send_lib import list_account_stanzas

        all_stanzas = {
            "default": {},
            ".": {},
            "..": {},
            "_internal": {},
            "weird[name]": {},
            "ok_name": {"is_primary": "1"},
        }
        mock_cm = _mock_conf_manager(all_stanzas)
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            result = list_account_stanzas("sk")
        assert set(result.keys()) == {"ok_name"}

    def test_swallows_read_errors_returns_empty(self):
        from armortext_send_lib import list_account_stanzas

        mock_cm = MagicMock()
        mock_cm.get_conf.side_effect = RuntimeError("boom")
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            result = list_account_stanzas("sk")
        assert result == {}


class TestGetCurrentUser:
    """Regression for the 2026-05-13 ACL deny bug: send_test_rh used to read
    `self.request.user`, which doesn't exist on AdminExternalHandler. We
    now hop through /services/authentication/current-context, which is
    the documented mapping from session_key -> authenticated user."""

    def _ctx_response(self, username: str) -> bytes:
        return json.dumps({"entry": [{"name": "context", "content": {"username": username}}]}).encode()

    def test_returns_username_on_200(self):
        from armortext_send_lib import get_current_user

        resp = MagicMock()
        resp.status = 200
        resp.read.return_value = self._ctx_response("alice")
        cm = MagicMock()
        cm.__enter__.return_value = resp
        cm.__exit__.return_value = False

        with patch("armortext_send_lib.urlopen", return_value=cm) as uo:
            assert get_current_user("sk") == "alice"
            called_url = uo.call_args[0][0].full_url
            assert "/services/authentication/current-context" in called_url
            assert "output_mode=json" in called_url

    def test_returns_empty_on_http_error(self):
        from armortext_send_lib import get_current_user

        with patch(
            "armortext_send_lib.urlopen",
            side_effect=HTTPError("u", 500, "boom", None, None),
        ):
            assert get_current_user("sk") == ""

    def test_returns_empty_when_no_entries(self):
        from armortext_send_lib import get_current_user

        resp = MagicMock()
        resp.status = 200
        resp.read.return_value = json.dumps({"entry": []}).encode()
        cm = MagicMock()
        cm.__enter__.return_value = resp
        cm.__exit__.return_value = False
        with patch("armortext_send_lib.urlopen", return_value=cm):
            assert get_current_user("sk") == ""

    def test_returns_empty_when_username_missing(self):
        """Defensive: current-context shouldn't omit username, but if a
        splunkd-internal context (e.g. a search bundle replication call)
        returns a stub entry without content.username, we must NOT crash."""
        from armortext_send_lib import get_current_user

        resp = MagicMock()
        resp.status = 200
        resp.read.return_value = json.dumps({"entry": [{"name": "context", "content": {}}]}).encode()
        cm = MagicMock()
        cm.__enter__.return_value = resp
        cm.__exit__.return_value = False
        with patch("armortext_send_lib.urlopen", return_value=cm):
            assert get_current_user("sk") == ""


class TestResolvePrimaryAccount:
    def test_returns_primary_when_exactly_one(self):
        from armortext_send_lib import resolve_primary_account

        mock_cm = _mock_conf_manager(
            {
                "alpha": {"is_primary": "0"},
                "beta": {"is_primary": "1"},
            }
        )
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            assert resolve_primary_account("sk") == "beta"

    def test_returns_none_when_no_primary(self):
        from armortext_send_lib import resolve_primary_account

        mock_cm = _mock_conf_manager(
            {
                "alpha": {"is_primary": "0"},
                "beta": {"is_primary": "0"},
            }
        )
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            assert resolve_primary_account("sk") is None

    def test_returns_first_when_multiple_primaries(self):
        """Defensive: account_rh should prevent this, but if invariant is broken,
        we still pick one rather than failing."""
        from armortext_send_lib import resolve_primary_account

        mock_cm = _mock_conf_manager(
            {
                "alpha": {"is_primary": "1"},
                "beta": {"is_primary": "1"},
            }
        )
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            assert resolve_primary_account("sk") in {"alpha", "beta"}

    def test_handles_true_string_and_yes_string(self):
        """is_primary may be saved as 'true', '1', or 'yes' depending on UCC version."""
        from armortext_send_lib import resolve_primary_account

        for value in ("1", "true", "True", "TRUE", "yes", "Yes"):
            mock_cm = _mock_conf_manager({"acct": {"is_primary": value}})
            with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
                assert resolve_primary_account("sk") == "acct", f"failed for {value!r}"

    def test_ignores_default_stanza_with_is_primary_set(self):
        """If splunkd's [default] stanza returns is_primary=1, we must NOT
        treat that as a real account."""
        from armortext_send_lib import resolve_primary_account

        mock_cm = _mock_conf_manager(
            {
                "default": {"is_primary": "1"},
                "alpha": {"is_primary": "0"},
            }
        )
        with patch("armortext_send_lib.conf_manager.ConfManager", return_value=mock_cm):
            assert resolve_primary_account("sk") is None


# ----- send_one orchestration matrix -------------------------------------


@pytest.fixture
def base_creds():
    return {
        "base_url": "https://app.armortext.co",
        "username": "u",
        "password": "p",
        "gateway_url": "https://gw:3443",
        "gateway_api_key": "k",
        "gateway_ca_cert": "",
    }


@pytest.fixture
def patched_dependencies(base_creds):
    """Patch the four side-effecting helpers used by send_one and yield handles."""
    with (
        patch("armortext_send_lib.get_account_credentials", return_value=base_creds) as gc,
        patch(
            "armortext_send_lib._get_settings",
            return_value={"default_conversation_id": "", "timeout": 60, "dry_run": False},
        ) as gs,
        patch("armortext_send_lib._get_owner_roles", return_value=["role_armortext_sender"]) as gor,
        patch("armortext_send_lib.lookup_acl") as lacl,
        patch("armortext_send_lib._write_audit_event") as wae,
        patch("armortext_send_lib.ArmorTextClient") as client_cls,
    ):
        yield {
            "get_account_credentials": gc,
            "get_settings": gs,
            "get_owner_roles": gor,
            "lookup_acl": lacl,
            "write_audit_event": wae,
            "client_cls": client_cls,
        }


def _make_req(**overrides):
    from armortext_send_lib import SendRequest

    base = dict(
        session_key="sk",
        account_name="primary",
        conversation_id="abc",
        message_text="hello",
        owner="dwl",
        source="alert_action",
    )
    base.update(overrides)
    return SendRequest(**base)


class TestSendOne:
    def test_happy_path_authorized(self, patched_dependencies):
        from armortext_send_lib import send_one

        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "IR",
            "classification": "internal",
            "allowed_roles": "role_armortext_sender",
        }
        instance = patched_dependencies["client_cls"].return_value
        instance.send_message.return_value = {"raw": "{}"}

        result = send_one(_make_req())

        assert result.ok is True
        assert result.audit_action == "sent"
        assert result.conversation_name == "IR"
        patched_dependencies["write_audit_event"].assert_called_once()

    def test_unregistered_conversation_denied(self, patched_dependencies):
        from armortext_send_lib import send_one

        patched_dependencies["lookup_acl"].return_value = None
        result = send_one(_make_req())

        assert result.ok is False
        assert result.audit_action == "denied"
        assert "not registered" in result.error.lower()

    def test_role_restricted_unauthorized(self, patched_dependencies):
        from armortext_send_lib import send_one

        patched_dependencies["get_owner_roles"].return_value = ["user"]
        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "Exec",
            "classification": "external",
            "allowed_roles": "role_armortext_admin",
        }
        result = send_one(_make_req())

        assert result.ok is False
        assert result.audit_action == "denied"

    def test_admin_bypass_on_restricted(self, patched_dependencies):
        from armortext_send_lib import send_one

        patched_dependencies["get_owner_roles"].return_value = ["admin"]
        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "Exec",
            "classification": "external",
            "allowed_roles": "",
        }
        instance = patched_dependencies["client_cls"].return_value
        instance.send_message.return_value = {"raw": "{}"}

        result = send_one(_make_req(owner="admin"))

        assert result.ok is True
        assert result.audit_action == "sent"

    def test_dry_run_setting_skips_gateway(self, patched_dependencies):
        from armortext_send_lib import send_one

        patched_dependencies["get_settings"].return_value = {
            "default_conversation_id": "",
            "timeout": 60,
            "dry_run": True,
        }
        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "IR",
            "classification": "internal",
            "allowed_roles": "*",
        }
        result = send_one(_make_req())

        assert result.ok is True
        assert result.audit_action == "dry_run"
        patched_dependencies["client_cls"].return_value.send_message.assert_not_called()

    def test_dry_run_override_true(self, patched_dependencies):
        from armortext_send_lib import send_one

        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "IR",
            "classification": "internal",
            "allowed_roles": "*",
        }
        result = send_one(_make_req(dry_run_override=True))
        assert result.audit_action == "dry_run"

    def test_gateway_401_maps_to_auth_error(self, patched_dependencies):
        from armortext_send_lib import ArmorTextAuthError, send_one

        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "IR",
            "classification": "internal",
            "allowed_roles": "*",
        }
        instance = patched_dependencies["client_cls"].return_value
        instance.send_message.side_effect = ArmorTextAuthError("401")

        result = send_one(_make_req())

        assert result.ok is False
        assert result.audit_action == "error"
        assert "authentication" in result.error.lower()

    def test_gateway_5xx_maps_to_gateway_error(self, patched_dependencies):
        from armortext_send_lib import ArmorTextGatewayError, send_one

        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "IR",
            "classification": "internal",
            "allowed_roles": "*",
        }
        instance = patched_dependencies["client_cls"].return_value
        instance.send_message.side_effect = ArmorTextGatewayError("502: bad", status_code=502)

        result = send_one(_make_req())

        assert result.ok is False
        assert result.audit_action == "error"
        assert result.gateway_status == 502

    def test_tls_verify_failure(self, patched_dependencies):
        from armortext_send_lib import ArmorTextError, send_one

        patched_dependencies["lookup_acl"].return_value = {
            "conversation_name": "IR",
            "classification": "internal",
            "allowed_roles": "*",
        }
        instance = patched_dependencies["client_cls"].return_value
        instance.send_message.side_effect = ArmorTextError(
            "TLS certificate verification failed connecting to https://gw:3443."
        )

        result = send_one(_make_req())

        assert result.ok is False
        assert "tls" in result.error.lower() or "certificate" in result.error.lower()


# ----- audit event write -------------------------------------------------


class TestWriteAuditEvent:
    """_write_audit_event routes through the app's solnlib-backed logger
    (writing to splunk_ta_armortext_gateway.log, picked up by the monitor
    input as sourcetype=splunk_ta_armortext_gateway:log). The earlier
    splunk.input.submit() path was abandoned because non-admin REST
    handlers don't carry the edit_tcp capability; that history lives in
    the long comment block in armortext_send_lib._write_audit_event.
    """

    def _req(self, **overrides):
        from armortext_send_lib import SendRequest

        base = dict(
            session_key="sk",
            account_name="primary",
            conversation_id="abc",
            message_text="hi",
            owner="dwl",
            source="alert_action",
        )
        base.update(overrides)
        return SendRequest(**base)

    def _rendered_event(self, mock_logger) -> str:
        """Reconstruct the event line the logger would emit.

        ``armortext_send_lib`` calls ``logger.info('armortext_audit=1, %s', event_text)``;
        the format string + arg pair survives as ``mock_logger.info.call_args``.
        """
        assert mock_logger.info.call_count >= 1, "logger.info was never called"
        # find the audit-tagged call (some code paths log other things first)
        audit_calls = [c for c in mock_logger.info.call_args_list if "armortext_audit=1" in c[0][0]]
        assert audit_calls, f"no armortext_audit=1 log line; got {mock_logger.info.call_args_list}"
        fmt, *args = audit_calls[-1][0]
        return fmt % tuple(args)

    def test_audit_event_format(self):
        from armortext_send_lib import _write_audit_event

        with patch("armortext_send_lib.logger") as logger:
            _write_audit_event(
                self._req(),
                "sent",
                {"conversation_name": "IR", "classification": "internal", "allowed_roles": "role_a"},
            )
            event_text = self._rendered_event(logger)

        assert event_text.startswith("armortext_audit=1, ")
        assert 'action="sent"' in event_text
        assert 'owner="dwl"' in event_text
        assert 'conversation_id="abc"' in event_text
        assert 'conversation_name="IR"' in event_text
        assert 'classification="internal"' in event_text
        assert 'allowed_roles="role_a"' in event_text
        assert 'source="alert_action"' in event_text

    def test_audit_with_extra(self):
        from armortext_send_lib import _write_audit_event

        with patch("armortext_send_lib.logger") as logger:
            _write_audit_event(self._req(), "denied", None, extra="role mismatch")
            event_text = self._rendered_event(logger)

        assert 'detail="role mismatch"' in event_text
        assert 'classification="unregistered"' in event_text
        assert 'conversation_name="unknown"' in event_text

    def test_audit_escapes_special_characters(self):
        from armortext_send_lib import _write_audit_event

        with patch("armortext_send_lib.logger") as logger:
            _write_audit_event(
                self._req(owner='dan"the\\hacker', conversation_id='a"b'),
                "error",
                {"conversation_name": 'name"with\\quotes'},
                extra='oops "broken"',
            )
            event_text = self._rendered_event(logger)

        assert 'owner="dan\\"the\\\\hacker"' in event_text
        assert 'conversation_id="a\\"b"' in event_text
        assert 'conversation_name="name\\"with\\\\quotes"' in event_text
        assert 'detail="oops \\"broken\\""' in event_text
