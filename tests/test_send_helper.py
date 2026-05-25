"""Unit tests for the UCC alert-action shim (armortext_send_helper).

The shim is now thin: it builds SendRequest objects and delegates to
armortext_send_lib.send_one. Most send logic is tested directly in
test_armortext_send_lib.py; this file covers UCC param handling, CSV/PDF
attachment building, and process_event's exit code mapping.
"""

from __future__ import annotations

import csv
import os
import ssl
from unittest.mock import MagicMock, patch

from armortext_send_helper import (
    _is_internal_csv_field,
    _render_pdf,
    _results_to_csv,
    process_event,
)
from armortext_send_lib import (
    SendResult,
    _escape_kv,
    _splunk_ca_cert,
    _splunk_ssl_context,
)

MOCK_CREDS = {
    "base_url": "https://app.armortext.co",
    "username": "u",
    "password": "p",
    "gateway_url": "https://gateway:3443",
    "gateway_api_key": "test-key",
    "gateway_ca_cert": "",
}


def _make_helper(**overrides):
    """Create a mock UCC alert helper with sensible defaults."""
    helper = MagicMock()
    helper.session_key = "session123"
    helper.settings = {
        "server_uri": "https://localhost:8089",
        "owner": "testuser",
        "search_name": "test_search",
    }
    helper.get_param = MagicMock(
        side_effect=lambda key: {
            "account": "default_account",
            "conversation_id": "conv123",
            "message": "Test alert message",
            "attach_csv": "0",
            "pdf_dashboard": "",
        }.get(key, overrides.get(key))
    )

    helper.get_events = MagicMock(
        return_value=[
            {"host": "srv1", "source": "syslog", "message": "event1"},
            {"host": "srv2", "source": "syslog", "message": "event2"},
        ]
    )
    helper.addevent = MagicMock()
    helper.writeevents = MagicMock()
    helper.log_info = MagicMock()
    helper.log_warning = MagicMock()
    helper.log_error = MagicMock()
    return helper


def _ok_result(conv_id="conv123", audit_action="sent"):
    return SendResult(
        ok=True,
        audit_action=audit_action,
        conversation_id=conv_id,
        conversation_name="Test",
        classification="internal",
        gateway_status=200,
        gateway_latency_ms=100,
        gateway_response_summary="ok",
        error=None,
    )


def _fail_result(conv_id="conv123", audit_action="error", error="send failed"):
    return SendResult(
        ok=False,
        audit_action=audit_action,
        conversation_id=conv_id,
        conversation_name="Test",
        classification="internal",
        gateway_status=None,
        gateway_latency_ms=None,
        gateway_response_summary="",
        error=error,
    )


class TestEscapeKv:
    def test_no_special_chars(self):
        assert _escape_kv("hello") == "hello"

    def test_escapes_double_quotes(self):
        assert _escape_kv('say "hi"') == 'say \\"hi\\"'

    def test_escapes_backslashes(self):
        assert _escape_kv("path\\file") == "path\\\\file"

    def test_escapes_both(self):
        assert _escape_kv('a\\"b') == 'a\\\\\\"b'

    def test_non_string_input(self):
        assert _escape_kv(42) == "42"


class TestSplunkCaCert:
    def test_returns_false_when_no_splunk_home(self):
        with patch.dict(os.environ, {}, clear=True):
            assert _splunk_ca_cert() is False

    def test_returns_cert_path_when_exists(self, tmp_path):
        ca_file = tmp_path / "etc" / "auth" / "cacert.pem"
        ca_file.parent.mkdir(parents=True)
        ca_file.write_text("cert")
        with patch.dict(os.environ, {"SPLUNK_HOME": str(tmp_path)}):
            assert _splunk_ca_cert() == str(ca_file)

    def test_returns_false_when_file_missing(self, tmp_path):
        with patch.dict(os.environ, {"SPLUNK_HOME": str(tmp_path)}):
            assert _splunk_ca_cert() is False


class TestSplunkSslContext:
    @patch("armortext_send_lib._splunk_ca_cert", return_value=False)
    def test_no_ca_disables_verification(self, _mock_ca):
        ctx = _splunk_ssl_context()
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.verify_mode == ssl.CERT_NONE

    @patch("armortext_send_lib._splunk_ca_cert")
    @patch("ssl.SSLContext.load_verify_locations")
    def test_with_ca_enables_verification(self, mock_load, mock_ca, tmp_path):
        ca_file = tmp_path / "ca.pem"
        ca_file.write_text("fake cert")
        mock_ca.return_value = str(ca_file)
        ctx = _splunk_ssl_context()
        assert isinstance(ctx, ssl.SSLContext)
        mock_load.assert_any_call(str(ca_file))


class TestRenderPdf:
    @patch("urllib.request.urlopen")
    @patch("armortext_send_helper._splunk_ssl_context")
    def test_successful_render(self, mock_ctx, mock_urlopen):
        mock_ctx.return_value = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = b"%PDF-1.4 fake pdf content"
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        helper = _make_helper()
        path = _render_pdf(helper, "session123", "my_dashboard")

        assert path is not None
        assert os.path.isfile(path)
        with open(path, "rb") as f:
            assert f.read() == b"%PDF-1.4 fake pdf content"
        os.unlink(path)

    @patch("urllib.request.urlopen")
    @patch("armortext_send_helper._splunk_ssl_context")
    def test_render_failure_returns_none(self, mock_ctx, mock_urlopen):
        mock_ctx.return_value = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 500
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        helper = _make_helper()
        path = _render_pdf(helper, "session123", "bad_dashboard")

        assert path is None
        helper.log_error.assert_called()

    @patch("urllib.request.urlopen")
    @patch("armortext_send_helper._splunk_ssl_context")
    def test_render_exception_returns_none(self, mock_ctx, mock_urlopen):
        mock_ctx.return_value = MagicMock()
        mock_urlopen.side_effect = Exception("connection failed")

        helper = _make_helper()
        path = _render_pdf(helper, "session123", "my_dashboard")

        assert path is None
        helper.log_error.assert_called()


class TestIsInternalCsvField:
    """Column filter for the CSV attachment. We strip Splunk's per-row
    decoration (``__mv_*``, ``__metadata*``, ``rid``) so the AT message
    contains only user-visible fields. ``_time``/``_raw`` etc. are
    preserved because they're meaningful Splunk conventions, not
    decoration."""

    def test_user_field(self):
        assert _is_internal_csv_field("host") is False
        assert _is_internal_csv_field("message") is False
        assert _is_internal_csv_field("run_tag") is False

    def test_time_is_preserved(self):
        # _time is the single most important Splunk convention; users
        # virtually always want it in the CSV. Single-underscore = keep.
        assert _is_internal_csv_field("_time") is False
        assert _is_internal_csv_field("_raw") is False
        assert _is_internal_csv_field("_indextime") is False

    def test_mv_decoration_dropped(self):
        # The Splunk-internal multi-value mirror for each user field --
        # always noise in an AT message (empty for scalars, pipe-encoded
        # for MV).
        assert _is_internal_csv_field("__mv_host") is True
        assert _is_internal_csv_field("__mv__time") is True
        assert _is_internal_csv_field("__mv_marker") is True

    def test_metadata_dropped(self):
        # ``__metadata`` and ``__metadata_*`` carry per-row source/host
        # decoration already searchable in the original event.
        assert _is_internal_csv_field("__metadata") is True
        assert _is_internal_csv_field("__metadata_index") is True

    def test_rid_dropped(self):
        # cim_actions.py adds ``rid`` as a per-row index (0, 1, 2, ...).
        # Useful for Splunk-internal correlation, useless to a human
        # reading the conversation.
        assert _is_internal_csv_field("rid") is True


class TestResultsToCsv:
    def test_creates_csv_file(self):
        helper = _make_helper()
        path = _results_to_csv(helper)
        assert path is not None
        assert os.path.isfile(path)

        with open(path, newline="") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        assert len(rows) == 2
        assert rows[0]["host"] == "srv1"
        os.unlink(path)

    def test_no_events_returns_none(self):
        helper = _make_helper()
        helper.get_events.return_value = []
        assert _results_to_csv(helper) is None

    def test_drops_internal_columns(self):
        """Regression: real Splunk results carry __mv_<field>, __metadata,
        and rid alongside the user's fields. The CSV attachment must NOT
        include those columns -- they're noise to a human reader of the
        AT conversation."""
        helper = _make_helper()
        # Mirror what helper.get_events() actually returns in production:
        # user fields + __mv_* MV mirrors + rid index.
        helper.get_events.return_value = [
            {
                "_time": "1778873797",
                "marker": "abc123",
                "note": "row=1",
                "__mv__time": "",
                "__mv_marker": "",
                "__mv_note": "",
                "rid": "0",
            },
            {
                "_time": "1778873797",
                "marker": "abc123",
                "note": "row=2",
                "__mv__time": "",
                "__mv_marker": "",
                "__mv_note": "",
                "rid": "1",
            },
        ]
        path = _results_to_csv(helper)
        assert path is not None
        try:
            with open(path, newline="") as f:
                content = f.read()
            # Header line lists only user-facing columns. Order follows
            # the first event's insertion order.
            header = content.splitlines()[0]
            assert header == "_time,marker,note", (
                f"header should drop internal columns; got: {header!r}"
            )
            # Sanity: no __mv_ or rid anywhere in the file body.
            assert "__mv_" not in content, (
                f"__mv_* metadata leaked into CSV: {content[:200]}"
            )
            assert ",rid," not in content and content.split("\n")[0].split(",")[-1] != "rid", (
                f"rid index leaked into CSV: {content[:200]}"
            )
        finally:
            os.unlink(path)

    def test_handles_rows_with_missing_keys(self):
        """If later rows have fewer keys than the first (rare but legal in
        Splunk), DictWriter with extrasaction='ignore' must not raise. The
        missing-key cells become empty strings in the CSV (Python csv
        default behavior)."""
        helper = _make_helper()
        helper.get_events.return_value = [
            {"_time": "1", "marker": "a", "note": "row=1"},
            {"_time": "2", "marker": "b"},  # missing "note"
        ]
        path = _results_to_csv(helper)
        assert path is not None
        try:
            with open(path, newline="") as f:
                rows = list(csv.DictReader(f))
            assert rows[0]["note"] == "row=1"
            assert rows[1]["note"] == "", f"missing-key row should be empty, got {rows[1]!r}"
        finally:
            os.unlink(path)


_DEFAULT_SETTINGS = {"default_conversation_id": "", "timeout": 30, "dry_run": False}


class TestProcessEvent:
    def test_successful_send(self):
        helper = _make_helper()
        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.return_value = _ok_result()
            result = process_event(helper)

        assert result == 0
        mock_send_one.assert_called_once()
        req = mock_send_one.call_args[0][0]
        assert req.account_name == "default_account"
        assert req.conversation_id == "conv123"
        assert req.owner == "testuser"
        assert req.source == "alert_action"

    def test_no_account_aborts(self):
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": None,
                "conversation_id": "conv123",
                "message": "msg",
                "attach_csv": "0",
                "pdf_dashboard": "",
            }.get(key)
        )

        result = process_event(helper)
        assert result == 1
        helper.log_error.assert_called()

    def test_all_conversations_denied(self):
        # In the new model, send_one handles denied internally; process_event
        # only increments errors for audit_action="error", so all-denied → 0.
        helper = _make_helper()
        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.return_value = _fail_result(audit_action="denied", error="not authorized")
            result = process_event(helper)

        assert result == 0
        mock_send_one.assert_called_once()

    def test_dry_run_does_not_send(self):
        # Dry-run logic lives inside send_one; process_event returns 0 on ok=True.
        helper = _make_helper()
        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch(
                "armortext_send_helper._get_settings",
                return_value={"default_conversation_id": "", "timeout": 30, "dry_run": True},
            ),
        ):
            mock_send_one.return_value = _ok_result(audit_action="dry_run")
            result = process_event(helper)

        assert result == 0
        req = mock_send_one.call_args[0][0]
        assert req.account_name == "default_account"

    def test_default_conversation_fallback(self):
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "",
                "message": "Test",
                "attach_csv": "0",
                "pdf_dashboard": "",
            }.get(key)
        )

        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch(
                "armortext_send_helper._get_settings",
                return_value={"default_conversation_id": "default_conv", "timeout": 30, "dry_run": False},
            ),
        ):
            mock_send_one.return_value = _ok_result(conv_id="default_conv")
            result = process_event(helper)

        assert result == 0
        req = mock_send_one.call_args[0][0]
        assert req.conversation_id == "default_conv"

    def test_credential_failure_aborts(self):
        # send_one returns an error result when credentials can't be loaded.
        helper = _make_helper()
        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.return_value = _fail_result(audit_action="error", error="credential lookup failed")
            result = process_event(helper)

        assert result == 1

    def test_send_failure_partial(self):
        helper = _make_helper()
        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.return_value = _fail_result(audit_action="error", error="gateway timeout")
            result = process_event(helper)

        assert result == 1

    def test_csv_attachment(self):
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "conv123",
                "message": "Test with CSV",
                "attach_csv": "1",
                "pdf_dashboard": "",
            }.get(key)
        )

        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.return_value = _ok_result()
            result = process_event(helper)

        assert result == 0
        req = mock_send_one.call_args[0][0]
        assert len(req.attachments) == 1
        assert req.attachments[0].endswith(".csv")

    def test_no_conversation_no_default_aborts(self):
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "",
                "message": "Test",
                "attach_csv": "0",
                "pdf_dashboard": "",
            }.get(key)
        )

        with patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS):
            result = process_event(helper)

        assert result == 1

    def test_pdf_attachment(self):
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "conv123",
                "message": "Report attached",
                "attach_csv": "0",
                "pdf_dashboard": "my_security_dashboard",
            }.get(key)
        )

        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
            patch("armortext_send_helper._render_pdf", return_value="/tmp/fake_dashboard.pdf") as mock_pdf,
        ):
            mock_send_one.return_value = _ok_result()
            result = process_event(helper)

        assert result == 0
        mock_pdf.assert_called_once_with(helper, "session123", "my_security_dashboard")
        req = mock_send_one.call_args[0][0]
        assert "/tmp/fake_dashboard.pdf" in req.attachments

    def test_multiple_conversations(self):
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "conv1,conv2,conv3",
                "message": "Multi-send",
                "attach_csv": "0",
                "pdf_dashboard": "",
            }.get(key)
        )

        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.return_value = _ok_result()
            result = process_event(helper)

        assert result == 0
        assert mock_send_one.call_count == 3
        conv_ids = [call[0][0].conversation_id for call in mock_send_one.call_args_list]
        assert conv_ids == ["conv1", "conv2", "conv3"]

    def test_partial_failure_with_error_and_denied(self):
        """Only 'error' audit_action increments the failure counter, not 'denied'."""
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "conv1,conv2",
                "message": "test",
                "attach_csv": "0",
                "pdf_dashboard": "",
            }.get(key)
        )

        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
        ):
            mock_send_one.side_effect = [
                _fail_result(conv_id="conv1", audit_action="denied"),
                _fail_result(conv_id="conv2", audit_action="error"),
            ]
            result = process_event(helper)

        assert result == 1

    def test_csv_cleanup_on_success(self, tmp_path):
        """Temp CSV file is deleted after process_event returns."""
        fake_csv = tmp_path / "results.csv"
        fake_csv.write_text("col\nval\n")
        helper = _make_helper()
        helper.get_param = MagicMock(
            side_effect=lambda key: {
                "account": "default_account",
                "conversation_id": "conv123",
                "message": "msg",
                "attach_csv": "1",
                "pdf_dashboard": "",
            }.get(key)
        )

        with (
            patch("armortext_send_helper.send_one") as mock_send_one,
            patch("armortext_send_helper._get_settings", return_value=_DEFAULT_SETTINGS),
            patch("armortext_send_helper._results_to_csv", return_value=str(fake_csv)),
        ):
            mock_send_one.return_value = _ok_result()
            result = process_event(helper)

        assert result == 0
        assert not fake_csv.exists()
