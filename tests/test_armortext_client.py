"""Unit tests for armortext_client.py -- gateway HTTPS API client.

All network I/O is mocked via unittest.mock patching of urllib.request.urlopen.
"""

import base64
import json
import os
import ssl
import tempfile
from io import BytesIO
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import pytest
from armortext_client import (
    DEFAULT_GATEWAY_URL,
    ArmorTextAuthError,
    ArmorTextClient,
    ArmorTextError,
    ArmorTextGatewayError,
    _parse_at_cli_output,
    _strip_cli_noise,
)


def _mock_response(status, body_dict):
    """Create a mock urllib response object."""
    body = json.dumps(body_dict).encode("utf-8")
    resp = MagicMock()
    resp.read.return_value = body
    resp.status = status
    return resp


def _make_client(**overrides):
    defaults = {
        "gateway_url": "https://gateway:3443",
        "api_key": "test-key-abc123",
        "base_url": "https://app.armortext.co",
        "username": "user@org",
        "password": "secret",
    }
    defaults.update(overrides)
    return ArmorTextClient(**defaults)


class TestClientInit:
    def test_defaults(self):
        client = ArmorTextClient(api_key="k")
        assert client.gateway_url == DEFAULT_GATEWAY_URL
        assert client.api_key == "k"
        assert client.connection["baseUrl"] == "https://app.armortext.co"

    def test_strips_trailing_slash(self):
        client = ArmorTextClient(gateway_url="https://gw:3443/", api_key="k")
        assert client.gateway_url == "https://gw:3443"

    def test_connection_dict(self):
        client = _make_client()
        assert client.connection == {
            "baseUrl": "https://app.armortext.co",
            "username": "user@org",
            "password": "secret",
        }


class TestSslContext:
    def test_default_context(self):
        client = _make_client()
        assert isinstance(client._ssl_context, ssl.SSLContext)

    def test_ca_cert_from_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
            f.write("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")
            cert_path = f.name
        try:
            # Will fail to actually load (not a real cert) but tests the path
            with pytest.raises(ssl.SSLError):
                _make_client(ca_cert=cert_path)
        finally:
            os.unlink(cert_path)

    def test_ca_cert_from_string(self):
        pem = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
        with pytest.raises(ssl.SSLError):
            _make_client(ca_cert=pem)


class TestParseAtCliOutput:
    """Direct tests for _parse_at_cli_output.

    The upstream ArmorText CLI invocation in gateway-api.js uses
    `--format :u` which is Node util.inspect() (ANSI color escapes,
    unquoted keys, single-quoted strings), plus an ENOENT warning line
    that has always been present on `conversation/find` calls.

    All fixtures here are SYNTHETIC. The 24-char hex IDs use repeating
    'aaaa' / 'bbbb' / 'cccc' / sequential-int patterns so they're visually
    obvious as fixtures and impossible to mistake for real ObjectIds. Do
    NOT paste real conversation IDs, subjects, usernames, FQDNs, or other
    captured data from a production gateway into this file -- the
    `no-production-data-in-tests` CI guard at the bottom of ci.yml
    enforces this.
    """

    # Synthetic 24-char hex ObjectId-shaped IDs.
    _SYNTH_ID_1 = "aaaa1111aaaa1111aaaa1111"
    _SYNTH_ID_2 = "bbbb2222bbbb2222bbbb2222"
    _SYNTH_ID_3 = "cccc3333cccc3333cccc3333"

    def test_empty_raw_returns_empty(self):
        items, mode = _parse_at_cli_output("")
        assert items == []
        assert mode == "empty"

    def test_whitespace_only_returns_empty(self):
        items, mode = _parse_at_cli_output("   \n\n\t")
        assert items == []
        assert mode == "empty"

    def test_json_array_parses(self):
        items, mode = _parse_at_cli_output('[{"_id":"c1"},{"_id":"c2"}]')
        assert mode == "json"
        assert [i["_id"] for i in items] == ["c1", "c2"]

    def test_json_object_wrapped_in_list(self):
        items, mode = _parse_at_cli_output('{"_id":"only"}')
        assert mode == "json"
        assert items == [{"_id": "only"}]

    def test_ndjson_parses(self):
        items, mode = _parse_at_cli_output('{"_id":"c1"}\n{"_id":"c2"}\n')
        assert mode == "ndjson"
        assert len(items) == 2

    def test_util_inspect_with_enoent_and_ansi(self):
        # Synthetic sample mirroring the SHAPE of a real gateway response:
        # ENOENT warning line, ANSI green wrappers (\x1b[32m...\x1b[39m),
        # multi-line block per object, second object missing `subject`.
        raw = (
            "ENOENT: no such file or directory, scandir "
            f"'/home/armortext/.armortext/keys/{self._SYNTH_ID_3}'\n"
            "{\n"
            f"  _id: \x1b[32m'{self._SYNTH_ID_1}'\x1b[39m,\n"
            "  created_at: \x1b[32m'2024-01-01T00:00:00.000+0000'\x1b[39m,\n"
            "  subject: \x1b[32m'Synthetic Subject Alpha'\x1b[39m\n"
            "}\n"
            "{\n"
            f"  _id: \x1b[32m'{self._SYNTH_ID_2}'\x1b[39m,\n"
            "  created_at: \x1b[32m'2024-02-02T00:00:00.000+0000'\x1b[39m\n"
            "}"
        )
        items, mode = _parse_at_cli_output(raw)
        assert mode == "util_inspect"
        assert len(items) == 2
        assert items[0] == {
            "_id": self._SYNTH_ID_1,
            "created_at": "2024-01-01T00:00:00.000+0000",
            "subject": "Synthetic Subject Alpha",
        }
        # Second conversation has no subject -- must still parse the two fields it does have
        assert items[1] == {
            "_id": self._SYNTH_ID_2,
            "created_at": "2024-02-02T00:00:00.000+0000",
        }

    def test_util_inspect_large_sample_with_mixed_subject_presence(self):
        """Stress-test the parser against many synthetic conversations.

        Covers: 25 objects (above the ~24 we've seen in real captures), some
        without `subject`, colon-containing subjects, hyphenated subjects.
        """
        synth_subjects = [
            "Synthetic Channel Alpha",
            None,  # no subject
            "Synthetic Channel Beta",
            "Synthetic Channel Gamma",
            "Synthetic Channel Delta with : a colon inside",
            "Synthetic Channel Epsilon-with-hyphens",
            *[f"Synthetic Bulk Channel {n:02d}" for n in range(7, 26)],
        ]
        synth_ids = [f"{i:024x}" for i in range(len(synth_subjects))]
        ids_and_subjects = list(zip(synth_ids, synth_subjects))

        blocks = [f"ENOENT: no such file or directory, scandir '/home/armortext/.armortext/keys/{synth_ids[0]}'"]
        for i, (cid, subj) in enumerate(ids_and_subjects):
            lines = [
                "{",
                f"  _id: \x1b[32m'{cid}'\x1b[39m,",
                f"  created_at: \x1b[32m'2024-{(i % 12) + 1:02d}-01T00:00:00.000+0000'\x1b[39m",
            ]
            if subj is not None:
                lines.append(f"  ,\n  subject: \x1b[32m'{subj}'\x1b[39m")
            lines.append("}")
            blocks.append("\n".join(lines))
        raw = "\n".join(blocks)

        items, mode = _parse_at_cli_output(raw)
        assert mode == "util_inspect"
        assert len(items) == len(ids_and_subjects)
        parsed_ids = [item["_id"] for item in items]
        assert parsed_ids == [cid for cid, _ in ids_and_subjects]
        # Items with subject have it; items without don't
        for item, (_, subj) in zip(items, ids_and_subjects):
            if subj is None:
                assert "subject" not in item
            else:
                assert item["subject"] == subj

    def test_enoent_line_dropped_before_json_parse(self):
        # ENOENT line in front of valid JSON must not block parsing
        raw = 'ENOENT: cache miss\n[{"_id":"c1"}]'
        items, mode = _parse_at_cli_output(raw)
        assert mode == "json"
        assert items == [{"_id": "c1"}]

    def test_unparseable_output_returns_empty_with_mode(self):
        items, mode = _parse_at_cli_output("not even close to anything we know")
        assert items == []
        assert mode == "unparsed"

    def test_strip_cli_noise_removes_ansi_and_warnings(self):
        raw = "ENOENT: not found\n\x1b[32m'hello'\x1b[39m\nWarning: deprecated"
        cleaned = _strip_cli_noise(raw)
        assert "\x1b" not in cleaned
        assert "ENOENT:" not in cleaned
        assert "Warning:" not in cleaned
        assert "'hello'" in cleaned


class TestListConversations:
    @patch("armortext_client.urlopen")
    def test_success_json_array(self, mock_urlopen):
        conversations = [{"_id": "c1", "subject": "Test"}, {"_id": "c2"}]
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": json.dumps(conversations)})
        client = _make_client()
        result = client.list_conversations()
        assert len(result) == 2
        assert result[0]["_id"] == "c1"

    @patch("armortext_client.urlopen")
    def test_success_ndjson(self, mock_urlopen):
        raw = '{"_id":"c1"}\n{"_id":"c2"}\n'
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": raw})
        client = _make_client()
        result = client.list_conversations()
        assert len(result) == 2

    @patch("armortext_client.urlopen")
    def test_success_util_inspect_with_enoent(self, mock_urlopen):
        # End-to-end: gateway returns util.inspect format, list_conversations
        # must still surface the parsed conversations.
        raw = (
            "ENOENT: no such file or directory, scandir '/home/armortext/.armortext/keys/x'\n"
            "{\n"
            "  _id: \x1b[32m'aaa'\x1b[39m,\n"
            "  subject: \x1b[32m'Test'\x1b[39m\n"
            "}"
        )
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": raw})
        client = _make_client()
        result = client.list_conversations()
        assert result == [{"_id": "aaa", "subject": "Test"}]

    @patch("armortext_client.urlopen")
    def test_prefers_server_parsed_conversations_field(self, mock_urlopen):
        """gateway-api.js >= 0.2.0 returns a pre-parsed `conversations` array.

        The Python client MUST prefer it over re-parsing `raw`. This guards
        against subtle parser drift between the two ends -- the server's
        decision wins.
        """
        server_parsed = [
            {"_id": "c1", "subject": "From server"},
            {"_id": "c2"},
        ]
        # Note the `raw` is intentionally a poison value (totally unparseable).
        # If the Python client falls back to parsing it, the assertions below
        # will fail loudly.
        mock_urlopen.return_value = _mock_response(
            200,
            {
                "ok": True,
                "raw": "this is intentionally not parseable -- assert server-parsed wins",
                "conversations": server_parsed,
                "parsed_count": 2,
            },
        )
        client = _make_client()
        result = client.list_conversations()
        assert result == server_parsed

    @patch("armortext_client.urlopen")
    def test_falls_back_to_raw_parse_when_no_conversations_field(self, mock_urlopen):
        """Older gateway-api.js (<0.2.0) responses without `conversations` field still work."""
        mock_urlopen.return_value = _mock_response(
            200,
            {"ok": True, "raw": '[{"_id":"old"}]'},
        )
        client = _make_client()
        result = client.list_conversations()
        assert result == [{"_id": "old"}]

    @patch("armortext_client.urlopen")
    def test_empty_response(self, mock_urlopen):
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": ""})
        client = _make_client()
        assert client.list_conversations() == []

    @patch("armortext_client.urlopen")
    def test_sends_correct_payload(self, mock_urlopen):
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": "[]"})
        client = _make_client()
        client.list_conversations()

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        assert req.full_url == "https://gateway:3443/api/v1/conversations"
        assert req.get_header("Authorization") == "Bearer test-key-abc123"
        assert req.get_header("Content-type") == "application/json"

        body = json.loads(req.data.decode("utf-8"))
        assert body["connection"]["username"] == "user@org"


class TestSendMessage:
    @patch("armortext_client.urlopen")
    def test_text_only(self, mock_urlopen):
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": '{"_ref":"msg1"}'})
        client = _make_client()
        result = client.send_message("conv1", "Hello")
        assert result["_ref"] == "msg1"

        body = json.loads(mock_urlopen.call_args[0][0].data.decode("utf-8"))
        assert body["conversation_id"] == "conv1"
        assert body["text"] == "Hello"
        assert "attachments" not in body

    @patch("armortext_client.urlopen")
    def test_with_attachment(self, mock_urlopen):
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": '{"_ref":"msg2"}'})
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False, mode="w") as f:
            f.write("file content")
            tmp = f.name
        try:
            client = _make_client()
            result = client.send_message("conv1", "With file", attachments=[tmp])
            assert result["_ref"] == "msg2"

            body = json.loads(mock_urlopen.call_args[0][0].data.decode("utf-8"))
            assert len(body["attachments"]) == 1
            decoded = base64.b64decode(body["attachments"][0]["content"])
            assert decoded == b"file content"
        finally:
            os.unlink(tmp)

    def test_attachment_not_found(self):
        client = _make_client()
        with pytest.raises(ArmorTextError, match="not found"):
            client.send_message("conv1", "msg", attachments=["/nonexistent.txt"])

    @patch("armortext_client.urlopen")
    def test_empty_raw_response(self, mock_urlopen):
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": ""})
        client = _make_client()
        result = client.send_message("conv1", "Hello")
        assert result == {}


class TestErrorHandling:
    @patch("armortext_client.urlopen")
    def test_401_raises_auth_error(self, mock_urlopen):
        error_body = json.dumps({"error": "Unauthorized"}).encode()
        mock_urlopen.side_effect = HTTPError(
            "https://gw:3443/api/v1/message",
            401,
            "Unauthorized",
            {},
            BytesIO(error_body),
        )
        client = _make_client()
        with pytest.raises(ArmorTextAuthError, match="401"):
            client.send_message("conv1", "Hello")

    @patch("armortext_client.urlopen")
    def test_502_raises_gateway_error(self, mock_urlopen):
        error_body = json.dumps({"error": "CLI timed out"}).encode()
        mock_urlopen.side_effect = HTTPError(
            "https://gw:3443/api/v1/message",
            502,
            "Bad Gateway",
            {},
            BytesIO(error_body),
        )
        client = _make_client()
        with pytest.raises(ArmorTextGatewayError, match="502") as exc_info:
            client.send_message("conv1", "Hello")
        assert exc_info.value.status_code == 502

    @patch("armortext_client.urlopen")
    def test_connection_refused(self, mock_urlopen):
        mock_urlopen.side_effect = URLError("Connection refused")
        client = _make_client()
        with pytest.raises(ArmorTextError, match="Cannot connect"):
            client.send_message("conv1", "Hello")

    @patch("armortext_client.urlopen")
    def test_tls_chain_verify_error(self, mock_urlopen):
        # Chain verification failure (untrusted CA / expired cert) -> user needs to
        # supply the CA cert. The hint must reference the UI's CA-cert field.
        mock_urlopen.side_effect = URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))
        client = _make_client()
        with pytest.raises(ArmorTextError, match="TLS certificate chain verification") as exc_info:
            client.send_message("conv1", "Hello")
        assert "Gateway CA Certificate" in str(exc_info.value)

    @patch("armortext_client.urlopen")
    def test_tls_hostname_mismatch_offers_localhost_fix(self, mock_urlopen):
        # Hostname mismatch is a DIFFERENT failure than chain verification:
        # the CA is trusted and the cert is valid, just for a different name.
        # The default container cert has SAN = armortext-gateway, localhost,
        # 127.0.0.1. The error path must steer the user to that fix, NOT to
        # the "provide a CA cert" hint (they already did).
        # Hostname is a synthetic placeholder; real captured FQDNs MUST NOT
        # appear in tests (CI guard enforces). The parser's behavior only
        # depends on the literal substring "Hostname mismatch", not on any
        # particular hostname.
        reason = (
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
            "Hostname mismatch, certificate is not valid for "
            "'splunk-sh.example.com'. (_ssl.c:1161)"
        )
        mock_urlopen.side_effect = URLError(reason)
        client = _make_client()
        with pytest.raises(ArmorTextError, match="TLS hostname mismatch") as exc_info:
            client.send_message("conv1", "Hello")
        msg = str(exc_info.value)
        # The actionable parts MUST be in the message
        assert "https://localhost:3443" in msg
        assert "armortext-gateway, localhost, 127.0.0.1" in msg
        assert "subjectAltName" in msg
        # Pointer to the actual file that generates the cert (not a stale path)
        assert "docker/gateway/entrypoint.sh" in msg
        # And the original splunk error reason
        assert "Hostname mismatch" in msg

    @patch("armortext_client.urlopen")
    def test_400_bad_request(self, mock_urlopen):
        error_body = json.dumps({"error": "Missing conversation_id"}).encode()
        mock_urlopen.side_effect = HTTPError(
            "https://gw:3443/api/v1/message",
            400,
            "Bad Request",
            {},
            BytesIO(error_body),
        )
        client = _make_client()
        with pytest.raises(ArmorTextGatewayError, match="400"):
            client.send_message("conv1", "Hello")


class TestTestConnection:
    @patch("armortext_client.urlopen")
    def test_success(self, mock_urlopen):
        conversations = [{"_id": "c1", "subject": "Alerts"}]
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": json.dumps(conversations)})
        client = _make_client()
        result = client.test_connection()
        assert result["connected"] is True
        assert result["conversation_count"] == 1
        assert result["conversations"][0]["_id"] == "c1"

    @patch("armortext_client.urlopen")
    def test_empty(self, mock_urlopen):
        mock_urlopen.return_value = _mock_response(200, {"ok": True, "raw": "[]"})
        client = _make_client()
        result = client.test_connection()
        assert result["connected"] is True
        assert result["conversation_count"] == 0


class TestEncodeAttachment:
    def test_valid_file(self):
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False, mode="wb") as f:
            f.write(b"a,b\n1,2\n")
            tmp = f.name
        try:
            att = ArmorTextClient._encode_attachment(tmp)
            assert att["filename"] == os.path.basename(tmp)
            decoded = base64.b64decode(att["content"])
            assert decoded == b"a,b\n1,2\n"
        finally:
            os.unlink(tmp)

    def test_missing_file(self):
        with pytest.raises(ArmorTextError, match="not found"):
            ArmorTextClient._encode_attachment("/does/not/exist.txt")
