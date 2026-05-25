"""Tests for Splunk-free gateway_ops helpers (params + TLS probe)."""

import pytest
from gateway_ops_params import validate_list_params
from gateway_tls_probe import build_ssl_context, probe_gateway_tls


class TestValidateListParams:
    def test_accepts_health(self):
        validate_list_params("health", "acct1")

    def test_accepts_conversations(self):
        validate_list_params("conversations", "acct1")

    def test_rejects_bad_action(self):
        with pytest.raises(ValueError):
            validate_list_params("other", "acct1")

    def test_rejects_empty_account(self):
        with pytest.raises(ValueError):
            validate_list_params("health", "")

    def test_strips_whitespace(self):
        validate_list_params("  health  ", "  myacct  ")


class TestBuildSslContext:
    def test_default_context(self):
        ctx = build_ssl_context(None)
        assert ctx is not None


class TestProbeGatewayTls:
    @pytest.mark.parametrize("url", ["http://example.com", "ftp://x"])
    def test_non_https_false(self, url):
        assert probe_gateway_tls(url, None) is False

    def test_https_true_on_http_error(self, monkeypatch):
        from io import BytesIO
        from urllib.error import HTTPError

        def fake_urlopen(*_a, **_k):
            raise HTTPError("https://x/", 404, "nope", hdrs=None, fp=BytesIO(b""))

        monkeypatch.setattr("gateway_tls_probe.urlopen", fake_urlopen)
        assert probe_gateway_tls("https://gateway.test:3443", None) is True

    def test_https_false_on_url_error(self, monkeypatch):
        from urllib.error import URLError

        def fake_urlopen(*_a, **_k):
            raise URLError("no route")

        monkeypatch.setattr("gateway_tls_probe.urlopen", fake_urlopen)
        assert probe_gateway_tls("https://gateway.test:3443", None) is False
