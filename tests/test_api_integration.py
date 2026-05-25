"""Integration tests against a live ArmorText gateway API.

These tests require a running gateway-api.js and real AT credentials.
Skipped in CI by default. Set the required environment variables to run.

Usage:
    pytest tests/test_api_integration.py -m integration -v

Required env vars:
    AT_GATEWAY_URL      - e.g. https://armortext-gateway:3443
    AT_GATEWAY_API_KEY  - API key for the gateway
    AT_GW_USER          - ArmorText gateway account username
    AT_GW_PASSWORD      - ArmorText gateway account password

Optional:
    AT_BASE_URL         - ArmorText cloud URL (default: https://app.armortext.co)
    AT_GATEWAY_CA_CERT  - Path to CA cert for self-signed gateway TLS
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "package", "bin"))

from armortext_client import ArmorTextClient

GATEWAY_URL = os.environ.get("AT_GATEWAY_URL", "")
GATEWAY_API_KEY = os.environ.get("AT_GATEWAY_API_KEY", "")
AT_USER = os.environ.get("AT_GW_USER", "")
AT_PASS = os.environ.get("AT_GW_PASSWORD", "")
AT_BASE = os.environ.get("AT_BASE_URL", "https://app.armortext.co")
CA_CERT = os.environ.get("AT_GATEWAY_CA_CERT", None)

pytestmark = pytest.mark.integration
skip_no_config = pytest.mark.skipif(
    not GATEWAY_URL or not GATEWAY_API_KEY or not AT_USER or not AT_PASS,
    reason="AT_GATEWAY_URL, AT_GATEWAY_API_KEY, AT_GW_USER, AT_GW_PASSWORD not set",
)


@skip_no_config
class TestLiveGatewayAPI:
    @pytest.fixture(autouse=True)
    def setup_client(self):
        self.client = ArmorTextClient(
            gateway_url=GATEWAY_URL,
            api_key=GATEWAY_API_KEY,
            base_url=AT_BASE,
            username=AT_USER,
            password=AT_PASS,
            ca_cert=CA_CERT,
        )

    def test_list_conversations(self):
        convs = self.client.list_conversations()
        assert isinstance(convs, list)

    def test_test_connection(self):
        result = self.client.test_connection()
        assert result["connected"] is True
        assert result["conversation_count"] >= 0
