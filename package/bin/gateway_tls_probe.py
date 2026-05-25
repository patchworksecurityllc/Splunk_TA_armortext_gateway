"""TLS reachability probe for ArmorText gateway URLs (no Splunk imports)."""

from __future__ import annotations

import os
import ssl
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def build_ssl_context(ca_cert: str | None) -> ssl.SSLContext:
    """Match ArmorTextClient TLS trust rules (see armortext_client.py)."""
    ctx = ssl.create_default_context()
    if not ca_cert:
        return ctx
    if os.path.isfile(ca_cert):
        ctx.load_verify_locations(cafile=ca_cert)
    else:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as tmp:
            tmp.write(ca_cert)
            tmp.flush()
            pem_path = tmp.name
        try:
            ctx.load_verify_locations(cafile=pem_path)
        finally:
            os.unlink(pem_path)
    return ctx


def probe_gateway_tls(gateway_url: str, ca_cert: str | None, timeout: int = 10) -> bool:
    """Return True if TCP+TLS to gateway_url succeeds (HTTP status ignored)."""
    parsed = urlparse(gateway_url)
    if parsed.scheme != "https":
        return False
    ctx = build_ssl_context(ca_cert or None)
    base = gateway_url.rstrip("/") + "/"
    req = Request(base, method="GET")
    try:
        urlopen(req, timeout=timeout, context=ctx)
        return True
    except HTTPError:
        return True
    except URLError:
        return False
