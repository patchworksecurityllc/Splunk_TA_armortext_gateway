"""
ArmorText Gateway HTTPS Client

Communicates with the ArmorText gateway API server (gateway-api.js) over HTTPS.
The gateway wraps the ArmorText CLI to preserve end-to-end encryption.

The client sends AT credentials per-request; the gateway relays them to the
CLI and never stores them on disk.

All communication uses HTTPS. For self-signed gateway certs, provide the CA
certificate via the ca_cert parameter -- there is no option to disable TLS
verification.

The original approaches (direct REST API with public-gateway OAuth, WinRM,
docker exec) are all replaced by this HTTPS client.
"""

import base64
import contextlib
import json
import logging
import os
import re
import ssl
import tempfile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

try:
    from armortext_logging import logger
except ImportError:
    logger = logging.getLogger(__name__)

DEFAULT_GATEWAY_URL = "https://armortext-gateway:3443"
DEFAULT_TIMEOUT = 60

# ----------------------------------------------------------------------------
# AT CLI output parsing
# ----------------------------------------------------------------------------
# gateway-api.js invokes the upstream ArmorText CLI with `--format :u` (or
# `compact:u`), which is Node `util.inspect()` style: ANSI color escapes,
# unquoted keys, single-quoted string values. The CLI also unconditionally
# emits an ENOENT warning to stdout when the key cache for an unseen
# conversation isn't present (`ENOENT: no such file or directory, scandir
# '/home/armortext/.armortext/keys/<id>'`) -- this has been there since day
# one and is not a real error. We strip both before attempting JSON/NDJSON,
# and fall back to a util.inspect regex parser as the third tier.

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[\d+m")
_UTIL_INSPECT_OBJECT_RE = re.compile(r"\{[^{}]*\}", re.DOTALL)
# util.inspect renders strings as 'single-quoted'. We only care about
# string-valued fields (the `--include` list is always _id / created_at /
# subject), so a single character class is enough.
_UTIL_INSPECT_FIELD_RE = re.compile(r"(\w+):\s*'([^']*)'")
# Lines starting with these prefixes are CLI warnings/errors written to
# stdout that the gateway forwards in `raw`. They're NOT JSON, so we drop
# them before attempting line-by-line parsing.
_CLI_WARNING_PREFIXES = ("ENOENT:", "ENOTDIR:", "ERROR:", "Warning:")


def _strip_cli_noise(raw: str) -> str:
    """Strip ANSI escapes and CLI warning lines from an AT CLI stdout dump."""
    no_ansi = _ANSI_ESCAPE_RE.sub("", raw)
    keep = [line for line in no_ansi.splitlines() if not line.startswith(_CLI_WARNING_PREFIXES)]
    return "\n".join(keep)


def _parse_at_cli_output(raw: str) -> tuple[list, str]:
    """Parse an AT CLI stdout dump into a list of dicts.

    Returns ``(items, parse_mode)`` where ``parse_mode`` is one of
    ``"json" | "ndjson" | "util_inspect" | "empty"``. Callers can log the
    mode to make output-format regressions in the upstream CLI visible.

    The AT CLI's `--format :u` is Node's ``util.inspect`` (not JSON), and it
    prepends an ENOENT warning line that has been present since day one of
    the gateway. Order of attempts: whole-string JSON, NDJSON (one JSON per
    line), util.inspect block parse.
    """
    if not raw:
        return [], "empty"

    cleaned = _strip_cli_noise(raw)
    stripped = cleaned.strip()
    if not stripped:
        return [], "empty"

    # Tier 1: clean JSON (single object or array)
    try:
        parsed = json.loads(stripped)
        items = parsed if isinstance(parsed, list) else [parsed]
        return items, "json"
    except json.JSONDecodeError:
        pass

    # Tier 2: NDJSON (one JSON value per non-empty line)
    ndjson_items: list = []
    ndjson_bad = 0
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ndjson_items.append(json.loads(line))
        except json.JSONDecodeError:
            ndjson_bad += 1
            break  # if any line fails this isn't NDJSON; fall through
    if ndjson_items and ndjson_bad == 0:
        return ndjson_items, "ndjson"

    # Tier 3: util.inspect blocks ({\n  key: 'value',\n  ...\n})
    util_items: list = []
    for match in _UTIL_INSPECT_OBJECT_RE.finditer(cleaned):
        fields = {k: v for k, v in _UTIL_INSPECT_FIELD_RE.findall(match.group(0))}
        if fields:
            util_items.append(fields)
    if util_items:
        return util_items, "util_inspect"

    return [], "unparsed"


class ArmorTextError(Exception):
    """Base exception for ArmorText gateway errors."""

    pass


class ArmorTextAuthError(ArmorTextError):
    """API key authentication failed (401 from gateway API)."""

    pass


class ArmorTextGatewayError(ArmorTextError):
    """Gateway returned an error (CLI failure, bad request, etc.)."""

    def __init__(self, message: str, status_code: int = None):
        super().__init__(message)
        self.status_code = status_code


class ArmorTextClient:
    """HTTPS client for the ArmorText gateway API.

    The gateway API (gateway-api.js) runs alongside the ArmorText CLI on any
    host (Docker container, Windows VM, Linux server). This client talks to
    it over HTTPS with API key auth.

    Usage::

        client = ArmorTextClient(
            gateway_url="https://armortext-gateway:3443",
            api_key="your-api-key",
            base_url="https://app.armortext.co",
            username="gateway-user@org",
            password="password",
        )
        conversations = client.list_conversations()
        client.send_message("conv-id", "Hello from Splunk!")
    """

    def __init__(
        self,
        gateway_url: str = DEFAULT_GATEWAY_URL,
        api_key: str = "",
        base_url: str = "https://app.armortext.co",
        username: str = "",
        password: str = "",
        timeout: int = DEFAULT_TIMEOUT,
        ca_cert: str = None,
        logger: logging.Logger = None,
    ):
        """
        Args:
            gateway_url: Full URL of the gateway API (e.g. https://host:3443)
            api_key: Bearer token for gateway API authentication
            base_url: ArmorText cloud URL (passed through to gateway CLI)
            username: ArmorText gateway account username
            password: ArmorText gateway account password
            timeout: Request timeout in seconds
            ca_cert: PEM-encoded CA cert string or file path for self-signed trust
        """
        self.gateway_url = gateway_url.rstrip("/")
        self.api_key = api_key
        self.connection = {
            "baseUrl": base_url.rstrip("/"),
            "username": username,
            "password": password,
        }
        self.timeout = timeout
        self.log = logger or logging.getLogger(__name__)
        self._ssl_context = self._build_ssl_context(ca_cert)

    def _build_ssl_context(self, ca_cert: str = None) -> ssl.SSLContext:
        """Build an SSL context, optionally trusting a custom CA cert."""
        ctx = ssl.create_default_context()

        if not ca_cert:
            return ctx

        if os.path.isfile(ca_cert):
            ctx.load_verify_locations(cafile=ca_cert)
        else:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as tmp:
                tmp.write(ca_cert)
                tmp_name = tmp.name
            try:
                ctx.load_verify_locations(cafile=tmp_name)
            finally:
                os.unlink(tmp_name)

        return ctx

    def _request(self, endpoint: str, payload: dict) -> dict:
        """Send a JSON POST to the gateway API.

        Returns the parsed JSON response body.
        """
        url = f"{self.gateway_url}{endpoint}"
        body = json.dumps(payload).encode("utf-8")

        req = Request(url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", f"Bearer {self.api_key}")

        self.log.info(
            'action="gateway_request", endpoint="%s", gateway="%s"',
            endpoint,
            self.gateway_url,
        )

        try:
            # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected -- URL is from admin-only Splunk config, not attacker-controlled; always HTTPS with TLS verification  # noqa: E501
            resp = urlopen(req, timeout=self.timeout, context=self._ssl_context)
            resp_body = resp.read().decode("utf-8")
            parsed = json.loads(resp_body)
            # Log the gateway-side outcome at INFO so silent empty-raw cases
            # (CLI succeeded but produced no stdout, e.g. invalid AT credentials
            # or empty conversation list) show up in the app log without an
            # extra redeploy for instrumentation. Truncate raw to keep log
            # lines bounded; full body is in the gateway container's own logs.
            raw_preview = ""
            if isinstance(parsed, dict):
                raw_preview = str(parsed.get("raw", ""))[:200].replace("\n", "\\n")
            self.log.info(
                'action="gateway_response", endpoint="%s", status=%d, ok=%s, body_bytes=%d, raw_preview="%s"',
                endpoint,
                resp.status,
                isinstance(parsed, dict) and bool(parsed.get("ok")),
                len(resp_body),
                raw_preview,
            )
            return parsed
        except HTTPError as e:
            error_body = ""
            with contextlib.suppress(Exception):
                error_body = e.read().decode("utf-8")

            if e.code == 401:
                raise ArmorTextAuthError(
                    f"Gateway API authentication failed (401). Check the API key. {error_body[:200]}"
                ) from e

            error_msg = error_body[:500] if error_body else str(e)
            raise ArmorTextGatewayError(
                f"Gateway API error (HTTP {e.code}): {error_msg}",
                status_code=e.code,
            ) from e
        except URLError as e:
            reason = str(e.reason) if hasattr(e, "reason") else str(e)
            # Hostname mismatch is a DIFFERENT failure from chain verification:
            # CA cert + chain may be perfectly valid yet the cert's SAN doesn't
            # cover the hostname in gateway_url. The default gateway container
            # cert ships with SAN = armortext-gateway, localhost, 127.0.0.1
            # (see docker/scripts/gen-self-signed-cert.sh) -- pointing
            # gateway_url at the Splunk host's FQDN fails this check. Provide
            # the actionable fix instead of recycling the CA-cert hint.
            if "Hostname mismatch" in reason or "doesn't match" in reason:
                raise ArmorTextError(
                    f"TLS hostname mismatch connecting to {self.gateway_url}. "
                    f"The gateway's cert SubjectAltName does not cover the host "
                    f"portion of that URL. Fix options: "
                    f"(1) For a co-located Docker gateway on the same host as "
                    f"Splunk, set Gateway URL = https://localhost:3443 -- the "
                    f"default container cert has SAN = armortext-gateway, "
                    f"localhost, 127.0.0.1. "
                    f"(2) For a remote gateway, regenerate the gateway TLS cert "
                    f"with the connect-time hostname in its SAN (edit the openssl "
                    f"req invocation in docker/gateway/entrypoint.sh -- add the "
                    f"FQDN to subjectAltName=DNS:...). "
                    f"Underlying error: {reason}"
                ) from e
            if "CERTIFICATE_VERIFY_FAILED" in reason:
                raise ArmorTextError(
                    f"TLS certificate chain verification failed connecting to "
                    f"{self.gateway_url}. If using self-signed certs, provide "
                    f"the CA certificate in the Splunk UI's 'Gateway CA "
                    f"Certificate' field. Error: {reason}"
                ) from e
            raise ArmorTextError(f"Cannot connect to gateway at {self.gateway_url}: {reason}") from e
        except Exception as e:
            raise ArmorTextError(f"Unexpected error communicating with gateway: {e}") from e

    @staticmethod
    def _encode_attachment(filepath: str) -> dict:
        """Read a local file and return a base64-encoded attachment dict."""
        if not os.path.isfile(filepath):
            raise ArmorTextError(f"Attachment file not found: {filepath}")
        with open(filepath, "rb") as f:
            content = base64.b64encode(f.read()).decode("ascii")
        return {"filename": os.path.basename(filepath), "content": content}

    def list_conversations(self) -> list:
        """List conversations accessible to the gateway account.

        Returns the parsed CLI output from the gateway. The gateway is
        ``gateway-api.js`` running the ArmorText CLI with
        ``conversation/find --include _id,created_at,subject --format :u``.
        ``:u`` is the CLI's "ulines" format -- one JSON object per line --
        but older builds returned a single JSON array, so we accept either.

        Every silent-empty branch logs a WARNING with enough context that
        the dedicated app log reveals which case hit without a redeploy
        for more instrumentation.
        """
        result = self._request(
            "/api/v1/conversations",
            {
                "connection": self.connection,
            },
        )
        # gateway-api.js >= 0.2.0 returns a pre-parsed `conversations` array
        # alongside the verbatim `raw` CLI stdout. Prefer that when present so
        # the Python parser is only exercised against old gateway builds (and
        # remains as defense-in-depth if the upstream CLI's format drifts
        # again). The Node-side parser shares the same JSON -> NDJSON ->
        # util.inspect tier order; both ends pin against the same captured
        # sample, see docker/gateway/test/test_gateway_api.js.
        if isinstance(result.get("conversations"), list):
            items = result["conversations"]
            self.log.info(
                'action="list_conversations_ok", parse_mode="server_parsed", count=%d, gateway_parsed_count=%s',
                len(items),
                result.get("parsed_count"),
            )
            return items
        raw = result.get("raw", "")
        items, parse_mode = _parse_at_cli_output(raw)
        if not items:
            if parse_mode == "empty":
                self.log.warning(
                    'action="list_conversations_empty_raw", '
                    'gateway_ok=%s, hint="gateway returned ok=true with no parseable '
                    "stdout; usual cause is invalid AT credentials (username/password) or "
                    'this account has 0 conversations. Check docker logs armortext-gateway."',
                    bool(result.get("ok")),
                )
            else:
                # parse_mode == "unparsed" -- new CLI format we don't recognize
                self.log.error(
                    'action="list_conversations_unparsed", '
                    'hint="AT CLI produced output that does not match JSON, NDJSON, or '
                    'util.inspect. Upstream CLI format may have changed.", '
                    'raw_preview="%s"',
                    _strip_cli_noise(raw)[:300].replace("\n", "\\n"),
                )
            return []
        self.log.info(
            'action="list_conversations_ok", parse_mode="%s", count=%d',
            parse_mode,
            len(items),
        )
        return items

    def send_message(
        self,
        conversation_id: str,
        text: str = "",
        attachments: list = None,
    ) -> dict:
        """Send a message through the gateway with E2E encryption.

        Args:
            conversation_id: ArmorText conversation ID
            text: Message text body
            attachments: List of local file paths to attach
        """
        payload = {
            "connection": self.connection,
            "conversation_id": conversation_id,
        }
        if text:
            payload["text"] = text
        if attachments:
            payload["attachments"] = [self._encode_attachment(f) for f in attachments]

        self.log.info(
            'action="send_message", conversation_id="%s", text_length=%d, attachment_count=%d',
            conversation_id,
            len(text),
            len(attachments or []),
        )

        result = self._request("/api/v1/message", payload)

        self.log.info(
            'action="message_sent", conversation_id="%s"',
            conversation_id,
        )

        raw = result.get("raw", "")
        items, parse_mode = _parse_at_cli_output(raw)
        # send_message normally returns a single object (the sent message
        # metadata); util.inspect's compact:u format collapses it to a one-
        # liner that the parser still extracts as a list of length 1.
        if not items:
            if parse_mode == "unparsed":
                self.log.warning(
                    'action="send_message_unparsed", raw_preview="%s"',
                    _strip_cli_noise(raw)[:300].replace("\n", "\\n"),
                )
            return {} if parse_mode == "empty" else {"raw": raw}
        return items[0] if items else {}

    def test_connection(self) -> dict:
        """Validate gateway connectivity, API key, and AT credentials.

        Lists conversations as a connectivity check.
        """
        conversations = self.list_conversations()
        return {
            "connected": True,
            "conversation_count": len(conversations),
            "conversations": [{"_id": c.get("_id", ""), "subject": c.get("subject", "")} for c in conversations[:10]],
        }
