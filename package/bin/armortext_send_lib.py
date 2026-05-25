"""Shared core for the ArmorText TA.

Pure functions and dataclasses for credential lookup, ACL evaluation,
gateway send orchestration, and audit logging. The UCC alert-action
shim (armortext_send_helper.py) and the REST handlers (send_test_rh.py,
conversation_acl_rh.py) all import from here.

Splunk-only imports are restricted to ``import_declare_test``,
``solnlib.conf_manager``, and ``splunk.input``; tests stub these via
``tests/conftest.py``.
"""

from __future__ import annotations

import json
import os
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import import_declare_test  # noqa: F401
from armortext_client import (
    ArmorTextAuthError,
    ArmorTextClient,
    ArmorTextError,
    ArmorTextGatewayError,
)
from armortext_logging import logger
from solnlib import conf_manager
from solnlib.utils import is_true

ADDON_NAME = "Splunk_TA_armortext_gateway"
ACCOUNT_CONF = "splunk_ta_armortext_gateway_account"
SETTINGS_CONF = "splunk_ta_armortext_gateway_settings"
ACL_COLLECTION = "armortext_conversation_acl"
SPLUNK_LOCAL_URI = "https://localhost:8089"

ADMIN_ROLES = frozenset(["admin", "sc_admin", "armortext_admin", "role_armortext_admin"])
# Both `armortext_admin` and `role_armortext_admin` are present so admin bypass
# works for organizations that use the bare role name AND those that follow the
# Splunk `role_` prefix convention.


class ArmorTextSendError(Exception):
    """Local exceptions for KV/REST failures (not gateway errors)."""


# ----- dataclasses -------------------------------------------------------


@dataclass
class SendRequest:
    session_key: str
    account_name: str
    conversation_id: str
    message_text: str
    owner: str
    source: str
    attachments: list[str] = field(default_factory=list)
    dry_run_override: bool | None = None


@dataclass(frozen=True)
class SendResult:
    ok: bool
    audit_action: str
    conversation_id: str
    conversation_name: str
    classification: str
    gateway_status: int | None
    gateway_latency_ms: int | None
    gateway_response_summary: str
    error: str | None


# ----- internal helpers --------------------------------------------------


def _splunk_ca_cert() -> str | bool:
    splunk_home = os.environ.get("SPLUNK_HOME", "")
    if splunk_home:
        ca = os.path.join(splunk_home, "etc", "auth", "cacert.pem")
        if os.path.isfile(ca):
            return ca
    return False


def _splunk_ssl_context() -> ssl.SSLContext:
    """SSL context for server-to-server calls to splunkd on the loopback.

    Splunk issues splunkd's TLS cert with CN/SAN matching the host's configured
    server name (typically the FQDN), not "localhost". We always connect via
    https://localhost:8089/ for internal calls, so hostname verification would
    always fail with "Hostname mismatch, certificate is not valid for 'localhost'".

    We still validate the certificate CHAIN when ``$SPLUNK_HOME/etc/auth/cacert.pem``
    is present -- that confirms the cert is issued by Splunk's own CA. We just
    skip the hostname-matching step, which is moot for loopback traffic.
    This matches the behaviour of ``splunklib.binding`` (the official SDK)
    when talking to splunkd on localhost.
    """
    ca = _splunk_ca_cert()
    ctx = ssl.create_default_context()
    # Order matters: Python raises ValueError if you set verify_mode=CERT_NONE
    # while check_hostname is still True. Disable hostname checking first
    # (always safe for loopback), then optionally weaken verify_mode.
    ctx.check_hostname = False
    if ca:
        ctx.load_verify_locations(ca)
    else:
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _escape_kv(val: object) -> str:
    if not isinstance(val, str):
        val = str(val)
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _splunk_request(
    session_key: str, url: str, method: str = "GET", data: bytes | None = None
) -> urllib.request.Request:
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Splunk {session_key}")
    return req


# ----- credentials + settings -------------------------------------------


def get_account_credentials(session_key: str, account_name: str) -> dict:
    cfm = conf_manager.ConfManager(
        session_key,
        ADDON_NAME,
        realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-{ACCOUNT_CONF}",
    )
    acct = cfm.get_conf(ACCOUNT_CONF).get(account_name)
    return {
        "base_url": acct.get("base_url", "https://app.armortext.co"),
        "username": acct.get("username"),
        "password": acct.get("password"),
        "gateway_url": acct.get("gateway_url", "https://armortext-gateway:3443"),
        "gateway_api_key": acct.get("gateway_api_key", ""),
        "gateway_ca_cert": acct.get("gateway_ca_cert", ""),
        "is_primary": acct.get("is_primary", "0"),
    }


def _get_settings(session_key: str) -> dict:
    try:
        cfm = conf_manager.ConfManager(
            session_key,
            ADDON_NAME,
            realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-{SETTINGS_CONF}",
        )
        settings = cfm.get_conf(SETTINGS_CONF).get("additional_parameters")
        return {
            "default_conversation_id": settings.get("default_conversation_id", ""),
            "timeout": int(settings.get("timeout", "60")),
            "dry_run": is_true(settings.get("dry_run", "0")),
        }
    except Exception:
        return {"default_conversation_id": "", "timeout": 60, "dry_run": False}


# ----- account stanza enumeration ---------------------------------------

# Splunk reserved stanza names per Splunk conf-spec docs: `default`, `.`, `..`,
# names starting with `_`, and names containing any of these chars: * \ [ ] ( ) ? :
# We filter these out when enumerating account stanzas; UCC's own validator
# (^[a-zA-Z]\w*$) prevents users from creating most of them via the UI but the
# server-side `[default]` stanza is always returned by Splunk's conf endpoints.
_RESERVED_STANZA_NAMES = frozenset({"default", ".", ".."})
_RESERVED_STANZA_CHARS = frozenset("*\\[]()?:")


def _is_reserved_stanza(name: str) -> bool:
    if not name or name in _RESERVED_STANZA_NAMES:
        return True
    if name.startswith("_"):
        return True
    return any(c in _RESERVED_STANZA_CHARS for c in name)


def list_account_stanzas(session_key: str) -> dict[str, dict]:
    """Return {stanza_name: content} for every user-created account stanza.

    Uses solnlib's ConfManager (the canonical UCC pattern, same as
    get_account_credentials) which decrypts encrypted fields transparently
    via the __REST_CREDENTIAL__ realm. Filters out Splunk reserved stanzas.
    Returns {} on any read error (logged at warning).
    """
    cfm = conf_manager.ConfManager(
        session_key,
        ADDON_NAME,
        realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-{ACCOUNT_CONF}",
    )
    try:
        all_stanzas = cfm.get_conf(ACCOUNT_CONF).get_all()
    except Exception as e:
        logger.warning(
            'action="list_account_stanzas_failed", error_type="%s", error="%s"',
            type(e).__name__,
            e,
        )
        return {}
    return {name: content for name, content in all_stanzas.items() if not _is_reserved_stanza(name)}


# ----- primary account resolution ---------------------------------------


def resolve_primary_account(session_key: str) -> str | None:
    """Return the name of the first account where is_primary is truthy, else None.

    Logs at INFO so operators can confirm what splunkd actually returned when
    the result is unexpected (e.g. "no primary configured" despite a primary
    being set in the UI).
    """
    stanzas = list_account_stanzas(session_key)
    primaries = [name for name, content in stanzas.items() if is_true(content.get("is_primary", "0"))]
    logger.info(
        'action="resolve_primary_account", stanzas_seen=%d, names=%s, primaries=%s',
        len(stanzas),
        sorted(stanzas.keys()),
        primaries,
    )
    return primaries[0] if primaries else None


# ----- KV lookup (direct _key GET) --------------------------------------


def lookup_acl(session_key: str, conversation_id: str) -> dict | None:
    """Direct keyed GET against the armortext_conversation_acl KV.

    Returns the row dict (with _key) on 200, None on 404, raises on 5xx.
    """
    encoded = urllib.parse.quote(conversation_id, safe="")
    url = f"{SPLUNK_LOCAL_URI}/servicesNS/nobody/{ADDON_NAME}/storage/collections/data/{ACL_COLLECTION}/{encoded}"
    req = _splunk_request(session_key, url)
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
            return None
    except HTTPError as e:
        if e.code == 404:
            return None
        raise ArmorTextSendError(f"KV GET failed for {conversation_id}: HTTP {e.code}") from e
    except URLError as e:
        raise ArmorTextSendError(f"KV GET unreachable: {e.reason}") from e


# ----- caller identity ---------------------------------------------------


def get_current_user(session_key: str, server_uri: str = SPLUNK_LOCAL_URI) -> str:
    """Return the splunkd-authenticated user the session_key belongs to.

    Calls ``/services/authentication/current-context``; the entry name is
    ``context`` and ``content.username`` carries the user. This is the
    authoritative source -- ``self.userName`` on an EAI ``MConfigHandler``
    reflects the URL path's ``/servicesNS/<userName>/...`` segment (which
    is ``nobody`` for all of our endpoints), NOT the calling user.

    Returns ``""`` on any failure; callers must decide whether that is
    fatal (write paths) or fall-through (read paths). The send path treats
    an empty user as a denied request, because role lookup against an
    empty user would otherwise pass nothing-vs-empty-allowed_roles checks
    inconsistently.
    """
    url = f"{server_uri}/services/authentication/current-context?output_mode=json"
    req = _splunk_request(session_key, url)
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                entries = data.get("entry", [])
                if entries:
                    return entries[0].get("content", {}).get("username", "") or ""
    except (HTTPError, URLError) as e:
        logger.warning('action="current_user_lookup_failed", error="%s"', e)
    return ""


# ----- owner role lookup ------------------------------------------------


def _get_owner_roles(session_key: str, owner: str, server_uri: str = SPLUNK_LOCAL_URI) -> list:
    url = f"{server_uri}/services/authentication/users/{urllib.parse.quote(owner, safe='')}"
    params = urllib.parse.urlencode({"output_mode": "json"})
    req = _splunk_request(session_key, f"{url}?{params}")
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=15, context=ctx) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                entries = data.get("entry", [])
                if entries:
                    return entries[0].get("content", {}).get("roles", [])
    except (HTTPError, URLError) as e:
        logger.warning('action="role_lookup_failed", owner=%s, error=%s', owner, e)
    # NOTE: returning [] on failure means a user whose role lookup fails still
    # passes wildcard-ACL (`*`) and admin-bypass conversations. Rationale:
    # splunkd already authenticated the session before invoking this code path;
    # role lookup is a best-effort secondary check, not an auth gate. A
    # transient REST blip should not block delivery to unrestricted
    # conversations.
    return []


# ----- authorization decision -------------------------------------------


def _check_authorization(owner_roles: list, acl_entry: dict) -> bool:
    owner_set = frozenset(owner_roles)
    if owner_set & ADMIN_ROLES:
        return True
    if not acl_entry:
        return False
    allowed_raw = acl_entry.get("allowed_roles", "")
    if not allowed_raw:
        return False
    if allowed_raw.strip() == "*":
        return True
    allowed_set = frozenset(r.strip() for r in allowed_raw.split(",") if r.strip())
    return bool(owner_set & allowed_set)


# ----- audit event write ------------------------------------------------


def _write_audit_event(req: SendRequest, audit_action: str, acl_entry: dict | None, extra: str = "") -> None:
    """Emit a KV-formatted audit event to _internal sourcetype armortext:audit."""
    entry = acl_entry or {}
    parts = [
        f'action="{_escape_kv(audit_action)}"',
        f'owner="{_escape_kv(req.owner)}"',
        f'conversation_id="{_escape_kv(req.conversation_id)}"',
        f'conversation_name="{_escape_kv(entry.get("conversation_name", "unknown"))}"',
        f'classification="{_escape_kv(entry.get("classification", "unregistered"))}"',
        f'allowed_roles="{_escape_kv(entry.get("allowed_roles", ""))}"',
        f'source="{_escape_kv(req.source)}"',
    ]
    if extra:
        parts.append(f'detail="{_escape_kv(extra)}"')
    event_text = ", ".join(parts)

    # Route audit events through the app's standard logger rather than
    # splunk.input.submit(). The latter POSTs to /services/receivers/simple
    # which requires `edit_tcp` capability that user-context REST handlers
    # don't carry (admin role doesn't get it either when called via custom
    # REST endpoints) -- result: HTTP 401/403 and every audit event silently
    # dropped. The logger writes to splunk_ta_armortext_gateway.log which
    # splunkd already monitors and indexes into _internal as sourcetype
    # `splunk_ta_armortext_gateway:log`. Prefix `armortext_audit=1` keeps
    # the events filterable; the existing key=value structure (action,
    # owner, conversation_id, ...) parses cleanly via Splunk's KV-line
    # extractor. Discovered during e2e suite buildout.
    logger.info('armortext_audit=1, %s', event_text)


# ----- the main send_one entry point ------------------------------------


def _gateway_error_result(
    req: SendRequest,
    entry: dict,
    msg: str,
    gateway_status: int | None,
    latency_ms: int,
) -> SendResult:
    """Build a SendResult for a gateway-side failure and emit the audit event."""
    # 2000 chars is comfortably below splunk's default 10000-char TRUNCATE
    # for our sourcetype, and lets full gateway error bodies (including AT
    # CLI stack traces, ~600-800 chars typical) survive into the audit log.
    # The previous 200-char cap truncated mid-JSON ("HTTP 502: {\\") which
    # erased the actionable diagnostic.
    _write_audit_event(req, "error", entry, extra=msg[:2000])
    return SendResult(
        ok=False,
        audit_action="error",
        conversation_id=req.conversation_id,
        conversation_name=entry.get("conversation_name", ""),
        classification=entry.get("classification", ""),
        gateway_status=gateway_status,
        gateway_latency_ms=latency_ms,
        gateway_response_summary="",
        error=msg,
    )


def send_one(req: SendRequest) -> SendResult:
    """Resolve ACL + send + audit. Never raises caller-visible errors;
    wraps everything in SendResult."""

    # 1. credentials
    try:
        creds = get_account_credentials(req.session_key, req.account_name)
    except Exception as e:
        _write_audit_event(req, "error", None, extra=f"credential_lookup: {e}")
        return SendResult(
            ok=False,
            audit_action="error",
            conversation_id=req.conversation_id,
            conversation_name="",
            classification="",
            gateway_status=None,
            gateway_latency_ms=None,
            gateway_response_summary="",
            error=f"credential lookup failed: {e}",
        )

    settings = _get_settings(req.session_key)
    dry_run = req.dry_run_override if req.dry_run_override is not None else settings["dry_run"]

    # 2. ACL
    owner_roles = _get_owner_roles(req.session_key, req.owner)
    try:
        acl_entry = lookup_acl(req.session_key, req.conversation_id)
    except ArmorTextSendError as e:
        _write_audit_event(req, "error", None, extra=f"acl_lookup: {e}")
        return SendResult(
            ok=False,
            audit_action="error",
            conversation_id=req.conversation_id,
            conversation_name="",
            classification="",
            gateway_status=None,
            gateway_latency_ms=None,
            gateway_response_summary="",
            error=str(e),
        )

    if not _check_authorization(owner_roles, acl_entry or {}):
        reason = (
            "conversation_id not registered in KV ACL"
            if acl_entry is None
            else f"owner roles {sorted(owner_roles)} not in allowed_roles {acl_entry.get('allowed_roles', '')!r}"
        )
        _write_audit_event(req, "denied", acl_entry, extra=reason)
        return SendResult(
            ok=False,
            audit_action="denied",
            conversation_id=req.conversation_id,
            conversation_name=(acl_entry or {}).get("conversation_name", ""),
            classification=(acl_entry or {}).get("classification", "unregistered"),
            gateway_status=None,
            gateway_latency_ms=None,
            gateway_response_summary="",
            error=reason,
        )

    entry = acl_entry or {}

    if dry_run:
        _write_audit_event(req, "dry_run", entry)
        return SendResult(
            ok=True,
            audit_action="dry_run",
            conversation_id=req.conversation_id,
            conversation_name=entry.get("conversation_name", ""),
            classification=entry.get("classification", ""),
            gateway_status=None,
            gateway_latency_ms=None,
            gateway_response_summary="dry-run; gateway not called",
            error=None,
        )

    # 3. gateway send
    client = ArmorTextClient(
        gateway_url=creds["gateway_url"],
        api_key=creds["gateway_api_key"],
        base_url=creds["base_url"],
        username=creds["username"] or "",
        password=creds["password"] or "",
        timeout=settings["timeout"],
        ca_cert=creds.get("gateway_ca_cert") or None,
    )

    started = time.monotonic()
    try:
        response = client.send_message(
            conversation_id=req.conversation_id,
            text=req.message_text,
            attachments=req.attachments or None,
        )
        latency_ms = int((time.monotonic() - started) * 1000)
        summary = str(response)[:200] if response else ""
        _write_audit_event(req, "sent", entry)
        return SendResult(
            ok=True,
            audit_action="sent",
            conversation_id=req.conversation_id,
            conversation_name=entry.get("conversation_name", ""),
            classification=entry.get("classification", ""),
            gateway_status=200,
            gateway_latency_ms=latency_ms,
            gateway_response_summary=summary,
            error=None,
        )
    except ArmorTextAuthError as e:
        latency_ms = int((time.monotonic() - started) * 1000)
        msg = f"gateway authentication failed; check Gateway API Key ({e})"
        return _gateway_error_result(req, entry, msg, 401, latency_ms)
    except ArmorTextGatewayError as e:
        latency_ms = int((time.monotonic() - started) * 1000)
        msg = f"gateway error {e.status_code}: {e}"
        return _gateway_error_result(req, entry, msg, e.status_code, latency_ms)
    except ArmorTextError as e:
        latency_ms = int((time.monotonic() - started) * 1000)
        msg = str(e)
        return _gateway_error_result(req, entry, msg, None, latency_ms)
