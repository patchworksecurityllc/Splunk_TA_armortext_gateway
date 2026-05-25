"""Audit-event tier: app emits audit lines tagged `armortext_audit=1` via the
standard logger, which splunkd's default internal monitor picks up as
sourcetype=splunk_ta_armortext_gateway:log under index=_internal. We don't
use a separate `sourcetype=armortext:audit` because that would require
either passSystemAuth=true in restmap.conf or granting non-admin roles
`edit_tcp` to write via splunk.input.submit (see armortext_send_lib.py
_write_audit_event comment block)."""
from __future__ import annotations

import json
import uuid

import pytest

from tests.e2e.helpers.audit import search_with_retry
from tests.e2e.helpers.kv_store import upsert_row

SEND_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_send_test"
)


def _send_as(admin_session, conversation_id: str, allowed_roles: str, marker: str) -> dict:
    """Set the ACL, then send as admin (always sent). Returns payload dict.

    Stuffs the marker into conversation_name so it propagates into the
    `armortext_audit=1, ..., conversation_name="..."` audit line and can
    be searched. The `message` field is never logged for security.
    """
    from tests.e2e.helpers.kv_store import make_e2e_key
    row = {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": f"audit test {marker}",
        "classification": "internal",
        "allowed_roles": allowed_roles,
    }
    upsert_row(admin_session, row)

    r = admin_session.post(
        SEND_PATH,
        data={
            "name": "result",
            "account": "primary",
            "conversation_id": conversation_id,
            "message": f"e2e audit test marker={marker}",
            "dry_run": "1",
            "output_mode": "json",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    r.raise_for_status()
    return json.loads(r.json()["entry"][0]["content"].get("payload", "{}"))


def test_dry_run_event_lands_in_internal(admin_session, conversation_id: str) -> None:
    """_send_as passes dry_run=1, so the audit action recorded is `dry_run`."""
    marker = uuid.uuid4().hex[:8]
    result = _send_as(admin_session, conversation_id, "*", marker)
    assert result.get("ok") is True

    spl = (
        f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
        f'armortext_audit=1 action=dry_run earliest=-2m | search "{marker}" | head 5'
    )
    events = search_with_retry(admin_session, spl, earliest="-2m", timeout=5.0)
    assert len(events) >= 1, f"no armortext audit dry_run event for marker={marker}"


def test_denied_event_lands_in_internal(admin_session, splunkd_base: str, conversation_id: str) -> None:
    """Denied requires a non-admin user. If non-admin can't even reach the
    endpoint (URI ACL), skip and let test_e2e_acl_matrix flag the same gap."""
    marker = uuid.uuid4().hex[:8]
    from tests.e2e.helpers.splunk_rest import SplunkREST
    from tests.e2e.conftest import TEST_USERS
    from tests.e2e.helpers.kv_store import upsert_row, make_e2e_key

    row = {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": f"denied audit test {marker}",
        "classification": "internal",
        "allowed_roles": "role_e2e_allowed",  # e2e_denied is NOT in this list
    }
    upsert_row(admin_session, row)

    denied_rest = SplunkREST.login(splunkd_base, "e2e_denied", TEST_USERS["e2e_denied"])
    r = denied_rest.post(
        SEND_PATH,
        data={
            "name": "result",
            "account": "primary",
            "conversation_id": conversation_id,
            "message": f"e2e audit denied test marker={marker}",
            "dry_run": "1",
            "output_mode": "json",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if r.status_code == 403:
        pytest.skip("e2e_denied blocked at URI layer; see spec open Q7 / plan Task 8")

    spl = (
        f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
        f'armortext_audit=1 action=denied earliest=-2m | search "{marker}" | head 5'
    )
    events = search_with_retry(admin_session, spl, earliest="-2m", timeout=5.0)
    assert len(events) >= 1, f"no armortext audit denied event for marker={marker}"


def test_audit_event_has_owner_attribution(admin_session, conversation_id: str) -> None:
    """Regression for the `owner='unknown-user'` bug fixed in 0.3.0."""
    marker = uuid.uuid4().hex[:8]
    result = _send_as(admin_session, conversation_id, "*", marker)
    assert result.get("ok") is True

    spl = (
        f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
        f'armortext_audit=1 earliest=-2m | search "{marker}" | head 1 | fields owner'
    )
    events = search_with_retry(admin_session, spl, earliest="-2m", timeout=5.0)
    assert len(events) >= 1, f"no audit event for marker={marker}"
    owner = events[0].get("owner", "")
    assert owner == "admin", f"expected owner=admin, got owner={owner!r}"
    assert owner != "unknown-user", "owner attribution regressed to 'unknown-user'"


def test_real_send_reaches_gateway(admin_session, conversation_id: str) -> None:
    """End-to-end proof that splunk -> TLS -> gateway is wired.

    The matrix + audit tests all run with dry_run=1, which short-circuits
    before the actual gateway POST -- so they prove the ACL gate and audit
    logger work, but say NOTHING about whether splunk can actually reach
    the gateway over TLS. This test does a single dry_run=0 send and
    asserts the gateway container's docker logs picked up the request.

    Requires the gateway CA cert to have been auto-seeded into the account
    stanza by conftest._seed_account / _extract_gateway_ca_cert; without
    that the request would fail with CERTIFICATE_VERIFY_FAILED before
    bytes ever reach the gateway.
    """
    import time

    from tests.e2e.helpers.gateway_logs import (
        gateway_log_bytes_since,
        now_for_docker_logs,
    )

    marker = uuid.uuid4().hex[:8]
    from tests.e2e.helpers.kv_store import make_e2e_key
    upsert_row(admin_session, {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": "real-send smoke",
        "classification": "internal",
        "allowed_roles": "*",
    })

    # Anchor BEFORE the send so the post-send byte count only counts this
    # test's gateway activity, not stale entries from prior suite tests.
    gateway_logs_start = now_for_docker_logs()

    # 60s absorbs gateway rate-limit retries (up to 30s of backoff) when
    # this test runs after a burst of AT-authenticating calls earlier in
    # the suite. Happy-path latency is ~2s.
    r = admin_session.post(
        SEND_PATH,
        data={
            "name": "result",
            "account": "primary",
            "conversation_id": conversation_id,
            "message": f"e2e real-send marker={marker}",
            "dry_run": "0",
            "output_mode": "json",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=60,
    )
    r.raise_for_status()
    payload = json.loads(r.json()["entry"][0]["content"].get("payload", "{}"))

    # Strict: AT_TEST_CONVERSATION_ID in .env.test MUST be a real, accessible
    # conversation. `audit_action="error"` indicates a real failure (TLS-MITM
    # rejection, AT API auth, conversation not in this account, etc.) -- not
    # something to tolerate. The payload + the audit log's `detail` field
    # carry the full error body (~2KB cap, see armortext_send_lib._gateway_error_result).
    audit_action = payload.get("audit_action")
    if audit_action != "sent":
        # Pull the audit detail for a useful failure message; the payload
        # itself only has truncated `error`. The audit log keeps the full body.
        from tests.e2e.helpers.audit import search_with_retry
        spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'armortext_audit=1 action=error earliest=-2m | head 1 | fields detail'
        )
        events = search_with_retry(admin_session, spl, earliest="-2m", timeout=3.0)
        audit_detail = events[0].get("detail", "<not found>") if events else "<no audit event>"
        pytest.fail(
            f"real-send failed. audit_action={audit_action!r}, "
            f"gateway_status={payload.get('gateway_status')!r}, "
            f"payload_error={payload.get('error', '')!r}.\n"
            f"  Full audit detail: {audit_detail}\n"
            f"  If this is SELF_SIGNED_CERT_IN_CHAIN, the gateway's egress "
            f"hits a TLS-intercepting corporate proxy. Set GATEWAY_EGRESS_CA_PEM "
            f"in .env.test (or E2E_AUTO_TRUST_EGRESS_CA=1 to auto-extract). See "
            f"TROUBLESHOOTING.md 'Corporate TLS interception (MITM)'."
        )
    assert payload.get("gateway_status") == 200, (
        f"gateway HTTP status was not 200 even though audit_action=sent; "
        f"this should never happen unless the handler logic regressed: {payload}"
    )

    time.sleep(0.5)
    new_log_bytes = gateway_log_bytes_since(gateway_logs_start)
    assert new_log_bytes > 0, (
        f"gateway container produced no new log lines after splunk send "
        f"(payload was: {payload!r}). Either TLS failed silently before bytes "
        f"reached the gateway, or the gateway has request logging disabled."
    )
