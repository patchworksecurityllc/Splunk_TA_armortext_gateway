"""Capability-gating tier: non-admin users without app caps get 403.

``test_e2e_acl_matrix.py`` already exercises ``armortext_send_test`` for
admin + two cap-granted roles. This file fills the gap by hitting the
*other* custom REST endpoints (``armortext_gateway_ops``,
``armortext_conversation_sync``, ``armortext_send_test``) as a user
whose role is just the built-in ``user`` -- no ``armortext_gateway_read``,
no ``armortext_gateway_admin``. Every request must be rejected at the
URI layer (Splunk's authorize.conf check happens before the handler
runs) with HTTP 403.

The ``e2e_no_caps`` user is seeded in ``conftest.py`` alongside the
existing matrix users. Adding it costs ~50ms at session start; the
tests themselves are pure REST and run in seconds.

Why this matters: a missing ``requiredCapability:list``/etc declaration
in ``restmap.conf`` (or a UCC regression that drops it on regen) silently
opens these endpoints to every authenticated user. Without this test
class, the regression would surface only in production via abuse.
"""
from __future__ import annotations

import pytest

from tests.e2e.conftest import TEST_USERS
from tests.e2e.helpers.splunk_rest import SplunkREST

GATEWAY_OPS_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_gateway_ops"
)
CONVERSATION_SYNC_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_conversation_sync"
)
SEND_TEST_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_send_test"
)


@pytest.fixture
def no_caps_session(splunkd_base: str) -> SplunkREST:
    """REST session for ``e2e_no_caps`` (role=user only).

    Created per-test rather than session-scoped because Splunk auth tokens
    are tied to the user's role membership at login -- if a test ever
    mutates this user's roles, a stale session would mask the change.
    """
    return SplunkREST.login(splunkd_base, "e2e_no_caps", TEST_USERS["e2e_no_caps"])


def test_gateway_ops_blocks_no_caps_user(no_caps_session: SplunkREST) -> None:
    """``armortext_gateway_ops`` requires ``armortext_gateway_read`` capability.

    The ``user`` role doesn't have it. Without the capability, splunkd's URI
    ACL gate (configured via ``restmap.conf [admin_external:gateway_ops]``
    capability=...``) rejects the request with 403 before our handler's
    code runs.
    """
    r = no_caps_session.get(
        f"{GATEWAY_OPS_PATH}?output_mode=json&action=health&account=primary"
    )
    assert r.status_code == 403, (
        f"expected 403 for e2e_no_caps hitting gateway_ops, got "
        f"{r.status_code}: {r.text[:300]}. Either restmap.conf lost the "
        f"capability= line for [admin_external:gateway_ops] (regression), "
        f"or the built-in user role gained the capability somewhere "
        f"(unlikely but check authorize.conf btool merge)."
    )


def test_conversation_sync_blocks_no_caps_user(no_caps_session: SplunkREST) -> None:
    """``armortext_conversation_sync`` requires ``armortext_gateway_admin`` (write op).

    Same shape as the gateway_ops test but exercises a *separate* restmap
    stanza, so a regression that only affects one of them is still caught.
    """
    r = no_caps_session.post(
        f"{CONVERSATION_SYNC_PATH}?output_mode=json",
        data={"name": "run"},
    )
    assert r.status_code == 403, (
        f"expected 403 for e2e_no_caps hitting conversation_sync, got "
        f"{r.status_code}: {r.text[:300]}. Check restmap.conf "
        f"[admin_external:conversation_sync] still declares the "
        f"capability= guard."
    )


def test_send_test_blocks_no_caps_user(no_caps_session: SplunkREST, conversation_id: str) -> None:
    """``armortext_send_test`` requires ``armortext_gateway_read``.

    Round-trips the same capability check as gateway_ops but for the send
    surface -- shouldn't even reach the ACL truth-table evaluation. This
    is a stricter check than ``test_e2e_acl_matrix.py``'s 403-tolerance
    skip clause (which currently treats 403 as "fixture problem" and
    skips the test); here 403 IS the assertion.
    """
    r = no_caps_session.post(
        SEND_TEST_PATH,
        data={
            "name": "result",
            "account": "primary",
            "conversation_id": conversation_id,
            "message": "no-caps probe (should never reach handler)",
            "dry_run": "1",
            "output_mode": "json",
        },
    )
    assert r.status_code == 403, (
        f"expected 403 for e2e_no_caps hitting send_test, got "
        f"{r.status_code}: {r.text[:300]}. Capability guard missing or "
        f"the user role somehow has armortext_gateway_read."
    )
