"""ACL truth-table tier: 3 users × 3 ACL shapes = 9 cells.

Tests pass `dry_run=1` so the handler skips the real gateway POST but still
runs the ACL gate. Expected audit_action is `dry_run` when the ACL allows,
`denied` when the ACL rejects.

| User \\ ACL on the allowed conv | wildcard `*` | restricted `role_e2e_allowed` | empty `""` (admin-only) |
|---|---|---|---|
| e2e_admin_user (admin role)    | dry_run | dry_run  | dry_run  |
| e2e_allowed (role_e2e_allowed) | dry_run | dry_run  | denied   |
| e2e_denied  (role_e2e_denied)  | dry_run | denied   | denied   |
"""
from __future__ import annotations

import json

import pytest

from tests.e2e.helpers.kv_store import upsert_row

SEND_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_send_test"
)

# (user, allowed_roles, case_id, expected_ok, expected_audit_action)
# expected_audit is `dry_run` for allow-cells because the test POSTs
# dry_run=1; flipping that to "" would also flip every allow-cell to "sent".
MATRIX = [
    ("e2e_admin_user", "*",                "sent",   True,  "dry_run"),
    ("e2e_admin_user", "role_e2e_allowed", "sent",   True,  "dry_run"),
    ("e2e_admin_user", "",                 "sent",   True,  "dry_run"),
    ("e2e_allowed",    "*",                "sent",   True,  "dry_run"),
    ("e2e_allowed",    "role_e2e_allowed", "sent",   True,  "dry_run"),
    ("e2e_allowed",    "",                 "denied", False, "denied"),
    ("e2e_denied",     "*",                "sent",   True,  "dry_run"),
    ("e2e_denied",     "role_e2e_allowed", "denied", False, "denied"),
    ("e2e_denied",     "",                 "denied", False, "denied"),
]


@pytest.mark.parametrize(
    "user,allowed_roles,case_id,expected_ok,expected_audit",
    [(u, a, c, o, au) for (u, a, c, o, au) in MATRIX],
    ids=[f"{u}+{a or 'empty'}" for (u, a, _, _, _) in MATRIX],
)
def test_acl_matrix_cell(
    user: str,
    allowed_roles: str,
    case_id: str,
    expected_ok: bool,
    expected_audit: str,
    admin_session,
    test_acl_row,
    conversation_id: str,
    splunkd_base: str,
) -> None:
    """One cell of the truth table.

    Mutates test_acl_row's allowed_roles via admin, then auths as `user` and POSTs
    to send_test_rh. Asserts ok + audit_action match expected. test_acl_row
    teardown deletes the row regardless of outcome.
    """
    # 1. Set the ACL row's allowed_roles via admin
    test_acl_row["allowed_roles"] = allowed_roles
    upsert_row(admin_session, test_acl_row)

    # 2. Auth as the test user
    from tests.e2e.helpers.splunk_rest import SplunkREST
    from tests.e2e.conftest import TEST_USERS
    user_rest = SplunkREST.login(splunkd_base, user, TEST_USERS[user])

    # 3. POST to send_test_rh
    r = user_rest.post(
        SEND_PATH,
        data={
            "name": "result",
            "account": "primary",
            "conversation_id": conversation_id,
            "message": f"e2e test {case_id} | {user} | allowed={allowed_roles or 'empty'}",
            "dry_run": "1",
            "output_mode": "json",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )

    # 4. Splunk URI ACL: if even reaching the endpoint fails for non-admin
    # because the test role lacks the required capability, this surfaces as
    # 403. That's a fixture problem (see spec open question 7), not a code bug.
    assert r.status_code in (200, 201, 403), (
        f"unexpected status {r.status_code}: {r.text[:300]}"
    )
    if r.status_code == 403 and user != "e2e_admin_user":
        pytest.skip(
            f"{user} got 403 at URI layer; grant capability in authorize.conf "
            "or override metadata/local.meta — see plan Task 8 / spec open Q7"
        )

    payload = json.loads(r.json()["entry"][0]["content"].get("payload", "{}"))

    assert payload.get("ok") is expected_ok, (
        f"cell {user}+{allowed_roles or 'empty'}: "
        f"expected ok={expected_ok}, got ok={payload.get('ok')}, "
        f"audit_action={payload.get('audit_action')}, "
        f"error={payload.get('error')}"
    )
    assert payload.get("audit_action") == expected_audit, (
        f"cell {user}+{allowed_roles or 'empty'}: "
        f"expected audit_action={expected_audit}, got {payload.get('audit_action')}"
    )
    # gateway_status check skipped: dry_run=1 short-circuits before the
    # real gateway POST, so gateway_status is None / 0 even for allow-cells.
    # The ok=True + audit_action=dry_run assertions above already prove the
    # ACL gate let the request through; gateway_status would only matter for
    # a real send-path test (not in scope for the truth table).
