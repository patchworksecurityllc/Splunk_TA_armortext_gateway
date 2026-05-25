"""Unit tests for ACL authorization logic.

Authorization logic now lives in armortext_send_lib (extracted from
armortext_send_helper in Task 4-5; module renamed from armortext_send
in 0.5.1 so it stops colliding with the alert action stanza name).
"""

from __future__ import annotations

from armortext_send_lib import ADMIN_ROLES, _check_authorization


class TestCheckAuthorization:
    def test_admin_always_authorized(self):
        for role in ADMIN_ROLES:
            assert _check_authorization([role], {}) is True

    def test_admin_with_any_acl(self):
        acl = {"allowed_roles": "role_armortext_sender"}
        assert _check_authorization(["admin"], acl) is True

    def test_empty_acl_denies_non_admin(self):
        assert _check_authorization(["user"], {}) is False

    def test_no_acl_entry_denies(self):
        assert _check_authorization(["power", "user"], {}) is False

    def test_wildcard_allows_anyone(self):
        assert _check_authorization(["user"], {"allowed_roles": "*"}) is True

    def test_wildcard_with_whitespace(self):
        assert _check_authorization(["user"], {"allowed_roles": " * "}) is True

    def test_matching_role(self):
        acl = {"allowed_roles": "role_armortext_sender, role_armortext_member_comms"}
        assert _check_authorization(["role_armortext_sender"], acl) is True

    def test_no_matching_role(self):
        acl = {"allowed_roles": "role_armortext_member_comms"}
        assert _check_authorization(["user", "power"], acl) is False

    def test_multiple_roles_one_matches(self):
        acl = {"allowed_roles": "role_armortext_sender"}
        assert _check_authorization(["user", "role_armortext_sender"], acl) is True

    def test_empty_allowed_roles_string(self):
        assert _check_authorization(["user"], {"allowed_roles": ""}) is False

    def test_allowed_roles_missing_key(self):
        assert _check_authorization(["user"], {"conversation_name": "test"}) is False

    def test_sc_admin_authorized(self):
        assert _check_authorization(["sc_admin"], {"allowed_roles": ""}) is True

    def test_role_armortext_admin_authorized(self):
        assert _check_authorization(["role_armortext_admin"], {}) is True

    def test_armortext_admin_short_name_authorized(self):
        assert _check_authorization(["armortext_admin"], {}) is True

    def test_csv_with_whitespace(self):
        acl = {"allowed_roles": "  role_a , role_b , role_c  "}
        assert _check_authorization(["role_b"], acl) is True
        assert _check_authorization(["role_d"], acl) is False
