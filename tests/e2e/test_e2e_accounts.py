"""Account-tier e2e tests: stanza wiring + at-rest encryption + REST shape."""
from __future__ import annotations

ACCOUNT_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway"
    "/Splunk_TA_armortext_gateway_account"
)


def test_primary_account_present(admin_session) -> None:
    r = admin_session.get(f"{ACCOUNT_PATH}?output_mode=json")
    assert r.status_code == 200
    entries = r.json().get("entry", [])
    primary = [e for e in entries if e["content"].get("is_primary") in ("1", 1, True)]
    assert len(primary) == 1, f"expected exactly 1 primary account, got {len(primary)}"
    assert primary[0]["name"] == "primary"


def test_account_credentials_encrypted_at_rest(admin_session) -> None:
    """The account's `password` + `gateway_api_key` fields must be encrypted
    in splunkd's passwords store (not returned in plaintext by the account
    REST endpoint, and listed in /storage/passwords). The UCC `_secret`
    directives on those fields drive the encryption; without it, plaintext
    would leak via REST + appear in passwords.conf as bare strings."""
    r = admin_session.get(f"{ACCOUNT_PATH}/primary?output_mode=json")
    assert r.status_code == 200
    content = r.json()["entry"][0]["content"]
    for secret_field in ("password", "gateway_api_key"):
        val = content.get(secret_field, "")
        assert val in ("******", "", "[REDACTED]") or val.startswith("$"), (
            f"{secret_field} not masked by UCC: got {val!r}"
        )

    r = admin_session.get(
        "/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/passwords?output_mode=json&count=0"
    )
    assert r.status_code == 200
    names = [e.get("name", "") for e in r.json().get("entry", [])]
    primary_creds = [n for n in names if "splunk_ta_armortext_gateway_account:primary" in n]
    assert primary_creds, (
        f"no encrypted credentials found for primary account in /storage/passwords; "
        f"got names: {names[:10]}"
    )


def test_account_health_via_gateway_ops(admin_session) -> None:
    """Exercise armortext_gateway_ops?action=health end-to-end. This proves
    the account stanza resolves AND the gateway is reachable from inside
    splunkd. Replaces the prior `action=resolve_primary` test which used a
    handler action that the gateway_ops_rh validator never accepted.
    """
    r = admin_session.get(
        "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
        "/armortext_gateway_ops?output_mode=json&action=health&account=primary"
    )
    assert r.status_code == 200, f"got {r.status_code}: {r.text[:300]}"


def test_account_edit_via_rest_works(admin_session) -> None:
    """No-op edit: re-post is_primary=1 to the existing primary account.
    Verifies the account_rh.AccountRestHandler edit code path is reachable."""
    r = admin_session.post(
        f"{ACCOUNT_PATH}/primary",
        data={"is_primary": "1", "output_mode": "json"},
    )
    assert r.status_code in (200, 201), f"got {r.status_code}: {r.text[:300]}"
