"""E2E pytest fixtures.

Separate from tests/conftest.py (which is unit-test scaffolding). This file is
only loaded for tests under tests/e2e/.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Iterator
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))  # so `from tests.e2e import ...` works

from tests.e2e.doctor import Doctor  # noqa: E402
from tests.e2e.helpers.kv_store import wipe_e2e_rows  # noqa: E402
from tests.e2e.helpers.splunk_rest import SplunkREST  # noqa: E402

# Per-test SplunkREST calls use DEFAULT_TIMEOUT=3 (see helpers/splunk_rest.py)
# — if a test query takes longer than that something is genuinely wrong, not
# slow. Seeding is different: it's a one-time fixture cost and runs against
# a splunkd that may have *just* restarted in `_e2e-install-app`. Endpoints
# like /storage/passwords/?count=0 (which lists every encrypted secret) can
# take 5-8s on first hit before splunkd's credential vault is warm. Use a
# generous 15s budget so the first redeploy + first test cycle doesn't
# fail-fast on a benign cold-cache read.
SEED_TIMEOUT = 15

TEST_USERS = {
    "e2e_admin_user": "e2eAdmin!",
    "e2e_allowed":    "e2eAllowed!",
    "e2e_denied":     "e2eDenied!",
    # Used by test_e2e_capabilities.py. Has only the built-in `user` role, so
    # neither `armortext_gateway_read` nor `armortext_gateway_admin` -- every
    # custom REST endpoint guarded by those caps must return 403 for them.
    "e2e_no_caps":    "e2eNoCaps!",
}

# Maps username → list of Splunk roles to assign. e2e_admin_user is given the
# built-in `admin` role directly so the app's direct-roles-only ACL check
# triggers the admin bypass (see spec §5.4).
USER_ROLES = {
    "e2e_admin_user": ["admin"],
    "e2e_allowed":    ["role_e2e_allowed"],
    "e2e_denied":     ["role_e2e_denied"],
    "e2e_no_caps":    ["user"],
}

# Custom roles to create. Both inherit from `user` and get the app's two
# capabilities so they can hit the custom REST endpoints. The actual
# allow/deny decision happens at the application ACL layer (see spec §5.1
# and the rationale comment block in the removed authorize.conf fixture).
SEED_ROLES = {
    # `list_settings`: required by UCC EAI handlers that call
    #   /servicesNS/.../configs/conf-server/* (armortext_send_lib reads sslConfig).
    # `list_storage_passwords`: required to read the encrypted [primary] account
    #   credentials. Without it the handler hits "credential lookup failed:
    #   Config file ... does not exist" before the app ACL check runs.
    # Both must be granted at the URI layer so the app-level ACL is the
    # actual gate exercised by the truth table.
    "role_e2e_allowed": {
        "imported_roles": ["user"],
        "capabilities": [
            "armortext_gateway_read",
            "armortext_gateway_admin",
            "list_settings",
            "list_storage_passwords",
        ],
    },
    "role_e2e_denied": {
        "imported_roles": ["user"],
        "capabilities": [
            "armortext_gateway_read",
            "armortext_gateway_admin",
            "list_settings",
            "list_storage_passwords",
        ],
    },
}


def _seed_role(admin_rest: SplunkREST, name: str, spec: dict) -> None:
    """Idempotent upsert: delete the role if it exists, then POST fresh."""
    admin_rest.delete(f"/services/authorization/roles/{name}", timeout=SEED_TIMEOUT)
    r = admin_rest.post(
        "/services/authorization/roles",
        data=[
            ("name", name),
            *[("imported_roles", v) for v in spec.get("imported_roles", [])],
            *[("capabilities", v) for v in spec.get("capabilities", [])],
            ("output_mode", "json"),
        ],
        timeout=SEED_TIMEOUT,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"failed to create role {name}: {r.status_code} {r.text[:300]}"
        )


def _grant_caps_to_existing_role(
    admin_rest: SplunkREST, role: str, caps_to_add: list[str]
) -> None:
    """Add capabilities to an existing role without dropping its current caps.

    Needed for the built-in `admin` role: although the app's
    default/authorize.conf has a `[role_admin] capabilities = ...` block,
    Splunk btool merges that in the config view but does NOT propagate it to
    the runtime authorization for built-in roles (known limitation; app
    `[role_admin]` stanzas only work for net-new roles, not modifying
    system roles).

    REST POST to /services/authorization/roles/<name> is a full replace, so
    we read existing caps + union them with the additions.
    """
    r = admin_rest.get(
        f"/services/authorization/roles/{role}?output_mode=json", timeout=SEED_TIMEOUT,
    )
    r.raise_for_status()
    existing = r.json()["entry"][0]["content"]["capabilities"]
    target_caps = sorted(set(existing) | set(caps_to_add))
    if set(target_caps) == set(existing):
        return  # no-op
    r = admin_rest.post(
        f"/services/authorization/roles/{role}",
        data=[("capabilities", c) for c in target_caps] + [("output_mode", "json")],
        timeout=SEED_TIMEOUT,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"failed to update role {role}: {r.status_code} {r.text[:300]}"
        )


def _extract_gateway_ca_cert() -> str:
    """Pull the gateway's self-signed server cert out of the running container.

    The gateway auto-generates a fresh ECDSA cert at first boot and prints
    its location in the startup banner. Without trusting this cert, every
    splunk-side outbound call from gateway_ops/armortext_send_lib hits TLS
    CERTIFICATE_VERIFY_FAILED before bytes reach the gateway -- you'll see
    "splunk attempted to call gateway, but gateway logs show no requests."

    Returning the PEM here lets _seed_account stuff it into `gateway_ca_cert`
    so the e2e suite proves the full splunk->TLS->gateway path, not just the
    dry-run short-circuit.
    """
    import subprocess
    r = subprocess.run(
        ["docker", "exec", "armortext-e2e-gateway",
         "cat", "/home/armortext/.armortext/tls/server.crt"],
        capture_output=True, text=True, check=False, timeout=3,
    )
    if r.returncode != 0 or "BEGIN CERTIFICATE" not in r.stdout:
        raise RuntimeError(
            f"failed to extract gateway cert (rc={r.returncode}): "
            f"stderr={r.stderr[:200]} stdout={r.stdout[:200]}"
        )
    return r.stdout


def _seed_account(admin_rest: SplunkREST, env: dict[str, str]) -> None:
    """Idempotent upsert of the [primary] account stanza via REST.

    Replaces the original `tests/e2e/fixtures/local/splunk_ta_armortext_gateway_account.conf`
    bind-mount approach, which fails on WSL: splunkd's ConfPathMapper can't
    perform the atomic ini-file rewrites needed to encrypt the plaintext
    `password` / `gateway_api_key` fields when those live in a bind-mounted
    file ("Cannot load ini file to modify" -> 500 in splunkd.log -> tests
    hang in retry loops).

    Splunk encrypts the secret fields server-side via the UCC `_secret`
    directives in globalConfig.json. The gateway CA cert is auto-extracted
    from the running gateway container unless AT_GATEWAY_CA_CERT_PEM is
    explicitly set in .env.test (override for pointing at a prod gateway).
    """
    ca_cert = env.get("AT_GATEWAY_CA_CERT_PEM") or _extract_gateway_ca_cert()

    name = "primary"
    admin_rest.delete(
        f"/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway_account/{name}",
        timeout=SEED_TIMEOUT,
    )
    # gateway_url defaults to the docker-network alias (`armortext-gateway`)
    # which works for sidecar / docker-compose-on-same-network deployments.
    # Override AT_GATEWAY_URL in .env.test to point the same test plumbing
    # at a remote gateway -- the hostname MUST appear in the cert SAN or
    # splunk-side TLS verify fails with "Hostname mismatch".
    gateway_url = env.get("AT_GATEWAY_URL", "https://armortext-gateway:3443")
    r = admin_rest.post(
        "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway_account?output_mode=json",
        data=[
            ("name", name),
            ("is_primary", "1"),
            ("gateway_url", gateway_url),
            ("base_url", env.get("AT_BASE_URL", "https://app.armortext.co")),
            ("username", env["AT_GW_USER"]),
            ("password", env["AT_GW_PASSWORD"]),
            ("gateway_api_key", env["GATEWAY_API_KEY"]),
            ("gateway_ca_cert", ca_cert),
        ],
        timeout=SEED_TIMEOUT,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"failed to seed account: {r.status_code} {r.text[:400]}"
        )

    # UCC accounts default to owner=admin, sharing=user — invisible to other
    # users. Without this ACL override, non-admin handlers calling the account
    # conf endpoint get HTTP 200 with empty entries[] and report
    # "credential lookup failed: Config file ... does not exist". Force global
    # read so the ACL truth-table tests can exercise the app's own ACL gate.
    r = admin_rest.post(
        f"/servicesNS/nobody/Splunk_TA_armortext_gateway/configs/conf-splunk_ta_armortext_gateway_account/{name}/acl",
        data=[
            ("sharing", "global"),
            ("owner", "nobody"),
            ("perms.read", "*"),
            ("perms.write", "admin"),
        ],
        timeout=SEED_TIMEOUT,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"failed to set account ACL: {r.status_code} {r.text[:400]}"
        )

    # The conf-level ACL doesn't propagate to the encrypted-secrets entries
    # in /storage/passwords. Without globalizing each `__REST_CREDENTIAL__#...:primary``splunk_cred_sep``N:`
    # entry, non-admin handlers fail at the realm lookup with
    # "Failed to get password of realm=..., user=primary". Discover via the
    # passwords listing endpoint (admin sees all) and POST acl per entry.
    r = admin_rest.get(
        "/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/passwords?output_mode=json&count=0",
        timeout=SEED_TIMEOUT,
    )
    r.raise_for_status()
    import urllib.parse as _up
    for entry in r.json().get("entry", []):
        ent_name = entry.get("name", "")
        if "splunk_ta_armortext_gateway_account:primary" not in ent_name:
            continue
        ent_id = entry["id"]
        acl_url = ent_id.replace(admin_rest.base, "", 1) + "/acl"
        ar = admin_rest.post(
            acl_url,
            data=[
                ("sharing", "global"),
                ("owner", "nobody"),
                ("perms.read", "*"),
                ("perms.write", "admin"),
            ],
            timeout=SEED_TIMEOUT,
        )
        if ar.status_code not in (200, 201):
            raise RuntimeError(
                f"failed to set storage/passwords ACL on {ent_name}: "
                f"{ar.status_code} {ar.text[:300]}"
            )


def _globalize_kv_collection(admin_rest: SplunkREST, collection: str) -> None:
    """Set the KV collection's ACL to global+read=*. KV collections inherit
    sharing=app/owner=admin by default; non-admin users hitting the collection
    via /storage/collections/data/<name> read empty results (no 401, just no
    rows), which surfaces in armortext_send_lib as
    "conversation_id not registered in KV ACL".

    Sets ACL on both /storage/collections/config (collection definition) and
    transforms (the lookup is wired through transforms.conf too).
    """
    r = admin_rest.post(
        f"/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/collections/config/{collection}/acl",
        data=[
            ("sharing", "global"),
            ("owner", "nobody"),
            ("perms.read", "*"),
            ("perms.write", "admin"),
        ],
        timeout=SEED_TIMEOUT,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"failed to set KV collection ACL on {collection}: "
            f"{r.status_code} {r.text[:300]}"
        )


def _seed_user(admin_rest: SplunkREST, name: str, password: str, roles: list[str]) -> None:
    """Idempotent upsert: delete the user if it exists, then POST fresh."""
    admin_rest.delete(f"/services/authentication/users/{name}", timeout=SEED_TIMEOUT)
    r = admin_rest.post(
        "/services/authentication/users",
        data=[
            ("name", name),
            ("password", password),
            *[("roles", v) for v in roles],
            ("realname", f"E2E test user {name}"),
            ("force-change-pass", "0"),
            ("output_mode", "json"),
        ],
        timeout=SEED_TIMEOUT,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"failed to create user {name}: {r.status_code} {r.text[:300]}"
        )


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--keep-state",
        action="store_true",
        default=False,
        help="Skip end-of-session KV wipe; leave the stack ready for manual UI poking.",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Auto-mark every test under tests/e2e/ with the e2e marker so users can
    `pytest tests/e2e` without remembering `-m e2e`."""
    rootdir = Path(config.rootdir) / "tests" / "e2e"
    for item in items:
        if rootdir in Path(item.fspath).parents or Path(item.fspath) == rootdir:
            item.add_marker(pytest.mark.e2e)


@pytest.fixture(scope="session", autouse=True)
def _doctor_gate() -> None:
    """Run the doctor before any e2e test. Fail-fast if env is wrong.

    in_session=True swaps the port-free check for a container-health check;
    the stack is expected to already be up via `make test-e2e-up`.
    """
    if Doctor(in_session=True).run() != 0:
        pytest.fail("e2e doctor reports failures; fix above issues before re-running")


@pytest.fixture(scope="session")
def env() -> dict[str, str]:
    """Load .env.test into a dict (does NOT export to os.environ).

    Tests should depend on this fixture for any AT_*, SPLUNK_*, E2E_* var.
    """
    env_file = ROOT / ".env.test"
    out: dict[str, str] = {}
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


@pytest.fixture(scope="session")
def splunkd_base(env: dict[str, str]) -> str:
    """Host-side URL for splunkd. Account-encryption test uses docker exec."""
    port = env.get("E2E_SPLUNKD_PORT", "8089")
    return f"https://localhost:{port}"


@pytest.fixture(scope="session")
def gateway_base(env: dict[str, str]) -> str:
    """Host-side URL for the gateway. Used by test_e2e_health.py only."""
    port = env.get("E2E_GATEWAY_PORT", "3443")
    return f"https://localhost:{port}"


@pytest.fixture(scope="session")
def admin_session(env: dict[str, str], splunkd_base: str) -> SplunkREST:
    """Authenticated admin requests.Session against splunkd.

    Seeds the test users + custom roles on first use. Idempotent upsert
    (delete-then-create) so re-running the suite against the same warm
    stack is fine. Replaces the old bind-mounted passwd/authorize.conf
    approach (see spec §5.1 "option B" fallback notes).
    """
    rest = SplunkREST.login(splunkd_base, "admin", env["SPLUNK_PASSWORD"])
    rest.wait_ready()

    for role_name, spec in SEED_ROLES.items():
        _seed_role(rest, role_name, spec)
    _grant_caps_to_existing_role(
        rest, "admin", ["armortext_gateway_read", "armortext_gateway_admin"]
    )
    for username, password in TEST_USERS.items():
        _seed_user(rest, username, password, USER_ROLES[username])
    _seed_account(rest, env)
    _globalize_kv_collection(rest, "armortext_conversation_acl")
    print(
        f"\n[e2e] seeded {len(SEED_ROLES)} custom roles + admin caps + "
        f"{len(TEST_USERS)} users + 1 account + 1 KV collection ACL via REST"
    )
    return rest


@pytest.fixture(scope="session")
def conversation_id(env: dict[str, str]) -> str:
    cid = env.get("AT_TEST_CONVERSATION_ID", "")
    if not cid:
        pytest.xfail("AT_TEST_CONVERSATION_ID not set in .env.test")
    return cid


@pytest.fixture(scope="session", autouse=True)
def _session_wipe(
    request: pytest.FixtureRequest,
    admin_session: SplunkREST,
    env: dict[str, str],
) -> Iterator[None]:
    """Wipe test KV rows at session start. Wipe again at session end UNLESS
    --keep-state was passed. Targets the configured AT_TEST_CONVERSATION_ID
    plus any legacy `e2e_*`-prefixed rows (see make_e2e_key docstring)."""
    targets = [env["AT_TEST_CONVERSATION_ID"]] if env.get("AT_TEST_CONVERSATION_ID") else []
    wipe_count = wipe_e2e_rows(admin_session, targets)
    print(f"\n[e2e] session start: wiped {wipe_count} test KV rows")
    yield
    if request.config.getoption("--keep-state"):
        print("\n[e2e] session end: --keep-state set, leaving KV rows; "
              "run `make test-e2e-reset` to clean up")
    else:
        wipe_count = wipe_e2e_rows(admin_session, targets)
        print(f"\n[e2e] session end: wiped {wipe_count} test KV rows")


@pytest.fixture
def user_session(request: pytest.FixtureRequest, splunkd_base: str) -> SplunkREST:
    """Parametrized: pytest.param('e2e_allowed') → SplunkREST for that user.

    Use via: @pytest.mark.parametrize('user_session', ['e2e_allowed'], indirect=True)
    """
    username = request.param
    if username not in TEST_USERS:
        pytest.fail(f"unknown e2e test user: {username}")
    return SplunkREST.login(splunkd_base, username, TEST_USERS[username])


@pytest.fixture
def test_acl_row(
    admin_session: SplunkREST,
    conversation_id: str,
) -> Iterator[dict[str, str]]:
    """Create a UUID-tagged ACL row, yield it, delete on teardown.

    Test sets row["allowed_roles"] via upsert_row to drive the truth-table cell.
    """
    from tests.e2e.helpers.kv_store import upsert_row, delete_row, make_e2e_key

    key = make_e2e_key(conversation_id)
    row = {
        "_key": key,
        "conversation_id": conversation_id,
        "conversation_name": "e2e test conversation",
        "classification": "internal",
        "allowed_roles": "",
    }
    upsert_row(admin_session, row)
    yield row
    delete_row(admin_session, key)
