"""Gateway-failure tier: gateway container is unreachable -> action=error.

The happy-path real-send test (``test_real_send_reaches_gateway``) proves
splunk -> TLS -> gateway works. This test proves the negative path is
equally well-instrumented: when the gateway is unreachable, the helper's
audit event records ``action="error"`` with a connection-failure detail
field, rather than swallowing the failure silently or reporting
``action="sent"``.

Implementation note: ``docker pause`` (vs ``docker stop``) keeps the
container running but freezes its processes, so the TCP socket stays
open but never accepts new connections -- the splunk side eventually
hits the urllib timeout (5s default for ArmorTextClient). Cleanup
unpauses unconditionally so a test failure doesn't leave the gateway
in a broken state for subsequent tests in the same session.

This test is intentionally placed LAST in alphabetical order so it runs
after the happy-path tests; if it left the gateway paused due to a
bug in the teardown, only this one file would be affected.
"""
from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from uuid import uuid4

import pytest

from tests.e2e.helpers.kv_store import make_e2e_key, upsert_row
from tests.e2e.helpers.saved_search import SETTINGS_PATH
from tests.e2e.helpers.splunk_rest import SplunkREST

GATEWAY_CONTAINER = "armortext-e2e-gateway"
SEND_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
    "/armortext_send_test"
)


@pytest.fixture
def short_gateway_timeout(admin_session: SplunkREST) -> Iterator[None]:
    """Lower ``additional_parameters.timeout`` to 5s for fast-fail.

    ArmorTextClient defaults to 60s, which makes the gateway-failure test
    take >60s wall time. 5s is plenty to prove "the connection is dead"
    and keeps the test well under the per-test 30s budget.
    """
    r = admin_session.get(f"{SETTINGS_PATH}?output_mode=json")
    prior = "60"
    if r.status_code == 200:
        prior = str(r.json()["entry"][0]["content"].get("timeout", "60"))
    admin_session.post(SETTINGS_PATH, data={"timeout": "5", "output_mode": "json"}).raise_for_status()
    try:
        yield
    finally:
        admin_session.post(SETTINGS_PATH, data={"timeout": prior, "output_mode": "json"})


def _pause(container: str) -> None:
    r = subprocess.run(
        ["docker", "pause", container],
        capture_output=True, text=True, check=False, timeout=5,
    )
    if r.returncode != 0:
        raise RuntimeError(f"docker pause failed: {r.stderr or r.stdout}")


def _unpause(container: str) -> None:
    # Idempotent: ``docker unpause`` on a non-paused container returns non-zero,
    # which is harmless after a test that never actually paused (e.g. a
    # KeyboardInterrupt during fixture setup).
    subprocess.run(
        ["docker", "unpause", container],
        capture_output=True, text=True, check=False, timeout=5,
    )


@pytest.fixture
def gateway_paused() -> Iterator[None]:
    """Pause the gateway for the duration of the test; always unpause.

    Try/finally ensures unpause runs even on assertion failure or
    KeyboardInterrupt, so the gateway is healthy for any subsequent test
    in the same session.
    """
    _pause(GATEWAY_CONTAINER)
    try:
        yield
    finally:
        _unpause(GATEWAY_CONTAINER)


@pytest.mark.timeout(30)
def test_real_send_with_gateway_paused_records_error_audit(
    admin_session: SplunkREST,
    conversation_id: str,
    short_gateway_timeout: None,
    gateway_paused: None,
) -> None:
    """Gateway paused -> send_test_rh times out -> audit_action="error".

    The handler's ``send_one`` should bubble a connection error from the
    ``ArmorTextClient`` (which uses urllib with a 5s timeout). The
    in-process payload returned to send_test_rh has ``ok=False``,
    ``audit_action="error"``, and an error message mentioning a network
    failure (timeout, connection refused, or read error -- the exact
    OSError subclass varies by libc/version).

    We assert the audit_action only (not the specific error text) so this
    test stays stable across underlying TCP-stack changes.
    """
    marker = uuid4().hex[:8]
    upsert_row(admin_session, {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": f"gateway-paused e2e {marker}",
        "classification": "internal",
        "allowed_roles": "*",
    })

    # Note: send_test_rh runs *synchronously* inside this REST call. We
    # lowered settings.timeout to 5s via the short_gateway_timeout fixture
    # so the urllib outbound to the paused gateway fails fast; without
    # that the test would burn ~60s wall time waiting on the default
    # timeout.
    r = admin_session.post(
        SEND_PATH,
        data={
            "name": "result",
            "account": "primary",
            "conversation_id": conversation_id,
            "message": f"gateway-paused probe {marker}",
            "dry_run": "0",
            "output_mode": "json",
        },
        # Generous client-side timeout; if the server takes longer than this
        # the test fails fast rather than blocking the whole pytest session.
        timeout=20,
    )
    r.raise_for_status()
    payload = json.loads(r.json()["entry"][0]["content"].get("payload", "{}"))

    # The handler should report failure, not success. Either ok=False with
    # an error string, or ok=True with audit_action="error" (depending on
    # how the handler frames partial failures) -- both indicate the right
    # thing happened. Accept either; reject only a clean ok=True/sent.
    audit_action = payload.get("audit_action")
    assert audit_action == "error", (
        f"expected audit_action=\"error\" with gateway paused; got "
        f"audit_action={audit_action!r}, ok={payload.get('ok')!r}, "
        f"gateway_status={payload.get('gateway_status')!r}, "
        f"error={payload.get('error', '')!r}. If audit_action=\"sent\" "
        f"appeared with a paused gateway, the handler is reporting "
        f"success for failed sends -- a serious instrumentation bug."
    )
    assert payload.get("ok") is False, (
        f"expected ok=False with gateway paused; got ok={payload.get('ok')!r}. "
        f"Even with audit_action=error, ok=True would be inconsistent."
    )
    # The error string should mention something network-y. We don't pin a
    # specific OSError subclass; just sanity-check it isn't empty / None.
    err = payload.get("error", "")
    assert err, f"audit_action=error but no error string in payload: {payload!r}"
