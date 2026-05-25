"""End-to-end test: SCHEDULED saved-search alert through the splunkd scheduler.

Distinct from ``test_e2e_alert_dispatch.py``, which exercises the IMMEDIATE
``/saved/searches/<name>/dispatch?trigger_actions=1`` path. The two paths share
the eventual modular-action invocation but differ enough in argv, env, and
``dispatchAs`` user resolution that scheduler-only regressions exist:

* The scheduler thread (``SavedSplunker``) constructs its own arglist and
  passes ``--mode=schedule`` to ``splunkd search``; the immediate-dispatch
  code path uses a different arglist.
* ``dispatch.earliest_time``/``dispatch.latest_time`` interact with the
  scheduler's window calculation differently than they do when an admin
  calls ``/dispatch`` explicitly.
* ``next_scheduled_time`` and ``last_search_time`` bookkeeping only happen
  on the scheduled path.

So we pin the scheduled path with a real cron-driven dispatch and assert
the same downstream contract: ``armortext_audit=1, action="sent",
source="alert_action"`` lands in ``_internal`` and the gateway container
saw the request bytes.

The test payload SPL is operator-supplied (see ``SMOKE_SPL`` below) and
is intentionally self-describing -- when this fires on a real production
search head the resulting AT message reads like a deliberate smoke test
rather than mystery noise.

Timing
======
``cron_schedule = "* * * * *"`` means "every minute at second 0". Worst-case
wall time from test start to audit-event arrival:

* up to 60s waiting for the next minute boundary
* ~2-5s splunkd scheduler -> SavedSplunker dispatch
* ~3-8s search dispatch + alert action python startup (no warm cache for
  the first scheduled fire)
* ~1-2s gateway HTTP round-trip
* ~1-3s indexer pickup of the splunk_ta_armortext_gateway.log line

Total worst case: ~80s. We give the poller a 120s budget to absorb a hung
scheduler thread (the symptom we most care about catching) without making
the test flake on a slightly-slow ``docker exec splunk restart`` cycle.

Per-test budget is overridden via ``@pytest.mark.timeout(180)`` because
``pyproject.toml`` sets a 6s default per-test budget; that's right for the
fast REST path but would guarantee timeout here.
"""
from __future__ import annotations

import time
from uuid import uuid4

import pytest

from tests.e2e.helpers.audit import search_with_retry
from tests.e2e.helpers.gateway_logs import (
    gateway_log_bytes_since,
    now_for_docker_logs,
)
from tests.e2e.helpers.kv_store import make_e2e_key, upsert_row
from tests.e2e.helpers.saved_search import (
    create_alert_saved_search,
    delete_saved_search,
    get_saved_search,
)
from tests.e2e.helpers.splunk_rest import SplunkREST

# Operator-supplied smoke-test payload. Each field is intentionally
# self-describing so the resulting AT message + audit line read as a
# deliberate smoke test rather than mystery noise. ``run_tag`` includes
# the wallclock so a human reading the AT conversation can spot the
# specific minute the alert fired.
SMOKE_SPL = (
    '| makeresults '
    '| eval run_tag = "armortext-smoke-" . strftime(now(), "%Y%m%dT%H%M%S") '
    '| eval source_search = "armortext_alert_smoke" '
    '| eval owner_role_hint = "expecting admin/role_armortext_admin" '
    '| eval message_to_AT = "End-to-end smoke test from Splunk alert action" '
    '| eval _time = now() '
    '| fields _time, run_tag, source_search, owner_role_hint, message_to_AT'
)


@pytest.mark.slow
@pytest.mark.timeout(180)
def test_scheduled_alert_via_cron_reaches_gateway(
    admin_session: SplunkREST,
    conversation_id: str,
) -> None:
    """Scheduler fires cron-armed saved search -> wrapper -> real gateway send.

    Uses ``AT_TEST_CONVERSATION_ID`` as the destination because we intentionally
    want the full splunk -> TLS -> gateway -> AT path to run; dry_run would
    only cover the in-process dispatch portion (already covered by
    ``test_e2e_alert_dispatch.py``).

    Cleanup deletes the saved search in a finally block so the scheduler
    doesn't keep firing it forever after the test ends. The KV row for
    ``AT_TEST_CONVERSATION_ID`` is owned by the session-scoped wipe in
    ``conftest.py``; we just ensure it exists with permissive ACL.
    """
    saved_search = f"e2e_scheduled_alert_{uuid4().hex[:12]}"
    test_marker = uuid4().hex[:8]

    # Ensure the destination conv_id has a KV ACL row that lets admin send.
    # Admin would bypass anyway, but having an explicit row populates
    # ``conversation_name`` in the audit event which is searchable.
    upsert_row(admin_session, {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": f"scheduled-alert e2e smoke {test_marker}",
        "classification": "internal",
        "allowed_roles": "*",
    })

    # Anchor BEFORE the alert can possibly fire, so the post-fire byte
    # count only counts this test's send (not stale entries from earlier
    # suite tests that hit the gateway in the past few minutes).
    gateway_logs_start = now_for_docker_logs()

    try:
        create_alert_saved_search(
            admin_session,
            saved_search,
            conversation_id=conversation_id,
            # ``$result.<field>$`` alert tokens pull from the first result row,
            # so the AT message contains the SPL-computed run_tag + message
            # rather than a static template. This is the documented way to
            # surface result-field data in a Splunk alert (vs ``$name$`` which
            # only gets the search name).
            message=(
                "$result.run_tag$: $result.message_to_AT$ "
                f"(marker={test_marker}, search=$name$)"
            ),
            search=SMOKE_SPL,
            is_scheduled=True,
            cron_schedule="* * * * *",
            dispatch_earliest="-1m",
            dispatch_latest="now",
        )

        # Sanity gate: splunkd's scheduler should pick the search up within
        # ~1s of the POST. Asserting ``next_scheduled_time`` proves the
        # search reached the scheduler at all -- if scheduler is disabled
        # (rare but possible) the audit-event wait below would burn the
        # full 120s for no useful diagnostic.
        time.sleep(2.0)
        meta = get_saved_search(admin_session, saved_search)
        assert meta.get("next_scheduled_time"), (
            f"splunkd did not schedule the search within 2s of POST; "
            f"next_scheduled_time={meta.get('next_scheduled_time')!r}. "
            f"Check `splunk show scheduler` on the test container or "
            f"`scheduler.conf` for a disable_scheduler=1 override."
        )

        # Audit-event poll. Constraints:
        #   * armortext_audit=1 tag -- our audit-line marker
        #   * action="sent" -- real-send (dry_run forced off implicitly: we
        #     don't request the dry_run_forced_on fixture)
        #   * source="alert_action" -- distinguishes from send_test_rh
        #   * conversation_id="<at_test_conv_id>" -- the destination
        #   * test_marker substring -- routes through ``conversation_name``
        #     which the helper writes into every audit line. Without this
        #     guard a stale audit event from a previous test run (within
        #     the 3-minute window) could falsely satisfy the assertion.
        # 120s budget per the timing math in the module docstring.
        spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'armortext_audit=1 "source=\\"alert_action\\"" '
            f'"conversation_id=\\"{conversation_id}\\"" "action=\\"sent\\"" '
            f'"{test_marker}" earliest=-3m | head 5'
        )
        events = search_with_retry(admin_session, spl, earliest="-3m", timeout=120.0, interval=2.0)
        assert events, (
            f"scheduled alert did not produce a `action=\"sent\"` audit event "
            f"for conversation_id={conversation_id!r} within 120s. The cron "
            f"`* * * * *` should fire within one minute of saved-search "
            f"creation. Common diagnostic steps:\n"
            f"  1. `docker exec armortext-e2e-splunk /opt/splunk/bin/splunk "
            f"show scheduler -auth admin:$SPLUNK_PASSWORD` -- proves the "
            f"scheduler is alive.\n"
            f"  2. `docker exec armortext-e2e-splunk cat "
            f"$SPLUNK_HOME/var/log/splunk/scheduler.log | tail -50` -- "
            f"proves splunkd attempted dispatch.\n"
            f"  3. `docker exec armortext-e2e-splunk cat "
            f"$SPLUNK_HOME/var/log/splunk/armortext_send_modalert.log | "
            f"tail -50` -- proves the alert wrapper got invoked.\n"
            f"  4. `docker logs armortext-e2e-gateway --since 2m` -- proves "
            f"or disproves the gateway saw the request."
        )

        # Pull the matching event's raw line for downstream assertions.
        # ``action`` and ``source`` are both indexed-field-shadowed; substring
        # match on _raw is the reliable way to read what the helper actually
        # wrote (same dodge as test_e2e_alert_dispatch.py).
        raw = events[0].get("_raw", "")
        assert 'action="sent"' in raw, (
            f'expected action="sent" in audit event raw; got: {raw[:300]}'
        )
        assert 'source="alert_action"' in raw, (
            f'expected source="alert_action" in audit event raw; got: {raw[:300]}'
        )
        assert f'conversation_id="{conversation_id}"' in raw, (
            f'expected conversation_id="{conversation_id}" in audit event raw; '
            f'got: {raw[:300]}'
        )

        # Gateway-side proof: docker logs gained content since our
        # pre-fire anchor. Mirrors test_real_send_reaches_gateway's
        # check. Small grace window for gateway log buffering.
        time.sleep(0.5)
        new_log_bytes = gateway_log_bytes_since(gateway_logs_start)
        assert new_log_bytes > 0, (
            f"gateway container produced no new log lines despite an "
            f"action=\"sent\" audit event. Likely indicates a stale "
            f"gateway docker logs handle or an audit-write-without-send "
            f"regression. audit raw line: {raw[:300]!r}"
        )
    finally:
        delete_saved_search(admin_session, saved_search)
