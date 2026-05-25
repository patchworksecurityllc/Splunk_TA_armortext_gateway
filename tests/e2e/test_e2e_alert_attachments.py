"""End-to-end test: ``attach_csv=1`` actually ships a CSV attachment to the gateway.

Coverage hole this closes: every other e2e test runs with the implicit
``attach_csv=0``. The attachment plumbing (helper writes CSV temp file ->
client base64-encodes -> gateway ``writeTempAttachments`` -> AT CLI
``--attach <path>``) exists and is unit-tested at each layer, but nothing
proved the whole chain was wired correctly in a live splunk + gateway
stack until this test.

Two observation points we assert:

1. Splunk-side: ``action="attach_csv_added", bytes=NN`` in
   ``splunk_ta_armortext_gateway.log`` -- proves the helper saw
   ``attach_csv=1`` and wrote a non-empty CSV.

2. Gateway-side: ``"attachment_count":1`` in the gateway container's
   JSON request log for ``/api/v1/message`` -- proves the bytes survived
   the splunk -> TLS -> gateway hop and reached the dispatcher.

Both signals are deterministic single-line greps; if either is missing,
the failure pinpoints which side of the wire dropped the attachment.
"""
from __future__ import annotations

import time
from uuid import uuid4

import pytest

from tests.e2e.helpers.audit import search_with_retry
from tests.e2e.helpers.gateway_logs import (
    gateway_log_entries_since,
    now_for_docker_logs,
)
from tests.e2e.helpers.kv_store import make_e2e_key, upsert_row
from tests.e2e.helpers.saved_search import (
    create_alert_saved_search,
    delete_saved_search,
    dispatch_with_actions,
)
from tests.e2e.helpers.splunk_rest import SplunkREST


@pytest.mark.timeout(60)
def test_attach_csv_alert_delivers_attachment_to_gateway(
    admin_session: SplunkREST,
    conversation_id: str,
) -> None:
    """Saved search with attach_csv=1 -> immediate dispatch -> real gateway.

    Uses ``trigger_actions=1`` dispatch (not the scheduler) so we get a
    deterministic ~5s wall time. Scheduler-vs-immediate distinction is
    already covered by ``test_e2e_alert_scheduled.py``; here we're solely
    testing the attachment pipeline.

    A 2-row payload (``| makeresults count=2``) keeps the test resilient
    to the single-row CSV pathological case where the file might end up
    empty after CSV serialization.
    """
    marker = uuid4().hex[:12]
    saved_search = f"e2e_attach_csv_{marker}"

    upsert_row(admin_session, {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": f"attach_csv e2e {marker}",
        "classification": "internal",
        "allowed_roles": "*",
    })

    # Anchor on a precise timestamp BEFORE any test action so the
    # post-test gateway-logs query returns exactly this test's lines
    # (no stale entries from earlier suite tests, no missed entries from
    # a too-tight relative window).
    gateway_logs_start = now_for_docker_logs()

    try:
        create_alert_saved_search(
            admin_session,
            saved_search,
            conversation_id=conversation_id,
            search=(
                f'| makeresults count=2 '
                f'| streamstats count AS row_num '
                f'| eval marker="{marker}", note="attach_csv e2e row=" . row_num'
            ),
            message=(
                f"attach_csv e2e {marker}: $name$ fired with $result.row_num$ rows. "
                f"CSV attached."
            ),
            attach_csv="1",
        )
        sid = dispatch_with_actions(admin_session, saved_search)
        assert sid

        # Splunk-side assertion: the helper-emitted attach_csv_added log line.
        # bytes>0 proves the CSV file actually contained the result rows
        # (not an empty file or a 0-byte race condition).
        helper_spl = (
            'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            'action="attach_csv_added" earliest=-2m | head 5'
        )
        helper_events = search_with_retry(
            admin_session, helper_spl, earliest="-2m", timeout=20.0
        )
        assert helper_events, (
            'no `action="attach_csv_added"` log line in '
            'splunk_ta_armortext_gateway.log within 20s. The helper either '
            'never saw attach_csv=1 (check action.armortext_send.param.attach_csv '
            'in the saved search) or _results_to_csv() returned None (which '
            'would emit "attach_csv_skipped" instead -- search for that).'
        )
        raw = helper_events[0].get("_raw", "")
        assert 'bytes=' in raw, f"missing bytes= field in attach_csv_added line: {raw[:300]}"
        # Pull the bytes count out for a useful assertion message.
        import re
        m = re.search(r'bytes=(\d+)', raw)
        if m:
            assert int(m.group(1)) > 0, (
                f"attach_csv wrote a 0-byte CSV file -- helper.get_events() "
                f"likely returned []; check the saved search has results. "
                f"Raw line: {raw[:300]}"
            )

        # Audit event: action="sent" confirms the gateway accepted the request
        # (including the attachment). The audit event itself doesn't carry an
        # attachment_count field, so we cross-check via the gateway log below.
        audit_spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'armortext_audit=1 "source=\\"alert_action\\"" '
            f'"conversation_id=\\"{conversation_id}\\"" "action=\\"sent\\"" '
            f'earliest=-2m | head 5'
        )
        audit_events = search_with_retry(
            admin_session, audit_spl, earliest="-2m", timeout=20.0
        )
        assert audit_events, (
            'attach_csv alert did not produce a `action="sent"` audit event '
            'within 20s -- gateway likely rejected the attachment. Check '
            '`docker logs armortext-e2e-gateway --since 1m` for a 4xx/5xx '
            'with error_body.'
        )

        # Gateway-side assertion: attachment_count=1 in the docker-logs JSON.
        # logRequest in gateway-api.js sets attachment_count for every
        # /api/v1/message request; we filter the window for entries that
        # match this test's request shape.
        time.sleep(0.5)
        entries = gateway_log_entries_since(gateway_logs_start)
        attachment_logs = [
            e for e in entries
            if e.get("url") == "/api/v1/message"
            and e.get("attachment_count", 0) >= 1
        ]
        assert attachment_logs, (
            f"gateway docker logs show no /api/v1/message entry with "
            f"attachment_count>=1 in the test window (since "
            f"{gateway_logs_start}). Total entries seen: {len(entries)}. "
            f"Last 5: {entries[-5:] if entries else '<none>'}. This means "
            f"the helper's attach_csv path ran (asserted above) but the "
            f"bytes never reached gateway -- check TLS, account credentials, "
            f"or gateway crash/restart during the test."
        )
        for entry in attachment_logs:
            assert entry["attachment_count"] == 1, (
                f"unexpected attachment_count={entry['attachment_count']}; "
                f"expected 1 (single CSV). Entry: {entry}"
            )
    finally:
        delete_saved_search(admin_session, saved_search)
