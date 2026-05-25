"""End-to-end test: ``pdf_dashboard=<view>`` ships a rendered PDF to AT.

The PDF attachment path is the second of two attachment chains in the
alert helper (the first is ``attach_csv`` -- see
``test_e2e_alert_attachments.py``). Both ride the same downstream
plumbing (helper attaches list -> gateway ``writeTempAttachments`` ->
AT CLI ``--attach``) but the PDF path has its own upstream:

    helper.get_param("pdf_dashboard")
        -> _render_pdf() POSTs to /services/pdfgen/render
        -> response body is the PDF bytes
        -> written to a tmp file, added to attachments[]

The test exercises this chain end-to-end against the live splunk
container's pdfgen endpoint and a minimal dashboard shipped at
``package/default/data/ui/views/armortext_pdf_e2e_test.xml``. The
dashboard is intentionally hidden from ``nav/default.xml`` so it
doesn't show up in the app menu in production deployments -- it's a
test-only artifact that's safe to keep shipping in ``default/``.

What this catches
=================
* ``_render_pdf`` URL drifting away from ``/services/pdfgen/render``
  (a refactor regression).
* ``_render_pdf`` losing its ``Authorization: Splunk <session_key>``
  header (would surface as HTTP 401 -> return None -> no attachment).
* The PDF path returning bytes but the helper failing to write a tmp
  file or pass it through to ``send_one``.
* The gateway dropping multipart binary attachments silently (would
  show ``attachment_count=1`` in the docker logs but the AT CLI would
  fail to deliver -- caught indirectly via the ``action="sent"`` audit
  assertion below).

Timing
======
``pdfgen.render`` for a single-panel dashboard runs in ~1-3s on a warm
splunkd. The helper uses a 120s urllib timeout on the PDF request which
absorbs cold-start headroom. Happy-path e2e wall time: ~10s.

When AT's OAuth rate-limit fires (most common in full-suite runs after
several back-to-back real sends), the gateway retries with exponential
backoff (up to 30s of waits via GATEWAY_CLI_RETRY_ATTEMPTS=5). The
test's per-test timeout absorbs that worst case: ``@pytest.mark.timeout(150)``
covers PDF render (~3s) + dispatch + 30s retry budget + 60s audit poll.
"""
from __future__ import annotations

import re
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

# Matches the dashboard name in
# ``package/default/data/ui/views/armortext_pdf_e2e_test.xml``.
TEST_DASHBOARD = "armortext_pdf_e2e_test"


@pytest.mark.timeout(150)
def test_pdf_dashboard_alert_delivers_pdf_to_gateway(
    admin_session: SplunkREST,
    conversation_id: str,
) -> None:
    """Saved search with pdf_dashboard=<view> -> rendered PDF -> gateway -> AT.

    Uses ``trigger_actions=1`` (immediate dispatch) because the scheduler
    timing isn't relevant here; this test is solely about the PDF render +
    attach pipeline. Real-send (dry_run off) is required because dry_run
    short-circuits before any attachment processing.

    No CSV is attached (``attach_csv`` defaults to "0" in
    ``create_alert_saved_search``) so the gateway sees exactly 1 attachment
    -- the PDF. This keeps the assertion unambiguous; the CSV+PDF
    combination case is implicit (the helper just appends both to the
    same ``attachments`` list).
    """
    marker = uuid4().hex[:12]
    saved_search = f"e2e_pdf_dashboard_{marker}"

    upsert_row(admin_session, {
        "_key": make_e2e_key(conversation_id),
        "conversation_id": conversation_id,
        "conversation_name": f"pdf_dashboard e2e {marker}",
        "classification": "internal",
        "allowed_roles": "*",
    })

    # Anchor on a precise timestamp so the post-test gateway-logs query
    # returns only this test's lines, not stale lines from earlier suite
    # tests (e.g. test_e2e_alert_attachments would otherwise show up as
    # a false-positive attachment_count=1 entry in our window).
    gateway_logs_start = now_for_docker_logs()

    try:
        create_alert_saved_search(
            admin_session,
            saved_search,
            conversation_id=conversation_id,
            message=f"pdf_dashboard e2e {marker}: rendering {TEST_DASHBOARD}",
            pdf_dashboard=TEST_DASHBOARD,
        )
        sid = dispatch_with_actions(admin_session, saved_search)
        assert sid

        # Splunk-side: helper emitted the attach_pdf_added trace line with
        # the dashboard name we passed AND a non-zero byte count.
        # A 0-byte PDF would indicate the helper wrote an empty file
        # before urlopen returned (race / exception in the write path).
        helper_spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'"action=\\"attach_pdf_added\\"" "dashboard=\\"{TEST_DASHBOARD}\\"" '
            f'earliest=-2m | head 5'
        )
        helper_events = search_with_retry(
            admin_session, helper_spl, earliest="-2m", timeout=30.0
        )
        assert helper_events, (
            f'no `action="attach_pdf_added"` log line for dashboard='
            f'{TEST_DASHBOARD!r}. Either ``_render_pdf`` returned None '
            f'(check for an `action="pdf_render_failed"` line in the same '
            f'log -- usually means /services/pdfgen/render returned non-200 '
            f'or the dashboard name was misspelled), or the helper crashed '
            f'before reaching the log call.'
        )
        raw = helper_events[0].get("_raw", "")
        m = re.search(r"bytes=(\d+)", raw)
        assert m, f"missing bytes= field in attach_pdf_added line: {raw[:300]}"
        pdf_bytes = int(m.group(1))
        assert pdf_bytes > 1000, (
            f"PDF was only {pdf_bytes} bytes -- almost certainly not a real "
            f"PDF. Even a blank ReportLab page is >2KB. Suspect: PDF render "
            f"returned an HTML error page (Splunk's pdfgen sometimes does "
            f"this for 4xx/5xx) and we wrote that to disk. Inspect "
            f"/services/pdfgen/render manually with the same input-dashboard "
            f"value to see the actual response body."
        )

        # Audit event: real send succeeded.
        audit_spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'armortext_audit=1 "source=\\"alert_action\\"" '
            f'"conversation_id=\\"{conversation_id}\\"" "action=\\"sent\\"" '
            f'"{marker}" earliest=-2m | head 5'
        )
        # 60s budget accommodates the gateway's worst-case retry path
        # when AT's OAuth rate-limit fires (5 attempts, 2+4+8+16=30s
        # of waits + per-attempt CLI work). Under normal conditions
        # the audit lands within ~3s; the longer timeout is dead time
        # only on rate-limited runs.
        audit_events = search_with_retry(
            admin_session, audit_spl, earliest="-2m", timeout=60.0
        )
        assert audit_events, (
            f'pdf_dashboard alert did not produce a `action="sent"` audit '
            f'event for marker={marker!r} within 60s. The PDF render '
            f'succeeded (attach_pdf_added logged above) but the downstream '
            f'send failed. Check `docker logs armortext-e2e-gateway --since 2m` '
            f'for the matching /api/v1/message log line and its error_body. '
            f'If the body says "Too many requests" the gateway retry budget '
            f'was insufficient -- bump GATEWAY_CLI_RETRY_ATTEMPTS.'
        )

        # Gateway-side: docker logs JSON includes attachment_count=1
        # (one PDF, no CSV) for our /api/v1/message request.
        time.sleep(0.5)
        entries = gateway_log_entries_since(gateway_logs_start)
        message_entries = [
            e for e in entries
            if e.get("url") == "/api/v1/message"
            and e.get("attachment_count", 0) >= 1
            and e.get("status") == 200
        ]
        assert message_entries, (
            f"gateway docker logs show no successful /api/v1/message entry "
            f"with attachment_count>=1 in the test window (since "
            f"{gateway_logs_start}). Total entries seen: {len(entries)}. "
            f"Last 5: {entries[-5:] if entries else '<none>'}. PDF was "
            f"rendered (helper bytes={pdf_bytes}) but the bytes never "
            f"reached gateway -- check TLS or account credentials."
        )
        # Exactly 1 attachment expected -- the PDF, not a CSV. If
        # attachment_count is 2 here, somebody enabled attach_csv too,
        # which would mask a regression where the PDF chain silently
        # fell back to CSV.
        for entry in message_entries:
            assert entry["attachment_count"] == 1, (
                f"unexpected attachment_count={entry['attachment_count']}; "
                f"expected exactly 1 (PDF only). Entry: {entry}"
            )
    finally:
        delete_saved_search(admin_session, saved_search)
