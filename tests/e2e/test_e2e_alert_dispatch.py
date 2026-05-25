"""End-to-end regression test for the alert action *dispatch* path.

This is distinct from ``test_e2e_alert_ui.py``, which only verifies the
generated alert HTML and the picker SPL. That class of test catches UI
breakage but says nothing about whether splunkd actually invokes our
code when a saved search fires.

The bug this test guards against
================================

The alert action stanza in ``alert_actions.conf`` is ``[armortext_send]``;
splunk's modular-alert dispatcher invokes ``bin/<stanza_name>.py`` by
default. UCC generates a ``ModularAlertBase`` wrapper script at exactly
that path during ``ucc-gen build``. If the source tree ALSO ships a
``package/bin/armortext_send.py`` (which we previously did, as the shared
core module), ``utils.recursive_overwrite`` later in the UCC pipeline
clobbers the wrapper. Result: the alert dispatcher runs a script with no
``if __name__ == "__main__":`` block — Python imports the module, runs
top-level code (definitions), exits 0. No ``process_event``, no audit
event, no error logged anywhere visible. Splunkd cheerfully records
"action ran successfully" and moves on. The user sees "send test works
but alerts don't" with zero diagnostic logs.

The rename (``armortext_send`` → ``armortext_send_lib``) freed the alert
stanza name so UCC's wrapper survives. This test proves the wrapper is
actually reachable end-to-end:

1. Create a saved search whose results trigger the alert action.
2. Dispatch it with ``trigger_actions=1``.
3. Wait for the ``armortext_audit=1, ..., source="alert_action"`` line
   to appear in ``_internal``.

If the wrapper goes missing again, step 3 times out because the
dispatcher's silent no-op never reaches ``_write_audit_event``.

We force ``dry_run`` for the alert path so the test does not depend on
``AT_TEST_CONVERSATION_ID`` being a real conversation; the dispatch path
+ ACL check + audit write all run identically, just without the outbound
gateway POST. We restore the prior ``dry_run`` value in a finally clause.
"""
from __future__ import annotations

import time
import urllib.parse
from uuid import uuid4

from tests.e2e.helpers.audit import search_with_retry
from tests.e2e.helpers.kv_store import make_e2e_key, upsert_row, wipe_e2e_rows
from tests.e2e.helpers.saved_search import (
    SAVED_SEARCH_BASE,
    create_alert_saved_search,
    delete_saved_search,
    dispatch_with_actions,
    dry_run_forced_on,  # noqa: F401 -- re-exported so this file's tests pick the fixture up
)
from tests.e2e.helpers.splunk_rest import SplunkREST


def test_alert_dispatch_writes_audit_event(
    admin_session: SplunkREST,
    dry_run_forced_on: None,  # noqa: F811 -- pytest fixture imported from helpers.saved_search
) -> None:
    """Saved-search trigger → UCC wrapper → process_event → audit line.

    The test passes iff a ``source="alert_action"`` audit event for our
    unique marker conversation lands in ``_internal`` within the polling
    window. If the alert wrapper script gets clobbered again (or the
    ``customScript`` import name in ``alert_actions.py.template`` drifts
    from ``armortext_send_helper``), the dispatcher will silently exit 0
    and this test will time out with an empty result set.
    """
    marker = uuid4().hex[:12]
    conv_id = f"alertdispatch_{marker}"
    saved_search = f"e2e_alertdispatch_{marker}"
    audit_name = f"alert-dispatch e2e {marker}"

    upsert_row(admin_session, {
        "_key": make_e2e_key(conv_id),
        "conversation_id": conv_id,
        "conversation_name": audit_name,
        "classification": "internal",
        "allowed_roles": "*",  # admin would bypass anyway; explicit for clarity
    })

    try:
        create_alert_saved_search(
            admin_session,
            saved_search,
            conversation_id=conv_id,
            message=f"e2e alert-action regression marker={marker}",
        )
        sid = dispatch_with_actions(admin_session, saved_search)
        assert sid, "saved/searches dispatch returned no sid"

        # Audit event search. Two SPL gotchas in the obvious form
        # ``armortext_audit=1 source=alert_action``:
        #   1. ``source`` is a Splunk *indexed* field set to the on-disk log
        #      file path. Our audit line ALSO writes the bareword
        #      ``source="alert_action"``; KV_MODE=auto extracts it search-time
        #      but the indexed value wins, so ``source=alert_action`` returns
        #      zero. We bypass with literal substring match on _raw.
        #   2. The unique marker is in ``conversation_name`` (not message
        #      text, which is never logged for security). Substring-matching
        #      both ``{marker}`` and ``source="alert_action"`` on _raw nails
        #      the right line without depending on field shadowing semantics.
        # The double-backslash-quoted ``source=\\"alert_action\\"`` is the
        # literal six characters ``source="`` followed by ``alert_action"``,
        # which only appears in alert-action audit lines.
        spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'armortext_audit=1 "{marker}" "source=\\"alert_action\\"" '
            f'earliest=-2m | head 5'
        )
        # Saved-search dispatch → alert eval → action fork → python startup
        # is on the order of 3-8s on a freshly-warm e2e splunkd. Give the
        # poller a generous 30s budget; on a healthy stack the audit event
        # typically appears within ~5s.
        events = search_with_retry(admin_session, spl, earliest="-2m", timeout=30.0)
        assert events, (
            f"alert action did not produce an audit event for marker={marker!r} "
            f"within 30s. This usually means bin/armortext_send.py in the deployed "
            f"app is missing its __main__ block (UCC alert wrapper got clobbered "
            f"by a same-named source file). Verify with: "
            f"`docker exec armortext-e2e-splunk grep -c 'if __name__' "
            f"/opt/splunk/etc/apps/Splunk_TA_armortext_gateway/bin/armortext_send.py`"
        )

        raw = events[0].get("_raw", "")
        # ``action`` and ``source`` are both indexed-field-shadowed (action by
        # search-time KV_MODE on log levels; source by file path). Pull them
        # back out of _raw with simple substring checks rather than fighting
        # the precedence rules.
        assert 'action="dry_run"' in raw, (
            f"expected action=\"dry_run\" (dry_run forced on for test) in audit event; "
            f"_raw: {raw[:300]}"
        )
        assert 'source="alert_action"' in raw, (
            f"expected source=\"alert_action\" in audit event _raw; got: {raw[:300]}"
        )
    finally:
        delete_saved_search(admin_session, saved_search)
        wipe_e2e_rows(admin_session, [conv_id])


def test_alert_dispatch_logs_to_app_logfile_on_failure(
    admin_session: SplunkREST,
    dry_run_forced_on: None,  # noqa: F811 -- pytest fixture imported from helpers.saved_search
) -> None:
    """Even when the action aborts early it must reach ``helper.log_*``.

    Validates the negative path: missing ``account`` param → shim writes
    ``action="alert_abort", reason="no account selected"`` via
    ``helper.log_error`` and returns 1. The log line lands in the app's
    own ``modalert_armortext_send.log`` (UCC names the alert log after
    the alert stanza), monitored into ``_internal`` alongside the audit
    sourcetype. If the wrapper is missing this line never appears and
    the test fails the same way as the positive test above.
    """
    marker = uuid4().hex[:12]
    saved_search = f"e2e_alertabort_{marker}"

    try:
        # Create a search with the alert action attached but no ``account`` —
        # the helper aborts at validate_params before send_one is even reached.
        admin_session.delete(
            f"{SAVED_SEARCH_BASE}/{urllib.parse.quote(saved_search, safe='')}"
            f"?output_mode=json"
        )
        r = admin_session.post(
            SAVED_SEARCH_BASE,
            data={
                "name": saved_search,
                "search": f'| makeresults | eval marker="{marker}"',
                "is_scheduled": "0",
                "alert.track": "0",
                "alert_type": "number of events",
                "alert_comparator": "greater than",
                "alert_threshold": "0",
                "actions": "armortext_send",
                "action.armortext_send": "1",
                # Deliberately leave account unset to trip validate_params.
                "action.armortext_send.param.account": "",
                "action.armortext_send.param.conversation_id": "noop_cid",
                "action.armortext_send.param.message": f"abort test {marker}",
                "output_mode": "json",
            },
        )
        r.raise_for_status()

        sid = dispatch_with_actions(admin_session, saved_search)
        assert sid

        # Wait a moment for the action to run; alert log lines route through
        # solnlib's logger same as audit events do (both end up in _internal
        # under sourcetype=splunk_ta_armortext_gateway:log).
        time.sleep(2.0)

        # The wrapper's validate_params() emits via ModularAlertBase.log_error,
        # which writes to ``armortext_send_modalert.log`` (named after the
        # alert stanza, NOT ``modalert_armortext_send.log`` as some UCC docs
        # mis-format). The file lives in $SPLUNK_HOME/var/log/splunk/ and is
        # picked up by splunkd's default internal-logs monitor; events carry
        # the source ``*/armortext_send_modalert.log``.
        spl = (
            'search index=_internal source="*armortext_send_modalert.log*" '
            'earliest=-2m '
            '| search "mandatory parameter" OR "is not supported" OR "alert_abort" '
            '| head 5'
        )
        events = search_with_retry(admin_session, spl, earliest="-2m", timeout=30.0)
        assert events, (
            "alert action wrapper did not log a validation error when account "
            "param was empty. This is symptomatic of the wrapper script "
            "missing its __main__/ModularAlertBase glue entirely -- the "
            "module imports cleanly, exits 0, and Splunk records a 'success' "
            "for an alert that did literally nothing. Check the deployed "
            "bin/armortext_send.py for `if __name__ == \"__main__\":`."
        )
    finally:
        delete_saved_search(admin_session, saved_search)
