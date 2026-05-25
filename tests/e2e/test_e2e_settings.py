"""Settings-tier e2e tests: ``additional_parameters`` and ``logging`` round-trip.

These exercise the Configuration UI's storage layer (``configs/conf-<settings>``)
and prove that runtime handlers actually observe the values an operator sets
via the UI. Two distinct features are covered:

1. ``default_conversation_id`` fallback: when an alert action fires without
   a ``conversation_id`` param (e.g. UCC widget rendered no value because
   the picker validator returned empty), the helper falls back to the
   value in ``additional_parameters.default_conversation_id``. Regression
   guard against the helper drifting to a hardcoded default or refusing
   to fall back.

2. ``logging.loglevel`` apply_log_level round-trip: operator flips the
   Logging tab from INFO to DEBUG, the next handler invocation should
   pick up the new level. We assert this by observing the
   ``action="apply_log_level_set", level="DEBUG"`` trace line that
   ``armortext_logging.apply_log_level`` emits at DEBUG (and thus is
   invisible unless the new level actually took effect).
"""
from __future__ import annotations

import time
from collections.abc import Iterator
from uuid import uuid4

import pytest

from tests.e2e.helpers.audit import search_with_retry
from tests.e2e.helpers.kv_store import make_e2e_key, upsert_row, wipe_e2e_rows
from tests.e2e.helpers.saved_search import (
    SETTINGS_PATH,
    create_alert_saved_search,
    delete_saved_search,
    dispatch_with_actions,
    dry_run_forced_on,  # noqa: F401 -- fixture used via parameter name
)
from tests.e2e.helpers.splunk_rest import SplunkREST

LOGGING_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/configs/"
    "conf-splunk_ta_armortext_gateway_settings/logging"
)


# --------------------------------------------------------------------------
# Helpers for additional_parameters and logging stanza CRUD
# --------------------------------------------------------------------------
def _read_setting(admin_session: SplunkREST, path: str, key: str, default: str = "") -> str:
    """Read a single field from a settings stanza, returning ``default`` if
    the stanza doesn't exist yet."""
    r = admin_session.get(f"{path}?output_mode=json")
    if r.status_code == 404:
        return default
    r.raise_for_status()
    return str(r.json()["entry"][0]["content"].get(key, default))


def _write_setting(admin_session: SplunkREST, path: str, **kwargs) -> None:
    data = dict(kwargs)
    data["output_mode"] = "json"
    r = admin_session.post(path, data=data)
    r.raise_for_status()


@pytest.fixture
def restored_default_conversation_id(admin_session: SplunkREST) -> Iterator[None]:
    """Snapshot + restore additional_parameters.default_conversation_id."""
    prior = _read_setting(admin_session, SETTINGS_PATH, "default_conversation_id", "")
    yield
    _write_setting(admin_session, SETTINGS_PATH, default_conversation_id=prior)


@pytest.fixture
def restored_loglevel(admin_session: SplunkREST) -> Iterator[None]:
    """Snapshot + restore logging.loglevel."""
    prior = _read_setting(admin_session, LOGGING_PATH, "loglevel", "INFO")
    yield
    _write_setting(admin_session, LOGGING_PATH, loglevel=prior)


# --------------------------------------------------------------------------
# default_conversation_id fallback
# --------------------------------------------------------------------------
def test_default_conversation_id_fallback(
    admin_session: SplunkREST,
    dry_run_forced_on: None,  # noqa: F811 -- pytest fixture imported from helpers.saved_search; ruff can't track fixture usage
    restored_default_conversation_id: None,
) -> None:
    """Alert action with empty conversation_id param falls back to settings.

    The helper at ``armortext_send_helper.process_event`` splits the
    ``conversation_id`` param on commas, drops empties, and -- if the
    result is an empty list -- reads ``default_conversation_id`` from
    the settings additional_parameters stanza. We exercise that path
    with a unique fake conv_id so the assertion is unambiguous.
    """
    marker = uuid4().hex[:12]
    fallback_conv_id = f"fallback_{marker}"
    saved_search = f"e2e_default_conv_{marker}"

    upsert_row(admin_session, {
        "_key": make_e2e_key(fallback_conv_id),
        "conversation_id": fallback_conv_id,
        "conversation_name": f"default_conversation_id fallback {marker}",
        "classification": "internal",
        "allowed_roles": "*",
    })

    _write_setting(admin_session, SETTINGS_PATH, default_conversation_id=fallback_conv_id)

    try:
        # Empty conversation_id param -> helper should pull fallback_conv_id
        # from additional_parameters.default_conversation_id.
        create_alert_saved_search(
            admin_session,
            saved_search,
            conversation_id="",
            message=f"default_conv fallback e2e {marker}",
        )
        sid = dispatch_with_actions(admin_session, saved_search)
        assert sid

        spl = (
            f'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
            f'armortext_audit=1 "source=\\"alert_action\\"" '
            f'"conversation_id=\\"{fallback_conv_id}\\"" "action=\\"dry_run\\"" '
            f'earliest=-2m | head 5'
        )
        events = search_with_retry(admin_session, spl, earliest="-2m", timeout=30.0)
        assert events, (
            f'alert did not fall back to default_conversation_id={fallback_conv_id!r}; '
            f'no audit event found. Likely regressions: helper.process_event '
            f'no longer reads `settings.get("default_conversation_id")` when '
            f'the param-derived list is empty; or the settings stanza POST '
            f'didn\'t take effect (check /configs/conf-splunk_ta_armortext_gateway_settings).'
        )
    finally:
        delete_saved_search(admin_session, saved_search)
        wipe_e2e_rows(admin_session, [fallback_conv_id])


# --------------------------------------------------------------------------
# Logging tab apply_log_level round-trip
# --------------------------------------------------------------------------
def test_logging_tab_apply_log_level_round_trip(
    admin_session: SplunkREST,
    restored_loglevel: None,
) -> None:
    """Operator sets loglevel=DEBUG -> next handler trace line appears.

    ``armortext_logging.apply_log_level`` emits
    ``action="apply_log_level_set", level="<level>"`` at DEBUG severity.
    That line only appears in ``splunk_ta_armortext_gateway.log`` when the
    runtime level has actually been lowered to DEBUG. Therefore: setting
    loglevel=DEBUG via /configs and observing this line proves the
    UI-driven level change propagates to the running handler without
    requiring a splunkd restart.

    Negative-control INFO check: a DEBUG-level message is *not* expected
    to appear at INFO -- but proving absence is brittle (could just be
    log buffering). We assert the positive case only; the round-trip is
    sufficient evidence the wiring works.
    """
    # Force DEBUG, then trigger a handler call so apply_log_level runs.
    _write_setting(admin_session, LOGGING_PATH, loglevel="DEBUG")

    # Give splunkd a moment to commit the conf change before the next
    # handler invocation reads it. Empirically <500ms but allow margin.
    time.sleep(1.0)

    # Hit a custom REST endpoint -- the handler's __init__ calls
    # apply_log_level on the session key. armortext_gateway_ops is a
    # low-side-effect choice (read-only, no gateway egress if we use
    # the health action which only does a TLS probe).
    r = admin_session.get(
        "/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway"
        "/armortext_gateway_ops?output_mode=json&action=health&account=primary"
    )
    assert r.status_code == 200, f"gateway_ops health failed: {r.status_code} {r.text[:300]}"

    spl = (
        'search index=_internal sourcetype=splunk_ta_armortext_gateway:log '
        '"action=\\"apply_log_level_set\\"" "level=\\"DEBUG\\"" '
        'earliest=-2m | head 5'
    )
    events = search_with_retry(admin_session, spl, earliest="-2m", timeout=15.0)
    assert events, (
        'Logging tab round-trip failed: no `action="apply_log_level_set", '
        'level="DEBUG"` trace line in splunk_ta_armortext_gateway.log '
        'within 15s. Either the settings POST didn\'t take effect, the '
        'handler\'s apply_log_level call didn\'t run, or the level didn\'t '
        'actually drop to DEBUG (in which case the debug-severity trace '
        'line would not be emitted). Check `splunk btool '
        'splunk_ta_armortext_gateway_settings list --debug logging` for '
        'the effective stanza.'
    )
