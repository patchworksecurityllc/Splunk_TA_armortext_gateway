"""Shared helpers for tests that drive the ``armortext_send`` alert action
through a saved-search dispatch.

Three test files use this (immediate dispatch, scheduled dispatch, attach_csv).
Centralizing keeps the alert-action POST payload shape in one place so a
future schema change touches one file.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Iterator

import pytest

from tests.e2e.helpers.splunk_rest import SplunkREST

SETTINGS_PATH = (
    "/servicesNS/nobody/Splunk_TA_armortext_gateway/configs/"
    "conf-splunk_ta_armortext_gateway_settings/additional_parameters"
)
SAVED_SEARCH_BASE = "/servicesNS/admin/Splunk_TA_armortext_gateway/saved/searches"


def read_dry_run(admin_session: SplunkREST) -> str:
    """Return the current ``additional_parameters.dry_run`` raw string,
    or ``"0"`` if the stanza isn't there yet (first run on a clean install).
    """
    r = admin_session.get(f"{SETTINGS_PATH}?output_mode=json")
    if r.status_code == 404:
        return "0"
    r.raise_for_status()
    content = r.json()["entry"][0]["content"]
    return str(content.get("dry_run", "0"))


def write_dry_run(admin_session: SplunkREST, value: str) -> None:
    r = admin_session.post(SETTINGS_PATH, data={"dry_run": value, "output_mode": "json"})
    r.raise_for_status()


@pytest.fixture
def dry_run_forced_on(admin_session: SplunkREST) -> Iterator[None]:
    """Force ``dry_run=1`` for the duration of a test, restore prior value at teardown.

    Tests that only need to prove the dispatcher reaches ``send_one`` (and not
    that the gateway HTTP call succeeds) use this so they don't depend on
    ``AT_TEST_CONVERSATION_ID`` being a real conversation. Tests that DO want
    to exercise the real gateway path simply don't request this fixture.
    """
    prior = read_dry_run(admin_session)
    write_dry_run(admin_session, "1")
    try:
        yield
    finally:
        write_dry_run(admin_session, prior)


def delete_saved_search(admin_session: SplunkREST, name: str) -> None:
    """Idempotent: 404 is fine on first-time delete."""
    encoded = urllib.parse.quote(name, safe="")
    admin_session.delete(f"{SAVED_SEARCH_BASE}/{encoded}?output_mode=json")


def create_alert_saved_search(
    admin_session: SplunkREST,
    name: str,
    *,
    conversation_id: str,
    message: str,
    account: str = "primary",
    search: str = '| makeresults | eval marker="set"',
    is_scheduled: bool = False,
    cron_schedule: str | None = None,
    dispatch_earliest: str | None = None,
    dispatch_latest: str | None = None,
    attach_csv: str = "0",
    pdf_dashboard: str = "",
    extra: dict[str, str] | None = None,
) -> None:
    """Create (or replace) a saved search wired to the ``armortext_send`` alert action.

    ``| makeresults`` (the default) guarantees one row, which trips the
    framework's default "number of events > 0" alert condition. Callers
    pass their own ``search`` SPL when they need a richer payload (e.g.
    real-world smoke test with named result fields the alert message
    references via ``$result.<field>$`` tokens).

    ``is_scheduled=True`` requires ``cron_schedule`` (no default — explicit
    cron expression so callers reason about timing). When scheduled, also
    sets ``dispatch.earliest_time/latest_time`` to sensible defaults
    (``-1m``/``now``) for the cron window; override via ``dispatch_*`` kwargs.

    ``account`` defaults to ``"primary"``, which the session-scoped
    ``_seed_account`` fixture in ``conftest.py`` guarantees exists.
    """
    delete_saved_search(admin_session, name)
    data = {
        "name": name,
        "search": search,
        "is_scheduled": "1" if is_scheduled else "0",
        "alert.track": "0",
        "alert_type": "number of events",
        "alert_comparator": "greater than",
        "alert_threshold": "0",
        "actions": "armortext_send",
        "action.armortext_send": "1",
        "action.armortext_send.param.account": account,
        "action.armortext_send.param.conversation_id": conversation_id,
        "action.armortext_send.param.message": message,
        "action.armortext_send.param.attach_csv": attach_csv,
        "action.armortext_send.param.pdf_dashboard": pdf_dashboard,
        "output_mode": "json",
    }
    if is_scheduled:
        if not cron_schedule:
            raise ValueError("is_scheduled=True requires cron_schedule")
        data["cron_schedule"] = cron_schedule
        data["dispatch.earliest_time"] = dispatch_earliest or "-1m"
        data["dispatch.latest_time"] = dispatch_latest or "now"
    if extra:
        data.update(extra)

    r = admin_session.post(SAVED_SEARCH_BASE, data=data)
    r.raise_for_status()


def dispatch_with_actions(admin_session: SplunkREST, name: str) -> str:
    """Dispatch the saved search and let it trigger its alert actions.

    Returns the dispatched job sid. ``trigger_actions=1`` tells splunkd to
    fire the configured action when results pass the alert condition. Used
    by tests that exercise the immediate-dispatch path (no scheduler).
    """
    encoded = urllib.parse.quote(name, safe="")
    r = admin_session.post(
        f"{SAVED_SEARCH_BASE}/{encoded}/dispatch",
        data={"trigger_actions": "1", "output_mode": "json"},
    )
    r.raise_for_status()
    return r.json()["sid"]


def get_saved_search(admin_session: SplunkREST, name: str) -> dict:
    """Read a saved search back; useful for asserting scheduler picked it up
    (``next_scheduled_time`` populated after ``is_scheduled=1`` + cron)."""
    encoded = urllib.parse.quote(name, safe="")
    r = admin_session.get(f"{SAVED_SEARCH_BASE}/{encoded}?output_mode=json")
    r.raise_for_status()
    return r.json()["entry"][0]["content"]
