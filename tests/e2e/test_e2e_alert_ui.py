"""Alert-action UI surface e2e tests.

Exercises the bits of `armortext_send` alert action that the Splunk web UI
hits when an admin clicks "Save As -> Alert -> Send to ArmorText":

1. The generated alert HTML lives where Splunk expects (default/data/ui/alerts).
2. The `<splunk-search-dropdown>` `search=` attribute is parseable HTML
   (no unescaped inner double-quotes truncating the attribute).
3. The picker SPL is dispatchable via REST oneshot search and returns
   `_key` + `label` columns -- proves the conversation list actually
   populates in the UI instead of "Could not create search".
4. The picker macro `armortext_picker_label` is globally exported so the
   dropdown resolves regardless of which app the user is viewing.
5. Every `<input type="checkbox">` carries an explicit `value="1"` -- the
   UCC alert-html template omits it, and Splunk Web's saved-search
   "Save As -> Alert" modal silently drops the param on save when the
   attribute is missing (Save button does nothing visible). Patched by
   scripts/patch_alert_form_html.py at build time; this test pins the
   post-build contract.

Regression test for the UCC framework bug where `helper.html`
expand_ctrl_props emits `search="{{ prop_value }}"` without HTML-escaping,
causing inline SPL with literal `"` to truncate the attribute and break
the Splunk-search-dropdown dispatch.
"""

from __future__ import annotations

import re
import subprocess
from html.parser import HTMLParser
from uuid import uuid4

import pytest

from tests.e2e.helpers.kv_store import upsert_row, wipe_e2e_rows

PICKER_SPL = "| inputlookup armortext_conversation_acl | `armortext_picker_label` | table _key, label | sort label"


@pytest.fixture
def picker_test_row(admin_session):
    """Insert one well-formed KV row so the picker has data to surface,
    then wipe it on teardown. Keeps these tests independent of the
    test_e2e_conversations seeding order.
    """
    conv_id = f"alertuitest_{uuid4().hex[:12]}"
    upsert_row(
        admin_session,
        {
            "_key": conv_id,
            "conversation_id": conv_id,
            "conversation_name": "Alert UI picker test",
            "classification": "internal",
            "allowed_roles": "role_e2e_allowed",
        },
    )
    yield conv_id
    wipe_e2e_rows(admin_session, [conv_id])


def _errors(messages: list[dict]) -> list[dict]:
    """Filter for actual ERROR messages -- INFO/WARN are noise (e.g.
    `No matching fields exist.` is INFO from a zero-row inputlookup)."""
    return [m for m in (messages or []) if m.get("type") in ("ERROR", "FATAL")]


def _read_generated_alert_html() -> str:
    """Pull the generated alert HTML out of the running splunk container.

    Reading the host-side output/ tree would be ambiguous (the host build
    is what's deployed, but only post-`make test-e2e-redeploy`). The
    container-side path is authoritative for what splunkd is actually
    serving to the Trigger Actions UI.
    """
    r = subprocess.run(
        [
            "docker",
            "exec",
            "armortext-e2e-splunk",
            "cat",
            "/opt/splunk/etc/apps/Splunk_TA_armortext_gateway/default/data/ui/alerts/armortext_send.html",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=3,
    )
    assert r.returncode == 0, f"could not read alert HTML: {r.stderr[:200]}"
    return r.stdout


def test_alert_html_checkboxes_carry_value_attribute() -> None:
    """Every <input type="checkbox"> in the deployed alert HTML must have
    an explicit ``value="..."`` attribute.

    The UCC framework's ``html_templates/checkbox.html`` emits
    ``<input type="checkbox" name="..." id="..." />`` with no ``value=``.
    Splunk Web's saved-search "Save As -> Alert" modal silently DROPS
    checkbox params lacking a ``value=`` attribute when serializing the
    form for POST to ``/saved/searches``. From the admin's perspective the
    Save button does nothing (the modal stays open, no error, no log line
    in ``web_access.log``).

    Concrete evidence: Splunk's own modular alerts always carry it. From
    a Splunk 9.4.10 container::

        /opt/splunk/etc/apps/splunk_instrumentation/default/data/ui/alerts/outputtelemetry.html:
        <input type="checkbox" name="action.outputtelemetry.param.anonymous" id="..." value="1"/>

    We patch the bug at build time via ``scripts/patch_alert_form_html.py``
    (invoked from ``make build`` and the CI workflow). This test pins the
    post-build contract: if anyone removes the patch step or ucc-gen
    starts shipping a different template, the deployed HTML will fail
    this assertion and the alert UI will silently break again.
    """
    html = _read_generated_alert_html()
    input_re = re.compile(r"<input\b([^>]*?)\s*/?>", re.IGNORECASE)
    missing: list[str] = []
    for match in input_re.finditer(html):
        attrs = match.group(1)
        if not re.search(r'\btype\s*=\s*["\']checkbox["\']', attrs, re.IGNORECASE):
            continue
        if not re.search(r"\bvalue\s*=", attrs, re.IGNORECASE):
            missing.append(match.group(0))
    assert not missing, (
        "Splunk Web's alert-save modal silently drops checkbox params that lack "
        'a value=" attribute -- user clicks Save and nothing happens. '
        f"These checkboxes are missing value=: {missing}. "
        "Run `make build` (or check that the CI 'Patch alert-form checkbox HTML' "
        "step ran post-ucc-gen)."
    )


def test_alert_html_is_valid_html() -> None:
    """If the picker `search=` attribute contains unescaped `"`, the HTML
    parser would close the attribute early and the remaining SPL would
    leak out as garbage attribute names. Use stdlib HTMLParser to fail
    fast on that class of breakage.
    """

    class _Strict(HTMLParser):
        def __init__(self):
            super().__init__()
            self.dropdown_attrs: list[dict] = []

        def handle_starttag(self, tag, attrs):
            if tag == "splunk-search-dropdown":
                self.dropdown_attrs.append(dict(attrs))

    html = _read_generated_alert_html()
    p = _Strict()
    p.feed(html)
    p.close()

    drops = [d for d in p.dropdown_attrs if d.get("id", "").endswith("_conversation_id")]
    assert drops, "conversation_id <splunk-search-dropdown> not present in alert HTML"
    search_attr = drops[0].get("search", "")
    assert search_attr, "conversation_id dropdown is missing `search` attribute"
    assert "inputlookup armortext_conversation_acl" in search_attr, (
        f"picker SPL truncated by HTML attribute parser; got {search_attr!r}"
    )
    assert "table _key, label" in search_attr, (
        f"picker SPL truncated before final `| table _key, label`; got {search_attr!r}"
    )
    assert '"' not in search_attr, (
        f"picker SPL contains unescaped inner double-quote(s) -- will break the UCC HTML "
        f"attribute on render. Move the quote-using SPL into a macro instead. Got: {search_attr!r}"
    )


def test_picker_macro_exists_and_is_global(admin_session) -> None:
    """Macro must be visible (export=system + read=*) so the alert UI can
    expand it when dispatching from any app context (the picker SPL runs
    in whichever app the user is viewing when they create the alert)."""
    r = admin_session.get("/servicesNS/-/-/configs/conf-macros/armortext_picker_label?output_mode=json")
    assert r.status_code == 200, f"armortext_picker_label macro not visible globally: {r.status_code} {r.text[:300]}"
    entry = r.json()["entry"][0]
    content = entry["content"]
    acl = entry["acl"]
    assert acl["sharing"] == "global", f"macro must be globally shared; got sharing={acl['sharing']}"
    assert acl["perms"].get("read") == ["*"], f"macro must be world-readable; got perms.read={acl['perms'].get('read')}"
    assert "conversation_name" in content["definition"], f"macro definition appears wrong; got: {content['definition']}"


def test_picker_spl_dispatches_in_app_namespace(admin_session, picker_test_row) -> None:
    """The picker SPL must dispatch cleanly inside the app's own namespace
    -- proves both the lookup AND the macro resolve, and that the result
    columns match what <splunk-search-dropdown> expects (`_key`, `label`).
    """
    r = admin_session.post(
        "/servicesNS/admin/Splunk_TA_armortext_gateway/search/jobs",
        data={"search": PICKER_SPL, "output_mode": "json", "exec_mode": "oneshot"},
    )
    assert r.status_code == 200, f"picker SPL dispatch failed: {r.status_code} {r.text[:300]}"
    body = r.json()
    errors = _errors(body.get("messages"))
    assert not errors, f"picker SPL returned errors: {errors}"
    results = body.get("results", [])
    seeded = [r for r in results if r.get("_key") == picker_test_row]
    assert seeded, (
        f"picker SPL did not surface seeded row {picker_test_row!r}; got rows: {[r.get('_key') for r in results][:5]}"
    )
    first = seeded[0]
    assert first.get("label", "").startswith("Alert UI picker test "), (
        f"macro expansion produced wrong label: {first.get('label')!r}"
    )


def test_picker_spl_dispatches_in_foreign_app_namespace(admin_session, picker_test_row) -> None:
    """End users create alerts from whatever app they're viewing -- usually
    `search`. The picker macro + lookup must therefore resolve from a
    foreign namespace, not just from inside this app. Specifically tests
    /servicesNS/admin/search/... (the most common real-world dispatch path).
    """
    r = admin_session.post(
        "/servicesNS/admin/search/search/jobs",
        data={"search": PICKER_SPL, "output_mode": "json", "exec_mode": "oneshot"},
    )
    assert r.status_code == 200, f"picker SPL dispatch failed in search-app namespace: {r.status_code} {r.text[:300]}"
    body = r.json()
    errors = _errors(body.get("messages"))
    assert not errors, (
        f"picker SPL returned errors from search-app namespace (macro or lookup missing `export = system`?): {errors}"
    )
    results = body.get("results", [])
    seeded = [r for r in results if r.get("_key") == picker_test_row]
    assert seeded, (
        f"picker SPL did not surface seeded row from search-app namespace; "
        f"got rows: {[r.get('_key') for r in results][:5]}"
    )
