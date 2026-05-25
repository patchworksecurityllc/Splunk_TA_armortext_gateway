"""UCC alert-action shim for 'Send to ArmorText'.

All real send logic lives in armortext_send_lib.py; this file only adapts
UCC's ModularAlertBase helper object into SendRequest objects and
handles CSV/PDF attachment generation (which needs helper.get_events()).

Why ``armortext_send_lib`` and not ``armortext_send``: the alert action's
stanza name in ``alert_actions.conf`` is ``armortext_send``, and Splunk's
alert dispatcher invokes ``bin/<stanza_name>.py``. UCC generates the
``ModularAlertBase`` wrapper at exactly that path. If we name the shared
module ``armortext_send.py`` it gets copied over UCC's generated wrapper
during ``recursive_overwrite`` and the alert action silently exits 0
without ever entering this helper. Renaming the shared module to
``armortext_send_lib`` keeps the alert stanza name free for the wrapper.
"""

from __future__ import annotations

import contextlib
import csv
import os
import tempfile
import urllib.parse
import urllib.request

import import_declare_test  # noqa: F401
from armortext_logging import logger as _app_logger
from armortext_send_lib import (
    SendRequest,
    SendResult,
    _escape_kv,
    _splunk_ssl_context,
    send_one,
)
from solnlib.utils import is_true
from splunktaucclib.alert_actions_base import ModularAlertBase as _ModularAlertBase

# ---------------------------------------------------------------------------
# Workaround for a UCC framework bug exposed by our ``customTab`` Send Test tab
# ---------------------------------------------------------------------------
#
# ``ModularAlertBase.run()`` (lib/splunktaucclib/alert_actions_base.py) calls
# ``self.get_log_level()`` BEFORE ``process_event()``. That walks every tab in
# ``configuration.tabs`` from globalConfig.json (via
# ``Settings.load()`` in lib/splunktaucclib/global_config/configuration.py)
# and does ``setting["entity"]`` unconditionally::
#
#     KeyError: 'entity'
#       File ".../global_config/configuration.py", line 373, in load
#         "settings/%s" % setting["name"], setting["entity"]
#
# Our ``send_test`` tab uses ``customTab`` and has NO ``entity`` key (it is a
# JS-rendered surface, not a CRUD form). The frontend handles this fine and
# UCC's build-time validator explicitly allows it ("# For customTab entity is
# optional" — splunk_add_on_ucc_framework/global_config_validator.py). The
# runtime schema parser in the vendored splunktaucclib does NOT. The bare
# ``except Exception`` in ``ModularAlertBase.run()`` swallows the KeyError,
# logs the unhelpful string "Unable to set log level", and ``sys.exit(2)``
# before our ``process_event`` is ever invoked. The user-visible symptom is
# identical to "the alert wrapper is missing entirely": ``modalert_…log``
# shows one Initializing line, one Unable-to-set-log-level error, then nothing.
# No audit event in ``_internal``. No gateway request.
#
# Fix: monkey-patch ``ModularAlertBase.get_log_level`` to default to "INFO" on
# any exception. The user-configurable log level on the Logging tab (which
# WOULD be honored if Settings.load() worked) is a debug-mode-toggle nice-to-
# have, not a correctness requirement. Default INFO matches what the wrapper
# does anyway on any other error path.
#
# This patch lives in the helper because the wrapper script
# (``bin/armortext_send.py``) is UCC-generated and we never want to edit it
# by hand. Importing this helper ALWAYS runs the patch BEFORE the wrapper
# instantiates ``AlertActionWorkerarmortext_send`` (the import is at module
# top of the generated wrapper), so the override is in place by the time
# ``run()`` calls ``get_log_level``.


def _safe_get_log_level(self: _ModularAlertBase) -> str:
    try:
        return _ModularAlertBase._unpatched_get_log_level(self)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 -- exact exception is KeyError today;
        # future schema-load changes could surface a different one and we want
        # the same fallback behavior either way.
        return "INFO"


if not getattr(_ModularAlertBase, "_unpatched_get_log_level", None):
    _ModularAlertBase._unpatched_get_log_level = _ModularAlertBase.get_log_level  # type: ignore[attr-defined]
    _ModularAlertBase.get_log_level = _safe_get_log_level  # type: ignore[method-assign]


def _get_settings(session_key: str) -> dict:
    """Kept for backward compat with tests that import it from this module."""
    from armortext_send_lib import _get_settings as _impl

    return _impl(session_key)


def _get_owner_roles(helper, session_key: str, owner: str, server_uri: str) -> list:
    from armortext_send_lib import _get_owner_roles as _impl

    return _impl(session_key, owner, server_uri)


def _is_internal_csv_field(name: str) -> bool:
    """Filter for columns that should NOT appear in the CSV attachment.

    Splunk decorates every search result row with two classes of metadata
    that are useless to a human reader of the AT conversation:

    * ``__mv_<field>`` -- multi-value metadata mirror for each user field.
      Empty for scalars (which is every column in 99% of alerts) and
      pipe-encoded for multi-value fields. Doubles the column count and
      contributes nothing operators want to see.
    * ``__metadata`` / ``__metadata_*`` -- per-row metadata (host, source,
      sourcetype, etc.) that's already searchable via the original event.
    * ``rid`` -- ``cim_actions.py``'s per-row index (0, 1, 2, ...). Added
      by the modular-alert framework, not the user's search. If the user
      wants row numbers they can ``| streamstats count`` in the SPL.

    User-facing fields (anything in the user's SPL, plus ``_time`` and
    other ``_<single-underscore>`` Splunk conventions like ``_raw``) are
    preserved. We do NOT filter all ``_*`` because ``_time`` is useful
    and ``_raw`` is sometimes deliberately attached.
    """
    return name.startswith("__") or name == "rid"


def _results_to_csv(helper) -> str | None:
    # helper.get_events() returns a generator in modern splunktaucclib (>= ~6.x);
    # treating it as a list (events[0], `if not events`) silently no-ops
    # because generators are always truthy and not subscriptable -- the alert
    # raises `'generator' object is not subscriptable` and exits without ever
    # invoking send_one. Materialize once up front so the size check + index
    # both see the same data.
    events = list(helper.get_events())
    if not events:
        return None
    tmpfile = tempfile.NamedTemporaryFile(  # noqa: SIM115
        mode="w", suffix=".csv", prefix="splunk_results_", delete=False
    )
    try:
        # Build column list from the first row but drop internal decoration
        # (``__mv_*``, ``__metadata*``, ``rid``). ``extrasaction="ignore"``
        # on DictWriter handles the case where later rows have additional
        # keys not in fieldnames (writerow silently drops them rather than
        # raising ValueError).
        fieldnames = [k for k in events[0] if not _is_internal_csv_field(k)]
        writer = csv.DictWriter(tmpfile, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for event in events:
            writer.writerow(event)
        tmpfile.close()
        return tmpfile.name
    except Exception:
        tmpfile.close()
        os.unlink(tmpfile.name)
        raise


def _render_pdf(helper, session_key: str, dashboard_name: str) -> str | None:
    splunkd_uri = helper.settings.get("server_uri", "https://localhost:8089")
    url = f"{splunkd_uri}/services/pdfgen/render"
    data = urllib.parse.urlencode(
        {
            "input-dashboard": dashboard_name,
            "paper-size": "a4-landscape",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Authorization": f"Splunk {session_key}"},
    )
    try:
        ctx = _splunk_ssl_context()
        with urllib.request.urlopen(req, timeout=120, context=ctx) as resp:  # noqa: S310
            if resp.status != 200:
                helper.log_error(
                    f'action="pdf_render_failed", dashboard="{_escape_kv(dashboard_name)}", status={resp.status}'
                )
                return None
            content = resp.read()
        tmpfile = tempfile.NamedTemporaryFile(  # noqa: SIM115
            suffix=".pdf", prefix=f"splunk_{dashboard_name}_", delete=False
        )
        tmpfile.write(content)
        tmpfile.close()
        return tmpfile.name
    except Exception as e:
        helper.log_error(
            f'action="pdf_render_exception", dashboard="{_escape_kv(dashboard_name)}", error="{_escape_kv(str(e))}"'
        )
        return None


def _log_send_result(helper, result: SendResult) -> None:
    if result.ok:
        helper.log_info(
            f'action="message_sent_via_send_one", conversation_id="{_escape_kv(result.conversation_id)}", '
            f'conversation_name="{_escape_kv(result.conversation_name)}", '
            f'audit_action="{result.audit_action}", latency_ms={result.gateway_latency_ms or 0}'
        )
    else:
        helper.log_error(
            f'action="send_failed", conversation_id="{_escape_kv(result.conversation_id)}", '
            f'audit_action="{result.audit_action}", error="{_escape_kv(result.error or "")}"'
        )


def process_event(helper, *args, **kwargs):
    """UCC alert action entry point."""
    session_key = helper.session_key
    owner = helper.settings.get("owner", "unknown")
    search_name = helper.settings.get("search_name", "unknown")

    account_name = helper.get_param("account")
    conversation_ids_raw = helper.get_param("conversation_id") or ""
    message_text = helper.get_param("message") or ""
    attach_csv = is_true(helper.get_param("attach_csv"))
    pdf_dashboard = helper.get_param("pdf_dashboard") or ""

    helper.log_info(
        f'action="alert_start", owner="{_escape_kv(owner)}", '
        f'search_name="{_escape_kv(search_name)}", account="{_escape_kv(account_name)}"'
    )

    if not account_name:
        helper.log_error('action="alert_abort", reason="no account selected"')
        return 1

    settings = _get_settings(session_key)
    conversation_ids = [cid.strip() for cid in conversation_ids_raw.split(",") if cid.strip()]
    if not conversation_ids:
        default_id = settings.get("default_conversation_id", "")
        if default_id:
            conversation_ids = [default_id.strip()]
        else:
            helper.log_error('action="alert_abort", reason="no conversation_id and no default"')
            return 1

    attachments: list[str] = []
    cleanup_files: list[str] = []
    try:
        if attach_csv:
            csv_path = _results_to_csv(helper)
            if csv_path:
                attachments.append(csv_path)
                cleanup_files.append(csv_path)
                # Route attach observability through the shared app logger so
                # operators (and tests) find it next to audit events in
                # ``splunk_ta_armortext_gateway.log``. ``helper.log_info``
                # writes to ``armortext_send_modalert.log`` instead, which is
                # the right home for cim_actions transitions but the wrong
                # place for "attachment added" trace lines.
                _app_logger.info(
                    'action="attach_csv_added", path="%s", bytes=%d',
                    _escape_kv(csv_path),
                    os.path.getsize(csv_path) if os.path.exists(csv_path) else 0,
                )
            else:
                _app_logger.warning(
                    'action="attach_csv_skipped", reason="no events from helper.get_events()"'
                )
        if pdf_dashboard:
            pdf_path = _render_pdf(helper, session_key, pdf_dashboard)
            if pdf_path:
                attachments.append(pdf_path)
                cleanup_files.append(pdf_path)
                _app_logger.info(
                    'action="attach_pdf_added", dashboard="%s", path="%s", bytes=%d',
                    _escape_kv(pdf_dashboard),
                    _escape_kv(pdf_path),
                    os.path.getsize(pdf_path) if os.path.exists(pdf_path) else 0,
                )

        errors = 0
        for conv_id in conversation_ids:
            result = send_one(
                SendRequest(
                    session_key=session_key,
                    account_name=account_name,
                    conversation_id=conv_id,
                    message_text=message_text,
                    owner=owner,
                    source="alert_action",
                    attachments=list(attachments),
                )
            )
            _log_send_result(helper, result)
            if not result.ok and result.audit_action == "error":
                errors += 1

        if errors > 0:
            helper.log_error(f'action="alert_partial_failure", errors={errors}, total={len(conversation_ids)}')
            return 1
    finally:
        for fpath in cleanup_files:
            with contextlib.suppress(OSError):
                os.unlink(fpath)

    helper.log_info(f'action="alert_complete", owner="{_escape_kv(owner)}", conversations_sent={len(conversation_ids)}')
    return 0
