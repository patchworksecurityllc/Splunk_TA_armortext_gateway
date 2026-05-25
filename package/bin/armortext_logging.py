"""Centralized logger factory for Splunk_TA_armortext_gateway.

Implements Splunk's logging best practices for app developers:

  * One dedicated log file at $SPLUNK_HOME/var/log/splunk/splunk_ta_armortext_gateway.log
    (per https://dev.splunk.com/.../developapps/addsupport/logging/loggingsplunkextensions
    and the UCC templates in
    upstream-docs/addonfactory-ucc-generator/.../templates/input.helper-init-template).
  * Auto-rotated by solnlib.log.Logs (25 MB, 5 backups).
  * Splunk's built-in [monitor://$SPLUNK_HOME/var/log/splunk] picks the file up
    into index=_internal automatically. Our default/inputs.conf overrides the
    sourcetype to ``splunk_ta_armortext_gateway:log`` for clean searches.
  * Standard solnlib log format includes timestamp, level, pid, tid,
    file:func:line, and the message body -- structured key=value-friendly per
    Splunk loggingbestpractices.md.

Usage:

    from armortext_logging import logger
    logger.info('action="thing", account="x"')

Search in Splunk:

    index=_internal source="*/splunk_ta_armortext_gateway*.log"
    index=_internal sourcetype="splunk_ta_armortext_gateway:log"
"""

from __future__ import annotations

import logging

import import_declare_test  # noqa: F401
from solnlib import conf_manager, log

APP_LOG_NAME = "splunk_ta_armortext_gateway"
ADDON_NAME = "Splunk_TA_armortext_gateway"
SETTINGS_CONF = "splunk_ta_armortext_gateway_settings"


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a logger writing to $SPLUNK_HOME/var/log/splunk/<name>.log.

    When ``name`` is None (the default) all callers share one logger writing to
    ``splunk_ta_armortext_gateway.log`` -- the recommended single-file pattern
    for small TAs. Pass an explicit ``name`` like
    ``"splunk_ta_armortext_gateway_rh_account"`` only if you want a separate
    log file for one component.

    Callers should still tag log messages with a ``component=...`` key=value so
    operators can filter the shared file by handler::

        logger.info('component="rh_account", action="flip_siblings_if_primary"')
    """
    return log.Logs().get_logger(name or APP_LOG_NAME)


logger = get_logger()


def apply_log_level(session_key: str) -> None:
    """Read the operator-configurable log level from the Logging tab and apply
    it to every logger this module manages.

    The Logging tab in the Configuration UI writes ``loglevel = INFO|DEBUG|...``
    to ``[logging]`` in ``splunk_ta_armortext_gateway_settings.conf``. Calling
    this at the start of each handler request lets an admin flip to DEBUG (and
    back) via the UI without restarting splunkd or redeploying. The cost is one
    sub-10ms call to ``configs/conf-<settings>`` on localhost:8089 per request.

    ``conf_manager.get_log_level`` already returns the default (``INFO``) on
    any read error and logs the failure itself, so this is fire-and-forget.
    The outer try/except is defense-in-depth -- the user's request should
    never fail because we couldn't read a log-level config value.
    """
    try:
        level = conf_manager.get_log_level(
            logger=logger,
            session_key=session_key,
            app_name=ADDON_NAME,
            conf_name=SETTINGS_CONF,
        )
        log.Logs().set_level(level)
        # Trace what level the handler is now running at. Only visible when
        # the user has set DEBUG (because the next-best filter, set_level,
        # has just lowered the bar). Useful for: confirming a UI loglevel
        # change actually propagated, and as an observable signal for tests
        # that need to round-trip the Logging tab.
        logger.debug('action="apply_log_level_set", level="%s"', level)
    except Exception as e:  # noqa: BLE001 -- log + swallow is intentional here
        logger.warning('action="apply_log_level_failed", error_type="%s", error="%s"', type(e).__name__, e)
