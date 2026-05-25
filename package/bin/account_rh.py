"""UCC REST handler for the ArmorText TA Accounts tab.

Enforces a single is_primary=true invariant: when the user saves an
account with is_primary=true, silently flip any other account where
is_primary=true to false. No global 'must have a primary' enforcement
— zero primary accounts is allowed and surfaces as a clean error in
the consuming surfaces (Sync now button, Send Test tab).
"""

from __future__ import annotations

import logging  # noqa: F401 -- used by the `__main__` NullHandler boilerplate below
import urllib.parse
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import import_declare_test  # noqa: F401
from armortext_logging import apply_log_level, logger
from armortext_send_lib import (
    ACCOUNT_CONF,
    ADDON_NAME,
    SPLUNK_LOCAL_URI,
    _splunk_request,
    _splunk_ssl_context,
    list_account_stanzas,
)
from solnlib.utils import is_true
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler

util.remove_http_proxy_env_vars()


def _list_accounts(session_key: str) -> list[dict]:
    """Return [{name, is_primary}, ...] for every configured account stanza.

    Uses the canonical solnlib.conf_manager pattern via armortext_send_lib.list_account_stanzas.
    """
    return [
        {"name": name, "is_primary": content.get("is_primary", "0")}
        for name, content in list_account_stanzas(session_key).items()
    ]


def _set_is_primary(session_key: str, account_name: str, value: bool) -> None:
    """POST to flip is_primary on an existing account stanza."""
    encoded = urllib.parse.quote(account_name, safe="")
    url = f"{SPLUNK_LOCAL_URI}/servicesNS/nobody/{ADDON_NAME}/configs/conf-{ACCOUNT_CONF}/{encoded}"
    data = urllib.parse.urlencode({"is_primary": "1" if value else "0"}).encode()
    req = _splunk_request(session_key, url, method="POST", data=data)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=15, context=ctx) as resp:
            if resp.status not in (200, 201):
                logger.error(
                    'action="set_is_primary_failed", account="%s", value=%s, status=%s',
                    account_name,
                    value,
                    resp.status,
                )
    except (HTTPError, URLError) as e:
        logger.error(
            'action="set_is_primary_exception", account="%s", error="%s"',
            account_name,
            e,
        )


def _mark_app_configured(session_key: str) -> None:
    """Flip [install] is_configured to 1 in local/app.conf.

    Splunk Home shows 'Set up' instead of 'Launch app' on the app card while
    is_configured = 0 (the package default). Calling this after the first
    successful account save clears that banner.

    Idempotent: writing the same value again is a no-op from Splunk's
    perspective. Failures are logged but never propagated — a stuck banner
    is a minor cosmetic issue, not a reason to fail the account save.
    """
    url = f"{SPLUNK_LOCAL_URI}/servicesNS/nobody/{ADDON_NAME}/configs/conf-app/install"
    data = urllib.parse.urlencode({"is_configured": "1"}).encode()
    req = _splunk_request(session_key, url, method="POST", data=data)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    ctx = _splunk_ssl_context()
    try:
        with urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status not in (200, 201):
                logger.warning('action="mark_app_configured_failed", status=%s', resp.status)
    except (HTTPError, URLError) as e:
        logger.warning('action="mark_app_configured_exception", error="%s"', e)


class AccountRestHandler(AdminExternalHandler):
    def __init__(self, *args, **kwargs):  # pragma: no cover
        AdminExternalHandler.__init__(self, *args, **kwargs)
        apply_log_level(self.getSessionKey())

    def _flip_siblings_if_primary(self, exclude: str) -> None:
        if not is_true(self.payload.get("is_primary", "0")):
            return
        session_key = self.getSessionKey()
        for stanza in _list_accounts(session_key):
            if stanza["name"] == exclude:
                continue
            if is_true(stanza["is_primary"]):
                _set_is_primary(session_key, stanza["name"], False)

    def handleEdit(self, confInfo):
        self._flip_siblings_if_primary(exclude=self.callerArgs.id)
        AdminExternalHandler.handleEdit(self, confInfo)
        # Mirror handleCreate's call so an admin who updates an existing
        # account (e.g. fixing the gateway URL on the only configured row)
        # also clears Splunk Home's "Set up" banner. _mark_app_configured is
        # idempotent -- writing is_configured=1 a second time is a no-op.
        _mark_app_configured(self.getSessionKey())

    def handleCreate(self, confInfo):
        self._flip_siblings_if_primary(exclude=self.callerArgs.id)
        AdminExternalHandler.handleCreate(self, confInfo)
        _mark_app_configured(self.getSessionKey())


if __name__ == "__main__":  # pragma: no cover
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(endpoint=None, handler=AccountRestHandler)
