"""
UCC-registered EAI REST handler: read-only gateway operations (health TLS probe,
list conversations). Authorization is enforced by splunkd via restmap capabilities;
this module only adds defense-in-depth checks.

CRITICAL: ACTION_LIST arg registration

``splunktaucclib.rest_handler.admin_external.AdminExternalHandler.setup()``
only registers ``RestField`` declarations against ``supportedArgs`` for
``ACTION_CREATE`` / ``ACTION_EDIT``. For ``ACTION_LIST`` (i.e. GET) it adds
only the internal ``--cred--`` flag and returns early -- the ``RestField``
list at module scope is therefore A NO-OP for list handlers. Splunk's admin
framework (``splunk.admin.MConfigHandler``) rejects any unknown query arg
with::

    {"messages":[{"type":"ERROR","text":"Argument 'X' is not supported by this handler."}]}

BEFORE ``handleList`` ever runs. So a list handler that reads
``callerArgs.get("X")`` MUST override ``setup()`` and call
``self.supportedArgs.addReqArg("X")`` (or ``addOptArg``) for ACTION_LIST.

Three things must stay in sync if you ever add a non-list action here:
  * ``restHandlers[].registerHandler.actions`` in ``globalConfig.json``
    (only ``"list"`` today -> ``handleractions = list`` in restmap.conf)
  * ``web.conf [expose:armortext_gateway_ops] methods``
    (only ``GET`` today; UCC mirrors this from the action list)
  * The ``handle<Verb>`` methods on ``GatewayOpsRestHandler`` (handleCreate /
    handleEdit / handleRemove currently raise ``RestError(405)`` as
    defense-in-depth; remove that guard for any verb you intentionally enable).
"""

from __future__ import annotations

import json
import logging

import import_declare_test  # noqa: F401
import splunk.admin as admin
from armortext_logging import apply_log_level
from gateway_ops_params import validate_list_params
from gateway_tls_probe import probe_gateway_tls
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from splunktaucclib.rest_handler.endpoint import RestModel, SingleModel, field
from splunktaucclib.rest_handler.error import RestError

util.remove_http_proxy_env_vars()


# RestField declarations describe the EAI resource's RESPONSE schema (each
# entry in handleList's confInfo dict has these fields). They are NOT used
# for input validation on list handlers -- see setup() below for the actual
# query-arg registration. We only declare `payload` because that's what
# handleList writes via confInfo["gateway_status"].append("payload", ...).
fields = [
    field.RestField(
        "payload",
        required=False,
        encrypted=False,
        default=None,
        validator=None,
    ),
]
model = RestModel(fields, name=None)
endpoint = SingleModel("gateway_ops", model, config_name="gateway_ops")


class GatewayOpsRestHandler(AdminExternalHandler):
    def __init__(self, *args, **kwargs):  # pragma: no cover
        AdminExternalHandler.__init__(self, *args, **kwargs)
        apply_log_level(self.getSessionKey())

    def setup(self):
        # See the module docstring: AdminExternalHandler's stock setup() does
        # NOT register `RestField` declarations for ACTION_LIST. Splunk's
        # admin framework rejects ?action= / ?account= as unknown args BEFORE
        # handleList runs unless we explicitly addReqArg them here.
        if self.requestedAction == admin.ACTION_LIST:
            self.supportedArgs.addReqArg("action")
            self.supportedArgs.addReqArg("account")
        AdminExternalHandler.setup(self)

    def handleList(self, confInfo):
        action = (self.callerArgs.get("action", [""])[0] or "").strip()
        account = (self.callerArgs.get("account", [""])[0] or "").strip()
        try:
            validate_list_params(action, account)
        except ValueError as exc:
            raise RestError(400, str(exc)) from exc

        from armortext_client import ArmorTextClient, ArmorTextError
        from armortext_send_lib import get_account_credentials

        session_key = self.getSessionKey()
        creds = get_account_credentials(session_key, account)

        if action == "health":
            body: dict = {
                "ok": True,
                "gateway_url": creds["gateway_url"],
                "account": account,
            }
            try:
                body["tls_reachable"] = probe_gateway_tls(
                    creds["gateway_url"],
                    creds.get("gateway_ca_cert") or None,
                )
            except OSError as exc:
                body["tls_reachable"] = False
                body["tls_error"] = str(exc)
        else:
            client = ArmorTextClient(
                gateway_url=creds["gateway_url"],
                api_key=creds["gateway_api_key"],
                base_url=creds["base_url"],
                username=creds["username"] or "",
                password=creds["password"] or "",
                ca_cert=creds.get("gateway_ca_cert") or None,
            )
            try:
                body = {"conversations": client.list_conversations()}
            except ArmorTextError as exc:
                raise RestError(502, f"gateway_error: {exc}") from exc

        confInfo["gateway_status"].append("payload", json.dumps(body))

    def handleCreate(self, confInfo):
        raise RestError(405, "create not supported")

    def handleEdit(self, confInfo):
        raise RestError(405, "edit not supported")

    def handleRemove(self, confInfo):
        raise RestError(405, "remove not supported")


if __name__ == "__main__":  # pragma: no cover
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(endpoint, handler=GatewayOpsRestHandler)
