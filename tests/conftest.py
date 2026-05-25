"""Pytest scaffolding for the ArmorText TA test suite.

Adds package/bin to sys.path and installs minimal stubs for Splunk-only
imports (splunktaucclib, splunk.input, solnlib, import_declare_test) so
handler modules and the shared armortext_send_lib module can be imported
under plain pytest. Tests that need real Splunk behavior should mock at
the function-call boundary, not via these stubs.
"""

from __future__ import annotations

import os
import sys
import types
from typing import Any
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "package", "bin"))


def _install_stubs() -> None:
    """Idempotent: registers stub modules in sys.modules for Splunk-only imports."""
    if sys.modules.get("splunktaucclib.rest_handler.util", None) and getattr(
        sys.modules["splunktaucclib.rest_handler.util"],
        "_armortext_test_stub",
        False,
    ):
        return

    sys.modules.setdefault("import_declare_test", types.ModuleType("import_declare_test"))

    solnlib_mod = types.ModuleType("solnlib")
    solnlib_mod.conf_manager = MagicMock()
    sys.modules.setdefault("solnlib", solnlib_mod)
    sys.modules.setdefault("solnlib.conf_manager", solnlib_mod.conf_manager)

    # solnlib.log stub: armortext_logging.get_logger() calls log.Logs().get_logger(name),
    # which in production writes to $SPLUNK_HOME/var/log/splunk/<name>.log via a
    # RotatingFileHandler. In tests we want plain stderr logging, so route the
    # returned logger through Python's stdlib logging.getLogger() and skip the
    # file handler entirely.
    import logging as _logging  # noqa: PLC0415

    solnlib_log_mod = types.ModuleType("solnlib.log")

    class _LogsStub:
        @classmethod
        def set_context(cls, **_kwargs: Any) -> None:
            return None

        def get_logger(self, name: str) -> Any:  # noqa: D401
            return _logging.getLogger(name)

        def set_level(self, level: int, name: str | None = None) -> None:  # noqa: D401
            if name is None:
                return None
            _logging.getLogger(name).setLevel(level)

    solnlib_log_mod.Logs = _LogsStub
    solnlib_mod.log = solnlib_log_mod
    sys.modules.setdefault("solnlib.log", solnlib_log_mod)

    # solnlib.utils.is_true: account_rh + send_test_rh use this for boolean
    # coercion of conf values ("0"/"1"/"true"/"yes"/etc.). Match solnlib's
    # actual semantics (see lib/solnlib/utils.py): UPPER-case comparison
    # against ("1", "TRUE", "T", "Y", "YES").
    solnlib_utils_mod = types.ModuleType("solnlib.utils")
    solnlib_utils_mod.is_true = lambda v: str(v).strip().upper() in ("1", "TRUE", "T", "Y", "YES")
    solnlib_utils_mod.is_false = lambda v: str(v).strip().upper() in ("0", "FALSE", "F", "N", "NO", "NONE", "")
    solnlib_mod.utils = solnlib_utils_mod
    sys.modules.setdefault("solnlib.utils", solnlib_utils_mod)

    splunk_mod = sys.modules.setdefault("splunk", types.ModuleType("splunk"))
    splunk_input_mod = sys.modules.setdefault("splunk.input", types.ModuleType("splunk.input"))

    def _submit(event: str, **kwargs: Any) -> None:
        return None

    splunk_input_mod.submit = _submit
    splunk_mod.input = splunk_input_mod

    # splunk.admin stub: gateway_ops_rh imports this to access ACTION_LIST
    # in its setup() override (where it registers query args with
    # supportedArgs.addReqArg). Tests don't exercise setup() because the
    # admin framework is what invokes it; we only need the constants to
    # resolve at import time.
    splunk_admin_mod = sys.modules.setdefault("splunk.admin", types.ModuleType("splunk.admin"))
    splunk_admin_mod.ACTION_LIST = "list"
    splunk_admin_mod.ACTION_CREATE = "create"
    splunk_admin_mod.ACTION_EDIT = "edit"
    splunk_admin_mod.ACTION_REMOVE = "remove"
    splunk_mod.admin = splunk_admin_mod

    err_mod = types.ModuleType("splunktaucclib.rest_handler.error")
    STATUS_CODES: dict[int, str] = {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }

    class RestError(Exception):
        def __init__(self, status: int, message: str) -> None:
            self.status = status
            self.reason = STATUS_CODES.get(status, "Unknown Error")
            self.message = message
            super().__init__(f"REST Error [{status}]: {self.reason} -- {message}")

    err_mod.RestError = RestError
    err_mod.STATUS_CODES = STATUS_CODES
    sys.modules["splunktaucclib.rest_handler.error"] = err_mod

    util_mod = types.ModuleType("splunktaucclib.rest_handler.util")
    util_mod._armortext_test_stub = True
    util_mod.remove_http_proxy_env_vars = lambda: None
    sys.modules["splunktaucclib.rest_handler.util"] = util_mod

    field_mod = types.ModuleType("splunktaucclib.rest_handler.endpoint.field")

    class RestField:
        def __init__(
            self,
            name: str,
            required: bool = False,
            encrypted: bool = False,
            default: Any = None,
            validator: Any = None,
            converter: Any = None,
        ) -> None:
            self.name = name
            self.required = required
            self.encrypted = encrypted
            self.default = default
            self.validator = validator
            self.converter = converter

    field_mod.RestField = RestField
    sys.modules["splunktaucclib.rest_handler.endpoint.field"] = field_mod

    ep_mod = types.ModuleType("splunktaucclib.rest_handler.endpoint")
    ep_mod.field = field_mod

    class RestModel:
        def __init__(
            self,
            fields: Any,
            name: Any = None,
            special_fields: Any = None,
        ) -> None:
            self.name = name
            self.fields = fields
            self.special_fields = special_fields if special_fields else []

    class SingleModel:
        def __init__(
            self,
            conf_name: str,
            model: Any,
            user: str = "nobody",
            app: Any = None,
            need_reload: bool = False,
            *args: Any,
            **kwargs: Any,
        ) -> None:
            self.user = user
            self.app = app or "Splunk_TA_armortext_gateway"
            self._model = model
            self.conf_name = conf_name
            self.config_name = kwargs.get("config_name")

    ep_mod.RestModel = RestModel
    ep_mod.SingleModel = SingleModel
    sys.modules["splunktaucclib.rest_handler.endpoint"] = ep_mod

    ae_mod = types.ModuleType("splunktaucclib.rest_handler.admin_external")

    class _SupportedArgsStub:
        """Mirrors splunk.admin.MConfigHandler.supportedArgs surface.

        The real container also implements __contains__/iteration to drive
        splunkd's pre-handleList arg validation. Tests use it as a
        recording-only mock: a handler's `setup()` override calls
        `addReqArg`/`addOptArg`, and the test asserts on `.required` /
        `.optional`.
        """

        def __init__(self) -> None:
            self.required: list[str] = []
            self.optional: list[str] = []

        def addReqArg(self, name: str) -> None:  # noqa: N802
            self.required.append(name)

        def addOptArg(self, name: str) -> None:  # noqa: N802
            self.optional.append(name)

    class AdminExternalHandler:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def getSessionKey(self) -> str:  # noqa: N802
            return getattr(self, "sessionKey", "")

        def setup(self) -> None:
            # Matches the stock AdminExternalHandler.setup() shape closely enough
            # for setup-override tests: for ACTION_LIST it only adds the internal
            # --cred-- flag and returns; for CREATE/EDIT the real version walks
            # the RestField list, but tests that exercise setup() only care that
            # the override's own addReqArg/addOptArg calls land in supportedArgs.
            if getattr(self, "requestedAction", None) == "list":
                self.supportedArgs.addOptArg("--cred--")
            return None

        def handleList(self, conf_info: Any) -> None:  # noqa: N802
            return None

        def handleCreate(self, conf_info: Any) -> None:  # noqa: N802
            return None

        def handleEdit(self, conf_info: Any) -> None:  # noqa: N802
            return None

        def handleRemove(self, conf_info: Any) -> None:  # noqa: N802
            return None

    ae_mod._SupportedArgsStub = _SupportedArgsStub

    def handle(endpoint: Any = None, handler: Any = None) -> None:
        pass

    ae_mod.AdminExternalHandler = AdminExternalHandler
    ae_mod.handle = handle
    sys.modules["splunktaucclib.rest_handler.admin_external"] = ae_mod

    rh_pkg = types.ModuleType("splunktaucclib.rest_handler")
    rh_pkg.__path__ = []
    sys.modules["splunktaucclib.rest_handler"] = rh_pkg

    # splunktaucclib.alert_actions_base stub. armortext_send_helper imports
    # ModularAlertBase at module top so it can monkey-patch get_log_level
    # (see the comment block in armortext_send_helper.py). Tests never invoke
    # the wrapper's run() loop, so a minimal class is plenty -- we just need
    # imports to resolve and the monkey-patch to land somewhere without
    # exploding.
    aab_mod = types.ModuleType("splunktaucclib.alert_actions_base")

    class ModularAlertBase:  # noqa: D401 -- mirrors the upstream signature
        def __init__(self, *args: Any, **kwargs: Any) -> None:  # pragma: no cover
            pass

        def get_log_level(self) -> str:  # pragma: no cover
            return "INFO"

    aab_mod.ModularAlertBase = ModularAlertBase
    sys.modules["splunktaucclib.alert_actions_base"] = aab_mod

    root_pkg = types.ModuleType("splunktaucclib")
    root_pkg.__path__ = []
    sys.modules["splunktaucclib"] = root_pkg


_install_stubs()
