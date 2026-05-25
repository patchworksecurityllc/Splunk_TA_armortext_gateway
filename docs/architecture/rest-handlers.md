# REST handlers

The TA exposes four REST endpoints, all served by Splunkd's admin_external dispatcher.

## Topology

| Endpoint | Source file | Wiring | Methods | Capability gate |
|---|---|---|---|---|
| `/services/Splunk_TA_armortext_gateway/splunk_ta_armortext_gateway_account` | `package/bin/account_rh.py` | UCC inline (`pages.configuration.tabs[].restHandlerModule`) | GET, POST, DELETE | admin only (UCC default) |
| `/services/Splunk_TA_armortext_gateway/TA_armortext_gateway_conversation_acl` | `package/bin/conversation_acl_rh.py` | UCC inline (`pages.configuration.tabs[].restHandlerModule`) | GET, POST, DELETE | admin only (UCC default) |
| `/services/Splunk_TA_armortext_gateway/armortext_gateway_ops` | `package/bin/gateway_ops_rh.py` | `options.restHandlers[]` (self-registered EAI) | GET | `armortext_gateway_read` |
| `/services/Splunk_TA_armortext_gateway/armortext_send_test` | `package/bin/send_test_rh.py` | `options.restHandlers[]` (self-registered EAI) | POST | `armortext_gateway_admin` |

UCC wraps the first two with a generated adapter (`output/.../bin/TA_armortext_gateway_rh_*.py`) that dispatches into our handler class. The last two are self-registered and have no UCC wrapper — `globalConfig.json`'s `options.restHandlers` block writes the restmap entries directly.

## account_rh.AccountRestHandler

Custom logic on top of UCC's `AdminExternalHandler` for one invariant: at most one account stanza may have `is_primary=true`. On every `handleCreate` / `handleEdit`, the handler:

1. Reads `self.payload["is_primary"]`. If not truthy, falls through to the default UCC persistence — no sibling mutation.
2. Otherwise calls `_list_accounts(session_key)` (REST GET `configs/conf-splunk_ta_armortext_gateway_account`) and iterates every non-`default` stanza.
3. For each sibling with `is_primary=true`, POSTs to its conf stanza with `is_primary=0` to flip it off.
4. Finally calls the superclass `handleEdit` / `handleCreate` so UCC persists the new account with `is_primary=true`.

Failure modes: if the REST sweep fails (5xx, network), the handler logs and continues — UCC will still save the new account. The invariant becomes "the most recent admin save wins", which is acceptable because the next save reasserts it. Zero primaries is a valid state (consumers report a clean "no primary configured" error).

## conversation_acl_rh.ConversationAclRestHandler

Standard CRUD on top of the `armortext_conversation_acl` KV collection plus one extra branch: `GET ?action=sync_from_gateway`.

CRUD maps as follows (all use direct REST against `storage/collections/data/armortext_conversation_acl`):

- `handleList` → `_kv_list` (REST GET) → one stanza per row keyed by `_key`.
- `handleCreate` → `_kv_upsert(session_key, conversation_id, row)` (POST to `/<_key>` with JSON body; fallback to collection-root POST on 404).
- `handleEdit` → same `_kv_upsert` (idempotent).
- `handleRemove` → `_kv_delete` (DELETE; idempotent on 404).

Each Create/Edit stamps `updated_by` from `self.request["user"]` and `updated_at` from `_iso_now()` (UTC ISO 8601 with `Z` suffix). `gateway_last_seen` is left to the sync flow.

The sync branch (`_sync_from_gateway`):

1. Resolves the primary account via `armortext_send_lib.resolve_primary_account`. Raises `RestError(400, ...)` if none.
2. Calls `_fetch_gateway_conversations(session_key, primary)` — REST GET `armortext_gateway_ops?action=conversations&account=<primary>`.
3. For each gateway conversation, upserts into KV with merge semantics:
   - **Existing row**: `conversation_name` is replaced only if gateway `subject` is non-empty AND differs from the current value. All other ACL fields (`classification`, `allowed_roles`, `notes`, `updated_by`, `updated_at`) are preserved. `gateway_last_seen` is stamped to now.
   - **New row**: clean defaults — `classification="internal"`, `allowed_roles=""`, `notes=""`, `updated_by="gateway_sync"`, `updated_at=now`, `gateway_last_seen=now`.
   - **Stale row** (in KV but absent from gateway response): left untouched. Eventual consistency tolerance — a transient gateway hiccup must not delete admin-configured ACLs.
4. Writes a summary stanza `sync_status` with a JSON payload `{ok, primary_account, appended, updated, unchanged, gateway_keys}` that the Accounts tab's `accounts_sync_cell.js` parses.

## gateway_ops_rh.GatewayOpsRestHandler

Pre-existing handler that wraps `armortext_client` for direct gateway operations. The handler exposes `action=conversations`, `action=health`, etc. via query parameters. The sync action in `conversation_acl_rh` consumes `action=conversations`.

Capability gate: `armortext_gateway_read` (declared in `globalConfig.json` `options.restHandlers[0].capabilities.get`).

## send_test_rh.SendTestRestHandler

POST-only. Builds a `SendRequest` (source="send_test_tab") and dispatches to `armortext_send_lib.send_one`. The handler:

1. Reads `account`, `conversation_id`, `message`, and `dry_run` from the POST payload. The first two are validated as non-empty (else `RestError(400, ...)`).
2. If `account` is empty, falls back to `armortext_send_lib.resolve_primary_account`. If that returns None, the handler returns a structured error payload (`ok=False, error="No primary account configured..."`) inside the response stanza — it does NOT raise `RestError`. This keeps the JS UI's response-rendering path uniform between success and failure.
3. Converts `dry_run` to `True` / `False` / `None` (None when omitted — `send_one` then uses the per-account `dry_run` setting).
4. Calls `send_one(req)` and serializes the `SendResult` dataclass to JSON via `dataclasses.asdict`.
5. Returns the JSON in a single response stanza named `result` under key `payload`.

`handleList`, `handleEdit`, `handleRemove` all raise `RestError(405, "...")` — the endpoint is POST-only by design.

## How requests flow from the UCC UI

1. Browser issues `GET /splunkd/__raw/servicesNS/nobody/Splunk_TA_armortext_gateway/<endpoint>` or `POST` with CSRF cookie + `X-Splunk-Form-Key` header.
2. Splunkd's web layer authenticates the user session and forwards to splunkd over the embedded REST channel.
3. Splunkd looks up the endpoint in restmap.conf, instantiates the registered Python handler (with optional UCC adapter in the inline case), and invokes `handleList` / `handleCreate` / etc.
4. The handler runs in `python.version = python3` (set by UCC; persistent mode means the interpreter is reused).
5. Response is rendered as Splunk EAI XML/JSON via the `confInfo` stanza dict.

## Adding a new endpoint

If you need to add a fifth REST endpoint:

- For a CRUD-on-conf or CRUD-on-KV endpoint that lives behind a UCC configuration tab: define a new `pages.configuration.tabs[]` entry in `globalConfig.json`, set `restHandlerModule` and `restHandlerClass` to your Python module + class name, and drop the file at `package/bin/<module>.py`. UCC will generate the wrapper.
- For a self-registered endpoint (custom action paths, non-conf surfaces, etc.): define a new `options.restHandlers[]` entry in `globalConfig.json` with `endpoint`, `handlerType`, `registerHandler.file`, `requestParameters`, `responseParameters`, and `capabilities`. UCC writes the restmap entry verbatim from this block.

In both cases, add tests under `tests/test_<module>.py` that import your module via `importlib.import_module` (so the conftest stubs install first) and mock the REST layer at the function-call boundary.
