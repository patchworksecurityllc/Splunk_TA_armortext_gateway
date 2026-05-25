# KV schema: `armortext_conversation_acl`

The TA owns one KV store collection. Each row represents a discoverable ArmorText conversation plus the Splunk-side ACL that gates `Send to ArmorText` alert-action deliveries to it.

## Field reference

| Field | Type | Required | Source | Notes |
|---|---|---|---|---|
| `_key` | string | yes (primary key) | gateway `_id` on sync; admin on manual create | The ArmorText conversation_id. Immutable on edit (UCC's `name`-field behavior). |
| `conversation_name` | string | no | gateway `subject` on sync; admin override allowed | Human-friendly label. `(unnamed)` if both gateway and admin leave it blank. |
| `classification` | string | yes | admin | One of `test`, `internal`, `external`. Defaults to `internal` on new rows. Used for audit context only — does not gate sends. |
| `allowed_roles` | string (CSV) | yes (may be empty) | admin | Comma-separated list of Splunk role names. Empty = denied (admin bypass still applies). `*` (with optional whitespace) = anyone authenticated. |
| `notes` | string | no | admin | Free-form. Why this conversation is restricted, who owns it, etc. |
| `updated_by` | string | autostamped | handler | Splunk username on admin edits; `gateway_sync` (Sync now button) or `gateway_discovery` (scheduled saved search) on automated upserts. |
| `updated_at` | string (ISO 8601 UTC) | autostamped | handler | Only stamped on admin edits or new-row insert. Never bumped by sync if the row already existed. |
| `gateway_last_seen` | string (ISO 8601 UTC) | autostamped | handler | Stamped to now on every sync that returns this `_key`. Empty if no sync has seen it yet. |

## Merge semantics on sync

There are two sync paths and they share the same merge contract:

- **`accounts_sync_cell.js` → `conversation_acl_rh._sync_from_gateway`** (admin-triggered, immediate)
- **`savedsearches.conf [ArmorText ACL - merge conversation names from gateway]`** (cron every 6 hours, optional)

For each gateway conversation `{_id, subject}`:

1. If the `_key` exists in KV:
   - `conversation_name` is replaced with `subject` only if `subject` is non-empty AND differs from the current value.
   - `classification`, `allowed_roles`, `notes`, `updated_by`, `updated_at` are **preserved verbatim**.
   - `gateway_last_seen` is stamped to now.
2. If the `_key` is new (not in KV):
   - `conversation_name = subject or "(unnamed)"`
   - `classification = "internal"`
   - `allowed_roles = ""` (denied for non-admin sends until an admin sets it)
   - `notes = ""`
   - `updated_by = "gateway_sync"` (button) or `"gateway_discovery"` (cron)
   - `updated_at = now`
   - `gateway_last_seen = now`
3. If a KV row exists with no matching gateway `_id`:
   - The row is left untouched. Eventual-consistency tolerance: a transient gateway hiccup must not erase admin-configured ACLs. The row's `gateway_last_seen` will age, and the Conversations tab's `stale_badge_cell.js` will render a "Stale" badge after 24 hours to flag it visually.

## ACL evaluation (read path)

The alert action's `armortext_send_lib.send_one`, the Send Test tab, and any future caller all evaluate ACLs identically:

1. Look up the row by `_key = conversation_id` via direct keyed GET (`storage/collections/data/armortext_conversation_acl/<_key>`).
2. If 404, the conversation is **unregistered** → audit `denied`, no send.
3. Resolve the owner's Splunk roles via `services/authentication/users/<owner>`.
4. If the owner has any of the `ADMIN_ROLES` (`admin`, `sc_admin`, `armortext_admin`, `role_armortext_admin`), authorize regardless of `allowed_roles`. This is the admin bypass.
5. Otherwise, split `allowed_roles` on `,` and trim each part:
   - If the trimmed list is `["*"]` → authorize anyone.
   - If any role intersects the owner's roles → authorize.
   - Empty list or no intersection → deny.

Authorized sends emit `audit_action="sent"` (or `"dry_run"`) to `index=_internal sourcetype=armortext:audit`. Denied attempts emit `audit_action="denied"` with the deciding reason (unregistered, role mismatch).

## Why `_key` instead of a `conversation_id` field

The previous schema had `conversation_id` as a separate string field with the row's `_key` auto-generated. That layout forced every read to round-trip through `query={"conversation_id": "..."}`, which is a full-collection scan on every send. Flipping `_key` to be the conversation_id buys us:

- Direct keyed GET (`O(1)` lookup) on every alert action — see `armortext_send_lib.lookup_acl`.
- Idempotent upsert via PUT-style POST to `/<_key>` (no need to read-then-write).
- Atomic DELETE by `_key`.
- Simpler join in the scheduled saved search (`| join _key [ ... | fields _key ]`).

No backward-compat layer is needed because no production deployment ever populated this KV.

## Operational notes

- **Permissions**: the KV is owned by app `Splunk_TA_armortext_gateway`, world-readable, write restricted to `admin` and `role_armortext_admin` (see `package/metadata/default.meta`).
- **Hardening**: `enforceTypes = true` in `collections.conf` — splunkd will reject inserts with the wrong field types.
- **Backup**: `| inputlookup armortext_conversation_acl | outputlookup armortext_conversation_acl_backup_YYYYMMDD.csv` before any bulk schema change. The TA does not ship a backup automation.
- **Schema migration**: future field additions should declare the new field in `collections.conf` AND add it to `fields_list` in `transforms.conf`. Splunkd populates missing values as empty strings; no migration step is required.
