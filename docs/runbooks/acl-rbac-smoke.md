# Runbook — non-admin ACL smoke test

Verify that the KV-store conversation ACL actually gates non-admin users.
The 0.2.0 smoke runbook covered the admin happy path; this runbook covers
the path the app is supposed to enforce in production.

> The admin bypass (`ADMIN_ROLES = {admin, sc_admin, armortext_admin, role_armortext_admin}`)
> is intentional — admins are never blocked by ACL. To exercise the deny
> path you must log in as a user who has NONE of those roles.

Estimated time: ~10 minutes against a search head with the add-on installed
and at least one conversation synced into the KV store.

## Pre-flight

You'll need:

1. A Splunk admin account (to create roles + users).
2. The add-on installed and at least one conversation present in the
   `armortext_conversation_acl` KV collection (run a **Sync now** on the
   Accounts tab if needed).
3. Two browser sessions or an incognito window so you can be logged in as
   admin and the test user simultaneously.

## 1. Create a non-admin role + test user

Splunk Web (UI):

- **Settings → Access controls → Roles → New Role**
  - Name: `role_armortext_test_sender`
  - Inherited roles: `user` (only — do NOT pick `power` or `admin`)
  - Capabilities: leave default (none of the `armortext_gateway_*` are needed
    for the ACL check itself; those gate the read-only `gateway_ops_rh`
    surface, not the send path).
  - Indexes searched by default: `_internal` (so the user can verify their
    own audit events).
  - Save.

- **Settings → Access controls → Users → New User**
  - Username: `acl_smoke`
  - Full name: `ACL smoke test`
  - Password: anything you can remember for ~10 minutes
  - Roles: `role_armortext_test_sender` (only)
  - Save.

REST equivalent (if you'd rather script it):

```bash
SH=https://your-sh:8089
curl -sk -u admin:PASS -X POST "$SH/services/authorization/roles" \
  -d "name=role_armortext_test_sender" \
  -d "imported_roles=user"
curl -sk -u admin:PASS -X POST "$SH/services/authentication/users" \
  -d "name=acl_smoke" -d "password=<pw>" -d "roles=role_armortext_test_sender" \
  -d "realname=ACL%20smoke%20test"
```

## 2. Set up two test conversations

In Splunk Web as admin, **ArmorText Gateway → Configuration → Conversations**:

- Pick any two existing conversation rows (or create two stubs via **+ Add**
  if you have only one synced). Note their conversation IDs.
- On row 1 (`allowed_id`): **Edit** → Allowed roles → add
  `role_armortext_test_sender` → Save.
- On row 2 (`denied_id`): **Edit** → leave Allowed roles **empty** (the
  fresh-sync default) → Save.

You now have one ACL that includes our test role and one that admits only
admins.

## 3. Allow path — non-admin can send to a permitted conversation

Open a private/incognito window, log in as `acl_smoke`:

- Open **ArmorText Gateway for Splunk → Configuration → Send Test**.
- The form should load. (If the tab is hidden, `role_armortext_test_sender`
  doesn't have read on `Splunk_TA_armortext_gateway_account` — check
  `metadata/default.meta`; the shipped ACL is `read : [ * ]`.)
- Account = Primary, Conversation = `allowed_id`, Message =
  `acl smoke — allow path`.
- Untick Dry run. Click **Send**.

Expected:

- Response box: `"ok": true`, `"audit_action": "sent"`, `"gateway_status": 200`.
- ArmorText UI: the message arrives.

## 4. Deny path — same user, conversation that excludes their role

Still logged in as `acl_smoke` on the Send Test tab:

- Conversation = `denied_id`, Message = `acl smoke — deny path`.
- Click **Send**.

Expected:

- Response box: `"ok": false`, `"audit_action": "denied"`,
  `"error"` contains `"owner roles ['role_armortext_test_sender'] not in
  allowed_roles ''"`.
- ArmorText UI: no message (gateway was never called).
- No HTTP 4xx/5xx in the browser DevTools network tab — the deny is a
  policy decision returned as a normal 201, not an error.

## 5. Audit-trail verification (admin session)

Switch to your admin session. Run in **Search**:

```spl
index=_internal sourcetype=armortext:audit owner="acl_smoke"
  earliest=-15m
| table _time action owner conversation_name allowed_roles source detail
```

You should see two rows:

1. `action=sent` for `allowed_id` with `allowed_roles="role_armortext_test_sender"`.
2. `action=denied` for `denied_id` with `allowed_roles=""` and a `detail`
   field carrying the same "not in allowed_roles" message.

If audit events are missing, check `index=_internal
sourcetype=splunk_ta_armortext_gateway:log "audit_write_failed"` — the
audit writer falls back to logging on `splunk.input.submit` failures.

## 6. Inheritance trap (one-time verification)

To verify the directly-assigned-roles constraint documented in
`SECURITY.md § Role-matching semantics`:

- Edit `allowed_id` again. Replace its allowed roles with `user` (the role
  that `role_armortext_test_sender` *inherits*). Save.
- As `acl_smoke`, try to send to `allowed_id` again.

Expected:

- `"ok": false`, `"audit_action": "denied"`. The user has `user` only via
  inheritance, not as a directly-assigned role; ACL match returns false.

This is the documented behavior. To restore the user's access, set
`allowed_roles` back to `role_armortext_test_sender`.

## Tear-down

In **Settings → Access controls**:

- Delete user `acl_smoke`.
- Delete role `role_armortext_test_sender`.

Restore the `allowed_id` conversation's `allowed_roles` to whatever it was
before, or leave the test role on it if you want to keep the audit history
findable.

## Sign-off checklist

- [ ] Non-admin user can send to a conversation whose `allowed_roles` lists
      one of their directly-assigned roles.
- [ ] Same non-admin user is denied for a conversation with empty
      `allowed_roles`.
- [ ] Audit events for both sent and denied actions land in `_internal`
      `sourcetype=armortext:audit` with `owner=<test-username>`.
- [ ] Inherited roles do NOT satisfy ACL — directly-assigned only.
- [ ] No browser console errors on the deny path (404/500 indicate a code
      bug, not a policy decision).
