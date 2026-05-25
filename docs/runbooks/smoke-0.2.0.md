# Smoke runbook — release 0.2.0

End-to-end manual verification of the UCC restructure. Run this against a fresh `make dev` environment before tagging the release. Estimated time: ~15 minutes.

## Pre-flight

Bring the dev stack up:

```bash
cd Splunk_TA_armortext_gateway
make build
make dev                                        # Splunk only
# OR
docker compose -f docker/docker-compose.yml --profile gateway up -d  # Splunk + gateway
```

Wait for Splunk to be ready:

```bash
docker logs splunk-armortext 2>&1 | grep "Ansible playbook complete"
# or
curl -sk https://localhost:8000/en-US/account/login | grep -q "Splunk"
```

Get the gateway API key + CA cert (if using the bundled gateway):

```bash
docker exec armortext-gateway cat /home/armortext/.armortext/api.key
docker exec armortext-gateway cat /home/armortext/.armortext/tls/server.crt
```

Browse to <https://localhost:8000>, log in as `admin` with your `.env` password, and open the **ArmorText Gateway for Splunk** app. You should land on **Configuration** with four tabs: **Accounts**, **Conversations**, **Send Test**, **Settings**, **Logging**.

## 1. Accounts tab — create primary

- Click **Add** on the Accounts tab.
- Fill in: Name `default`, Base URL `https://app.armortext.co`, Username/Password (your gateway account), Gateway URL `https://armortext-gateway:3443`, Gateway API Key (from pre-flight), Gateway CA Certificate (paste the PEM from pre-flight).
- Tick **Primary account**.
- Click **Save**.

Verify:
- Row appears in the table with the **Primary** column showing a chip + **Sync now** button.
- Other rows (if any) have a dash `—` in the Primary column.

## 2. Sync now — pull conversations from the gateway

- Click **Sync now** on the primary row.
- Button shows "Syncing…" then reverts to "Sync now"; status text below it says `Synced N conversations (X new, Y updated, Z unchanged).`

Failure indicators:
- `Error: HTTP 401` — gateway API key wrong.
- `Error: HTTP 502` — gateway not reachable from the splunkd container (check `docker network ls`).
- `Error: No primary account configured` — the **Primary** flag didn't actually persist; re-edit and save again, then verify with `splunk btool list /opt/splunk/etc/apps/Splunk_TA_armortext_gateway/local/splunk_ta_armortext_gateway_account.conf`.

## 3. Conversations tab — verify rows + ACL edit

- Open the **Conversations** tab.
- Verify rows appeared from the sync. Each row shows: Conversation ID (the `_key`), Name, Classification (`internal` for synced rows), Allowed roles (empty), Last updated (recent), and a **Fresh** badge under "Last seen on gateway".
- Click **Edit** on the first row.
- The Display name and Classification fields are pre-populated. The Allowed Splunk roles multi-select shows the roles list (search for `role_armortext_admin`).
- Add `role_armortext_admin` to Allowed roles. Save.
- Confirm the table reflects the new value.

## 4. Send Test tab — happy path + dry run + denied path

### 4a. Dry run

- Open the **Send Test** tab.
- Leave Account as **Primary**, pick a conversation, type `Smoke test from runbook — dry run`.
- Tick **Dry run**.
- Click **Send**.

Verify:
- Response box shows JSON with `"ok": true`, `"audit_action": "dry_run"`, the conversation_name + classification from KV.
- Search `index=_internal sourcetype=armortext:audit action="dry_run"` in Splunk Search — one event present.

### 4b. Real send

- Untick **Dry run**, change the message text, click **Send**.

Verify:
- Response box shows `"ok": true`, `"audit_action": "sent"`, `"gateway_status": 200`, `"gateway_latency_ms": <small int>`.
- Search `index=_internal sourcetype=armortext:audit action="sent"` — one event with the conversation name.
- The message arrives in the ArmorText UI.

### 4c. Denied path (optional but recommended)

- Edit a conversation row in the Conversations tab. Clear **Allowed roles**. Save.
- In Send Test, pick that conversation. Click **Send**.

Verify:
- Response shows `"ok": false`, `"audit_action": "denied"`, `"error"` containing "not in allowed_roles".
- Search `index=_internal sourcetype=armortext:audit action="denied"` — one event.

(Admin users running this runbook will bypass ACL via `ADMIN_ROLES`. To exercise the denied path realistically, log in as a non-admin role that lacks `role_armortext_admin`.)

## 5. Alert action — end-to-end

- Open **Search**, run `index=_internal | head 1`.
- Save As → Alert.
- Trigger Actions → **Send to ArmorText**.
- Pick Account (Primary), Conversation (from dropdown — should populate from KV ACL).
- Message: `Alert action smoke test`.
- Save the alert.
- Manually trigger via **Edit > Run** (or schedule it for 1 minute and wait).

Verify:
- Alert fires successfully (`Reports > Alerts > Triggered`).
- ArmorText receives the message.
- `index=_internal sourcetype=armortext:audit source="alert_action"` shows the event.

## 6. Scheduled saved-search sync (optional)

- Open **Settings > Advanced search > Search macros**.
- Edit `armortext_acl_sync_account` definition to the name of your primary account stanza (e.g. `default`).
- Open **Reports > ArmorText ACL - merge conversation names from gateway**.
- Run manually. Verify it completes without error.

Subsequent automatic runs every 6 hours will keep KV `conversation_name` aligned with gateway `subject` changes.

## 7. Stale badge progression (skip on first release; document for next pass)

- The "Last seen on gateway" column shows **Fresh** while `gateway_last_seen` is within 24 hours.
- After 24h with no sync (or after deleting a conversation from the gateway), the badge transitions to **Stale**.
- A row that has never been synced (i.e. one you created manually via the **+ Add** button on Conversations) shows **Never seen**.

Acceptable to verify by directly editing the KV row's `gateway_last_seen` to a timestamp >24h old via REST: `curl -sk -u admin:CHANGEME -X POST https://localhost:8089/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/collections/data/armortext_conversation_acl/<key> -H 'Content-Type: application/json' -d '{"gateway_last_seen":"2024-01-01T00:00:00Z","_key":"<key>","conversation_name":"...","classification":"internal","allowed_roles":"...","notes":"","updated_by":"smoke","updated_at":"..."}'`.

## 8. Tear-down

```bash
make dev-down                                   # or docker compose -f docker/docker-compose.yml down -v
```

## Sign-off checklist

- [ ] Accounts tab Primary column + Sync now button render correctly
- [ ] Sync now populates the Conversations tab
- [ ] Conversations tab role multi-select reads from `services/authorization/roles`
- [ ] Send Test dry-run writes a dry_run audit event
- [ ] Send Test real-send delivers to ArmorText + writes a sent audit event
- [ ] Send to ArmorText alert action delivers + writes a sent audit event
- [ ] Stale badge progresses Fresh → Stale → Never seen as expected
- [ ] No browser console errors on any tab
- [ ] AppInspect green (CI run on the tagged release tarball)
