# E2E Test Suite Runbook

## Purpose

Local-only end-to-end suite that exercises Splunk 9.4.10 + the ArmorText gateway against a real AT tenant. Use before tagging a release or after any change that touches the TA's REST handlers, KV store schema, or the gateway API.

## Prerequisites

1. Docker daemon running, `docker compose` v2 installed.
2. `.env.test` filled in (copy from `.env.test.example`, populate AT credentials + an allow-listed conversation ID).
3. App built: `make build`.
4. Host ports 8000 / 8089 / 3443 free (override via `E2E_*_PORT` in `.env.test`).

## Bring the stack up (cold ~8min, warm ~30s)

```bash
make test-e2e-doctor       # confirm prerequisites
make test-e2e-up           # cold ~8min on WSL, ~30s on subsequent ups
```

## Run the suite

```bash
make test-e2e              # ~30s total
make test-e2e KEEP=1       # don't wipe KV at session end; leaves stack for manual UI poking
make test-e2e -- -k acl    # only the ACL matrix
make test-e2e -- -k -slow  # exclude slow tests if any are tagged
```

## Manual UI poking after `KEEP=1`

After `make test-e2e KEEP=1`:

```
https://localhost:8000/   (default; or your E2E_SPLUNKWEB_PORT)
  admin / <SPLUNK_PASSWORD from .env.test>     ← bypasses ACL on every conversation
  e2e_admin_user / e2eAdmin!                   ← admin-role user; bypasses ACL
  e2e_allowed / e2eAllowed!                    ← allowed for the test ACL row
  e2e_denied / e2eDenied!                      ← denied except wildcard
```

Try a Send Test as `e2e_denied` to a conversation whose `allowed_roles` is `role_e2e_allowed`: you should see the `denied` outcome in the result panel, and `index=_internal sourcetype=armortext:audit action=denied` should show your event.

## Tear down

```bash
make test-e2e-down         # stops containers; named volumes survive
make test-e2e-reset        # nukes volumes; next `up` is cold ~8min
```

## Verifying real AT message receipt (manual)

The suite asserts the gateway returned `ok:true`, NOT that the message actually appeared in ArmorText. To confirm receipt:

1. Run `make test-e2e KEEP=1`.
2. Manually click into the allow-listed conversation in the ArmorText desktop app.
3. Find the test message bodies (they all start with `e2e test ...`).
4. Confirm they appear within ~30s.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `make test-e2e-up` times out at "Waiting for splunk healthcheck" | WSL slow disk; cold start >8min | Bump `start_period` in `docker/docker-compose.e2e.yml` and re-run |
| `test_account_credentials_encrypted_at_rest` fails | `local/.../account.conf` not yet read by splunkd, OR `_secret` missing from `globalConfig.json` | Run `test_account_edit_via_rest_works` first; verify globalConfig hasn't drifted |
| `test_allowlisted_conversation_present_in_kv` fails | `AT_TEST_CONVERSATION_ID` is wrong | Set to a real conversation ID in your AT tenant (24-char hex from `at conversations` CLI output) |
| ACL matrix cells SKIP with `e2e_allowed got 403` | URI ACL blocking non-admin | Uncomment the `[admin_external/Splunk_TA_armortext_gateway_send_test]` block in `tests/e2e/fixtures/metadata/local.meta`, run `make test-e2e-down && make test-e2e-up && make test-e2e` |
| `test_sent_event_lands_in_internal` times out | indexer flush latency >30s | Bump `search_with_retry`'s `timeout=` in `helpers/audit.py` |
| `test_audit_event_has_owner_attribution` shows `owner='unknown-user'` | Regression of the 0.3.0 fix in `send_test_rh.handleCreate` (`get_current_user`) | Revert offending commit; see `CHANGELOG.md` for the 0.3.0 fix details |

## When to run

- Before tagging a release (along with `make test`, `make lint`, AppInspect)
- After any change to `package/bin/*_rh.py` (REST handler logic)
- After any change to `globalConfig.json` (UCC schema)
- After bumping Splunk version pin
- After any change to `docker/gateway/gateway-api.js` (gateway API surface)
