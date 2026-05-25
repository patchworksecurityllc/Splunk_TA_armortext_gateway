# Troubleshooting

Field notes for `Splunk_TA_armortext_gateway`. Most of the gotchas in here were discovered while building the e2e suite — they apply equally to production rollouts since the suite exercises the same code paths a real Splunk install does.

When something breaks, search this file by the error string you see in `splunk_ta_armortext_gateway.log` or `splunkd.log`. Every section follows the same shape:

> **Symptom** (what you actually see) → **Root cause** → **Fix**

---

## TLS / gateway connectivity

### Symptom: `gateway_error: TLS certificate chain verification failed connecting to https://armortext-gateway:3443`

Log signature in `splunk_ta_armortext_gateway.log`:

```
action="gateway_fetch_failed", account="primary", error_type="HTTPError", status=500,
  body="...REST Error [502]: ...TLS certificate chain verification failed...
       [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self signed certificate"
```

Container side: `docker logs armortext-gateway` shows zero request lines — bytes never reach the gateway. The TLS handshake fails on the Splunk client before any HTTP is sent.

**Root cause.** The `gateway_ca_cert` field on the account stanza is empty (or wrong), so Python's urllib refuses the gateway's self-signed cert.

**Fix.** Get the cert and paste it into the account's *Gateway CA Certificate* field:

```bash
docker exec armortext-gateway cat /home/armortext/.armortext/tls/server.crt
```

The e2e suite auto-extracts this in `tests/e2e/conftest.py::_extract_gateway_ca_cert`. Production admins paste it manually via the Splunk UI.

### Symptom: `Hostname mismatch, certificate is not valid for 'gateway.example.lan'`

**Root cause.** The hostname in `gateway_url` isn't in the cert's SAN list.

**Fix.** Check the SANs:

```bash
docker exec armortext-gateway openssl x509 \
  -in /home/armortext/.armortext/tls/server.crt -noout -subject -ext subjectAltName
```

The auto-generated cert has `DNS:armortext-gateway, DNS:localhost, IP:127.0.0.1`. If you're dialing anything else (e.g. a per-host FQDN), use BYO TLS — see [BYO TLS for the gateway](#byo-tls-for-the-gateway) below.

### BYO TLS for the gateway

Two ways to supply an internal-CA-signed cert instead of the auto-generated self-signed:

**Option A — inline PEM in env (no bind-mount required):**

```yaml
# docker-compose.yml or .env
GATEWAY_TLS_CERT_PEM: |
  -----BEGIN CERTIFICATE-----
  MIID...
  -----END CERTIFICATE-----
GATEWAY_TLS_KEY_PEM: |
  -----BEGIN EC PRIVATE KEY-----
  MHc...
  -----END EC PRIVATE KEY-----
```

The entrypoint writes these to `/home/armortext/.armortext/tls/server.{crt,key}` at start and `openssl`-validates them — garbage PEM fails the container before node starts (loud, not silent).

**Option B — bind-mount files:**

```yaml
volumes:
  - /etc/ssl/certs/gateway.crt:/tls/server.crt:ro
  - /etc/ssl/private/gateway.key:/tls/server.key:ro
environment:
  - GATEWAY_TLS_CERT=/tls/server.crt
  - GATEWAY_TLS_KEY=/tls/server.key
```

Either way: the cert's SANs MUST include whatever hostname Splunk dials, and Splunk's account stanza needs the issuing CA cert (or the cert itself, if directly trusted) in the *Gateway CA Certificate* field.

### Symptom: gateway has no request logs, but splunk shows `audit_action="sent"`

You probably ran the matrix or audit tests, which all use `dry_run=1`. The handler short-circuits before the actual gateway POST. The only test that proves the real path is `test_e2e_audit.py::test_real_send_reaches_gateway`. Look for `POST /api/v1/message` in `docker logs armortext-e2e-gateway`.

### Symptom: Corporate TLS interception (MITM) — gateway returns HTTP 502 with `SELF_SIGNED_CERT_IN_CHAIN`

Splunk-side audit detail (now full ~2KB; bumped from 200-char cap):

```
action="error", owner="admin", ...,
detail="gateway error 502: Gateway API error (HTTP 502):
       {\"error\":\"\\n# TypeError: fetch failed
            ...
            at async DeviceService.fetchConfig (/opt/armortext/app/gateway.js:58498:20)
            ...
            cause: { code: 'SELF_SIGNED_CERT_IN_CHAIN' }\"}"
```

Gateway-side `docker logs armortext-gateway` (with the new `error_body` field):

```json
{"ts":"...","method":"POST","url":"/api/v1/message","status":502,"ms":314,
 "error_body":"{\"error\":\"...TypeError: fetch failed...SELF_SIGNED_CERT_IN_CHAIN\"}"}
```

Quick diagnosis from inside the container:

```bash
# Should succeed (curl trusts the bundled CA + corp CA via OS bundle):
docker exec armortext-gateway curl -sv --max-time 5 https://app.armortext.co/ -o /dev/null 2>&1 | grep -E "verify|certificate|SSL"

# Should ALSO succeed once egress trust is provisioned. If it fails with
# SELF_SIGNED_CERT_IN_CHAIN, the AT CLI (Node fetch) is missing the corp CA:
docker exec armortext-gateway node -e 'fetch("https://app.armortext.co/").then(r=>console.log(r.status)).catch(e=>console.log(e.cause?.code))'

# Inspect the chain to find the MITM root:
docker exec armortext-gateway sh -c 'echo | openssl s_client -connect app.armortext.co:443 -showcerts </dev/null 2>/dev/null' | \
  openssl crl2pkcs7 -nocrl 2>/dev/null | openssl pkcs7 -print_certs -noout | grep '^subject'
# Expect 3 lines: leaf, intermediate, root.
# If the root subject is your corp CA (not "DigiCert/Let's Encrypt/etc."),
# you're behind a TLS-intercepting proxy.
```

**Root cause.** Node's built-in `fetch()` (used by the embedded AT CLI for upstream auth) only trusts CAs in Node's compiled-in bundle. Corporate MITM appliances substitute the leaf cert with one re-signed by an internal CA that Node has never heard of. Node rejects the chain; the AT CLI surfaces the rejection as the same opaque "fetch failed" stack trace regardless of root cause.

**Fix.** Trust the corp CA via `NODE_EXTRA_CA_CERTS` — wired through `GATEWAY_EGRESS_CA_PEM` env var (see [BYO outbound CA trust](#byo-outbound-ca-trust) below). `NODE_EXTRA_CA_CERTS` is honored by Node 12+ at process start and inherited by every `child_process.execFile` subprocess, so a single env var covers both the gateway HTTP server and every AT CLI invocation.

### BYO outbound CA trust

Paste the corp CA chain (root + intermediates) into `GATEWAY_EGRESS_CA_PEM`:

```yaml
# docker-compose.yml or .env file (multi-line PEM works in compose's .env)
GATEWAY_EGRESS_CA_PEM="-----BEGIN CERTIFICATE-----
MIID...intermediate...
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIE...root...
-----END CERTIFICATE-----"
```

The entrypoint writes it to `${DATA_DIR}/egress-ca.pem`, validates with `openssl x509`, prints subject+issuer of every cert in the bundle, and exports `NODE_EXTRA_CA_CERTS` for the gateway node process and all its children.

For the e2e suite specifically, you can avoid the manual paste by setting `E2E_AUTO_TRUST_EGRESS_CA=1` in `.env.test`. `make test-e2e-up` then probes the AT base URL via host openssl, extracts the chain (minus the leaf), and feeds it as `GATEWAY_EGRESS_CA_PEM`. Off by default — blindly trusting a MITM chain is a credentials-leak liability; enable only on networks you control.

---

## Splunk account / credential lookup

### Symptom: `credential lookup failed: Config file: splunk_ta_armortext_gateway_account does not exist.`

Triggered when a non-admin user (or admin running in a non-default context) hits the send/sync endpoints.

**Root cause.** UCC accounts default to `sharing=user, owner=admin`. Non-admin users hitting `/servicesNS/nobody/.../configs/conf-splunk_ta_armortext_gateway_account` get HTTP 200 with `entries: []` — they can't see the stanza.

**Fix.** Force the account stanza to `sharing=global, perms.read=*`:

```bash
curl -sk -u admin:$PW \
  -d sharing=global -d owner=nobody -d perms.read='*' -d perms.write=admin \
  https://$SPLUNK:8089/servicesNS/nobody/Splunk_TA_armortext_gateway/configs/conf-splunk_ta_armortext_gateway_account/primary/acl
```

The e2e suite does this in `_seed_account`. Production: set the same ACL once after the first save via the UCC UI.

### Symptom: `Failed to get password of realm=__REST_CREDENTIAL__#Splunk_TA_armortext_gateway#configs/conf-splunk_ta_armortext_gateway_account, user=primary`

The conf is now visible but the *encrypted secrets* in `/storage/passwords` have their own ACL.

**Fix.** Globalize each `__REST_CREDENTIAL__#...:primary` entry the same way:

```bash
# List the encrypted entries for this account
curl -sk -u admin:$PW \
  "https://$SPLUNK:8089/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/passwords?output_mode=json&count=0" \
  | jq -r '.entry[] | select(.name | contains("splunk_ta_armortext_gateway_account:primary")) | .id'

# POST .../acl on each, same payload as above
```

The e2e suite iterates these in `_seed_account` after the conf-level ACL.

### Symptom: `Argument "disabled" is not supported by this handler.`

UCC's account handlers (post-7.x) are strict — passing fields not declared in `globalConfig.json` returns HTTP 400.

**Fix.** Only POST fields that appear in the UCC schema. For this app: `name, is_primary, gateway_url, base_url, username, password, gateway_api_key, gateway_ca_cert`.

---

## Saved-search alert configuration UI

### Symptom: "Attach search results as CSV" (or any other checkbox) won't save — click Save and nothing happens

The user opens **Settings -> Alerts -> Edit alert** (or **Save As -> Alert** from a search), enables "Send to ArmorText", toggles a checkbox like "Attach search results as CSV", clicks **Save**. The modal stays open. No error toast. No log line in `web_access.log` or `splunkd.log`. The checkbox state never persists.

**Root cause.** A bug in the UCC framework's alert-form HTML template (`splunk_add_on_ucc_framework/templates/html_templates/checkbox.html`): it emits

```html
<input type="checkbox" name="action.armortext_send.param.attach_csv" id="..." />
```

with no `value="..."` attribute. Splunk Web's saved-search alert modal silently DROPS checkbox params lacking a `value=` attribute when serializing the form for POST to `/saved/searches`. From the operator's view the Save button does nothing.

Splunk's own modular alerts (e.g. `splunk_instrumentation/default/data/ui/alerts/outputtelemetry.html`) always emit `value="1"`:

```html
<input type="checkbox" name="action.outputtelemetry.param.anonymous" id="..." value="1"/>
```

**Fix (already applied in this app).** `scripts/patch_alert_form_html.py` runs at build time (called from `make build` and the CI workflow) and idempotently injects `value="1"` into every checkbox `<input>` in `output/Splunk_TA_armortext_gateway/default/data/ui/alerts/*.html`. After the patch the checkbox renders as:

```html
<input type="checkbox" name="action.armortext_send.param.attach_csv" id="armortext_send_attach_csv" value="1" />
```

and Splunk Web's modal saves the param normally.

**Verify** the deployed app on a live SH carries the fix:

```bash
sudo /opt/splunk/bin/grep checkbox \
  /opt/splunk/etc/apps/Splunk_TA_armortext_gateway/default/data/ui/alerts/armortext_send.html
# expect: <input type="checkbox" ... value="1" />
```

If the line is missing `value="1"`, the deployed build was made without `make build` (e.g. by running `ucc-gen build` directly). Rebuild with `make build` and redeploy.

**Workaround for an unpatched build.** The REST API ignores the bug — you can save the alert from the CLI:

```bash
SP=...  # admin password
curl -k -u "admin:$SP" \
  "https://localhost:8089/servicesNS/admin/Splunk_TA_armortext_gateway/saved/searches/<NAME>" \
  -d "action.armortext_send.param.attach_csv=1"
```

`1`, `on`, `true`, and `yes` are all accepted (`<bool>` in `alert_actions.conf.spec`); the helper coerces via `solnlib.utils.is_true`.

### Attachment plumbing (end to end)

When `attach_csv=1` and the alert fires, the dispatch flows:

1. `armortext_send_helper.process_event` calls `_results_to_csv(helper)` which writes the triggering events to a temp CSV.
2. Path is appended to `SendRequest.attachments` and passed to `armortext_send_lib.send_one(...)`.
3. `armortext_client.send_message(..., attachments=[csv_path])` reads each file, base64-encodes it, and POSTs `{"attachments": [{"filename": "...", "data_b64": "..."}, ...]}` to the gateway's `/api/v1/message` endpoint.
4. The gateway's `gateway-api.js` decodes each attachment back to a temp file under `os.tmpdir()` and invokes the ArmorText CLI with `--attach <path>` per file (the AT CLI supports up to 4 `--attach` args per message — see the ArmorText gateway README).
5. CSV temp file is unlinked on the Splunk side in the `finally` block of `process_event`. Gateway-side temp files are cleaned up by `gateway-api.js`'s normal request lifecycle.

The `pdf_dashboard` field (PDF of a Splunk dashboard) works through the same plumbing, just with `_render_pdf` calling `/services/pdfgen/render` first. Requires the Splunk PDF Export app.

---

## Role-based access (RBAC)

### Symptom: `403 Forbidden` on `armortext_send_test` or `armortext_conversation_sync` for admin user

Stanzas in the app's `authorize.conf` like `[role_admin] capabilities = armortext_gateway_admin` look like they should merge with the built-in admin role — they don't, at runtime.

**Fix.** Grant the capabilities directly to the live `admin` role via REST:

```bash
EXISTING=$(curl -sk -u admin:$PW \
  "https://$SPLUNK:8089/services/authorization/roles/admin?output_mode=json" \
  | jq -r '.entry[0].content.capabilities | join(",")')
curl -sk -u admin:$PW \
  -d "capabilities=$EXISTING,armortext_gateway_read,armortext_gateway_admin" \
  "https://$SPLUNK:8089/services/authorization/roles/admin"
```

The e2e suite encapsulates this in `_grant_caps_to_existing_role`. Production: do this once per Splunk environment, or ship a `roles.conf` deployment-app that adds the caps to admin via Splunk's deployment server.

### Symptom: non-admin role gets 500 / `armortext_send` returns `audit_action="error"` with `credential lookup failed`

Two capabilities aren't obvious from the app's `authorize.conf` but ARE required for non-admin users hitting the endpoints:

- `list_settings` — for handlers that read `sslConfig` via `/configs/conf-server`
- `list_storage_passwords` — to read encrypted account credentials

**Fix.** Add both to any role that needs to send messages:

```ini
# authorize.conf
[role_armortext_sender]
importRoles = user
capabilities = armortext_gateway_read armortext_gateway_admin list_settings list_storage_passwords
```

The e2e suite seeds these in `SEED_ROLES`.

---

## KV store ACL

### Symptom: `audit_action="denied"`, `error="conversation_id not registered in KV ACL"` for users who SHOULD be allowed

KV collections default to `sharing=app, owner=admin`. Non-admin users hitting `/storage/collections/data/armortext_conversation_acl/<id>` get 404 even when the row exists.

**Fix.** Globalize the collection ACL once:

```bash
curl -sk -u admin:$PW \
  -d sharing=global -d owner=nobody -d perms.read='*' -d perms.write=admin \
  "https://$SPLUNK:8089/servicesNS/nobody/Splunk_TA_armortext_gateway/storage/collections/config/armortext_conversation_acl/acl"
```

E2e: `_globalize_kv_collection`.

### Symptom: `conversation_id not registered in KV ACL` for ALL non-admin users, even with a row that admin can see

The handler does a **keyed** GET: `/storage/collections/data/armortext_conversation_acl/<conversation_id>`. The KV row's `_key` MUST equal the conversation_id, or the lookup is always 404.

Admin users escape this because the admin-bypass in `_check_authorization` short-circuits before the lookup result matters.

**Fix.** When writing rows to the ACL collection, use `_key = conversation_id`:

```python
row = {
    "_key": conversation_id,       # NOT something like f"e2e_{uuid}_{conversation_id}"
    "conversation_id": conversation_id,
    "allowed_roles": "...",
    ...
}
```

E2e: `make_e2e_key` returns the conversation_id verbatim now (was previously prefixed with `e2e_<uuid>_` — admin tests passed solely because of the bypass).

---

## Audit events

### Symptom: `audit_write_failed, error="[HTTP 401] call not properly authenticated"`

Older versions of the app used `splunk.input.submit()` to write audit events to `_internal` as `sourcetype=armortext:audit`. That function POSTs to `/services/receivers/simple` with whatever session is in `splunk.getDefault('sessionKey')` — which is empty in a custom REST handler subprocess.

### Symptom: `audit_write_failed, error="[HTTP 403] insufficient permission to access this resource"`

Same endpoint, different mode. Even seeding the default sessionKey doesn't help: posting to `/services/receivers/simple` requires the `edit_tcp` capability, which user-context handlers don't carry (admin role doesn't get it through the custom-REST path either).

**Fix.** Audit events are now written through the app's standard logger with an `armortext_audit=1` marker:

```python
logger.info('armortext_audit=1, %s', event_text)
```

Splunkd already monitors `splunk_ta_armortext_gateway.log` and indexes it into `_internal` as `sourcetype=splunk_ta_armortext_gateway:log`. No special caps required, works for every user.

### Search audit events

```spl
index=_internal sourcetype=splunk_ta_armortext_gateway:log armortext_audit=1 earliest=-1h
| stats count by action, owner, conversation_id
```

Per-action breakdowns:

```spl
index=_internal sourcetype=splunk_ta_armortext_gateway:log armortext_audit=1
| timechart count by action
```

Find denials with reasons:

```spl
index=_internal sourcetype=splunk_ta_armortext_gateway:log armortext_audit=1 action=denied
| table _time owner conversation_id detail
```

---

## Splunk container quirks

> **E2E suite note.** The whole class of bind-mount issues below (read-only mountpoints, host-path chowns, atomic ini rewrites, ucc-gen inode swaps) is the reason the e2e suite installs the built app via `docker cp` after splunkd is healthy — see Makefile target `_e2e-install-app`. Nothing from the host is bind-mounted into `/opt/splunk/etc/apps/`. If you find yourself reaching for a bind-mount, ask first whether a REST seed in `tests/e2e/conftest.py` or a `docker cp` in the Makefile achieves the same effect; both sidestep the failure modes documented below. Production deployment uses rsync for the same reason (see CLAUDE.md "Deployment Model: rsync (NOT direct mount)").

### Symptom: `read-only file system` when starting splunk

```
OCI runtime create failed: ... error mounting "<host_path>" to rootfs at
"/opt/splunk/etc/apps/Splunk_TA_armortext_gateway/local": create mountpoint:
read-only file system: unknown
```

**Root cause.** Bind-mounting a host directory at a path that doesn't exist in `/opt/splunk/etc/apps/<app>/`. After the app is installed, splunk locks `/opt/splunk/etc/apps/<app>/` read-only at the image layer; you can mount over existing subdirs but can't create new ones.

**Fix.** Only bind-mount paths that exist in the built app output. If you need a new subdir, add it in `package/` before `ucc-gen build`.

### Symptom: `PermissionError [Errno 13]` on host paths after splunk starts

Splunk's ansible boot recursively `chown`s every mounted path to UID 41812 (`splunk` user inside container). On the host, your normal user can no longer write to those paths — `make build`, `render_fixtures.py`, etc. fail.

**Fix.** Chown the paths back before host-side rebuilds:

```bash
docker run --rm -v "$PWD/tests/e2e/fixtures:/fixtures" -v "$PWD/output:/output" \
  alpine:3 sh -c 'chown -R $(id -u):$(id -g) /fixtures /output'
```

E2e: `make _fix-host-perms` is a one-shot recovery target. The current e2e suite no longer bind-mounts host paths into splunk's etc tree (`docker cp` instead), so this stops happening after one cleanup pass.

### Symptom: splunk healthcheck stuck on `(health: starting)` for ~8 minutes

`curl -skf https://localhost:8089/services/server/info` returns 401 unauthenticated and `-f` makes curl exit non-zero. So the healthcheck reports "not yet" even after splunkd is fully ready.

**Fix.** Two-stage probe:

```yaml
healthcheck:
  test:
    - CMD-SHELL
    - 'curl -skf https://localhost:8089/ -o /dev/null && curl -skf -u "admin:$$SPLUNK_PASSWORD" https://localhost:8089/services/server/info -o /dev/null'
```

The first call proves splunkd is listening; the second proves auth works (catches license-tier auth bugs too — see below).

### Symptom: `requests.exceptions.HTTPError: 401 Client Error: Unauthorized for url: .../auth/login` for admin

If you set `SPLUNK_LICENSE_URI=Free` in compose, remote REST authentication is disabled. The free tier blocks `/services/auth/login`.

**Fix.** Don't set `SPLUNK_LICENSE_URI` — the image defaults to the 60-day enterprise trial which fully supports REST auth.

### Symptom: bind-mounting `local/` breaks `passwords.conf` encryption

Splunkd writes encrypted secrets to `passwords.conf` via `ConfPathMapper`, which does an atomic ini-file rewrite. On WSL bind-mounts this fails:

```
Cannot load ini file to modify
```

The account-edit and audit-write paths return HTTP 500. Tests hang in retry loops.

**Fix.** Don't bind-mount `local/`. Seed account stanzas via REST instead — see `_seed_account` in the e2e conftest. Production isn't affected because production containers don't bind-mount `local/`.

### Symptom: bind-mounted output dir invisible to splunk after `ucc-gen build`

`ucc-gen build` removes and recreates `output/<app>/`, which changes the inode. The kernel-level bind-mount points to the old inode. The container sees `/opt/splunk/etc/apps/<app>` exist with no files in it.

**Fix.** Restart the splunk container after every rebuild:

```bash
docker compose restart splunk
```

Or skip the bind-mount entirely — the e2e suite does, using `docker cp` + `splunk restart` instead. See `make test-e2e-redeploy` for the warm-iteration loop (~28s build+cp+restart) and `_e2e-install-app` for the implementation.

---

## ACL truth table (matrix tests)

### Symptom: matrix test expects `audit_action="sent"` but gets `"dry_run"`

The matrix tests POST `dry_run=1` to keep the suite hermetic — it skips the real gateway call. The handler correctly reports `audit_action="dry_run"` in that case, not `"sent"`.

Adjust the expectation to `"dry_run"` for allow-cells. Use `dry_run=0` only when you want to validate the full send path (see `test_real_send_reaches_gateway`).

### Symptom: matrix test gets `gateway_status=null` even on allow-cells

Same root cause: `dry_run=1` returns before the gateway call. `gateway_status` is meaningful only for `dry_run=0` requests.

---

## Quick diagnosis SPL

```spl
# Are audit events flowing at all?
index=_internal sourcetype=splunk_ta_armortext_gateway:log armortext_audit=1 earliest=-15m
| stats count by action

# Which conversations are denied and why?
index=_internal sourcetype=splunk_ta_armortext_gateway:log armortext_audit=1 action=denied earliest=-1d
| stats count by detail conversation_id

# Gateway calls failing?
index=_internal sourcetype=splunk_ta_armortext_gateway:log "gateway_fetch_failed" OR "gateway_error" earliest=-1h
| table _time error_type status error

# Any audit-write failures (meaning the new logger path also broke)?
index=_internal sourcetype=splunk_ta_armortext_gateway:log "audit_write_failed" earliest=-1d
| table _time error event

# Account resolution problems?
index=_internal sourcetype=splunk_ta_armortext_gateway:log "list_account_stanzas_failed" earliest=-1h

# What roles is a user mapped to right now? (matters for ACL evaluation)
| rest /services/authentication/users splunk_server=local
| search title=<username>
| table title roles
```
