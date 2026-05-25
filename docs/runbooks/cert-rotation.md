# Runbook — gateway TLS certificate rotation

The bundled gateway container generates a self-signed ECDSA P-256
certificate on first start. Per `docker/gateway/entrypoint.sh`, the cert
is valid for **365 days** and stores:

- **Subject**: `CN=armortext-gateway`
- **SAN**: `DNS:armortext-gateway, DNS:localhost, IP:127.0.0.1`

After 365 days the Python client will start emitting
`CERTIFICATE_VERIFY_FAILED: certificate has expired` and every send will
fail with a clean `gateway_error` in the audit log.

## When to rotate

- **Expiration approaching** (calendar reminder; cert validity is 365
  days from container's first start, not the last rebuild).
- **Adding a new SAN** (e.g. the gateway is being moved behind a different
  hostname).
- **Suspected key compromise** — host filesystem accessed without
  authorization, container image scanned with `docker save` by a third
  party, etc.
- **Routine security hygiene** — many orgs rotate self-signed certs
  annually or quarterly regardless of expiration.

## Pre-flight: check current cert expiry

```bash
# From any host that can `docker exec` the gateway:
docker exec armortext-gateway openssl x509 \
    -in /home/armortext/.armortext/tls/server.crt \
    -noout -dates -subject -ext subjectAltName

# Example output:
#   notBefore=Apr 15 19:30:00 2026 GMT
#   notAfter=Apr 15 19:30:00 2027 GMT
#   subject=CN=armortext-gateway
#   X509v3 Subject Alternative Name:
#     DNS:armortext-gateway, DNS:localhost, IP Address:127.0.0.1
```

## Rotation procedure

Done from the gateway host shell (the one that owns `gateway-data` volume).

### 1. Snapshot the API key first

The same volume holds `api.key`. Rotating the cert does NOT change the API
key — but a fat-finger `docker volume rm` would wipe both. Grab the key
out of band first:

```bash
docker exec armortext-gateway cat /home/armortext/.armortext/api.key
# Save it somewhere you can paste it back into the Splunk Accounts tab
# if it ever gets wiped accidentally.
```

### 2. Remove the cert + key from the volume

The container's entrypoint regenerates these only when neither file
exists, so deleting both forces fresh generation on next start.

```bash
docker exec armortext-gateway sh -c \
    'rm -f /home/armortext/.armortext/tls/server.crt \
            /home/armortext/.armortext/tls/server.key'
```

### 3. Restart the container

```bash
docker compose -f docker/docker-compose.gateway.yml restart gateway
# OR (manual run):
docker restart armortext-gateway
```

`entrypoint.sh` will regenerate the cert + key on startup with the same
SAN list. Watch logs to confirm:

```bash
docker logs --tail 20 armortext-gateway
# Look for: "Generating self-signed TLS certificate (ECDSA P-256, 365 days)..."
# Look for: "Certificate written to /home/armortext/.armortext/tls/server.crt"
```

### 4. Copy the new public cert to Splunk

The Splunk side pinned the OLD cert via the `Gateway CA Certificate`
field. Now that the cert changed, Splunk no longer trusts the gateway:

```bash
docker exec armortext-gateway cat /home/armortext/.armortext/tls/server.crt
```

Paste the new PEM into **Splunk Web → ArmorText Gateway for Splunk →
Configuration → Accounts → Edit → Gateway CA Certificate → Save** for
each account that targets this gateway.

### 5. Verify

- Splunk Web → ArmorText → Configuration → **Send Test** → pick a
  conversation → tick **Dry run** → Send. `"ok": true,
  "audit_action": "dry_run"`.
- Untick Dry run; Send. `"ok": true, "audit_action": "sent",
  "gateway_status": 200`.

If you get
`CERTIFICATE_VERIFY_FAILED: certificate is not valid for '<host>'`, the
cert's SAN list doesn't include the hostname in your Splunk-side
`Gateway URL` field. Either set `Gateway URL` to `https://localhost:3443`
(which IS in the SAN list) for co-located deployments, or regenerate the
cert with an extra SAN (see next section).

## Adding a SAN (e.g. remote gateway host)

Default SAN is `armortext-gateway, localhost, 127.0.0.1`. If you front
the gateway with a real DNS name (e.g.
`https://gateway.example.com:3443`), you need that name in the SAN list.

```bash
# Exec into the container and regenerate manually:
docker exec -it armortext-gateway sh -c '
  openssl req -x509 \
    -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout /home/armortext/.armortext/tls/server.key \
    -out /home/armortext/.armortext/tls/server.crt \
    -days 365 \
    -subj "/CN=armortext-gateway" \
    -addext "subjectAltName=DNS:armortext-gateway,DNS:localhost,IP:127.0.0.1,DNS:gateway.example.com"
  chmod 600 /home/armortext/.armortext/tls/server.key
  chmod 644 /home/armortext/.armortext/tls/server.crt
'
docker restart armortext-gateway
# Then re-paste the new cert into Splunk Accounts (step 4 above).
```

For long-lived production deployments, prefer a real CA (internal PKI or
Let's Encrypt + DNS-01) instead of self-signed regen on every host
change — set `GATEWAY_TLS_CERT` / `GATEWAY_TLS_KEY` env vars on the
container per `entrypoint.sh:10` so the regen path is skipped entirely.

## Tear-down (revoke trust without rotating)

If you need to invalidate the cert without immediately replacing it (e.g.
suspected compromise, taking the gateway offline):

```bash
docker compose -f docker/docker-compose.gateway.yml stop gateway
# In Splunk: Accounts → Disable each row (so audit shows attempted-send
# rather than no-op failures).
```

Then rotate at your leisure.

## Sign-off checklist

- [ ] Old cert expiration date captured in change ticket
- [ ] API key snapshot taken before deleting cert/key files
- [ ] New cert generated on container restart (visible in `docker logs`)
- [ ] New cert PEM pasted into every Splunk account stanza that targets
      this gateway
- [ ] Dry-run send succeeds against new cert
- [ ] Real send succeeds + audit event lands in `_internal`
