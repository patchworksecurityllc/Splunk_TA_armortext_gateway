# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-05-25

Initial public release. Status: **Alpha** (per `package/app.manifest`).
End-to-end verified on Splunk Enterprise 9.4 against ArmorText 0.35.x.
License: Apache 2.0.

### Splunk add-on

- Custom alert action **Send to ArmorText** — delivers alert notifications
  with optional CSV results and PDF dashboard renders to ArmorText
  conversations, end-to-end encrypted via the ArmorText gateway.
- **UCC React UI** with four tabs — Accounts (per ArmorText cloud + gateway
  pairing, with primary-account flag and *Sync now*), Conversations
  (KV-backed CRUD with role picker and freshness badges), Send Test
  (admin send-and-inspect surface), Settings/Logging (defaults + log-level
  controls). No Simple XML dashboards.
- **KV Store conversation ACL** — role-based access control over which
  Splunk roles may send to which conversations, with an admin-bypass for
  built-in admin / `sc_admin` and the app's own admin role.
- **Audit logging** — every send attempt (authorized and denied) writes to
  `_internal` with sourcetype `armortext:audit`. Operational logs land in
  a dedicated `splunk_ta_armortext_gateway.log` (auto-rotated, 25 MB × 5)
  via `solnlib.log.Logs`.
- **Capability-gated REST endpoints** — `armortext_gateway_read` and
  `armortext_gateway_admin` enforce 403 boundaries on every custom EAI
  handler.

### Gateway container

- **HTTPS API server** (`gateway-api.js`) wraps the ArmorText CLI with a
  Bearer-token API. TLS is mandatory; the Python client has no
  `verify_ssl=False` codepath.
- **Auto-generated ECDSA P-256 self-signed cert and API key** on first
  start; rotation instructions printed to logs.
- **Corporate TLS interception (MITM) support** via
  `GATEWAY_EGRESS_CA_PEM` — paste a corp CA chain and the entrypoint
  validates and exposes it as `NODE_EXTRA_CA_CERTS` to every subprocess.
- **AT rate-limit retry-with-backoff** — automatic retry on transient
  `Too many requests` errors from the AT OAuth `/login` endpoint
  (5 attempts, 30s exponential window, tunable). Other failure classes
  short-circuit immediately.
- **Concurrency limiter** (`GATEWAY_MAX_CONCURRENT`, default 10) returns
  HTTP 429 when exceeded.
- **Security headers** on every response (HSTS, X-Content-Type-Options,
  Cache-Control), structured JSON request logs with `attachment_count`
  and 4xx/5xx body fields for operability.

### Test coverage

- **Unit tests** across all REST handlers, the gateway-CLI client, the
  send library, and the build-time HTML patcher.
- **Docker-orchestrated end-to-end suite** — `make test-e2e-up` spins
  Splunk 9.4 + the gateway container, REST-seeds users/roles/ACLs, and
  `make test-e2e` runs ~30 checks covering health, account stanza wiring,
  conversation sync, KV ACL CRUD, the full 3×3 ACL truth-table matrix,
  audit-event shape, alert-action UI rendering, capabilities gating,
  CSV and PDF attachment plumbing, scheduled-alert dispatch via real
  splunkd cron, and a real send to a configured AT conversation.
- **Node test runner** unit tests for `gateway-api.js` covering auth,
  TLS configuration, security headers, and CLI-output parsing.

### Build & release

- **Splunk AppInspect** (cloud + self-service tags) clean release
  pipeline; report uploaded as workflow artifact.
- **Build-time HTML post-processor** (`scripts/patch_alert_form_html.py`)
  injects `value="1"` into UCC-generated alert form checkboxes so saves
  from Splunk Web's alert UI persist correctly.
- **CodeQL** static analysis for Python and JavaScript.
- **Trivy** container image scanning.
- **Dependabot** for Python, Docker, and GitHub Actions updates.
- **Pre-commit** with ruff and detect-secrets.
- All GitHub Actions pinned to commit SHAs.

### Security

- TLS 1.2 minimum on the gateway API server.
- API-key authentication uses timing-safe comparison.
- Credentials passed to the AT CLI are written to mode-0600 temp files
  with immediate cleanup after each invocation.
- API key printed only on first generation (opt-in re-print via
  `GATEWAY_PRINT_KEY=true`).
- Splunk add-on credentials stored encrypted via UCC / `solnlib`; never
  logged or written to disk in plaintext.
- Audit-event KV interpolation is escape-encoded against log injection.
