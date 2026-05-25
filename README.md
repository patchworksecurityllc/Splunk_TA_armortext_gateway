# ArmorText Gateway for Splunk

Send Splunk alerts and reports to [ArmorText](https://www.armortext.com/)
conversations with end-to-end encryption.

## Overview

This Splunk add-on provides a **custom alert action** ("Send to ArmorText")
that delivers alert notifications and CSV result attachments to ArmorText
conversations. All messages go through an **ArmorText gateway** -- a running
instance of the ArmorText application that handles client-side E2E encryption.

The add-on communicates with the gateway over **HTTPS** via a thin API wrapper
(`gateway-api.js`) that runs alongside the gateway CLI. No WinRM, no Docker
socket access, no subprocess shelling out to remote hosts.

- **HTTPS gateway API client** -- talks to the gateway over TLS with API key
  authentication
- **KV Store conversation ACL** -- role-based access control for which Splunk
  users can send to which conversations
- **Audit logging** -- all send attempts (authorized and denied) logged to
  `_internal` with sourcetype `armortext:audit`
- **Flexible deployment** -- the gateway can run as a Docker container, on
  a Windows VM, or on any host with Node.js
- **Docker Compose dev stack** -- included for development and testing

## App UI

The TA ships a single UCC React surface — there are no Simple XML dashboards. The nav reduces to **Configuration** (default landing) and **Search**.

| Tab | Purpose | Audience |
|---|---|---|
| **Accounts** | One stanza per ArmorText cloud + gateway pairing. The **Primary** column shows a *Sync now* button on the row marked primary, which discovers conversations from that gateway and merges them into the KV ACL. | Admins |
| **Conversations** | KV-backed table of conversation IDs, names, classifications, allowed Splunk roles, and a Fresh / Stale / Never seen badge per row. Edit a row to assign roles via Splunk's native role picker. | Admins |
| **Send Test** | A POST surface that builds a `SendRequest`, runs it through the same `armortext_send_lib.send_one` path as the alert action, and renders the JSON result inline. Useful for ACL/credential verification before wiring real alerts. | Admins |
| **Settings**, **Logging** | UCC defaults — TA-wide defaults (dry-run, timeout, default conversation) and log-level controls. | Admins |

Architecture detail: [`docs/architecture/rest-handlers.md`](docs/architecture/rest-handlers.md), [`docs/architecture/kv-schema.md`](docs/architecture/kv-schema.md).

```
┌──────────────────┐            ┌───────────────────────┐
│  Splunk           │            │  Gateway Host          │
│  Search Head      │            │  (Docker / VM / host)  │
│                   │            │                        │
│  ┌─────────────┐ │   HTTPS    │  gateway-api.js :3443  │
│  │ Alert Action ├─┼───────────┤  (API key auth)        │
│  │ + ACL        │ │  + API key│         │               │
│  │ + Audit      │ │           │    child_process        │
│  └─────────────┘ │            │         │               │
└──────────────────┘            │  gateway.js CLI         │
                                │  (E2E encryption)       │
                                │         │               │
                                │    ArmorText Cloud      │
                                └───────────────────────┘
```

## Prerequisites

- **ArmorText gateway** -- a running instance of the ArmorText application
  with the `gateway-api.js` wrapper. See [Gateway Deployment](#gateway-deployment)
  below.
- **Splunk Enterprise** on a search head (standalone or SHC)
- Python 3.9+ (for development/testing)

## Quick Start

### 1. Clone and configure

```bash
git clone https://github.com/patchworksecurityllc/Splunk_TA_armortext_gateway.git
cd Splunk_TA_armortext_gateway
cp .env.example .env
# Edit .env with your credentials
```

### 2. Build the add-on and start the dev environment

The Docker Compose Splunk service mounts the **full UCC build output** (not the
raw `package/` tree), so Splunk gets generated REST/UI conf and vendored
`lib/` dependencies.

```bash
make venv    # one-time: creates .venv with UCC + deps used by make targets
make build   # required before first `make dev` (creates output/Splunk_TA_armortext_gateway)

# Splunk only (connect to an existing gateway)
make dev

# Splunk + example gateway container
docker compose -f docker/docker-compose.yml --profile gateway up -d
```

### 3. Get the gateway API key

On first start, the gateway auto-generates an API key and a self-signed TLS
certificate. Read the API key from the logs:

```bash
docker logs armortext-gateway
# Look for: Gateway API Key (paste into Splunk UI): <key>
```

Or read it directly:

```bash
docker exec armortext-gateway cat /home/armortext/.armortext/api.key
```

To trust the self-signed cert from Splunk, copy the CA cert:

```bash
docker exec armortext-gateway cat /home/armortext/.armortext/tls/server.crt
```

### 4. Configure the add-on

1. Open Splunk Web at **http://localhost:8000** (login: `admin` / your
   `SPLUNK_PASSWORD` from `.env`)
2. Navigate to the **ArmorText Gateway for Splunk** app
3. Go to **Configuration > Accounts** and add:
   - **Base URL**: `https://app.armortext.co` (or your ArmorText cloud URL)
   - **Username / Password**: your ArmorText gateway account credentials
   - **Gateway URL**: `https://armortext-gateway:3443` (Docker) or
     `https://gw-server.local:3443` (remote host)
   - **Gateway API Key**: the key from step 3
   - **Gateway CA Certificate**: paste the PEM cert if using self-signed
     (leave empty if using a trusted CA)
   - **Primary account**: check this box. The Sync-now button surfaces only on
     primary rows, and downstream consumers (Send Test, alert action default)
     fall back to the primary when no account is named explicitly.
4. Open **Configuration > Accounts** again, find the Primary row, and click
   **Sync now**. This discovers every conversation visible to that gateway and
   appends rows to the **Conversations** tab with `allowed_roles=""` (denied by
   default until you grant roles).
5. Open **Configuration > Conversations**, edit each new row, set
   `classification` and `allowed_roles` (multi-select from Splunk roles), and
   save. The role list reads live from `services/authorization/roles`.
6. Open **Configuration > Send Test**, pick a conversation, type a message, and
   send. Use **Dry run** to exercise ACL + audit without calling the gateway.
7. Create a saved search and add **"Send to ArmorText"** as a trigger action.
   The Conversation dropdown is populated from the KV ACL.

### ACL discovery sync

Two paths populate the KV ACL from gateway discovery, both with identical merge
semantics (see [`docs/architecture/kv-schema.md`](docs/architecture/kv-schema.md)):

- **Sync now button** (admin-triggered, immediate). The *Primary* column on the
  Accounts tab renders a button on the primary-account row. Click it; the JS
  custom cell calls `conversation_acl_rh.handleList?action=sync_from_gateway`
  and shows a status line summarizing appended / updated / unchanged counts.
- **Scheduled saved search** (cron, every 6 hours, enabled by default but inert
  until configured). Set macro `armortext_acl_sync_account` to your primary
  account stanza name (Splunk Web: **Settings > Advanced search > Search
  macros**, or edit `package/default/macros.conf` before packaging). The report
  **ArmorText ACL - merge conversation names from gateway** then runs on
  schedule. Dry-run by temporarily replacing the final `outputlookup` with
  `| table` and inspecting results.

Merge contract (both paths):

- Existing row: `conversation_name` updates if gateway `subject` is non-empty
  and differs; `classification`, `allowed_roles`, `notes`, `updated_by`, and
  `updated_at` are preserved verbatim; `gateway_last_seen` is stamped to now.
- New row: `allowed_roles=""` (denied for non-admin until you set roles),
  `classification="internal"`, `notes=""`, `updated_by="gateway_sync"` (button)
  or `"gateway_discovery"` (cron), `updated_at=now`, `gateway_last_seen=now`.
- Stale row (in KV but not in this gateway response): left untouched. Eventual
  consistency tolerance — a transient gateway hiccup must not erase
  admin-configured ACLs. The "Last seen on gateway" column on the Conversations
  tab will badge it **Stale** after 24 hours.

### Conversation row lifecycle

The add-on never auto-deletes KV rows. This is deliberate:

- A conversation removed from ArmorText (or visible only to a different
  gateway account) keeps its row + ACL in the KV store. The Conversations
  tab marks it **Stale** after 24h without a sync touch, and **Never seen**
  if it was created manually via `+ Add` and never appeared in a gateway
  response.
- Audit history references the conversation by `_key`. Auto-deleting rows
  would orphan audit events and make `index=_internal sourcetype=armortext:audit
  | lookup armortext_conversation_acl _key AS conversation_id` searches lose
  classification + allowed_roles context.
- To clean up confidently: search `| inputlookup armortext_conversation_acl
  | where gateway_last_seen < relative_time(now(), "-30d")` to find rows
  no gateway has seen in 30 days, then delete with `| outputlookup
  armortext_conversation_acl` after filtering out the stale rows, OR
  delete individual rows from the Conversations tab UI.
- An "auto-purge after N days" toggle is on the 0.4.0 roadmap (tracked
  in [`docs/architecture/kv-schema.md`](docs/architecture/kv-schema.md)
  if/when added).

### 5. Gateway ops REST (optional)

The add-on exposes a read-only **EAI** endpoint for operators and dashboards:

- **URL** (example):  
  `/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway/armortext_gateway_ops?action=health&account=<stanza_name>`
- **Query parameters**: `action` = `health` or `conversations`; `account` = ArmorText account stanza name from Configuration.
- **Authorization**: Splunk capability **`armortext_gateway_read`** (declared in `package/default/authorize.conf` and bound in generated `restmap.conf`). Grant is on `role_armortext_sender`, `role_armortext_member_comms`, and `role_armortext_admin`.
- **Restart**: After changing `authorize.conf`, restart Splunk so splunkd picks up new capabilities.

#### Lab verification

From a shell (replace host, admin password, and account stanza name):

```bash
curl -k -u admin:CHANGEME \
  "https://splunk.example:8089/servicesNS/nobody/Splunk_TA_armortext_gateway/Splunk_TA_armortext_gateway/armortext_gateway_ops?action=health&account=STANZA"
```

- **403 Forbidden** if the Splunk user lacks **`armortext_gateway_read`** (or the role that carries it). SAML/SSO names like `user@domain.com` are normal; capability is still checked the same way. Built-in **`power`** does **not** include this capability—either assign an add-on role that does (`role_armortext_sender`, `role_armortext_member_comms`, or `role_armortext_admin`) or add **`armortext_gateway_read`** to a custom role (**Settings → Access controls → Roles → Capabilities**).
- **200 OK** when the user has **`armortext_gateway_read`** and the account stanza exists; the response body includes the EAI payload with gateway health fields.

## Gateway Deployment

The add-on talks to the ArmorText gateway over HTTPS. The gateway runs the
official ArmorText CLI to preserve E2E encryption. `gateway-api.js` is a
single Node.js file (~150 lines, zero npm dependencies) that wraps the CLI
in an HTTPS API.

### Option A: Docker container (example included)

An example Dockerfile is provided in `docker/gateway/` that packages the
ArmorText Linux AppImage + API wrapper into a container.

**Gateway only** (no Splunk; API on the host at `https://localhost:3443` by
default, self-signed TLS on first start):

```bash
make gateway-up
# equivalent:
docker compose -f docker/docker-compose.gateway.yml up -d --build
make gateway-down   # stop
```

Use a different host port if `3443` is taken: `GATEWAY_PUBLISH_PORT=3444 make gateway-up`.

**Splunk + gateway** on one Docker network (local add-on testing; requires
`make build` first for the Splunk app mount):

```bash
docker compose -f docker/docker-compose.yml --profile gateway up -d
```

**Manual image build** (no Compose):

```bash
docker build -t armortext-gateway docker/gateway/
docker run -d --name armortext-gateway -p 3443:3443 \
  -v gateway-data:/home/armortext/.armortext armortext-gateway
```

Set **Gateway URL** in Splunk to `https://armortext-gateway:3443` when Splunk
is on the same Compose network as the dev profile, or `https://localhost:3443`
(or your server hostname) when using **gateway-only** or `docker run` with
`-p 3443:3443`.

For high availability, run multiple containers and configure multiple
accounts in Splunk.

### Option B: Windows / Linux server

1. Install the ArmorText gateway application per ArmorText's documentation
2. Ensure Node.js is installed (already required for the gateway)
3. Copy `docker/gateway/gateway-api.js` to the gateway host
4. Set environment variables:

```bash
export GATEWAY_SCRIPT="/path/to/gateway.js"
export GATEWAY_API_KEY="your-secret-key"
export GATEWAY_TLS_CERT="/path/to/server.crt"
export GATEWAY_TLS_KEY="/path/to/server.key"

# Optional: bind to a specific interface instead of 0.0.0.0 (all interfaces).
# Recommended if the host is multi-homed or has untrusted network segments.
export GATEWAY_BIND="127.0.0.1"

# Optional: limit concurrent CLI subprocess invocations (default: 10)
export GATEWAY_MAX_CONCURRENT="10"
```

5. Run: `node gateway-api.js`
6. Set **Gateway URL** = `https://gw-server.local:3443` in the Splunk UI

> **Firewall note**: By default, the gateway binds to `0.0.0.0` (all
> interfaces). For bare-metal deployments, restrict access with firewall
> rules or set `GATEWAY_BIND` to the appropriate interface address.

This replaces WinRM / PowerShell Remoting entirely -- no domain accounts,
no TrustedHosts configuration, no Remote Management Users group.

### Option C: Local (same host as Splunk)

If the gateway runs on the same host as Splunk, point the Gateway URL to
`https://localhost:3443`.

## Installation (Production)

This add-on is built with Splunk’s **Add-on UCC Generator** (`ucc-gen` from
[`splunk-add-on-ucc-framework`](https://pypi.org/project/splunk-add-on-ucc-framework/)).
The supported flow matches the upstream
[quickstart](https://github.com/splunk/addonfactory-ucc-generator/blob/develop/docs/quickstart.md)
and [commands](https://github.com/splunk/addonfactory-ucc-generator/blob/develop/docs/commands.md)
documentation.

### Standalone Search Head

```bash
make venv          # one-time: .venv + splunk-add-on-ucc-framework
make build
cp -r output/Splunk_TA_armortext_gateway $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart
```

(`make build` sources `.venv/bin/activate` before `ucc-gen`, so vendored Python
libs install into the TA with the venv interpreter—required on **PEP 668**
systems where system `python3` blocks `pip`.)

### Search Head Cluster

```bash
make venv
make package
cp dist/Splunk_TA_armortext_gateway-*.tar.gz /path/to/deployer/
splunk apply shcluster-bundle -target https://sh1:8089
```

**SHC credential replication note.** The encrypted gateway credentials this app
captures (`gateway_api_key`, `password`) are stored in `passwords.conf` under
the `__REST_CREDENTIAL__#Splunk_TA_armortext_gateway#configs/conf-...` realm.
The deployer bundle deliberately does NOT carry `passwords.conf` — secrets are
per-instance, keyed by each member's `splunk.secret`. After the first bundle
push, log in to one SHC member as admin and configure the account on the
Accounts tab; splunkd will replicate the new password entry to the other
members via the normal SHC fan-out (storage/passwords REST). The three configs
this app explicitly replicates via `server.conf [shclustering]` — account,
settings, conversation_acl — cover everything else (account stanza metadata
including `is_primary`, the `[logging] loglevel`, and the `[additional_parameters]`
defaults).

`make package` runs `ucc-gen package --path output/Splunk_TA_armortext_gateway -o dist`
(see `Makefile`). **`TA_VERSION` defaults to `git rev-parse --short HEAD`** and is
passed to `ucc-gen build` as **`--ta-version`**, so the tarball name matches the
current commit (e.g. `Splunk_TA_armortext_gateway-5b6673a.tar.gz`). Override only when
you need a Splunkbase-style semver: `make package TA_VERSION=1.2.3`.

## Build deliverables (Splunk TA + gateway ship kit)

```bash
make venv          # if you have not yet (deliverables needs the same .venv as build)
make deliverables
```

Writes to **`dist/`**:

| Artifact | Description |
|----------|-------------|
| `Splunk_TA_armortext_gateway-<TA_VERSION>.tar.gz` | Splunk add-on (UCC); same as `make package`. |
| `armortext-gateway-ship-<TA_VERSION>.tar.gz` | Gateway-only bundle for a dedicated host: `.env.example`, `docker/docker-compose.gateway.yml`, full `docker/gateway/` (Dockerfile, `gateway-api.js`, `entrypoint.sh`, …), and `README.txt` with run instructions. On Linux: `tar -xzf armortext-gateway-ship-*.tar.gz`, then `cp .env.example .env`, then `docker compose -f docker/docker-compose.gateway.yml up -d --build`. |

`TA_VERSION` defaults to `git rev-parse --short HEAD` for both names. Targets: `make package`, `make gateway-bundle`, or both via **`make deliverables`**.

## Development

```bash
make venv          # one-time: UCC, ruff, pytest, … in .venv
make lint
make test
make test-cov
make build
```

### Pre-commit Hooks

```bash
pip install pre-commit
pre-commit install
```

## Project Structure

```
Splunk_TA_armortext_gateway/
├── globalConfig.json        # UCC add-on configuration (4 tabs)
├── package/                 # Splunk add-on source
│   ├── appserver/static/js/build/custom/
│   │   ├── accounts_sync_cell.js     # "Sync now" button on Accounts table
│   │   ├── send_test_tab.js          # Send Test UCC customTab
│   │   └── stale_badge_cell.js       # Fresh/Stale/Never seen badge
│   ├── bin/
│   │   ├── account_rh.py             # Accounts REST handler (single-primary)
│   │   ├── armortext_client.py       # Gateway HTTPS API client
│   │   ├── armortext_send_lib.py     # Shared send/ACL/audit module (NOT armortext_send.py — that name is reserved for the UCC-generated alert wrapper)
│   │   ├── armortext_send_helper.py  # UCC alert action handler (shim)
│   │   ├── conversation_acl_rh.py    # Conversations KV CRUD + sync_from_gateway
│   │   ├── gateway_ops_rh.py         # Gateway probe + conversation list
│   │   └── send_test_rh.py           # Admin send-test endpoint
│   ├── default/             # Splunk conf files
│   │   ├── collections.conf, transforms.conf  # armortext_conversation_acl KV + lookup
│   │   ├── macros.conf, savedsearches.conf    # ACL sync SPL
│   │   └── data/ui/nav/default.xml            # App menu (UCC config + search)
│   └── lib/                 # Python dependency declarations
├── docker/
│   ├── docker-compose.yml          # Dev: Splunk + optional gateway profile
│   ├── docker-compose.gateway.yml # Gateway API only (no Splunk)
│   ├── GATEWAY_SHIP_README.txt    # Shipped as README.txt in gateway ship tar.gz
│   └── gateway/
│       ├── Dockerfile        # ArmorText AppImage container
│       ├── gateway-api.js    # HTTPS API wrapper for the CLI
│       └── entrypoint.sh     # TLS cert + API key generation
├── tests/                   # pytest unit + integration tests
└── .github/
    └── workflows/           # CI, release, security scanning
```

## Security

- HTTPS everywhere -- TLS by default with auto-generated self-signed certs
- API key authentication between Splunk and gateway
- No `verify_ssl=False` -- provide a CA cert for self-signed trust
- AT credentials encrypted at rest in Splunk, sent over HTTPS per-request
- KV Store ACL enforces per-conversation role-based access. ACL matching uses
  **directly-assigned roles only**, not the effective set after Splunk role
  inheritance — the admin bypass is the only exception. If you grant a user
  `role_X` that inherits `power`, an ACL entry of `allowed_roles = power`
  will NOT match. See [SECURITY.md § Role-matching semantics](SECURITY.md#role-matching-semantics-important)
  for the rationale and recommended workaround.
- All actions are audit-logged
- Operator verification: walk through [`docs/runbooks/acl-rbac-smoke.md`](docs/runbooks/acl-rbac-smoke.md) once per environment to confirm the deny path actually denies.
- See [SECURITY.md](SECURITY.md) for full details

## CI/CD

| Workflow | Trigger | What it does |
|----------|---------|-------------|
| CI | Push/PR to main | Lint, test (Python 3.9/3.11/3.12), UCC build, pip-audit |
| Release | Tag `v*` | Build, test, package `.spl`, create GitHub Release |
| Container Scan | Push to `docker/`, weekly | Trivy vulnerability scan of gateway image |
| CodeQL | Push/PR, weekly | Static analysis for Python security issues |
| Dependabot | Weekly | Auto-PRs for Python, Docker, and GitHub Actions updates |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and PR guidelines.

## License

[Apache License 2.0](LICENSE)
