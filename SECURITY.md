# Security Policy

## Supported Versions

The project is in alpha (`app.manifest` `developmentStatus = Alpha`). Only the
latest tag receives fixes; downgrade-only patches will not be cut for older
0.x lines.

| Version | Supported          |
|---------|--------------------|
| 0.3.x   | Yes (current)      |
| 0.2.x   | Best effort        |
| < 0.2   | No                 |

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it
responsibly:

1. **Do NOT open a public issue.** Security vulnerabilities should not be
   disclosed publicly until a fix is available.

2. **Use GitHub's private vulnerability reporting feature** on this
   repository (Security tab → "Report a vulnerability"). GitHub routes the
   report directly to repository administrators in a private channel until
   we publish an advisory. Public issues for security topics will be closed
   and replied to with this link.

3. **Include**:
   - A description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

4. **Response timeline**: We aim to acknowledge reports within 48 hours and
   provide a fix or mitigation plan within 7 days.

## Security Architecture

### End-to-End Encryption

All messages are sent through the ArmorText gateway, which handles client-side
E2E encryption before communicating with ArmorText's cloud. The Splunk add-on
never calls the ArmorText REST API directly -- doing so would bypass E2E
encryption. The gateway CLI is the only supported integration path.

### Gateway API (gateway-api.js)

The gateway API is a thin HTTPS server that wraps the ArmorText CLI. It runs
on the same host as the gateway (Docker container, Windows VM, or Linux host).

- **HTTPS by default**: TLS is always enabled. Self-signed certificates are
  auto-generated on first start if no user-provided cert is configured.
  There is no HTTP-only mode for the API endpoints.
- **API key authentication**: All API endpoints require a Bearer token.
  The key is auto-generated on first start or set via environment variable.
  Timing-safe comparison is used to prevent timing attacks.
- **No `verify_ssl=False`**: The Python client does not support disabling
  TLS verification. For self-signed gateway certificates, provide the CA
  certificate in the Splunk UI. This prevents accidental MitM exposure.
- **Gateway CLI is localhost-only**: The API server calls `node gateway.js`
  as a local subprocess. The CLI is never exposed to the network.

### Credentials

- ArmorText gateway account credentials are stored in Splunk's encrypted
  credential storage (via UCC/solnlib). They are never logged or written to
  disk in plaintext by this add-on.
- Credentials are sent per-request over HTTPS from Splunk to the gateway API.
  The gateway relays them to the CLI as command-line arguments and does not
  store them on disk.
- The gateway API key is stored encrypted in Splunk's credential storage.
- The `.env` file is for local development only and must never be committed.

### Credential Flow

```
Splunk (encrypted at rest)
    |
    | HTTPS + Bearer API key
    | + AT credentials in request body
    v
Gateway API (gateway-api.js)
    |
    | child_process.execFile (localhost)
    | --connection.username / --connection.password
    v
Gateway CLI (gateway.js)
    |
    | E2E encrypted
    v
ArmorText Cloud
```

### Splunkd REST Calls

Internal calls to the Splunk REST API (for KV Store ACL lookups, user role
resolution) use the session key from the alert context. In production,
configure proper CA certificates for splunkd.

### KV Store ACL

- Conversation access is governed by a KV Store collection
  (`armortext_conversation_acl`). Only Splunk users whose roles match the
  ACL entry can send to a given conversation.
- All send attempts (authorized and denied) are audited to `_internal` with
  sourcetype `armortext:audit`.

#### Role-matching semantics (important)

ACL matching uses the **directly-assigned roles** of the caller, not
their effective roles after Splunk's role inheritance. Concretely:

- The send path calls `services/authentication/users/<owner>` and reads
  `content.roles` — the list of roles assigned to the user directly. It
  does NOT walk `imported_roles` on each role to compute the effective set.
- If you grant a user `role_armortext_member_comms` and that role inherits
  `power`, the user's match list is `[role_armortext_member_comms]`. An ACL
  entry of `allowed_roles = power` will NOT authorize them. Set
  `allowed_roles = role_armortext_member_comms` instead.
- The single exception is the **admin bypass** (`admin`, `sc_admin`,
  `armortext_admin`, `role_armortext_admin`) — users with any of those
  roles directly assigned skip ACL evaluation entirely. Inheritance is not
  consulted here either.

Rationale: walking `imported_roles` would add a second REST call per send,
the inheritance graph can be deep and cyclic-by-config, and Splunk's own
capability machinery is the right tool for inherited-permission checks
(see `armortext_gateway_read` / `armortext_gateway_admin` in
`authorize.conf`). The ACL list is intentionally a simple membership
predicate over directly-assigned roles.

To gate by an inherited "umbrella" role, either (a) assign the umbrella
role directly to the user as a second role, or (b) name the umbrella role
explicitly in `allowed_roles` AND assign it directly.

Verify these semantics in your environment with
[`docs/runbooks/acl-rbac-smoke.md`](docs/runbooks/acl-rbac-smoke.md). It
walks through allow path, deny path, audit trail check, and the
inheritance trap end-to-end against a real non-admin user.

### What This Replaces

Previous approaches to gateway communication (all replaced by the HTTPS API):

- **Direct REST API** (`public-gateway` OAuth): Bypassed E2E encryption entirely.
- **WinRM / PowerShell Remoting**: Remote shell access requiring domain accounts,
  with no standard TLS configuration documented by ArmorText.
- **Docker exec** (`docker.sock` mount): Gave the Splunk container root-level
  access to the Docker host.
- **Subprocess**: Required the gateway to be on the same host as Splunk.
