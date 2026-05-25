'use strict';

const https = require('https');
const http = require('http');
const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const DATA_DIR = process.env.GATEWAY_DATA_DIR || '/home/armortext/.armortext';
const TLS_DIR = path.join(DATA_DIR, 'tls');
const API_KEY_FILE = path.join(DATA_DIR, 'api.key');

const GATEWAY_JS = process.env.GATEWAY_SCRIPT
  || '/opt/armortext/app/gateway.js';
const NODE_BIN = process.env.GATEWAY_NODE || process.execPath;
const CLI_TIMEOUT = parseInt(process.env.GATEWAY_CLI_TIMEOUT, 10) || 120000;
const MAX_CONCURRENT = parseInt(process.env.GATEWAY_MAX_CONCURRENT, 10) || 10;

// Retry policy for transient AT errors. The AT CLI re-authenticates on every
// invocation (the gateway spawns a fresh child process per request), and AT's
// OAuth /login endpoint is rate-limited. Bursty traffic -- production alert
// storms, post-incident catch-up dispatches, or full e2e test suites -- can
// trip the limit and surface as `# Error: Too many requests` from
// `Auth.login`. The AT CLI exits non-zero, runGateway rejects with 502, and
// the Splunk app writes `audit_action="error"`.
//
// Backoff resolves this without any caller-side changes. AT's rate-limit
// window is around 30s in current config, so 5 attempts with 2s + 4s + 8s
// + 16s of waits (= 30s total) clears it for nearly any burst pattern
// without amplifying real outages. Only "Too many requests" triggers a
// retry; other failures (TLS, bad creds, conversation-not-found,
// timeouts) are not transient and surface immediately to the caller.
const CLI_RETRY_ATTEMPTS = parseInt(process.env.GATEWAY_CLI_RETRY_ATTEMPTS, 10) || 5;
const CLI_RETRY_BASE_MS = parseInt(process.env.GATEWAY_CLI_RETRY_BASE_MS, 10) || 2000;
const RATE_LIMIT_RE = /too many requests/i;

const BIND = process.env.GATEWAY_BIND || '0.0.0.0';
const PORT = parseInt(process.env.GATEWAY_PORT, 10) || 3443;
const HEALTH_PORT = parseInt(process.env.GATEWAY_HEALTH_PORT, 10) || 3080;
const VERSION = process.env.ARMORTEXT_VERSION || 'unknown';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

let activeRequests = 0;

function loadApiKey() {
  if (process.env.GATEWAY_API_KEY) return process.env.GATEWAY_API_KEY;
  try {
    return fs.readFileSync(API_KEY_FILE, 'utf8').trim();
  } catch {
    return null;
  }
}

function loadTlsOptions() {
  const certPath = process.env.GATEWAY_TLS_CERT || path.join(TLS_DIR, 'server.crt');
  const keyPath = process.env.GATEWAY_TLS_KEY || path.join(TLS_DIR, 'server.key');
  return {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
    minVersion: 'TLSv1.2',
  };
}

function authenticate(req, apiKey) {
  const key = apiKey || loadApiKey();
  if (!key) return false;
  const header = req.headers['authorization'] || '';
  if (!header.startsWith('Bearer ')) return false;
  const token = header.slice(7);
  // nosemgrep: javascript.lang.security.audit.hardcoded-hmac-key.hardcoded-hmac-key -- 'auth' is a fixed domain separator for timing-safe comparison, not a secret; the actual secret is the API key
  const tokenHash = crypto.createHmac('sha256', 'auth').update(token).digest();
  // nosemgrep: javascript.lang.security.audit.hardcoded-hmac-key.hardcoded-hmac-key
  const keyHash = crypto.createHmac('sha256', 'auth').update(key).digest();
  return crypto.timingSafeEqual(tokenHash, keyHash);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    const MAX_BODY = 10 * 1024 * 1024;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function json(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
  // Stash the body on the response object so logRequest can include it in
  // the structured log line for status >= 400 (the existing logger only
  // captures method/url/status/ms/ip, which is fine for 2xx noise but hides
  // the actionable detail for 4xx/5xx: AT CLI errors, validation rejections,
  // auth failures, etc.). Storing on `res` keeps the call sites the same.
  res._loggedBody = body;
}

function jsonHealth(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function writeCredentialFile(conn) {
  const credPath = path.join(os.tmpdir(), `gw-cred-${crypto.randomBytes(8).toString('hex')}.json`);
  fs.writeFileSync(credPath, JSON.stringify({
    username: conn.username || '',
    password: conn.password || '',
    baseUrl: conn.baseUrl || '',
  }), { mode: 0o600 });
  return credPath;
}

function buildConnectionArgs(credPath) {
  const conn = JSON.parse(fs.readFileSync(credPath, 'utf8'));
  const args = [];
  if (conn.baseUrl) args.push('--connection.baseUrl', conn.baseUrl);
  if (conn.username) args.push('--connection.username', conn.username);
  if (conn.password) args.push('--connection.password', conn.password);
  return args;
}

function execGatewayOnce(args) {
  return new Promise((resolve, reject) => {
    execFile(NODE_BIN, args, { timeout: CLI_TIMEOUT, maxBuffer: 5 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const msg = err.killed ? `CLI timed out after ${CLI_TIMEOUT}ms` : (stderr || err.message);
        return reject({ statusCode: 502, message: msg, code: err.code, stderr });
      }
      resolve({ stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runGateway(subcommand, extraArgs, credPath) {
  // credPath is read fresh on each attempt so a retry can't be defeated by
  // an interim disk error. Cleanup happens once at the end -- the file is
  // small (just JSON creds) so re-reading it is cheap.
  const connArgs = credPath ? buildConnectionArgs(credPath) : [];
  const args = [GATEWAY_JS, subcommand, ...connArgs, ...extraArgs];

  let lastErr;
  for (let attempt = 1; attempt <= CLI_RETRY_ATTEMPTS; attempt++) {
    try {
      const result = await execGatewayOnce(args);
      if (credPath) {
        try { fs.unlinkSync(credPath); } catch { /* best effort */ }
      }
      return result;
    } catch (e) {
      lastErr = e;
      // Only retry on AT-side rate-limit. Other failures (TLS errors,
      // bad creds, conversation-not-found, timeouts) are not transient
      // and retrying would just delay the real error reaching the caller.
      const isRateLimit = e.stderr && RATE_LIMIT_RE.test(e.stderr);
      if (!isRateLimit || attempt === CLI_RETRY_ATTEMPTS) break;
      const delay = CLI_RETRY_BASE_MS * Math.pow(2, attempt - 1);
      console.log(JSON.stringify({
        ts: new Date().toISOString(),
        event: 'cli_retry',
        attempt,
        delay_ms: delay,
        reason: 'rate_limited',
      }));
      await sleep(delay);
    }
  }
  if (credPath) {
    try { fs.unlinkSync(credPath); } catch { /* best effort */ }
  }
  throw lastErr;
}

function writeTempAttachments(attachments) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gw-attach-'));
  const paths = [];
  for (const att of attachments) {
    const safeName = path.basename(att.filename || 'attachment').replace(/[^a-zA-Z0-9._-]/g, '_');
    const filePath = path.join(tmpDir, safeName);
    fs.writeFileSync(filePath, Buffer.from(att.content, 'base64'));
    paths.push(filePath);
  }
  return { tmpDir, paths };
}

function cleanupTempDir(tmpDir) {
  try {
    // nosemgrep: javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal -- f comes from readdirSync of our own mkdtemp dir, not user input
    for (const f of fs.readdirSync(tmpDir)) fs.unlinkSync(path.join(tmpDir, f));
    fs.rmdirSync(tmpDir);
  } catch { /* best effort */ }
}

// ---------------------------------------------------------------------------
// AT CLI output sanitization
// ---------------------------------------------------------------------------
// The upstream ArmorText CLI runs with `--format :u` (Node util.inspect):
// ANSI color escapes, unquoted keys, single-quoted string values, multi-line
// blocks. It also unconditionally prepends an `ENOENT: no such file or
// directory, scandir '/home/armortext/.armortext/keys/<id>'` warning on
// `conversation/find` -- the key cache for unseen conversations isn't
// populated, has been present since day one, and is not a real error.
// Clients still get the verbatim CLI output in `raw` for ops debugging, but
// we also surface a parsed `conversations` array so the Python client (and
// any future SDK) can skip the util.inspect dance.

const ANSI_ESCAPE_RE = /\u001b\[\d+m/g;
const UTIL_INSPECT_OBJECT_RE = /\{[^{}]*\}/g;
const UTIL_INSPECT_FIELD_RE = /(\w+):\s*'([^']*)'/g;
const CLI_WARNING_PREFIXES = ['ENOENT:', 'ENOTDIR:', 'ERROR:', 'Warning:'];

function stripCliNoise(raw) {
  if (!raw) return '';
  const noAnsi = raw.replace(ANSI_ESCAPE_RE, '');
  return noAnsi
    .split('\n')
    .filter((line) => !CLI_WARNING_PREFIXES.some((p) => line.startsWith(p)))
    .join('\n');
}

function parseConversationsOutput(raw) {
  if (!raw) return [];
  const cleaned = stripCliNoise(raw).trim();
  if (!cleaned) return [];

  // Tier 1: clean JSON (single object or array)
  try {
    const parsed = JSON.parse(cleaned);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch { /* fall through */ }

  // Tier 2: NDJSON (one JSON value per non-empty line)
  const ndjson = [];
  let ndjsonOk = true;
  for (const line of cleaned.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      ndjson.push(JSON.parse(trimmed));
    } catch {
      ndjsonOk = false;
      break;
    }
  }
  if (ndjsonOk && ndjson.length > 0) return ndjson;

  // Tier 3: util.inspect blocks ({\n  key: 'value',\n  ...\n})
  const items = [];
  for (const match of cleaned.matchAll(UTIL_INSPECT_OBJECT_RE)) {
    const fields = {};
    for (const [, key, value] of match[0].matchAll(UTIL_INSPECT_FIELD_RE)) {
      fields[key] = value;
    }
    if (Object.keys(fields).length > 0) items.push(fields);
  }
  return items;
}

async function handleConversations(body, res) {
  if (!body.connection) return json(res, 400, { error: 'Missing connection object' });

  const credPath = writeCredentialFile(body.connection);
  const args = ['--include', '_id,created_at,subject', '--format', ':u'];

  try {
    const result = await runGateway('conversation/find', args, credPath);
    // `raw` stays verbatim for ops debugging. `conversations` is the
    // sanitized array clients should prefer; falling back to `raw` parsing
    // is only for older gateway-api.js builds that pre-date this change.
    const conversations = parseConversationsOutput(result.stdout);
    json(res, 200, {
      ok: true,
      raw: result.stdout,
      conversations,
      parsed_count: conversations.length,
    });
  } catch (e) {
    json(res, e.statusCode || 500, { error: e.message });
  }
}

async function handleMessage(body, res) {
  if (!body.connection) return json(res, 400, { error: 'Missing connection object' });
  if (!body.conversation_id) return json(res, 400, { error: 'Missing conversation_id' });

  const credPath = writeCredentialFile(body.connection);
  const args = [
    '--to.ids', body.conversation_id,
    '--include', '_ref,conversation._ref',
    '--format', 'compact:u',
  ];

  if (body.text) args.push('--text', body.text);

  let tmpDir = null;
  try {
    // Always set attachment_count on res so logRequest can surface it for ops
    // diagnostics (and for the e2e attach_csv test). 0 is a meaningful signal
    // -- it lets ops distinguish "Splunk sent a message with no attachments"
    // from "Splunk sent a message with attachments that failed to encode".
    res._attachmentCount = (body.attachments || []).length;
    if (body.attachments && body.attachments.length > 0) {
      const tmp = writeTempAttachments(body.attachments);
      tmpDir = tmp.tmpDir;
      for (const p of tmp.paths) args.push('--attach', p);
    }

    const result = await runGateway('message/sync', args, credPath);
    json(res, 200, { ok: true, raw: result.stdout });
  } catch (e) {
    json(res, e.statusCode || 500, { error: e.message });
  } finally {
    if (tmpDir) cleanupTempDir(tmpDir);
  }
}

function logRequest(req, url, status, start, res) {
  const entry = {
    ts: new Date().toISOString(),
    method: req.method,
    url,
    status,
    ms: Date.now() - start,
    ip: req.socket.remoteAddress,
  };
  // attachment_count is set by handleMessage; surface it for ops + tests.
  // Only include when defined (handleMessage path only) to keep /health
  // and /conversations log entries unchanged.
  if (res && typeof res._attachmentCount === 'number') {
    entry.attachment_count = res._attachmentCount;
  }
  // For error responses, include the response body (capped at 2KB) so the
  // failure is debuggable from `docker logs` alone. Successful responses
  // can contain message content or attachments and must not be logged.
  if (status >= 400 && res && res._loggedBody) {
    entry.error_body = res._loggedBody.length > 2048
      ? res._loggedBody.slice(0, 2048) + '...[truncated]'
      : res._loggedBody;
  }
  console.log(JSON.stringify(entry));
}

async function handleRequest(req, res, apiKey) {
  const start = Date.now();
  const url = req.url.split('?')[0];

  if (url === '/health' && req.method === 'GET') {
    return jsonHealth(res, 200, { status: 'ok', version: VERSION });
  }

  // Pattern: call json() BEFORE logRequest so res._loggedBody is set and
  // logRequest can include the error body for 4xx/5xx. The two-line
  // {json; logRequest} replaces the pre-existing
  // {logRequest; return json} pattern -- functionally identical for the
  // hot path, but logRequest now sees the response body.
  if (!url.startsWith('/api/v1/')) {
    json(res, 404, { error: 'Not found' });
    return logRequest(req, url, 404, start, res);
  }

  if (!authenticate(req, apiKey)) {
    json(res, 401, { error: 'Unauthorized: invalid or missing API key' });
    return logRequest(req, url, 401, start, res);
  }

  if (url === '/api/v1/version' && req.method === 'GET') {
    json(res, 200, { version: VERSION });
    return logRequest(req, url, 200, start, res);
  }

  if (req.method !== 'POST') {
    json(res, 405, { error: 'Method not allowed. Use POST.' });
    return logRequest(req, url, 405, start, res);
  }

  const contentType = req.headers['content-type'] || '';
  if (!contentType.includes('application/json')) {
    json(res, 415, { error: 'Content-Type must be application/json' });
    return logRequest(req, url, 415, start, res);
  }

  if (activeRequests >= MAX_CONCURRENT) {
    json(res, 429, { error: `Too many concurrent requests (limit: ${MAX_CONCURRENT})` });
    return logRequest(req, url, 429, start, res);
  }

  activeRequests++;
  try {
    let body;
    try {
      const raw = await readBody(req);
      body = JSON.parse(raw);
    } catch {
      json(res, 400, { error: 'Invalid JSON body' });
      return logRequest(req, url, 400, start, res);
    }

    if (url === '/api/v1/conversations') {
      await handleConversations(body, res);
    } else if (url === '/api/v1/message') {
      await handleMessage(body, res);
    } else {
      json(res, 404, { error: 'Unknown endpoint' });
    }

    logRequest(req, url, res.statusCode, start, res);
  } finally {
    activeRequests--;
  }
}

function startServers() {
  const key = loadApiKey();
  if (!key) {
    console.error('FATAL: No API key found. Set GATEWAY_API_KEY or run entrypoint.sh first.');
    process.exit(1);
  }

  const tlsOptions = loadTlsOptions();

  const server = https.createServer(tlsOptions, (req, res) => handleRequest(req, res, key));
  server.listen(PORT, BIND, () => {
    console.log(`ArmorText Gateway API listening on https://${BIND}:${PORT}`);
    console.log(`  Gateway CLI: ${GATEWAY_JS}`);
    console.log(`  Node binary: ${NODE_BIN}`);
    console.log(`  CLI timeout: ${CLI_TIMEOUT}ms`);
    console.log(`  Max concurrent: ${MAX_CONCURRENT}`);
    console.log(`  TLS min version: TLSv1.2`);
  });

  // nosemgrep: problem-based-packs.insecure-transport.js-node.using-http-server.using-http-server -- intentional HTTP-only health endpoint bound to 127.0.0.1 for Docker healthchecks; serves no sensitive data
  const healthServer = http.createServer((req, res) => {
    if (req.url === '/health' && req.method === 'GET') {
      return jsonHealth(res, 200, { status: 'ok', version: VERSION });
    }
    jsonHealth(res, 404, { error: 'Not found' });
  });
  healthServer.listen(HEALTH_PORT, '127.0.0.1', () => {
    console.log(`  Health endpoint on http://127.0.0.1:${HEALTH_PORT}/health`);
  });

  function shutdown() {
    console.log('Shutting down...');
    server.close();
    healthServer.close();
    process.exit(0);
  }

  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);

  return { server, healthServer };
}

if (require.main === module) {
  startServers();
}

module.exports = {
  authenticate,
  readBody,
  json,
  jsonHealth,
  writeCredentialFile,
  buildConnectionArgs,
  handleRequest,
  logRequest,
  startServers,
  stripCliNoise,
  parseConversationsOutput,
  MAX_CONCURRENT,
  SECURITY_HEADERS,
};
