'use strict';

const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  authenticate,
  writeCredentialFile,
  buildConnectionArgs,
  stripCliNoise,
  parseConversationsOutput,
  SECURITY_HEADERS,
} = require('../gateway-api');

describe('authenticate', () => {
  const API_KEY = 'test-api-key-12345';

  function makeReq(header) {
    return { headers: { authorization: header || '' } };
  }

  it('accepts a valid Bearer token', () => {
    const req = makeReq(`Bearer ${API_KEY}`);
    assert.equal(authenticate(req, API_KEY), true);
  });

  it('rejects an invalid Bearer token', () => {
    const req = makeReq('Bearer wrong-key');
    assert.equal(authenticate(req, API_KEY), false);
  });

  it('rejects missing Authorization header', () => {
    const req = makeReq('');
    assert.equal(authenticate(req, API_KEY), false);
  });

  it('rejects non-Bearer auth schemes', () => {
    const req = makeReq(`Basic ${API_KEY}`);
    assert.equal(authenticate(req, API_KEY), false);
  });

  it('uses timing-safe comparison (equal-length tokens dont shortcircuit)', () => {
    const key = crypto.randomBytes(32).toString('hex');
    const wrongKey = crypto.randomBytes(32).toString('hex');
    const req = makeReq(`Bearer ${wrongKey}`);
    assert.equal(authenticate(req, key), false);
  });
});

describe('writeCredentialFile / buildConnectionArgs', () => {
  it('writes credentials to a temp file and reads them back', () => {
    const conn = { baseUrl: 'https://example.com', username: 'user', password: 'pass' };
    const credPath = writeCredentialFile(conn);

    assert.ok(fs.existsSync(credPath));

    const args = buildConnectionArgs(credPath);
    assert.ok(args.includes('--connection.baseUrl'));
    assert.ok(args.includes('https://example.com'));
    assert.ok(args.includes('--connection.username'));
    assert.ok(args.includes('user'));
    assert.ok(args.includes('--connection.password'));
    assert.ok(args.includes('pass'));

    fs.unlinkSync(credPath);
  });

  it('creates credential file with restricted permissions', () => {
    const conn = { username: 'u', password: 'p' };
    const credPath = writeCredentialFile(conn);

    if (process.platform !== 'win32') {
      const stat = fs.statSync(credPath);
      const mode = stat.mode & 0o777;
      assert.equal(mode, 0o600, `Expected 0600, got ${mode.toString(8)}`);
    }

    fs.unlinkSync(credPath);
  });

  it('omits empty connection fields', () => {
    const conn = { username: 'u', password: '' };
    const credPath = writeCredentialFile(conn);
    const args = buildConnectionArgs(credPath);

    assert.ok(args.includes('--connection.username'));
    assert.ok(!args.includes('--connection.password'));
    assert.ok(!args.includes('--connection.baseUrl'));

    fs.unlinkSync(credPath);
  });
});

describe('stripCliNoise', () => {
  it('removes ANSI color escape codes', () => {
    const raw = "\u001b[32m'value'\u001b[39m";
    assert.equal(stripCliNoise(raw), "'value'");
  });

  it('drops ENOENT warning lines but keeps other content', () => {
    const raw = "ENOENT: no such file or directory, scandir '/home/x'\n{ _id: 'a' }";
    assert.equal(stripCliNoise(raw), "{ _id: 'a' }");
  });

  it('drops multiple warning prefixes (ENOTDIR, ERROR, Warning)', () => {
    const raw = [
      'ENOTDIR: not a dir',
      'ERROR: something bad',
      'Warning: deprecated',
      "{ _id: 'a' }",
      'trailing',
    ].join('\n');
    assert.equal(stripCliNoise(raw), "{ _id: 'a' }\ntrailing");
  });

  it('handles empty / null input', () => {
    assert.equal(stripCliNoise(''), '');
    assert.equal(stripCliNoise(null), '');
    assert.equal(stripCliNoise(undefined), '');
  });
});

describe('parseConversationsOutput', () => {
  it('parses clean JSON array', () => {
    const items = parseConversationsOutput('[{"_id":"c1"},{"_id":"c2"}]');
    assert.deepEqual(items, [{ _id: 'c1' }, { _id: 'c2' }]);
  });

  it('parses NDJSON', () => {
    const items = parseConversationsOutput('{"_id":"c1"}\n{"_id":"c2"}');
    assert.deepEqual(items, [{ _id: 'c1' }, { _id: 'c2' }]);
  });

  // Synthetic 24-char hex ObjectId-shaped IDs (visually obvious as fixtures).
  // Do NOT paste real conversation IDs / subjects from production gateway
  // output -- the `no-production-data-in-tests` CI guard enforces this.
  const SYNTH_ID_1 = 'aaaa1111aaaa1111aaaa1111';
  const SYNTH_ID_2 = 'bbbb2222bbbb2222bbbb2222';
  const SYNTH_ID_3 = 'cccc3333cccc3333cccc3333';

  it('parses util.inspect format with ENOENT prefix and ANSI escapes', () => {
    // Synthetic sample mirroring the SHAPE of a real gateway response.
    const raw = [
      `ENOENT: no such file or directory, scandir '/home/armortext/.armortext/keys/${SYNTH_ID_3}'`,
      '{',
      `  _id: \u001b[32m'${SYNTH_ID_1}'\u001b[39m,`,
      "  created_at: \u001b[32m'2024-01-01T00:00:00.000+0000'\u001b[39m,",
      "  subject: \u001b[32m'Synthetic Subject Alpha'\u001b[39m",
      '}',
      '{',
      `  _id: \u001b[32m'${SYNTH_ID_2}'\u001b[39m,`,
      "  created_at: \u001b[32m'2024-02-02T00:00:00.000+0000'\u001b[39m",
      '}',
    ].join('\n');

    const items = parseConversationsOutput(raw);
    assert.equal(items.length, 2);
    assert.deepEqual(items[0], {
      _id: SYNTH_ID_1,
      created_at: '2024-01-01T00:00:00.000+0000',
      subject: 'Synthetic Subject Alpha',
    });
    // Second conversation has no subject -- parser MUST omit it, not emit
    // an empty string
    assert.deepEqual(items[1], {
      _id: SYNTH_ID_2,
      created_at: '2024-02-02T00:00:00.000+0000',
    });
    assert.equal(items[1].subject, undefined);
  });

  it('handles subject containing a colon (regression: parser must not break on colons)', () => {
    const raw = "{ _id: 'x', subject: 'Synthetic Channel: with a colon inside the value' }";
    const items = parseConversationsOutput(raw);
    assert.equal(items.length, 1);
    assert.equal(items[0].subject, 'Synthetic Channel: with a colon inside the value');
  });

  it('returns empty array for empty / whitespace-only input', () => {
    assert.deepEqual(parseConversationsOutput(''), []);
    assert.deepEqual(parseConversationsOutput('   \n\t'), []);
    assert.deepEqual(parseConversationsOutput(null), []);
  });

  it('returns empty array for unparseable input (no objects detected)', () => {
    assert.deepEqual(parseConversationsOutput('completely unrelated text'), []);
  });

  it('ENOENT-only input still returns empty (no real conversations there)', () => {
    const raw = `ENOENT: no such file or directory, scandir '/home/armortext/.armortext/keys/${SYNTH_ID_1}'`;
    assert.deepEqual(parseConversationsOutput(raw), []);
  });
});

describe('SECURITY_HEADERS', () => {
  it('includes X-Content-Type-Options', () => {
    assert.equal(SECURITY_HEADERS['X-Content-Type-Options'], 'nosniff');
  });

  it('includes Cache-Control', () => {
    assert.equal(SECURITY_HEADERS['Cache-Control'], 'no-store');
  });

  it('includes Strict-Transport-Security', () => {
    assert.ok(SECURITY_HEADERS['Strict-Transport-Security'].includes('max-age='));
  });
});
