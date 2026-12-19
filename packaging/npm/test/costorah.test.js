'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const c = require('../bin/costorah.js');

const now = 1_800_000_000;
function manifest(extra) {
  return Buffer.from(JSON.stringify(Object.assign({
    v: 1, version: '0.2.0', released_at: now - 10, expires_at: now + 1000,
    files: [{ target: 'linux-x86_64', url: 'https://example.invalid/aineb-agent-linux-x86_64', sha256: 'a'.repeat(64) }],
  }, extra)));
}
function keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
  return { raw, privateKey };
}

test('targets', () => {
  assert.strictEqual(c.target('linux', 'x64'), 'linux-x86_64');
  assert.strictEqual(c.target('linux', 'arm64'), 'linux-aarch64');
  assert.strictEqual(c.target('darwin', 'arm64'), 'macos-aarch64');
  assert.strictEqual(c.target('darwin', 'x64'), 'macos-x86_64');
  assert.throws(() => c.target('win32', 'x64'), /macOS and Linux/);
  assert.throws(() => c.target('linux', 'ia32'), /CPU/);
});

test('release address follows the package version', () => {
  assert.match(c.releaseBase({}, '0.2.0'), /\/releases\/download\/v0\.2\.0$/);
  assert.match(c.releaseBase({}, '0.0.0-dev'), /\/releases\/latest\/download$/);
  assert.strictEqual(c.releaseBase({ COSTORAH_RELEASES: 'https://h/x/' }, '0.2.0'), 'https://h/x');
});

test('a signed manifest is checked', () => {
  const { raw, privateKey } = keypair();
  const m = manifest();
  const sig = crypto.sign(null, m, privateKey).toString('base64');
  const f = c.pickFile(m, sig, raw, 'linux-x86_64', now);
  assert.strictEqual(f.version, '0.2.0');
  assert.strictEqual(f.sha256, 'a'.repeat(64));
  // a changed manifest, a missing signature or another key is refused
  assert.throws(() => c.pickFile(manifest({ version: '9.9.9' }), sig, raw, 'linux-x86_64', now), /signature does not match/);
  assert.throws(() => c.pickFile(m, null, raw, 'linux-x86_64', now), /no signature/);
  assert.throws(() => c.pickFile(m, sig, keypair().raw, 'linux-x86_64', now), /signature does not match/);
});

test('expiry, targets and urls', () => {
  assert.throws(() => c.pickFile(manifest(), null, '', 'linux-x86_64', now + 1000), /expired/);
  assert.throws(() => c.pickFile(manifest({ expires_at: undefined }), null, '', 'linux-x86_64', now), /no expiry/);
  assert.throws(() => c.pickFile(manifest(), null, '', 'macos-aarch64', now), /no build for macos-aarch64/);
  const http = manifest({ files: [{ target: 'linux-x86_64', url: 'http://x/a', sha256: 'a'.repeat(64) }] });
  assert.throws(() => c.pickFile(http, null, '', 'linux-x86_64', now), /not https/);
  assert.throws(() => c.pickFile(Buffer.from('{'), null, '', 'linux-x86_64', now), /not valid JSON/);
  assert.strictEqual(c.releasePubkey({}), '', 'no key in a checkout');
  assert.strictEqual(c.releasePubkey({ COSTORAH_RELEASE_PUBKEY: 'abc' }), 'abc');
});

test('command line', () => {
  assert.deepStrictEqual(c.plan([]), [false, ['setup']]);
  assert.deepStrictEqual(c.plan(['setup', '--yes']), [false, ['setup', '--yes']]);
  assert.deepStrictEqual(c.plan(['--install-only']), [true, []]);
  assert.deepStrictEqual(c.plan(['doctor']), [false, ['doctor']]);
  assert.deepStrictEqual(c.plan(['--help']), [false, null]);
});

test('the binary replaces an old one in place', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'costorah-npm-'));
  c.placeBinary(d, Buffer.from('old'));
  const dest = c.placeBinary(d, Buffer.from('new'));
  assert.strictEqual(fs.readFileSync(dest, 'utf8'), 'new');
  assert.strictEqual(fs.statSync(dest).mode & 0o777, 0o755);
  assert.deepStrictEqual(fs.readdirSync(d).filter((n) => n.endsWith('.new')), []);
});
