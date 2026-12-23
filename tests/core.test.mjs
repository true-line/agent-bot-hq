// HQ pilot core: the Machine channel client, the catalog envelope and the CLI,
// against an in-process fake Machine that checks requests the way
// agent-bot-machine's Gate does.
import assert from 'node:assert/strict';
import { createHash, sign, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { brewItem, catalogDelivery, signedBytes, validFormula } from '../core/catalog.mjs';
import { keyFromSeed, loadKey, publicKeyFromRaw } from '../core/keys.mjs';
import { createMachineClient, requestPayload, signRequest, verifyReply } from '../core/machine.mjs';
import { pairCommand, run } from '../core/main.mjs';

const daemon = keyFromSeed(Buffer.alloc(32, 7));
const tmp = () => mkdtempSync(join(tmpdir(), 'hq-core-'));

function signedReply(fields, requestNonce, { key = daemon, body } = {}) {
  const r = { ok: true, ...fields, timestamp: Math.floor(Date.now() / 1000), nonce: 'n'.repeat(22), request_nonce: requestNonce };
  const bodyText = body ?? '';
  const payload = [r.ok, r.diagnostic ?? '', r.message ?? '', r.state ?? '', bodyText, r.timestamp, r.nonce, r.request_nonce].join('\n');
  r.signature = sign(null, Buffer.from(payload), key.privateKey).toString('base64');
  let line = JSON.stringify(r);
  if (body !== undefined) line = line.replace(/}$/, `,"body":${body}}`);
  return line;
}

// A fake Machine: one paired key, the same signature and nonce checks, and
// a catalog that must arrive before plan.
function fakeMachine(dir, paired) {
  writeFileSync(join(dir, 'daemon.pub'), daemon.publicKey);
  const seen = new Set();
  const log = [];
  let catalog = null;
  const plans = new Map();
  const server = createServer((sock) => {
    sock.once('data', (d) => {
      const req = JSON.parse(d.toString());
      log.push(req);
      const reply = (fields, body) => sock.end(`${signedReply(fields, req.nonce, { body })}\n`);
      const pub = Buffer.from(req.public_key, 'base64');
      if (!pub.equals(paired()) || seen.has(req.nonce)
        || !verify(null, requestPayload(req), publicKeyFromRaw(pub), Buffer.from(req.signature, 'base64'))) {
        return reply({ ok: false, diagnostic: 'MM_DAEMON_UNKNOWN_KEY' });
      }
      seen.add(req.nonce);
      if (req.verb === 'status') return reply({ state: 'reported' }, '{"software":{"a<b":1}}');
      if (req.verb === 'catalog') {
        const raw = Buffer.from(req.envelope.catalog, 'base64');
        const key = publicKeyFromRaw(Buffer.from(req.catalog_key.public_key.slice(8), 'base64'));
        const ok = verify(null, signedBytes(req.envelope.key_id, req.envelope.version, req.envelope.issued_at, raw), key,
          Buffer.from(req.envelope.sig, 'base64'));
        if (!ok) return reply({ ok: false, diagnostic: 'MM_DAEMON_TAMPERED' });
        catalog = JSON.parse(raw);
        return reply({ state: 'accepted', message: String(req.envelope.version) });
      }
      if (req.verb === 'plan') {
        if (!catalog?.items.some((i) => i.name === req.name && i.targets.includes(req.target))) {
          return reply({ ok: false, diagnostic: 'MM_DAEMON_NOT_IN_CATALOG' });
        }
        plans.set('plan-1', req.name);
        return reply({ state: 'saved', message: 'plan-1' });
      }
      if (req.verb === 'apply') {
        if (req.name || !plans.has(req.plan_id)) return reply({ ok: false, diagnostic: 'MM_DAEMON_UNDECLARED' });
        return reply({ state: 'applied', message: req.plan_id });
      }
      return reply({ ok: false, diagnostic: 'MM_DAEMON_VERB_UNKNOWN' });
    });
  });
  return new Promise((resolve) => server.listen(join(dir, 'daemon.sock'), () => resolve({ server, log })));
}

test('keys are created 0600 in a 0700 home and reused', () => {
  const home = join(tmp(), 'hq');
  const a = loadKey(home, 'channel');
  const b = loadKey(home, 'channel');
  assert.ok(a.publicKey.equals(b.publicKey));
  assert.equal(statSync(home).mode & 0o777, 0o700);
  assert.equal(statSync(join(home, 'channel.key')).mode & 0o777, 0o600);
});

test('the request payload follows Machine canonical() and verifies', () => {
  const key = keyFromSeed(Buffer.alloc(32, 1));
  const req = signRequest({ verb: 'plan', name: 'ripgrep', target: 'global' }, key);
  assert.equal(requestPayload(req).toString(), `plan\nripgrep\n\nglobal\n\n\n\n\n${req.timestamp}\n${req.nonce}`);
  assert.ok(verify(null, requestPayload(req), publicKeyFromRaw(key.publicKey), Buffer.from(req.signature, 'base64')));
});

test('a reply is verified over its raw body text and bound to the request nonce', () => {
  const body = '{"x":"\\u003c","n":1.50}';
  const line = signedReply({ state: 'reported' }, 'abc', { body });
  assert.equal(verifyReply(line, 'abc', daemon.publicKey, 'status').state, 'reported');
  assert.throws(() => verifyReply(line, 'other', daemon.publicKey, 'status'), /different request/);
  assert.throws(() => verifyReply(line.replace('1.50', '1.5'), 'abc', daemon.publicKey, 'status'), /not signed/);
  const forged = signedReply({ state: 'reported' }, 'abc', { key: keyFromSeed(Buffer.alloc(32, 9)) });
  assert.throws(() => verifyReply(forged, 'abc', daemon.publicKey, 'status'), /not signed/);
});

test('the catalog envelope signs the format, key id, version, time and digest', () => {
  const key = keyFromSeed(Buffer.alloc(32, 2));
  const d = catalogDelivery([brewItem('ripgrep')], key, { now: () => 1_700_000_000_123 });
  const raw = Buffer.from(d.envelope.catalog, 'base64');
  assert.deepEqual(JSON.parse(raw), { items: [{ name: 'ripgrep', options: [], targets: ['global'], provider: 'brew', formula: 'ripgrep' }], version: 1 });
  assert.equal(d.envelope.key_id, createHash('sha256').update(key.publicKey).digest('hex').slice(0, 16));
  assert.equal(d.envelope.version, 1_700_000_000_123);
  assert.equal(d.envelope.issued_at, 1_700_000_000);
  assert.ok(verify(null, signedBytes(d.envelope.key_id, d.envelope.version, d.envelope.issued_at, raw),
    publicKeyFromRaw(key.publicKey), Buffer.from(d.envelope.sig, 'base64')));
});

test('formula names are checked before anything is sent', () => {
  for (const ok of ['ripgrep', 'python@3.12', 'homebrew/core/git', 'gtk+3']) assert.ok(validFormula(ok), ok);
  for (const bad of ['', 'Rip', '-x', 'a b', 'a;b', '../x', 'a/b/c/d']) assert.ok(!validFormula(bad), bad);
  assert.equal(brewItem('owner/tap/tool').name, 'tool');
});

test('pair, status and brew install run end to end against a paired Machine', async () => {
  const dir = tmp();
  const home = join(dir, 'hq');
  const env = { AGENT_BOT_HQ_HOME: home, AGENT_MACHINE_CHANNEL: dir };
  const lines = [];
  const out = (s) => lines.push(s);
  assert.equal(await run(['pair', '--json'], { env, out }), 0);
  const paired = JSON.parse(lines.pop());
  assert.equal(paired.command, pairCommand(Buffer.from(paired.public_key, 'hex')));
  const { server, log } = await fakeMachine(dir, () => Buffer.from(paired.public_key, 'hex'));
  try {
    assert.equal(await run(['machine', 'status', '--json'], { env, out }), 0);
    assert.deepEqual(JSON.parse(lines.pop()).machine, { state: 'reported', body: { software: { 'a<b': 1 } } });
    assert.equal(readFileSync(join(home, 'machine.pub')).equals(daemon.publicKey), true);
    assert.equal(await run(['brew', 'install', 'ripgrep', '--json'], { env, out }), 0);
    assert.deepEqual(JSON.parse(lines.pop()), { formula: 'ripgrep', plan: 'plan-1', state: 'applied' });
    assert.deepEqual(log.map((r) => r.verb), ['status', 'catalog', 'plan', 'apply']);
  } finally { server.close(); }
});

test('a lost answer is told apart from a request that never reached Machine', async () => {
  const dir = tmp();
  writeFileSync(join(dir, 'daemon.pub'), daemon.publicKey);
  const home = join(dir, 'hq');
  const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir });
  const write = () => machine.defaults('com.apple.dock', 'autohide', { type: 'bool', value: 'true' });
  await assert.rejects(write(), (e) => e.sent === false);
  let answer = '';
  const server = createServer((sock) => sock.once('data', () => sock.end(answer)));
  await new Promise((resolve) => server.listen(join(dir, 'daemon.sock'), resolve));
  try {
    await assert.rejects(write(), (e) => e.sent === true && /without a reply/.test(e.message));
    answer = '{"ok":true}\n';
    await assert.rejects(write(), (e) => e.sent === true && /incomplete/.test(e.message));
  } finally { server.close(); }
});

test('HQ refuses a Machine whose daemon key changed after pinning', async () => {
  const dir = tmp();
  const home = join(dir, 'hq');
  const key = loadKey(home, 'channel');
  const { server } = await fakeMachine(dir, () => key.publicKey);
  try {
    const machine = createMachineClient({ home, key, dir });
    await machine.status();
    writeFileSync(join(dir, 'daemon.pub'), Buffer.alloc(32, 3));
    await assert.rejects(machine.status(), /daemon key changed/);
  } finally { server.close(); }
});

test('the LaunchDaemon runs HQ as its service account from root-owned code', async () => {
  const { plist, stableNode, accountHome, ACCOUNT, LABEL } = await import('../core/service.mjs');
  const xml = plist({ node: '/opt/homebrew/opt/node/bin/node', codeDir: '/Library/Application Support/agent-bot-hq', home: '/var/agent-bot-hq' });
  assert.ok(xml.includes(`<key>Label</key><string>${LABEL}</string>`));
  assert.ok(xml.includes(`<key>UserName</key><string>${ACCOUNT}</string>`));
  assert.match(xml, /<string>\/Library\/Application Support\/agent-bot-hq\/core\/main\.mjs<\/string>\s*<string>run<\/string>/);
  assert.match(xml, /<key>HOME<\/key><string>\/var\/agent-bot-hq<\/string>/);
  assert.match(plist({ node: '/n', home: '/h', env: { A: 'x&<y>' } }), /<key>A<\/key><string>x&amp;&lt;y&gt;<\/string>/);
  assert.equal(stableNode('/opt/homebrew/Cellar/node/25.1.0/bin/node', () => true), '/opt/homebrew/opt/node/bin/node');
  assert.equal(stableNode('/opt/homebrew/Cellar/node/25.1.0/bin/node', () => false), '/opt/homebrew/Cellar/node/25.1.0/bin/node');
  assert.equal(stableNode('/usr/bin/node', () => true), '/usr/bin/node');
  assert.equal(accountHome('_x', () => 'NFSHomeDirectory: /var/agent-bot-hq\n'), '/var/agent-bot-hq');
  assert.equal(accountHome('_x', () => { throw new Error('eDSRecordNotFound'); }), null);
});

test('the CLI runs from a path with a space, as the LaunchDaemon install puts it', async () => {
  const { cpSync } = await import('node:fs');
  const { execFileSync } = await import('node:child_process');
  const root = join(mkdtempSync(join(tmpdir(), 'hq-')), 'Application Support');
  for (const part of ['core', 'hq', 'sdk', 'governance', 'package.json']) cpSync(new URL(`../${part}`, import.meta.url), join(root, part), { recursive: true });
  const out = execFileSync(process.execPath, [join(root, 'core', 'main.mjs'), 'pair', '--json'],
    { encoding: 'utf8', env: { AGENT_BOT_HQ_HOME: join(root, 'home'), PATH: process.env.PATH } });
  assert.match(JSON.parse(out).command, /^managed-machine daemon pair /);
});

test('an unpaired HQ gets Machine signed refusal', async () => {
  const dir = tmp();
  const home = join(dir, 'hq');
  const { server } = await fakeMachine(dir, () => Buffer.alloc(32, 4));
  try {
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir });
    await assert.rejects(machine.status(), (e) => e.diagnostic === 'MM_DAEMON_UNKNOWN_KEY');
  } finally { server.close(); }
});
