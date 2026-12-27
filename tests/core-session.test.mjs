// The login helper that changes settings as the person at the desktop, over
// a real socket, with a stand-in for /usr/bin/defaults and killall.
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readdirSync } from 'node:fs';
import { request } from 'node:http';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { HelperRefused, perform, runSession, startSessions } from '../core/session.mjs';
import { PROOF_DIR } from '../core/signin.mjs';
import { startUi } from '../core/ui.mjs';

const me = process.getuid();
const folder = () => { const d = mkdtempSync(join(tmpdir(), 'hq-session-')); chmodSync(d, 0o755); return d; };
const until = async (what) => { for (let i = 0; i < 200; i++) { const v = what(); if (v) return v; await sleep(10); } throw new Error('timed out'); };

function fakeMac() {
  const saved = new Map();
  const calls = [];
  const run = async (file, args) => {
    calls.push([file, ...args]);
    const no = (stderr) => ({ ok: false, stdout: '', stderr });
    const yes = (stdout = '') => ({ ok: true, stdout, stderr: '' });
    if (file === '/usr/bin/killall') return args[0] === 'Dock' ? yes() : no('No matching processes belonging to you were found');
    const [verb, domain, key, type, value] = args;
    const id = `${domain} ${key}`;
    if (verb === 'write') {
      if (key === 'locked') return no('Could not write domain');
      if (key === 'slow') await sleep(500);
      saved.set(id, { type: type.slice(1), value });
      return yes();
    }
    if (domain === 'com.example.broken' || key === 'lost') return no('cfprefsd is not answering');
    if (verb === 'export') return yes('<plist/>');
    if (key === 'macos27' && !saved.has(id)) return no(`Error: Could not find key '${key}' in domain '${domain}'.\n`);
    if (!saved.has(id)) return no(`The domain/default pair of (${domain}, ${key}) does not exist`);
    return yes(verb === 'read' ? `${saved.get(id).value}\n` : `Type is ${saved.get(id).type}\n`);
  };
  return { run, calls, saved };
}

async function joined(t, { dir = folder(), run = fakeMac().run, ...opts } = {}) {
  const hq = await startSessions({ dir, ...opts });
  const stop = new AbortController();
  const helper = runSession({ dir, owner: () => me, run, retryMs: 10, signal: stop.signal, log: () => {} });
  t.after(async () => { stop.abort(); await helper; await hq.close(); });
  return { dir, hq, stop, helper, client: await until(() => hq.client(me)) };
}

test('HQ reads and changes settings through the helper of the account it asks for', async (t) => {
  const { hq, client } = await joined(t);
  assert.equal(hq.client(me + 1), null);
  assert.deepEqual(await client.defaults('com.apple.dock', 'autohide'), { state: 'read', domain: 'com.apple.dock', key: 'autohide', exists: false, value: '' });
  const want = { domain: 'com.apple.dock', key: 'autohide', exists: true, type: 'bool', value: 'true' };
  assert.deepEqual(await client.defaults('com.apple.dock', 'autohide', { type: 'bool', value: 'true' }), { state: 'written', ...want });
  assert.deepEqual(await client.defaults('com.apple.dock', 'autohide'), { state: 'read', ...want });
  assert.deepEqual(await client.relaunch('Dock'), { state: 'relaunched' });
  assert.deepEqual(await client.relaunch('Finder'), { state: 'not-running' });
  assert.equal((await client.defaults('com.apple.dock', 'macos27')).exists, false); // macOS 27 has other words for an unset key
  await assert.rejects(client.defaults('com.example.broken', 'k'), (e) => e instanceof HelperRefused && /: cfprefsd is not answering$/.test(e.message));
  assert.equal((await client.defaults('com.apple.dock', 'lost', { type: 'int', value: '1' })).state, 'unconfirmed');
});

test('the helper refuses anything but the settings it is for', async () => {
  const { run, calls } = fakeMac();
  const d = { op: 'defaults', domain: 'com.apple.dock', key: 'k' };
  for (const bad of [
    { op: 'shell' }, {}, { op: 'relaunch', app: 'Safari' }, { op: 'relaunch' },
    { ...d, domain: '/etc/passwd' }, { ...d, domain: 'dock' }, { ...d, domain: 1 }, { ...d, key: 'a\nb' }, { ...d, key: '' },
    { ...d, type: 'bool', value: 'yes' }, { ...d, type: 'data', value: '00' }, { ...d, type: 'constructor', value: 'x' },
    { ...d, type: 'int', value: '9223372036854775808' }, { ...d, type: 'float', value: 'nan' }, { ...d, type: 'string' },
    { ...d, value: 'x' }, { ...d, type: 'string', value: 'a\nb' }, { ...d, type: 'string', value: 'x'.repeat(1025) },
  ]) await assert.rejects(perform(bad, run), HelperRefused, JSON.stringify(bad));
  assert.deepEqual(calls, []);
  assert.equal((await perform({ ...d, type: 'int', value: '-9223372036854775808' }, run)).state, 'written');
});

test('an account that does not prove itself is not a helper', async (t) => {
  const dir = folder();
  const hq = await startSessions({ dir });
  t.after(() => hq.close());
  const say = (...messages) => new Promise((resolve) => {
    const sock = connect(join(dir, 'session.sock'));
    let got = '';
    sock.on('connect', () => sock.write(`${JSON.stringify(messages.shift())}\n`));
    sock.on('data', (d) => { got += d; const m = messages.shift(); if (m) sock.write(`${JSON.stringify(m)}\n`); });
    sock.on('error', () => {});
    sock.on('close', () => resolve(got));
  });
  const got = await say({ uid: me }, { ready: true }); // no proof file
  assert.match(got, /"nonce"/);
  assert.doesNotMatch(got, /welcome/);
  for (const m of [{ uid: '501' }, { uid: -1 }, {}, [], 'x']) assert.equal(await say(m), '');
  assert.equal(hq.client(me), null);
});

test('the helper takes no orders from a folder that is not HQ\'s alone', async () => {
  const dir = folder();
  const hq = await startSessions({ dir });
  const refused = async (owner) => {
    const stop = new AbortController();
    const said = [];
    const helper = runSession({ dir, owner: () => owner, run: fakeMac().run, retryMs: 5, signal: stop.signal, log: (m) => said.push(m) });
    await until(() => said.length);
    await sleep(30);
    assert.equal(hq.client(me), null);
    stop.abort();
    await helper;
    assert.equal(said.length, 1); // it says so once, not on every try
    assert.match(said[0], /does not belong to HQ alone/);
  };
  await refused(me + 1);
  chmodSync(dir, 0o777);
  await refused(me);
  await hq.close();
});

test('the helper comes back after HQ restarts and leaves no proof file', async (t) => {
  const { dir, hq, client } = await joined(t, { run: fakeMac().run });
  const slow = client.defaults('com.apple.dock', 'slow', { type: 'int', value: '1' });
  await sleep(30);
  hq.close();
  await assert.rejects(slow, (e) => e.sent === true);
  const again = await startSessions({ dir });
  t.after(() => again.close());
  await until(() => again.client(me));
  await until(() => !readdirSync(PROOF_DIR).some((f) => f.startsWith('agent-bot-hq-signin-')));
});

test('the UI uses the desktop account\'s helper, and asks who that is every time', async (t) => {
  const mac = fakeMac();
  const dir = folder();
  let desktop = me;
  const machine = { calls: 0, async defaults(domain, key) { this.calls++; return { state: 'read', domain, key, exists: false, value: '' }; } };
  let elsewhere = true;
  const ui = await startUi({ port: 0, machine, dir, sessionDir: dir, desktop: () => desktop, elsewhere: () => elsewhere });
  const stop = new AbortController();
  const helper = runSession({ dir, owner: () => me, run: mac.run, retryMs: 10, signal: stop.signal, log: () => {} });
  t.after(async () => { stop.abort(); await helper; await ui.close(); });
  const get = (path, headers = {}) => new Promise((resolve, reject) => {
    request(`${ui.url}${path}`, { headers }, (res) => {
      let text = '';
      res.on('data', (d) => { text += d; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
    }).on('error', reject).end();
  });
  const auth = await get(ui.newLink().slice(ui.url.length));
  const Cookie = auth.headers['set-cookie'][0].split(';')[0];
  const read = async () => (await get('api/hq/settings/defaults?domain=com.apple.dock&key=k', { Cookie })).status;
  for (let i = 0; await read() !== 200; i++) { assert.ok(i < 200); await sleep(10); }
  assert.equal(machine.calls, 0);
  desktop = me + 1; // someone else switched to the desktop
  assert.equal(await read(), 409);
  elsewhere = false; // that person is the one Machine runs as
  assert.equal(await read(), 200);
  assert.equal(machine.calls, 1);
});
