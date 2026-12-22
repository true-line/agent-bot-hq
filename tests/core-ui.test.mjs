// HQ's local UI server: one-time sign-in, host and CSRF checks, and the
// settings API over a fake Machine client.
import assert from 'node:assert/strict';
import { linkSync, readdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { keyFromSeed } from '../core/keys.mjs';
import { MachineRefused } from '../core/machine.mjs';
import { createSignIn, PROOF_DIR, requestLink } from '../core/signin.mjs';
import { startUi } from '../core/ui.mjs';

const catalogKey = keyFromSeed(Buffer.alloc(32, 7));

function fakeMachine() {
  const store = new Map();
  const calls = [];
  return {
    calls,
    available: () => true,
    status: async () => ({ state: 'reported' }),
    async packages(opts = {}) {
      calls.push(['packages', opts]);
      return { homebrew: '4.4.1', packages: [{ name: 'jq', kind: 'formula', version: '1.7', latest: '1.8', outdated: true, requested: true, upgradable: true }] };
    },
    async deliverCatalog(d) { calls.push(['catalog', JSON.parse(Buffer.from(d.envelope.catalog, 'base64')).items]); },
    async plan(name, target, option) { calls.push(['plan', name, target, option]); return `plan-${name}`; },
    async apply(plan) {
      calls.push(['apply', plan]);
      if (plan === 'plan-refused') throw new MachineRefused('apply', 'MM_DAEMON_PLAN_FAILED', 'saved plan was not applied: Error: no such formula');
      if (plan === 'plan-lost') throw new Error('Machine closed the channel without a reply');
      return 'applied';
    },
    async defaults(domain, key, write) {
      calls.push([domain, key, write]);
      if (write?.value === 'unreadable') return { state: 'unconfirmed', domain, key, exists: false, value: '' };
      if (write) store.set(`${domain} ${key}`, write);
      const v = store.get(`${domain} ${key}`);
      return { state: write ? 'written' : 'read', domain, key, exists: !!v, ...(v && { type: v.type, value: v.value }) };
    },
  };
}

function call(port, path, { method = 'GET', headers = {}, body, host = `127.0.0.1:${port}` } = {}) {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, method, headers: { Host: host, ...headers } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (body !== undefined) req.write(typeof body === 'string' ? body : JSON.stringify(body));
    req.end();
  });
}

async function signedIn(t, opts = {}) {
  const machine = fakeMachine();
  const dir = mkdtempSync(join(tmpdir(), 'hq-ui-'));
  writeFileSync(join(dir, '_shell.html'), '<!doctype html><title>HQ</title>');
  writeFileSync(join(dir, 'app.js'), 'console.log(1)');
  const ui = await startUi({ port: 0, machine, dir, catalogKey, ...opts });
  t.after(() => ui.close());
  const port = Number(new URL(ui.url).port);
  const signIn = new URL(ui.newLink());
  const auth = await call(port, signIn.pathname + signIn.search);
  assert.equal(auth.status, 303);
  const cookie = auth.headers['set-cookie'][0].split(';')[0];
  assert.match(auth.headers['set-cookie'][0], /HttpOnly; SameSite=Strict/);
  const session = await call(port, '/api/web/session', { headers: { Cookie: cookie } });
  return { ui, port, machine, cookie, csrf: session.json.csrf, signIn };
}

test('the sign-in link works once and the API needs its session', async (t) => {
  const { port, cookie, signIn } = await signedIn(t);
  assert.equal((await call(port, signIn.pathname + signIn.search)).status, 403);
  assert.equal((await call(port, '/api/web/session')).status, 401);
  assert.equal((await call(port, '/api/web/session', { headers: { Cookie: 'hq_session=guess' } })).status, 401);
  const s = await call(port, '/api/web/session', { headers: { Cookie: cookie } });
  assert.equal(s.json.surface, 'hq');
});

test('a request for another host name is refused, even with the session', async (t) => {
  const { port, cookie } = await signedIn(t);
  const r = await call(port, '/api/web/session', { headers: { Cookie: cookie }, host: `rebound.example:${port}` });
  assert.equal(r.status, 421);
  assert.equal((await call(port, '/', { host: `evil.example:${port}` })).status, 421);
});

test('settings read and write one default through Machine; writes need CSRF and Origin', async (t) => {
  const { port, cookie, csrf, machine } = await signedIn(t);
  const read = await call(port, '/api/hq/settings/defaults?domain=com.apple.dock&key=autohide', { headers: { Cookie: cookie } });
  assert.deepEqual([read.status, read.json.exists], [200, false]);
  const body = { domain: 'com.apple.dock', key: 'autohide', type: 'bool', value: 'true' };
  const origin = `http://127.0.0.1:${port}`;
  assert.equal((await call(port, '/api/hq/settings/defaults', { method: 'POST', headers: { Cookie: cookie, Origin: origin }, body })).status, 403);
  assert.equal((await call(port, '/api/hq/settings/defaults', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: 'http://evil.example' }, body })).status, 403);
  const bad = await call(port, '/api/hq/settings/defaults', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: origin }, body: { ...body, type: 'data' } });
  assert.equal(bad.status, 400);
  const w = await call(port, '/api/hq/settings/defaults', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: origin }, body });
  assert.deepEqual([w.status, w.json.state, w.json.value], [200, 'written', 'true']);
  assert.deepEqual(machine.calls.at(-1), ['com.apple.dock', 'autohide', { type: 'bool', value: 'true' }]);
  assert.equal(machine.calls.length, 2);
  const u = await call(port, '/api/hq/settings/defaults', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: origin }, body: { ...body, type: 'string', value: 'unreadable' } });
  assert.deepEqual([u.status, u.json.error], [502, 'unconfirmed']);
});

test('the bundle is served with the app shell for client routes and nothing outside it', async (t) => {
  const { port } = await signedIn(t);
  const js = await call(port, '/app.js');
  assert.deepEqual([js.status, js.headers['content-type']], [200, 'text/javascript']);
  const route = await call(port, '/settings');
  assert.match(route.text, /<title>HQ<\/title>/);
  const escape = await call(port, '/..%2f..%2fetc%2fpasswd');
  assert.match(escape.text, /<title>HQ<\/title>/);
  assert.equal(route.headers['x-frame-options'], 'DENY');
});

test('without a bundle HQ says so', async (t) => {
  const ui = await startUi({ port: 0, machine: fakeMachine(), dir: mkdtempSync(join(tmpdir(), 'hq-ui-empty-')) });
  t.after(() => ui.close());
  const port = Number(new URL(ui.url).port);
  const r = await call(port, '/');
  assert.equal(r.status, 503);
  // Every reply names a non-HTML type, so no text is read as HTML.
  assert.equal(r.headers['content-type'], 'text/plain; charset=utf-8');
  const api = await call(port, '/api/web/session');
  assert.equal(api.status, 401);
  assert.equal(api.headers['content-type'], 'application/json; charset=utf-8');
});

test('a symlink cannot reach outside the bundle, and odd tokens are a plain 403', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'hq-ui-link-'));
  writeFileSync(join(dir, '_shell.html'), '<!doctype html><title>HQ</title>');
  const outside = join(mkdtempSync(join(tmpdir(), 'hq-ui-out-')), 'secret.txt');
  writeFileSync(outside, 'secret');
  symlinkSync(outside, join(dir, 'leak.txt'));
  const ui = await startUi({ port: 0, machine: fakeMachine(), dir });
  t.after(() => ui.close());
  const port = Number(new URL(ui.url).port);
  const r = await call(port, '/leak.txt');
  assert.doesNotMatch(r.text, /secret/);
  assert.match(r.text, /<title>HQ<\/title>/);
  const odd = await call(port, `/auth?token=${encodeURIComponent('é'.repeat(43))}`);
  assert.equal(odd.status, 403);
});

test('packages are listed, and installs and upgrades run as jobs through Machine', async (t) => {
  const { ui, port, cookie, csrf, machine } = await signedIn(t);
  const origin = `http://127.0.0.1:${port}`;
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: origin };
  const post = (body, h = headers) => call(port, '/api/hq/jobs', { method: 'POST', headers: h, body });
  const list = await call(port, '/api/hq/packages', { headers: { Cookie: cookie } });
  assert.deepEqual([list.status, list.json.packages[0].name], [200, 'jq']);
  assert.equal((await call(port, '/api/hq/packages')).status, 401);

  machine.calls.length = 0;
  assert.equal((await post({ action: 'install', name: 'jq' }, { Cookie: cookie, Origin: origin })).status, 403);
  assert.equal((await post({ action: 'install', name: 'jq' }, { ...headers, Origin: 'http://127.0.0.1:1' })).status, 403);
  for (const body of [{ action: 'remove', name: 'jq' }, { action: 'install' }, { action: 'install', name: '--force' }, { action: 'install', name: 'a;b' }]) {
    assert.equal((await post(body)).status, 400);
  }
  assert.equal(machine.calls.length, 0);

  const started = await post({ action: 'upgrade', name: 'jq' });
  assert.deepEqual([started.status, started.json.job.action, started.json.job.name], [202, 'upgrade', 'jq']);
  await post({ action: 'install', name: 'refused' });
  await post({ action: 'install', name: 'lost' });
  await post({ action: 'refresh' });
  await ui.jobs.settled();
  assert.deepEqual(machine.calls[0][1], [{ name: 'jq', options: ['upgrade'], targets: ['global'], provider: 'brew', formula: 'jq' }]);
  assert.deepEqual(machine.calls.slice(1, 3), [['plan', 'jq', 'global', 'upgrade'], ['apply', 'plan-jq']]);
  assert.deepEqual(machine.calls.at(-1), ['packages', { refresh: true }]);
  const { jobs } = (await call(port, '/api/hq/jobs', { headers: { Cookie: cookie } })).json;
  assert.deepEqual(jobs.map((j) => [j.action, j.name, j.state]), [
    ['refresh', '', 'done'], ['install', 'lost', 'unknown'], ['install', 'refused', 'failed'], ['upgrade', 'jq', 'done']]);
  assert.match(jobs[2].detail, /no such formula/);
});

test('the same package is not queued twice', async (t) => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const machine = { ...fakeMachine(), apply: () => gate };
  const { ui } = await signedIn(t, { machine });
  const a = ui.jobs.start('install', 'jq');
  assert.equal(ui.jobs.start('install', 'jq').id, a.id);
  assert.notEqual(ui.jobs.start('install', 'wget').id, a.id);
  release('applied');
  await ui.jobs.settled();
  assert.notEqual(ui.jobs.start('install', 'jq').id, a.id);
  await ui.jobs.settled();
});

test('another page on this Mac cannot use the session cookie', async (t) => {
  const { port, cookie } = await signedIn(t);
  for (const site of ['same-site', 'cross-site']) {
    assert.equal((await call(port, '/api/web/session', { headers: { Cookie: cookie, 'Sec-Fetch-Site': site } })).status, 403);
  }
  assert.equal((await call(port, '/api/web/session', { headers: { Cookie: cookie, 'Sec-Fetch-Site': 'same-origin' } })).status, 200);
});

test('links and sessions expire', async (t) => {
  let at = Date.now();
  const { ui, port, cookie } = await signedIn(t, { now: () => at });
  const link = new URL(ui.newLink());
  at += 11 * 60_000;
  assert.equal((await call(port, link.pathname + link.search)).status, 403);
  assert.equal((await call(port, '/api/web/session', { headers: { Cookie: cookie } })).status, 200);
  at += 12 * 60 * 60_000;
  assert.equal((await call(port, '/api/web/session', { headers: { Cookie: cookie } })).status, 401);
});

test('the command gets a link only for an allowed account', async (t) => {
  let uids = new Set([process.getuid()]);
  const { port } = await signedIn(t, { uids: () => uids });
  const link = new URL(await requestLink(port));
  assert.equal((await call(port, link.pathname + link.search)).status, 303);
  uids = new Set([process.getuid() + 1]);
  await assert.rejects(requestLink(port), /account that owns Homebrew/);
  assert.equal((await call(port, '/local/challenge', { method: 'POST', headers: { Origin: `http://127.0.0.1:${port}` }, body: {} })).status, 403);
  assert.equal((await call(port, '/local/challenge')).status, 403);
});

test('a sign-in proof needs the caller key, the right content and an unlinked file', () => {
  const s = createSignIn({ uids: () => new Set([process.getuid()]) });
  const attempt = (write, key) => {
    const c = s.challenge();
    try { write(c); return s.prove(c.nonce, key ?? c.key); } finally { rmSync(c.path, { force: true }); }
  };
  assert.equal(attempt((c) => writeFileSync(c.path, c.nonce)), true);
  assert.equal(attempt((c) => writeFileSync(c.path, c.nonce), 'x'.repeat(43)), false);
  assert.equal(attempt((c) => writeFileSync(c.path, 'other')), false);
  assert.equal(attempt(() => {}), false);
  const other = join(mkdtempSync(join(tmpdir(), 'hq-proof-')), 'f');
  assert.equal(attempt((c) => { writeFileSync(other, c.nonce); linkSync(other, c.path); }), false);
  assert.equal(attempt((c) => { writeFileSync(other, c.nonce); symlinkSync(other, c.path); }), false);
  const c = s.challenge();
  writeFileSync(c.path, c.nonce);
  assert.deepEqual([s.prove(c.nonce, c.key), s.prove(c.nonce, c.key)], [true, false]);
  rmSync(c.path);
});

test('nothing listening means no service, and no proof file is left behind', async (t) => {
  const { ui, port } = await signedIn(t);
  await requestLink(port);
  await ui.close();
  assert.equal(await requestLink(port), null);
  assert.deepEqual(readdirSync(PROOF_DIR).filter((f) => f.startsWith('agent-bot-hq-signin-')), []);
});
