// HQ's local UI server: one-time sign-in, host and CSRF checks, and the
// settings API over a fake Machine client.
import assert from 'node:assert/strict';
import { mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { startUi } from '../core/ui.mjs';

function fakeMachine() {
  const store = new Map();
  const calls = [];
  return {
    calls,
    available: () => true,
    status: async () => ({ state: 'reported' }),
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
  const ui = await startUi({ port: 0, machine, dir, ...opts });
  t.after(() => ui.close());
  const port = Number(new URL(ui.url).port);
  const signIn = new URL(ui.signInUrl);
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
