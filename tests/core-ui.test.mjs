// HQ's local UI server: one-time sign-in, host and CSRF checks, and the
// settings API over a fake Machine client.
import assert from 'node:assert/strict';
import { existsSync, linkSync, readdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { keyFromSeed } from '../core/keys.mjs';
import { MachineRefused } from '../core/machine.mjs';
import { createAutoUpdate, setAutoUpdate } from '../core/autoupdate.mjs';
import { brewApply, createJobs } from '../core/packages.mjs';
import { allowAccount, disallowAccount, uiAccountUids } from '../core/accounts.mjs';
import { updaterProfile } from '../core/updaters.mjs';
import { createSignIn, openLink, PROOF_DIR, proofText, requestLink } from '../core/signin.mjs';
import { otherDesktop, startUi } from '../core/ui.mjs';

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
    async plan(name, target, option) {
      calls.push(['plan', name, target, option]);
      return `plan-${name}`;
    },
    async apply(plan) {
      calls.push(['apply', plan]);
      // Machine asks Homebrew about the package here, not when it plans.
      const [item] = calls.findLast((c) => c[0] === 'catalog')[1];
      const refuse = (why) => { throw new MachineRefused('apply', 'MM_DAEMON_PLAN_FAILED', `saved plan was not applied: ${why}`); };
      if (item.formula && ['discord', 'perplexity', 'nosuch', 'lostapp', 'slack'].includes(item.name)) refuse(`brew info ${item.name} exited 1: Error: No available formula with the name "${item.name}". Did you mean discount?`);
      if (item.formula === 'needy') refuse('brew install exited 1: Error: No available formula with the name "dep".');
      if (item.formula === 'figlet') refuse('unsupported by the brew provider: an admin of this Mac blocked figlet');
      if (item.formula === 'jp2a') refuse('jp2a depends on webp: unsupported by the brew provider: an admin of this Mac blocked webp');
      if (item.cask === 'slack') refuse('unsupported by the brew provider: an admin of this Mac blocked slack');
      if (item.cask === 'perplexity') refuse('the cask failed the trust policy: refusing cask perplexity: its download has no pinned sha256');
      if (item.cask === 'nosuch') refuse("Error: Cask 'nosuch' is unavailable: No Cask with this name exists.");
      if (plan === 'plan-lostapp') throw new Error('Machine closed the channel without a reply');
      if (plan === 'plan-refused') throw new MachineRefused('apply', 'MM_DAEMON_PLAN_FAILED', 'saved plan was not applied: Error: no such formula');
      if (plan === 'plan-lost') throw new Error('Machine closed the channel without a reply');
      return 'applied';
    },
    async relaunch(app) {
      calls.push(['relaunch', app]);
      if (app === 'Dock') throw Object.assign(new Error('Machine closed the channel without a reply'), { sent: true });
      return { state: 'relaunched' };
    },
    async defaults(domain, key, write) {
      calls.push([domain, key, write]);
      if (write?.value === 'lost') throw Object.assign(new Error('Machine closed the channel without a reply'), { sent: true });
      if (write?.value === 'unreachable') throw Object.assign(new Error('Machine is not reachable'), { sent: false });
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
  const ui = await startUi({ port: 0, home: join(dir, 'home'), machine, dir, catalogKey, ...opts });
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
  // A lost answer may hide a finished write; a request never sent cannot.
  for (const [value, status, error] of [['lost', 502, 'unconfirmed'], ['unreachable', 500, 'internal']]) {
    const r = await call(port, '/api/hq/settings/defaults', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: origin }, body: { ...body, type: 'string', value } });
    assert.deepEqual([r.status, r.json.error], [status, error]);
  }
});

test('the Dock and Finder can be restarted, and nothing else', async (t) => {
  const { port, cookie, csrf, machine } = await signedIn(t);
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: `http://127.0.0.1:${port}` };
  const post = (body, h = headers) => call(port, '/api/hq/settings/relaunch', { method: 'POST', headers: h, body });
  assert.equal((await post({ app: 'Dock' }, { Cookie: cookie })).status, 403);
  for (const app of ['loginwindow', 'dock', '', undefined]) assert.equal((await post({ app })).status, 400);
  assert.deepEqual(machine.calls, []);
  const r = await post({ app: 'Finder' });
  assert.deepEqual([r.status, r.json.state], [200, 'relaunched']);
  assert.deepEqual(machine.calls, [['relaunch', 'Finder']]);
  const lost = await post({ app: 'Dock' });
  assert.deepEqual([lost.status, lost.json.error], [502, 'unconfirmed']);
});

test('settings are refused when another account is on the desktop, and nothing else is', async (t) => {
  const { port, machine, cookie, csrf } = await signedIn(t, { elsewhere: () => true });
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: `http://127.0.0.1:${port}` };
  const answers = [
    await call(port, '/api/hq/settings/defaults?domain=com.apple.dock&key=autohide', { headers }),
    await call(port, '/api/hq/settings/defaults', { method: 'POST', headers, body: { domain: 'com.apple.dock', key: 'autohide', type: 'bool', value: 'true' } }),
    await call(port, '/api/hq/settings/relaunch', { method: 'POST', headers, body: { app: 'Finder' } }),
  ];
  assert.deepEqual(answers.map((r) => [r.status, r.json.error]), Array(3).fill([409, 'other_account']));
  assert.deepEqual(machine.calls, []);
  assert.equal((await call(port, '/api/hq/packages', { headers })).status, 200);
});

test('the desktop account is compared with the one Machine runs as', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hq-desktop-'));
  const at = (uid, os = 'darwin') => otherDesktop(dir, { os, desktop: () => uid });
  assert.equal(at(process.getuid() + 1), false); // no Machine
  writeFileSync(join(dir, 'daemon.pub'), '');
  assert.equal(at(process.getuid()), false);
  assert.equal(at(process.getuid() + 1), true);
  assert.equal(at(process.getuid() + 1, 'linux'), false);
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

  for (const body of [{ action: 'upgrade', name: 'a/b/c', kind: 'cask' }, { action: 'upgrade', name: 'jq', kind: 'pkg' }]) {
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

test('an app is upgraded by its cask name, apart from a formula of the same name', async (t) => {
  const { ui, port, cookie, csrf, machine } = await signedIn(t);
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: `http://127.0.0.1:${port}` };
  const post = (body) => call(port, '/api/hq/jobs', { method: 'POST', headers, body });
  const app = await post({ action: 'upgrade', name: 'docker', kind: 'cask' });
  const formula = await post({ action: 'upgrade', name: 'docker' });
  assert.deepEqual([app.json.job.kind, formula.json.job.kind], ['cask', 'formula']);
  assert.notEqual(app.json.job.id, formula.json.job.id);
  await ui.jobs.settled();
  assert.deepEqual(machine.calls.filter((c) => c[0] === 'catalog').map((c) => c[1]), [
    [{ name: 'docker', options: ['upgrade'], targets: ['global'], provider: 'brew', cask: 'docker' }],
    [{ name: 'docker', options: ['upgrade'], targets: ['global'], provider: 'brew', formula: 'docker' }]]);
  assert.deepEqual(ui.jobs.list().map((j) => j.state), ['done', 'done']);
});

test('a name to install that is no formula is tried as an app', async (t) => {
  const { ui, port, cookie, csrf, machine } = await signedIn(t);
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: `http://127.0.0.1:${port}` };
  for (const name of ['discord', 'perplexity', 'nosuch', 'lostapp', 'needy']) {
    assert.equal((await call(port, '/api/hq/jobs', { method: 'POST', headers, body: { action: 'install', name } })).status, 202);
  }
  await ui.jobs.settled();
  const [needy, lostapp, nosuch, perplexity, discord] = ui.jobs.list();
  assert.deepEqual([discord.state, discord.kind], ['done', 'cask']);
  assert.deepEqual([perplexity.state, perplexity.kind], ['failed', 'cask']);
  assert.match(perplexity.detail, /^perplexity is an app that HQ can't install: its download has no pinned sha256\. .*brew install --cask perplexity$/);
  assert.deepEqual([nosuch.state, nosuch.detail], ['failed', 'Homebrew has no package or app named nosuch']);
  assert.deepEqual([lostapp.state, lostapp.kind], ['unknown', 'cask']);
  assert.deepEqual([needy.state, needy.kind], ['failed', 'formula']); // a missing dependency is not a missing name
  assert.deepEqual(machine.calls.filter((c) => c[0] === 'catalog')[1][1],
    [{ name: 'discord', options: ['install'], targets: ['global'], provider: 'brew', cask: 'discord' }]);
});

test('a job says when an admin blocked the package or app', async (t) => {
  const { ui, port, cookie, csrf } = await signedIn(t);
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: `http://127.0.0.1:${port}` };
  for (const name of ['slack', 'figlet', 'jp2a']) await call(port, '/api/hq/jobs', { method: 'POST', headers, body: { action: 'install', name } });
  await ui.jobs.settled();
  assert.deepEqual(ui.jobs.list().map((j) => [j.state, j.detail]).reverse(), [
    ['failed', 'An admin of this Mac blocked slack'],
    ['failed', 'An admin of this Mac blocked figlet'],
    ['failed', 'jp2a needs webp, which an admin of this Mac blocked'],
  ]);
});

test('automatic updates take closed apps only, and try an open one again', async () => {
  const HOUR = 60 * 60_000;
  const home = mkdtempSync(join(tmpdir(), 'hq-auto-'));
  let time = Date.parse('2026-01-01T00:00:00Z');
  const now = () => time;
  const cask = (name, over) => ({ name, kind: 'cask', latest: '2', outdated: true, upgradable: true, ...over });
  let packages = [cask('closed'), cask('open'), cask('broken'), cask('theirs', { upgradable: false }), { ...cask('jq'), kind: 'formula' }];
  const open = new Set(['open']);
  const calls = [];
  const machine = {
    packages: async ({ refresh } = {}) => { if (refresh) calls.push('refresh'); return { packages }; },
    deliverCatalog: async () => {},
    plan: async (name, _target, option) => { calls.push(`${option} ${name}`); return name; },
    async apply(name) {
      if (open.has(name)) throw new MachineRefused('apply', 'MM', `saved plan was not applied: the app is open: ${name}`);
      if (name === 'broken') throw new MachineRefused('apply', 'MM', 'brew fetch exited 1: Error: no network');
      packages = packages.filter((p) => p.name !== name);
      return 'applied';
    },
  };
  const jobs = createJobs({ getMachine: () => machine, getCatalogKey: () => catalogKey, now });
  const make = () => createAutoUpdate({ home, jobs, getMachine: () => machine, now });
  const auto = make();
  await auto.tick();
  assert.deepEqual([calls, auto.status()], [[], { enabled: false }]);

  setAutoUpdate(home, true);
  assert.deepEqual([auto.sync(), auto.sync()], [true, false]);
  await auto.tick();
  assert.deepEqual(calls.splice(0), ['refresh', 'upgrade_closed closed', 'upgrade_closed open', 'upgrade_closed broken']);
  assert.deepEqual(jobs.list().map((j) => [j.name, j.state]), [['broken', 'failed'], ['open', 'waiting'], ['closed', 'done'], ['', 'done']]);
  assert.deepEqual(auto.status(), { enabled: true, checked: '2026-01-01T00:00:00.000Z' });
  assert.equal(make().status().enabled, true); // kept across a restart

  time += HOUR;
  await auto.tick();
  assert.deepEqual(calls.splice(0), ['upgrade_closed open']);
  assert.equal(jobs.list().filter((j) => j.name === 'open').length, 1);
  open.clear();
  await auto.tick();
  assert.deepEqual(calls.splice(0), ['upgrade_closed open']);
  await auto.tick();
  assert.deepEqual(calls, []);

  time += 6 * HOUR; // the failed version waits a day
  await auto.tick();
  assert.deepEqual(calls.splice(0), ['refresh']);
  time += 24 * HOUR;
  await auto.tick();
  assert.deepEqual(calls.splice(0), ['refresh', 'upgrade_closed broken']);
  setAutoUpdate(home, false);
  time += 24 * HOUR;
  await auto.tick();
  assert.deepEqual(calls, []);
});

test('the page shows whether automatic updates are on, and cannot change it', async (t) => {
  const home = join(mkdtempSync(join(tmpdir(), 'hq-auto-')), 'home');
  const { port, cookie, csrf } = await signedIn(t, { home });
  const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, Origin: `http://127.0.0.1:${port}` };
  const get = async () => (await call(port, '/api/hq/auto-update', { headers })).json;
  assert.deepEqual(await get(), { enabled: false });
  setAutoUpdate(home, true);
  assert.deepEqual(await get(), { enabled: true });
  assert.equal((await call(port, '/api/hq/auto-update', { method: 'POST', headers, body: { enabled: false } })).status, 404);
  assert.deepEqual(await get(), { enabled: true });
});

test('the page offers a profile for the Sparkle apps that Machine can upgrade', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'hq-managed-'));
  for (const id of ['com.example.off', 'com.example.half']) writeFileSync(join(dir, `${id}.plist`), '');
  const exec = (_path, args) => {
    if (args.at(-1).includes('half') && args[1] === 'SUAutomaticallyUpdate') throw new Error('no value at that key path');
    return 'false\n';
  };
  const { port, cookie, machine } = await signedIn(t, { managed: { dir, exec } });
  const headers = { Cookie: cookie };
  assert.equal((await call(port, '/api/hq/app-updaters/profile', { headers })).status, 404);
  const cask = (name, over) => ({ name, kind: 'cask', version: '1', ...over });
  machine.packages = async () => ({ packages: [cask('off', { sparkle_id: 'com.example.off' }), cask('on', { sparkle_id: 'com.example.on' }),
    cask('half', { sparkle_id: 'com.example.half' }), cask('other'), cask('odd', { sparkle_id: 'a<b' })] });
  const { json } = await call(port, '/api/hq/app-updaters', { headers });
  assert.deepEqual(json.apps.map((a) => [a.name, a.off]), [['off', true], ['on', false], ['half', false]]);
  const file = await call(port, '/api/hq/app-updaters/profile', { headers });
  assert.equal(file.headers['content-type'], 'application/x-apple-aspen-config');
  assert.match(file.headers['content-disposition'], /^attachment; filename="[a-z-]+\.mobileconfig"$/);
  assert.equal(file.text, updaterProfile(['com.example.on', 'com.example.half', 'com.example.off']));
  assert.equal(file.text.match(/<key>SUEnableAutomaticChecks<\/key><false\/>/g).length, 3);
  assert.doesNotMatch(file.text, /a<b/);
  assert.equal((await call(port, '/api/hq/app-updaters/profile')).status, 401);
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
  await assert.rejects(requestLink(port), /sudo agent-bot-hq ui allow /);
  assert.equal((await call(port, '/local/challenge', { method: 'POST', headers: { Origin: `http://127.0.0.1:${port}` }, body: {} })).status, 403);
  assert.equal((await call(port, '/local/challenge')).status, 403);
});

test('a sign-in proof needs the caller key, the right content and an unlinked file', () => {
  const s = createSignIn({ uids: () => new Set([process.getuid()]), port: () => 8093 });
  const proof = (c) => proofText(c.nonce, 8093);
  const attempt = (write, key) => {
    const c = s.challenge();
    try { write(c); return s.prove(c.nonce, key ?? c.key) === process.getuid(); } finally { rmSync(c.path, { force: true }); }
  };
  assert.equal(attempt((c) => writeFileSync(c.path, proof(c))), true);
  assert.equal(attempt((c) => writeFileSync(c.path, proof(c)), 'x'.repeat(43)), false);
  assert.equal(attempt((c) => writeFileSync(c.path, 'other')), false);
  assert.equal(attempt((c) => writeFileSync(c.path, proofText(c.nonce, 8094))), false);
  assert.equal(attempt(() => {}), false);
  const other = join(mkdtempSync(join(tmpdir(), 'hq-proof-')), 'f');
  assert.equal(attempt((c) => { writeFileSync(other, proof(c)); linkSync(other, c.path); }), false);
  assert.equal(attempt((c) => { writeFileSync(other, proof(c)); symlinkSync(other, c.path); }), false);
  const c = s.challenge();
  writeFileSync(c.path, proof(c));
  assert.deepEqual([s.prove(c.nonce, c.key), s.prove(c.nonce, c.key)], [process.getuid(), null]);
  rmSync(c.path);
});

test('an admin can let another account use the UI, and take that back', async (t) => {
  const home = join(mkdtempSync(join(tmpdir(), 'hq-accounts-')), 'home');
  const numbers = { user: 501, other: 502, _www: 70 };
  const uidOf = (name) => numbers[name] ?? null;
  assert.deepEqual(uiAccountUids(home, uidOf), []);
  allowAccount(home, 'other', uidOf);
  allowAccount(home, 'user', uidOf);
  allowAccount(home, 'user', uidOf);
  assert.deepEqual(uiAccountUids(home, uidOf), [502, 501]);
  assert.throws(() => allowAccount(home, 'nobody-here', uidOf), /no account named/);
  assert.throws(() => allowAccount(home, '_www', uidOf), /not a person's account/);
  // Another account got the number of a deleted one.
  delete numbers.other;
  numbers.next = 502;
  assert.deepEqual(uiAccountUids(home, uidOf), [501]);
  disallowAccount(home, 'user');
  assert.deepEqual(uiAccountUids(home, uidOf), []);
  assert.throws(() => disallowAccount(home, 'user'), /not on the list/);

  const uids = new Set([process.getuid()]);
  const { port, cookie } = await signedIn(t, { uids: () => uids });
  assert.equal((await call(port, '/api/hq/jobs', { headers: { Cookie: cookie } })).status, 200);
  uids.clear();
  assert.equal((await call(port, '/api/hq/jobs', { headers: { Cookie: cookie } })).status, 401);
});

// A server on another port, run by someone else, answering the command.
async function impostor(t, answer) {
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const { status, json } = await answer(req.url, JSON.parse(Buffer.concat(chunks)), server.address().port);
    res.writeHead(status).end(JSON.stringify(json));
  });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
  t.after(() => server.close());
  return server.address().port;
}

test("another server cannot sign in with HQ's challenge passed on as its own", async (t) => {
  const { port } = await signedIn(t);
  const answers = [];
  const relay = await impostor(t, async (path, body) => {
    const got = await call(port, path, { method: 'POST', body });
    answers.push([path, got.status]);
    return got;
  });
  await assert.rejects(requestLink(relay));
  assert.deepEqual(answers, [['/local/challenge', 200], ['/local/sign-in', 403]]);
});

test('a sign-in answer that is more than a link is refused', async (t) => {
  let nonce = 0;
  let url;
  const port = await impostor(t, (path, _body, own) => ({ status: 200,
    json: path === '/local/challenge' ? { nonce: `${nonce++}`.padStart(32, 'n'), key: 'k' } : { url: url(own) } }));
  const link = (own) => `http://127.0.0.1:${own}/auth?token=${'t'.repeat(43)}`;
  url = link;
  assert.equal(await requestLink(port), link(port));
  for (const bad of [(p) => `${link(p)}"><script>1</script>`, (p) => `http://127.0.0.1:${p}/auth?token="><script>${'t'.repeat(43)}`, (p) => `${link(p)}\n`, () => link(1), () => 7]) {
    url = bad;
    await assert.rejects(requestLink(port), /did not return a sign-in link/);
  }
});

test('the proof is readable by the HQ account under a strict umask', async (t) => {
  let mode;
  const port = await impostor(t, (path) => {
    if (path === '/local/challenge') return { status: 200, json: { nonce: 'm'.repeat(32), key: 'k' } };
    mode = statSync(join(PROOF_DIR, `agent-bot-hq-signin-${'m'.repeat(32)}`)).mode & 0o777;
    return { status: 403, json: {} };
  });
  const before = process.umask(0o077);
  try { await assert.rejects(requestLink(port), /sudo agent-bot-hq ui allow /); } finally { process.umask(before); }
  assert.equal(mode, 0o644);
});

test('an upgrade takes a homebrew/core name with or without its tap, and no other tap', async () => {
  const machine = fakeMachine();
  await brewApply({ machine, catalogKey, formula: 'homebrew/core/git', action: 'upgrade' });
  assert.equal(machine.calls[0][1][0].formula, 'git');
  machine.calls.length = 0;
  await assert.rejects(brewApply({ machine, catalogKey, formula: 'some/tap/tool', action: 'upgrade' }), /only homebrew\/core/);
  assert.equal(machine.calls.length, 0);
});

test('a refresh whose answer was lost is unknown, and a refused one failed', async (t) => {
  for (const [error, state] of [[new Error('Machine closed the channel without a reply'), 'unknown'], [new MachineRefused('packages', 'MM_X', 'no'), 'failed']]) {
    const { ui } = await signedIn(t, { machine: { ...fakeMachine(), packages: async () => { throw error; } } });
    ui.jobs.start('refresh');
    await ui.jobs.settled();
    assert.equal(ui.jobs.list()[0].state, state);
  }
});

test('nothing listening means no service, and no proof file is left behind', async (t) => {
  const { ui, port } = await signedIn(t);
  await requestLink(port);
  await ui.close();
  assert.equal(await requestLink(port), null);
  assert.deepEqual(readdirSync(PROOF_DIR).filter((f) => f.startsWith('agent-bot-hq-signin-')), []);
});

test('a browser that cannot open the link is reported, and its page is removed', async () => {
  const pages = [];
  const link = 'http://127.0.0.1:8093/auth?token=x';
  assert.equal(await openLink(link, { waitMs: 0, run: (cmd, [page]) => { pages.push(page); throw new Error('-5000'); } }), false);
  assert.equal(await openLink(link, { waitMs: 0, run: (cmd, [page]) => { pages.push(page); } }), true);
  assert.deepEqual(pages.map((p) => existsSync(p)), [false, false]);
});
