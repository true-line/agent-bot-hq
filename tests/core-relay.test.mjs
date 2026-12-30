// HQ's side of Harbor's requests, against a stand-in Harbor and Machine. The
// real ones are in core-relay-interop.test.mjs.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { keyId } from '../core/catalog.mjs';
import { keyFromSeed } from '../core/keys.mjs';
import { createRelay, itemFor, startLink } from '../core/relay.mjs';

const client = keyFromSeed(Buffer.alloc(32, 1));
const daemon = keyFromSeed(Buffer.alloc(32, 2));
const catalogKey = keyFromSeed(Buffer.alloc(32, 3));
const attested = { state: 'attested', daemon_key_id: keyId(client.publicKey), machine_key_id: keyId(daemon.publicKey) };
const home = () => join(mkdtempSync(join(tmpdir(), 'hq-relay-')), 'hq');

function standIns({ pairing = attested, packages = [] } = {}) {
  const w = {
    queue: [], results: [], asked: [], catalogs: [], pairing, offline: false,
    harbor: {
      status: () => ({ enrolled: true, device_id: 'dev_1' }),
      checkIn: async () => { w.checkIns = (w.checkIns ?? 0) + 1; },
      async call(method, path, text) {
        const body = JSON.parse(text);
        if (path.endsWith('/challenge')) return { status: 200, body: { challenge: 'c' } };
        if (path.endsWith('/pairing')) { w.pairing = attested; w.shown = body; return { status: 200, body: {} }; }
        if (path.endsWith('/pull')) {
          const items = w.queue.filter((m) => m.pos > body.machine_after);
          return { status: 200, body: { status: { pairing: w.pairing }, machine: { items: w.pairing.state === 'attested' ? items : [], next: items.at(-1)?.pos ?? body.machine_after } } };
        }
        if (w.offline) return { status: 503, body: { error: 'unavailable' } };
        w.results.push(body);
        return { status: 200, body: {} };
      },
    },
    machine: {
      available: () => true,
      keys: () => ({ client: client.publicKey, daemon: daemon.publicKey }),
      packages: async () => ({ packages }),
      deliverCatalog: async (d) => { w.catalogs.push(JSON.parse(Buffer.from(d.envelope.catalog, 'base64')).items[0]); },
      async exchange(fields, nonce) {
        w.asked.push(fields);
        return { request: { ...fields, nonce }, response: JSON.stringify({ ok: true, message: 'plan-1', request_nonce: nonce }), refused: false };
      },
    },
    ask(verb, args = {}) { w.queue.push({ kind: 'machine.request', id: `mr-${w.queue.length + 1}`, pos: w.queue.length + 1, device_id: 'dev_1', verb, args }); },
  };
  return w;
}

test('HQ shows Harbor its keys once, then answers requests in order', async () => {
  const w = standIns({ pairing: { state: 'none' } });
  w.ask('plan', { name: 'ripgrep', target: 'global' });
  w.ask('apply', { plan_id: 'plan-1' });
  const round = createRelay({ home: home(), machine: w.machine, catalogKey });
  assert.equal(await round(w.harbor), true);
  assert.equal(w.shown.machine_key, daemon.publicKey.toString('base64'));
  assert.match(w.shown.request.nonce, /^abp1\./);
  assert.deepEqual(w.results.map((r) => r.id), ['mr-1', 'mr-2']);
  assert.match(w.results[0].request.nonce, /^abr1\.mr-1\../);
  // Machine keeps the catalog in memory only, so it gets the item both times.
  assert.deepEqual(w.catalogs.map((i) => i.formula), ['ripgrep', 'ripgrep']);
  assert.equal(await round(w.harbor), false);
  assert.equal(w.results.length, 2);
});

test('an answer Harbor could not take is kept over a restart, and the request is not repeated', async () => {
  const w = standIns();
  const dir = home();
  w.ask('status');
  w.offline = true;
  await assert.rejects(createRelay({ home: dir, machine: w.machine, catalogKey })(w.harbor), /HTTP 503/);
  w.offline = false;
  await createRelay({ home: dir, machine: w.machine, catalogKey })(w.harbor);
  assert.deepEqual(w.results.map((r) => r.id), ['mr-1']);
  assert.equal(w.asked.length, 1);
});

test('nothing runs for a revoked pairing, other keys, another device or an unknown verb', async () => {
  for (const pairing of [{ state: 'revoked' }, { ...attested, machine_key_id: 'other' }]) {
    const w = standIns({ pairing });
    w.ask('status');
    await assert.rejects(createRelay({ home: home(), machine: w.machine, catalogKey })(w.harbor), /connect --force/);
    assert.equal(w.asked.length, 0);
  }
  const w = standIns();
  w.ask('defaults', { name: 'x' });
  w.ask('status');
  w.queue[1].device_id = 'dev_2';
  await createRelay({ home: home(), machine: w.machine, catalogKey })(w.harbor);
  assert.equal(w.asked.length, 0);
});

test('an upgrade follows what is installed', async () => {
  const of = (packages, option, name = 'docker') => itemFor({ name, option }, { packages: async () => ({ packages }) });
  assert.equal((await of([], '')).formula, 'docker');
  assert.equal((await of([], 'install')).cask, 'docker');
  assert.equal((await of([{ name: 'docker', kind: 'cask', outdated: true }], 'upgrade')).cask, 'docker');
  assert.equal((await of([{ name: 'docker', kind: 'cask' }, { name: 'docker', kind: 'formula', outdated: true }], 'upgrade')).formula, 'docker');
  await assert.rejects(of([], 'force'), /no option/);
});

test('check-ins go on while a request takes long', async () => {
  const w = standIns();
  w.ask('apply', { plan_id: 'plan-1' });
  let finish;
  const exchange = w.machine.exchange;
  w.machine.exchange = async (...a) => { await new Promise((r) => { finish = r; }); return exchange(...a); };
  const link = startLink({ harbor: () => w.harbor, home: home(), machine: w.machine, catalogKey, idle: 5, busy: 5 });
  while (!(w.checkIns > 2)) await new Promise((r) => { setTimeout(r, 5); });
  assert.equal(w.results.length, 0);
  finish();
  while (w.results.length === 0) await new Promise((r) => { setTimeout(r, 5); });
  link.stop();
});
