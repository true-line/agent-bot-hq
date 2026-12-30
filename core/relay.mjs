// What Harbor asks this Mac to do. Once the Mac is joined, HQ keeps calling
// Harbor for requests (agent-bot docs/machine-relay.md), passes each one to
// Machine and posts Machine's signed answer back. HQ decides nothing: Harbor
// takes requests only from the Mac's owner, and Machine refuses what it does
// not allow, such as a package on the admin's block list.
//
// Harbor first learns the public keys of HQ and Machine from one signed
// exchange (the pairing), and checks every answer against them.
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { brewItem, caskItem, catalogDelivery, keyId, validCask } from './catalog.mjs';
import { ensureHome } from './keys.mjs';

// How often HQ calls: often while someone is at work in Harbor, else rarely.
export const IDLE_MS = 60_000;
export const BUSY_MS = 5_000;
const BUSY_FOR_MS = 5 * 60_000;
const VERBS = new Set(['status', 'receipts', 'plan', 'apply', 'update', 'packages']);
const FIELDS = ['name', 'option', 'target', 'plan_id'];
// Harbor's limits.
const MAX_RESPONSE = 64 * 1024;
const MAX_PACKAGES = 512 * 1024;
const MAX_ITEMS = 10;

const b64 = (raw) => Buffer.from(raw).toString('base64');

// The nonce that ties a status request to this device, Harbor's challenge
// and Machine's key.
export function bindingNonce(deviceId, challenge, machineKey) {
  const sum = createHash('sha256').update(`agent-bot-pairing/1\n${deviceId}\n${challenge}\n${machineKey}\n`).digest('base64url');
  return `abp1.${sum}`;
}

// The catalog item a plan request means. No option installs a formula and
// `install` an app. `upgrade` is for either, so the installed one decides.
export async function itemFor({ name, option }, machine) {
  if (!option) return brewItem(name);
  if (option === 'install' || option === 'upgrade_closed') return caskItem(name, option);
  if (option !== 'upgrade') throw new Error(`HQ knows no option ${option}`);
  if (validCask(name)) {
    const same = (await machine.packages()).packages.filter((p) => p.name === name);
    if ((same.find((p) => p.outdated) ?? same[0])?.kind === 'cask') return caskItem(name, 'upgrade');
  }
  return brewItem(name, ['upgrade']);
}

// Where HQ is in Harbor's list, and the answers Harbor does not have yet.
function openState(home) {
  const path = join(ensureHome(home), 'relay.json');
  let state;
  try { state = JSON.parse(readFileSync(path, 'utf8')); } catch { /* none yet */ }
  return {
    of(device) {
      if (state?.device !== device) state = { device, after: 0, outbox: [] };
      return state;
    },
    save() {
      writeFileSync(`${path}.new`, JSON.stringify(state), { mode: 0o600 });
      renameSync(`${path}.new`, path);
    },
  };
}

export function createRelay({ home, machine, catalogKey, exclusive = (fn) => fn(), log = console.error }) {
  const store = openState(home);
  const items = new Map(); // plan id -> its catalog item: Machine wants it again at apply

  async function post(harbor, path, body) {
    const out = await harbor.call('POST', path, body);
    if (out.status === 401 || out.status === 429 || out.status >= 500) throw new Error(`Harbor answered ${path} with HTTP ${out.status}`);
    return out;
  }

  async function pair(harbor, device) {
    const { body } = await post(harbor, '/api/daemon/pairing/challenge', '{}');
    if (typeof body.challenge !== 'string') throw new Error('Harbor sent no pairing challenge');
    const key = b64(machine.keys().daemon);
    const { request, response, refused } = await machine.exchange({ verb: 'status' }, bindingNonce(device, body.challenge, key));
    if (refused) throw new Error('Machine refused the request that shows Harbor its key');
    const out = await post(harbor, '/api/daemon/pairing',
      `{"challenge":${JSON.stringify(body.challenge)},"machine_key":"${key}","request":${JSON.stringify(request)},"response":${response}}`);
    if (out.status !== 200) throw new Error(`Harbor refused this Mac's keys: ${out.body.error}`);
  }

  // Harbor holds the keys this HQ and Machine use now.
  function current(pairing) {
    const { client, daemon } = machine.keys();
    return pairing.daemon_key_id === keyId(client) && pairing.machine_key_id === keyId(daemon);
  }

  async function perform({ id, verb, args = {} }) {
    const fields = { verb };
    for (const k of FIELDS) if (args[k]) fields[k] = args[k];
    const item = verb === 'plan' ? await itemFor(args, machine) : items.get(fields.plan_id);
    if (item) await machine.deliverCatalog(catalogDelivery([item], catalogKey));
    const got = await machine.exchange(fields, `abr1.${id}.${randomBytes(16).toString('base64url')}`);
    if (verb === 'plan' && !got.refused) items.set(JSON.parse(got.response).message, item);
    if (verb === 'apply') items.delete(fields.plan_id);
    if (Buffer.byteLength(got.response) > (verb === 'packages' ? MAX_PACKAGES : MAX_RESPONSE)) throw new Error("Machine's answer is too long for Harbor");
    return { id, request: got.request, response: got.response };
  }

  async function flush(harbor, state) {
    while (state.outbox.length > 0) {
      const { id, request, response } = state.outbox[0];
      const out = await post(harbor, '/api/daemon/relay/result', `{"id":${JSON.stringify(id)},"request":${JSON.stringify(request)},"response":${response}}`);
      if (out.status !== 200) log(`agent-bot-hq: Harbor did not take the answer to ${id}: ${out.body.error}`);
      state.outbox.shift();
      store.save();
    }
  }

  // One round. Resolves to whether there was anything to do.
  return async function round(harbor) {
    const device = harbor.status().device_id;
    const state = store.of(device);
    await flush(harbor, state);
    const pull = async () => {
      const out = await post(harbor, '/api/daemon/relay/pull', JSON.stringify({ machine_after: state.after, max: MAX_ITEMS }));
      if (out.status !== 200) throw new Error(`Harbor refused to hand out requests: ${out.body.error}`);
      return out.body;
    };
    let got = await pull();
    if (!machine.available()) return false;
    // A pairing the owner revoked stays revoked until this Mac joins again.
    if (got.status?.pairing?.state === 'none') {
      await pair(harbor, device);
      got = await pull();
    }
    if (got.status?.pairing?.state === 'revoked') {
      throw new Error('the owner revoked this Mac\'s pairing in Harbor. Run `sudo agent-bot-hq connect --force` to join again');
    }
    if (got.status?.pairing?.state !== 'attested') return false;
    if (!current(got.status.pairing)) {
      throw new Error('Harbor knows other keys for this Mac. Run `sudo agent-bot-hq connect --force` to join again');
    }
    for (const item of got.machine.items) {
      // Saved before the work: after a crash a request is lost, never repeated.
      state.after = item.pos;
      store.save();
      if (item.kind !== 'machine.request' || item.device_id !== device || !VERBS.has(item.verb)) continue;
      try {
        state.outbox.push(await exclusive(() => perform(item)));
        store.save();
      } catch (e) {
        log(`agent-bot-hq: Harbor's request ${item.id} (${item.verb}) has no answer: ${e.message}`);
      }
      await flush(harbor, state);
    }
    if (state.after !== got.machine.next) {
      state.after = got.machine.next;
      store.save();
    }
    return got.machine.items.length > 0;
  };
}

// Keeps this Mac in touch with Harbor while the service runs. Every call
// marks it active there. An install takes minutes, so plain check-ins go on
// beside one.
export function startLink({ harbor, home, machine, catalogKey, exclusive, log = console.error, now = Date.now, idle = IDLE_MS, busy = BUSY_MS }) {
  const round = createRelay({ home, machine, catalogKey, exclusive, log });
  let link;
  let device;
  let working = false;
  let busyUntil = 0;
  let said;
  let timer;
  let stopped = false;

  const attempt = async (fn) => {
    try { await fn(); said = undefined; } catch (e) {
      if (e.message !== said) log(`agent-bot-hq: Harbor: ${e.message}`); // once, not at every call
      said = e.message;
    }
  };

  async function tick() {
    await attempt(async () => {
      // Read again each time: `connect` in another process joins a new device.
      const fresh = harbor();
      const status = fresh.status();
      if (!status.enrolled) { link = undefined; return; }
      if (!link || device !== status.device_id) { link = fresh; device = status.device_id; }
      if (working || !link.call) { await link.checkIn(); return; }
      working = true;
      const mine = link;
      void attempt(async () => {
        if (!await round(mine)) return;
        busyUntil = now() + BUSY_FOR_MS;
        next();
      }).finally(() => { working = false; });
    });
    next();
  }
  function next() {
    clearTimeout(timer);
    if (!stopped) timer = setTimeout(tick, now() < busyUntil ? busy : idle);
  }
  void tick();
  return { stop() { stopped = true; clearTimeout(timer); } };
}
