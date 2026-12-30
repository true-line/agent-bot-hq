// HQ's client for Machine's signed local channel (agent-bot-machine
// internal/daemon/protocol.go). Each request is one JSON line signed with
// HQ's channel key; each reply is one JSON line signed with Machine's daemon
// key, which HQ pins the first time it talks to Machine. Machine checks the
// signature, the timestamp, the nonce and the calling account before it
// acts. HQ checks Machine's signature and that the reply answers this
// request's nonce.
import { randomBytes, sign, verify } from 'node:crypto';
import { closeSync, lstatSync, openSync, readFileSync, writeSync } from 'node:fs';
import { connect } from 'node:net';
import { join } from 'node:path';
import { parseStrict } from '../sdk/wire/strict-json.mjs';
import { publicKeyFromRaw } from './keys.mjs';

const MAX_LINE = 1024 * 1024;
const SKEW_SECONDS = 300;
// A Homebrew install runs inside apply. Machine gives it 30 minutes, so HQ
// waits a little longer than that.
const APPLY_MS = 31 * 60_000;
const PACKAGES_MS = 6 * 60_000;

export function channelDir(env = process.env, platform = process.platform, arch = process.arch) {
  if (env.AGENT_MACHINE_CHANNEL) return env.AGENT_MACHINE_CHANNEL;
  if (platform === 'darwin') return arch === 'arm64' ? '/opt/homebrew/var/agent-machine' : '/usr/local/var/agent-machine';
  if (platform === 'linux') return '/home/linuxbrew/.linuxbrew/var/agent-machine';
  return '';
}

// The order and spelling of the signed payload, matching canonical() in
// Machine's protocol.go for the verbs HQ uses here.
export function requestPayload(r) {
  const parts = [r.verb, r.name ?? '', r.option ?? '', r.target ?? '', r.plan_id ?? '', r.soul ?? '',
    r.harness ?? '', r.session_id ?? '', String(r.timestamp), r.nonce];
  if (r.catalog_key || r.floor || r.envelope) {
    const k = r.catalog_key ? `${r.catalog_key.public_key}\n${r.catalog_key.key_id}` : '';
    const f = r.floor ? `${r.floor.key_id}\n${r.floor.min_version}` : '';
    const e = r.envelope ? [r.envelope.format, r.envelope.key_id, r.envelope.version, r.envelope.issued_at,
      r.envelope.catalog, r.envelope.sig].join('\n') : '';
    parts.push([k, f, e].join('\n'));
  }
  return Buffer.from(parts.join('\n'));
}

export function signRequest(fields, key, { now = Date.now, nonce = randomBytes(16).toString('base64url') } = {}) {
  const req = { ...fields, timestamp: Math.floor(now() / 1000), nonce };
  req.public_key = key.publicKey.toString('base64');
  req.signature = sign(null, requestPayload(req), key.privateKey).toString('base64');
  return req;
}

// Go signs `body` as json.RawMessage, with its original escapes and number
// spellings, so the signed bytes are taken from the line itself: the text of
// each top-level field, found after the whole line has parsed strictly.
export function responseFields(line) {
  const value = parseStrict(line);
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Machine reply is not a JSON object');
  const fields = new Map();
  let depth = 0;
  let start;
  for (const token of line.matchAll(/"(?:[^"\\]|\\.)*"|[\[\]{},]/g)) {
    const c = token[0];
    if (depth === 1 && (c === ',' || c === '}')) {
      const field = /^\s*("(?:[^"\\]|\\.)*")\s*:\s*([\s\S]+)$/.exec(line.slice(start, token.index));
      if (!field) throw new Error('Machine reply has a malformed field');
      fields.set(JSON.parse(field[1]), field[2].trimEnd());
      start = token.index + 1;
    }
    if (c === '[' || c === '{') {
      if (depth++ === 0) start = token.index + 1;
    } else if (c === ']' || c === '}') depth--;
  }
  return { value, body: fields.get('body') ?? '' };
}

export class MachineRefused extends Error {
  constructor(verb, diagnostic, message) {
    super(`Machine refused ${verb}: ${diagnostic}${message ? ` (${message})` : ''}`);
    this.diagnostic = diagnostic;
    this.reason = message || diagnostic;
  }
}

export function verifyReply(line, requestNonce, daemonKey, verb, { now = Date.now } = {}) {
  const { value: r, body } = responseFields(line);
  if (typeof r.ok !== 'boolean' || !Number.isSafeInteger(r.timestamp) || typeof r.signature !== 'string'
    || typeof r.nonce !== 'string' || !r.nonce) throw new Error(`Machine ${verb} reply is incomplete`);
  if (r.request_nonce !== requestNonce) throw new Error(`Machine ${verb} reply answers a different request`);
  if (Math.abs(now() / 1000 - r.timestamp) > SKEW_SECONDS) throw new Error(`Machine ${verb} reply is stale`);
  const signed = Buffer.from([r.ok, r.diagnostic ?? '', r.message ?? '', r.state ?? '', body, r.timestamp,
    r.nonce, r.request_nonce].join('\n'));
  const sig = Buffer.from(r.signature, 'base64');
  if (sig.length !== 64 || !verify(null, signed, publicKeyFromRaw(daemonKey), sig)) {
    throw new Error(`Machine ${verb} reply is not signed by the pinned Machine key`);
  }
  if (!r.ok) throw new MachineRefused(verb, r.diagnostic || 'unspecified', r.message);
  return r;
}

// An error thrown once the request may have reached Machine carries
// sent: true, so a caller can tell a change that never started from one
// that may have happened.
function exchange(socketPath, line, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = connect(socketPath);
    const chunks = [];
    let size = 0;
    let sent = false;
    const fail = (e) => reject(Object.assign(e, { sent }));
    const timer = setTimeout(() => { sock.destroy(); fail(new Error(`Machine did not answer within ${timeoutMs} ms`)); }, timeoutMs);
    const done = (fn, v) => { clearTimeout(timer); sock.destroy(); fn(v); };
    sock.on('connect', () => { sent = true; sock.write(line); });
    sock.on('data', (d) => {
      chunks.push(d);
      size += d.length;
      const all = Buffer.concat(chunks);
      const nl = all.indexOf(10);
      if (nl >= 0) done(resolve, all.subarray(0, nl).toString('utf8'));
      else if (size > MAX_LINE) done(fail, new Error('Machine reply is too large'));
    });
    sock.on('error', (e) => done(fail, new Error(`Machine is not reachable at ${socketPath}: ${e.code ?? e.message}`)));
    sock.on('end', () => done(fail, new Error('Machine closed the channel without a reply')));
  });
}

// Setup looks for these words, and then offers to trust the new key.
export const KEY_CHANGED = "Machine's daemon key changed since HQ pinned it";

// The daemon key HQ trusts. The first contact pins Machine's published
// daemon.pub in HQ's home; later contacts must match that pin.
export function daemonPin(home, dir) {
  const pinPath = join(home, 'machine.pub');
  const published = readFileSync(join(dir, 'daemon.pub'));
  if (published.length !== 32) throw new Error('Machine daemon.pub is not a 32-byte Ed25519 key');
  let pinned;
  try { pinned = readFileSync(pinPath); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (!pinned) {
    const fd = openSync(pinPath, 'wx', 0o600);
    try { writeSync(fd, published); } finally { closeSync(fd); }
    return { key: published, firstUse: true };
  }
  if (!pinned.equals(published)) {
    throw new Error(`${KEY_CHANGED}. If Machine was reinstalled on purpose, run 'agent-bot-hq setup' again.`);
  }
  return { key: pinned, firstUse: false };
}

export function createMachineClient({ home, key, dir = channelDir(), timeoutMs = 30_000 }) {
  const socketPath = join(dir, 'daemon.sock');
  async function call(fields, { timeout = timeoutMs } = {}) {
    const { key: daemonKey } = daemonPin(home, dir);
    const req = signRequest(fields, key);
    const line = await exchange(socketPath, `${JSON.stringify(req)}\n`, timeout);
    try {
      return verifyReply(line, req.nonce, daemonKey, fields.verb);
    } catch (e) {
      throw e instanceof MachineRefused ? e : Object.assign(e, { sent: true });
    }
  }
  return {
    socketPath,
    // Both keys of the pairing, for Harbor: { client, daemon }.
    keys: () => ({ client: key.publicKey, daemon: daemonPin(home, dir).key }),
    // One request with a nonce Harbor can recognize, and Machine's reply line
    // as it was written, so that Harbor can check both signatures itself. A
    // signed refusal is a reply too.
    async exchange(fields, nonce) {
      const { key: daemonKey } = daemonPin(home, dir);
      const request = signRequest(fields, key, { nonce });
      const response = await exchange(socketPath, `${JSON.stringify(request)}\n`, { apply: APPLY_MS, update: APPLY_MS, packages: PACKAGES_MS }[fields.verb] ?? timeoutMs);
      let refused = false;
      try { verifyReply(response, nonce, daemonKey, fields.verb); } catch (e) {
        if (!(e instanceof MachineRefused)) throw e;
        refused = true;
      }
      return { request, response, refused };
    },
    available() {
      try { return lstatSync(socketPath).isSocket(); } catch { return false; }
    },
    call,
    async status() {
      const r = await call({ verb: 'status' });
      return { state: r.state, body: r.body ?? null };
    },
    async receipts() { return (await call({ verb: 'receipts' })).body ?? null; },
    async deliverCatalog(delivery) {
      const r = await call({ verb: 'catalog', ...delivery });
      return { state: r.state, version: r.message };
    },
    async plan(name, target, option) {
      const fields = { verb: 'plan', name, target };
      if (option) fields.option = option;
      return (await call(fields)).message;
    },
    // One macOS user default of the account Machine runs as. Without value
    // it reads; with { type, value } (bool, int, float or string) it writes
    // and reads back. Returns { domain, key, exists, type, value }.
    async defaults(domain, key, write) {
      const fields = { verb: 'defaults', name: domain, option: key };
      if (write) fields.target = `${write.type}:${write.value}`;
      const r = await call(fields);
      return { state: r.state, ...(r.body ?? {}) };
    },
    // Restarts the Dock or Finder of the account Machine runs as, so a
    // changed default shows. Returns relaunched, or not-running.
    async relaunch(app) {
      return { state: (await call({ verb: 'relaunch', name: app })).state };
    },
    // Installed Homebrew packages: { homebrew, packages }. refresh updates
    // Homebrew's index first, so new versions show.
    async packages({ refresh = false } = {}) {
      const r = await call({ verb: 'packages', option: refresh ? 'refresh' : 'list' }, { timeout: PACKAGES_MS });
      return r.body;
    },
    async apply(planId) {
      return (await call({ verb: 'apply', plan_id: planId }, { timeout: APPLY_MS })).state;
    },
  };
}
