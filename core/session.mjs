// Settings for the person at the desktop. Machine runs as the account that
// owns Homebrew, so it can change only that account's settings. The login
// helper, `agent-bot-hq session`, is started by launchd in each desktop login
// and runs as that person. HQ asks it to read or write one macOS default, or
// to restart the Dock or Finder. It does nothing else, and nothing as root.
//
// The two talk over a unix socket in a folder that only HQ's account can
// write to. Each side checks the other:
//   - the helper checks who owns that folder, so no other account can pose as
//     HQ and give it orders;
//   - HQ checks the helper's account with a proof file, as sign-in does
//     (signin.mjs), and picks the helper of whoever is at the desktop for
//     every request, because several people can be logged in at once.
//
// One JSON object per line:
//   helper: {uid}   HQ: {path, nonce}   helper: {ready: true}   HQ: {welcome: true}
//   HQ: {id, op, ...}   helper: {id, ok, result | error}
import { execFile, execFileSync } from 'node:child_process';
import { chmodSync, closeSync, constants, fchmodSync, lstatSync, openSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { createSignIn, PROOF_DIR, proofText } from './signin.mjs';

const ACCOUNT = '_agent-bot-hq';
const SOCKET = 'session.sock';
const MAX_LINE = 64 * 1024;
const HELLO_MS = 10_000;
const REQUEST_MS = 30_000;
const RETRY_MS = 5_000;
const MAX_WAITING = 16;
// Stands where a sign-in proof names its port, so neither passes for the other.
const PURPOSE = 'session';

// The account whose desktop is on the screen; root's when nobody is logged in.
export const desktopUid = () => statSync('/dev/console').uid;

export class HelperRefused extends Error {}

// Calls onLine for each line. Ends the connection on one that is too long or
// not JSON.
function lines(sock, onLine) {
  let rest = '';
  sock.setEncoding('utf8');
  sock.on('data', (d) => {
    rest += d;
    for (let nl = rest.indexOf('\n'); nl >= 0 && !sock.destroyed; nl = rest.indexOf('\n')) {
      const line = rest.slice(0, nl);
      rest = rest.slice(nl + 1);
      let value;
      try { value = JSON.parse(line); } catch { /* below */ }
      if (value === null || typeof value !== 'object') { sock.destroy(); return; }
      onLine(value);
    }
    if (rest.length > MAX_LINE) sock.destroy();
  });
}
const write = (sock, value) => sock.write(`${JSON.stringify(value)}\n`);

// HQ's side. client(uid) is that account's helper, or null when it has none.
export async function startSessions({ dir, timeoutMs = REQUEST_MS }) {
  const helpers = new Map(); // uid -> { sock, waiting }
  const open = new Set();
  let unproven = 0;
  let next = 1;

  const server = createServer((sock) => {
    if (unproven >= MAX_WAITING) { sock.destroy(); return; }
    open.add(sock);
    unproven++;
    let counted = true;
    const settle = () => { if (counted) { counted = false; unproven--; } };
    const late = setTimeout(() => sock.destroy(), HELLO_MS);
    let uid;
    let proof;
    let challenge;
    let helper;
    sock.on('error', () => {});
    sock.on('close', () => {
      open.delete(sock);
      clearTimeout(late);
      settle();
      if (!helper) return;
      if (helpers.get(uid) === helper) helpers.delete(uid);
      for (const w of helper.waiting.values()) w.fail(new Error('the login helper stopped before it answered'));
    });
    lines(sock, (m) => {
      if (helper) {
        const w = helper.waiting.get(m.id);
        if (w) w.done(m);
      } else if (!challenge) {
        if (!Number.isSafeInteger(m.uid) || m.uid < 0) { sock.destroy(); return; }
        uid = m.uid;
        proof = createSignIn({ uids: () => new Set([uid]), port: () => PURPOSE });
        challenge = proof.challenge();
        write(sock, { path: challenge.path, nonce: challenge.nonce });
      } else if (m.ready === true && proof.prove(challenge.nonce, challenge.key) !== null) {
        clearTimeout(late);
        settle();
        helper = { sock, waiting: new Map() };
        helpers.get(uid)?.sock.destroy(); // a newer helper takes over
        helpers.set(uid, helper);
        write(sock, { welcome: true });
      } else sock.destroy();
    });
  });

  const path = join(dir, SOCKET);
  rmSync(path, { force: true }); // left by an HQ that did not stop cleanly
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(path, resolve); });
  chmodSync(path, 0o666); // every account may connect; the proof decides

  // An error thrown after the request was sent carries sent: true, as in
  // machine.mjs, because the change may have been made.
  const ask = (helper, request) => new Promise((resolve, reject) => {
    const id = next++;
    const end = (fn, v) => { clearTimeout(timer); helper.waiting.delete(id); fn(v); };
    const fail = (e) => end(reject, Object.assign(e, { sent: true }));
    const timer = setTimeout(() => fail(new Error(`the login helper did not answer within ${timeoutMs} ms`)), timeoutMs);
    helper.waiting.set(id, {
      fail,
      done: (m) => {
        if (m.ok === true && m.result && typeof m.result === 'object') end(resolve, m.result);
        else end(reject, new HelperRefused(typeof m.error === 'string' ? m.error : 'the login helper gave no reason'));
      },
    });
    write(helper.sock, { id, ...request });
  });

  return {
    client(uid) {
      const helper = helpers.get(uid);
      return helper ? {
        defaults: (domain, key, value) => ask(helper, { op: 'defaults', domain, key, ...(value && { type: value.type, value: value.value }) }),
        relaunch: (app) => ask(helper, { op: 'relaunch', app }),
      } : null;
    },
    close: () => new Promise((resolve) => {
      server.close(() => resolve());
      for (const sock of open) sock.destroy();
    }),
  };
}

// The same limits as Machine's defaults and relaunch verbs
// (agent-bot-machine internal/daemon/defaults.go, relaunch.go).
const DOMAIN = /^(NSGlobalDomain|-g|[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+)$/;
const KEY = /^[A-Za-z0-9_.:-][A-Za-z0-9 _.:-]{0,127}$/;
const VALUE = {
  bool: (v) => v === 'true' || v === 'false',
  int: (v) => /^[+-]?\d{1,19}$/.test(v) && BigInt.asIntN(64, BigInt(v.replace(/^\+/, ''))) === BigInt(v.replace(/^\+/, '')),
  float: (v) => /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(v) && Number.isFinite(Number(v)),
  string: () => true,
};

function runTool(file, args) {
  return new Promise((resolve) => {
    execFile(file, args, { timeout: 10_000, maxBuffer: 1024 * 1024 }, (e, stdout, stderr) => resolve({ ok: !e, stdout, stderr }));
  });
}

async function defaults({ domain, key, type, value }, run) {
  if (typeof domain !== 'string' || !DOMAIN.test(domain)) throw new HelperRefused('the domain is NSGlobalDomain or a reverse-DNS name');
  if (typeof key !== 'string' || !KEY.test(key)) throw new HelperRefused('the key is one line of letters, digits, spaces and _.:-');
  const writing = type !== undefined || value !== undefined;
  if (writing) {
    if (!Object.hasOwn(VALUE, type)) throw new HelperRefused('the type is bool, int, float or string');
    if (typeof value !== 'string' || /[\n\r\0]/.test(value) || Buffer.byteLength(value) > 1024 || !VALUE[type](value)) {
      throw new HelperRefused(`the value is not a ${type} of at most 1024 bytes on one line`);
    }
    if (!(await run('/usr/bin/defaults', ['write', domain, key, `-${type}`, value])).ok) throw new HelperRefused('defaults write failed');
  }
  const state = writing ? 'written' : 'read';
  const kind = await run('/usr/bin/defaults', ['read-type', domain, key]);
  const got = kind.ok ? await run('/usr/bin/defaults', ['read', domain, key]) : kind;
  if (got.ok) return { state, domain, key, exists: true, type: kind.stdout.trim().replace(/^Type is /, ''), value: got.stdout.replace(/\n+$/, '') };
  // The write ran, but its value could not be read back: not a confirmed save.
  if (writing) return { state: 'unconfirmed', domain, key, exists: false, value: '' };
  // Not set, when defaults says so or when it cannot find the key but can
  // read the domain. macOS 27 no longer says "does not exist".
  if (!kind.ok && (kind.stderr.includes('does not exist') || (await run('/usr/bin/defaults', ['export', domain, '-'])).ok)) {
    return { state, domain, key, exists: false, value: '' };
  }
  throw new HelperRefused(`defaults read failed: ${got.stderr.trim().split('\n').at(-1).trim().slice(0, 200) || 'it gave no reason'}`);
}

async function relaunch({ app }, run) {
  if (app !== 'Dock' && app !== 'Finder') throw new HelperRefused('only the Dock and Finder can be restarted');
  // Without root, killall reaches only this account's processes.
  const got = await run('/usr/bin/killall', [app]);
  if (got.ok) return { state: 'relaunched' };
  if (`${got.stdout}${got.stderr}`.includes('No matching processes')) return { state: 'not-running' };
  throw new HelperRefused(`${app} could not be restarted`);
}

export async function perform(request, run = runTool) {
  if (request.op === 'defaults') return defaults(request, run);
  if (request.op === 'relaunch') return relaunch(request, run);
  throw new HelperRefused('the login helper does not do that');
}

const hqUid = () => Number(execFileSync('/usr/bin/id', ['-u', ACCOUNT], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim());

// Throws unless only HQ's account (or root) can put a socket in dir.
function checkFolder(dir, owner) {
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.uid !== owner || (st.mode & 0o022) !== 0) throw new Error(`${dir} does not belong to HQ alone`);
}

// One connection to HQ, until it closes.
function serveOnce({ dir, run, signal }) {
  return new Promise((resolve, reject) => {
    const sock = connect(join(dir, SOCKET));
    const stop = () => sock.destroy();
    signal?.addEventListener('abort', stop);
    let made;
    let welcome = false;
    const clean = () => { if (made) { try { unlinkSync(made); } catch { /* gone */ } made = undefined; } };
    sock.on('connect', () => write(sock, { uid: process.getuid() }));
    sock.on('error', reject);
    sock.on('close', () => { signal?.removeEventListener('abort', stop); clean(); resolve(); });
    lines(sock, (m) => {
      if (welcome) {
        perform(m, run).then((result) => ({ ok: true, result }), (e) => ({ ok: false, error: e.message }))
          .then((answer) => { if (!sock.destroyed) write(sock, { id: m.id, ...answer }); });
        return;
      }
      if (m.welcome === true) { welcome = true; clean(); return; }
      if (made || typeof m.nonce !== 'string' || !/^[A-Za-z0-9_-]{32}$/.test(m.nonce)
        || m.path !== join(PROOF_DIR, `agent-bot-hq-signin-${m.nonce}`)) { sock.destroy(); return; }
      try {
        const fd = openSync(m.path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o644);
        made = m.path;
        try {
          fchmodSync(fd, 0o644); // HQ's account reads it, whatever the umask
          writeFileSync(fd, proofText(m.nonce, PURPOSE));
        } finally { closeSync(fd); }
      } catch { sock.destroy(); return; }
      write(sock, { ready: true });
    });
  });
}

// The helper: stay connected to HQ, and try again whenever it is not there.
export async function runSession({ dir, signal, owner = hqUid, run = runTool, retryMs = RETRY_MS, log = console.error }) {
  if (!dir) throw new Error('AGENT_BOT_HQ_SESSION_DIR is not set. macOS starts this command at login; it is not run by hand');
  let last;
  while (!signal?.aborted) {
    try {
      checkFolder(dir, owner());
      await serveOnce({ dir, run, signal });
      last = undefined;
    } catch (e) {
      if (e.message !== last) log(`agent-bot-hq: waiting for HQ: ${e.message}`);
      last = e.message;
    }
    await sleep(retryMs, undefined, { signal }).catch(() => {});
  }
}
