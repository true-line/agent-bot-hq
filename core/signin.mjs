// Who may open the local UI. The HQ service listens on 127.0.0.1, which
// every account on the Mac can reach, and HTTP does not say which account is
// calling. So `agent-bot-hq ui` proves its account with a file: the service
// names a fresh path, the command creates it, and the service checks who
// owns it. Only then does the service hand out a one-time sign-in link.
//
//   POST /local/challenge            -> { path, nonce, key }
//   (the command writes the nonce and the port it asked to path)
//   POST /local/sign-in {nonce, key} -> { url }
//
// Allowed: the account Machine runs as (the Homebrew owner, whose packages
// and settings the UI changes), root, the account HQ itself runs as, and the
// accounts an admin allowed (accounts.mjs). The file is world-readable and
// holds only the nonce and the port; key never leaves the caller, so another
// account that sees the file can't use it. The port stops another account's
// server from passing on HQ's challenge as its own and signing in with the
// answer. Requiring one link and this content stops a hard link to someone
// else's file.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { uiAccountUids } from './accounts.mjs';

const CHALLENGE_MS = 30_000;
const MAX_CHALLENGES = 64;
const NONCE = /^[A-Za-z0-9_-]{32}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
export const PROOF_DIR = process.platform === 'darwin' ? '/private/tmp' : '/tmp';
const proofPath = (nonce) => join(PROOF_DIR, `agent-bot-hq-signin-${nonce}`);
export const proofText = (nonce, port) => `${nonce} ${port}`;

// The accounts the UI opens for.
export function allowedUids(channel, home) {
  const uids = new Set([0, process.getuid()]);
  try { uids.add(lstatSync(join(channel, 'daemon.pub')).uid); } catch { /* no Machine */ }
  try { for (const uid of uiAccountUids(home)) uids.add(uid); } catch (e) { console.error(`agent-bot-hq: cannot read the allowed accounts: ${e.message}`); }
  return uids;
}

// port: the port this service listens on.
export function createSignIn({ uids, port, now = Date.now }) {
  const open = new Map(); // nonce -> { key, until }
  return {
    challenge() {
      for (const [n, c] of open) if (c.until < now()) open.delete(n);
      if (open.size >= MAX_CHALLENGES) open.delete(open.keys().next().value);
      const nonce = randomBytes(24).toString('base64url');
      const key = randomBytes(32).toString('base64url');
      open.set(nonce, { key, until: now() + CHALLENGE_MS });
      return { nonce, key, path: proofPath(nonce) };
    },
    // The allowed account that created the challenge's file, once, or null.
    prove(nonce, key) {
      const c = typeof nonce === 'string' ? open.get(nonce) : undefined;
      if (!c || typeof key !== 'string') return null;
      const a = Buffer.from(key);
      const b = Buffer.from(c.key);
      if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
      open.delete(nonce);
      if (c.until < now()) return null;
      let fd;
      try { fd = openSync(proofPath(nonce), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); } catch { return null; }
      try {
        const st = fstatSync(fd);
        const want = proofText(nonce, port());
        const good = st.isFile() && st.nlink === 1 && st.size === want.length && uids().has(st.uid) && readFileSync(fd, 'utf8') === want;
        return good ? st.uid : null;
      } catch { return null; } finally { closeSync(fd); }
    },
  };
}

function post(port, path, body) {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, method: 'POST', timeout: 10_000, headers: { 'Content-Type': 'application/json' } }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => { size += c.length; if (size > 16_384) req.destroy(new Error('reply is too large')); else chunks.push(c); });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }); } catch { resolve({ status: res.statusCode, json: null }); }
      });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('no answer')));
    req.on('error', reject);
    req.end(JSON.stringify(body));
  });
}

// The command's side: a one-time link from the HQ service on port, or null
// when nothing listens there.
export async function requestLink(port) {
  let ch;
  try { ch = await post(port, '/local/challenge', {}); } catch (e) {
    if (e.code === 'ECONNREFUSED') return null;
    throw e;
  }
  const { nonce, key } = ch.json ?? {};
  if (ch.status !== 200 || typeof nonce !== 'string' || !NONCE.test(nonce)) throw new Error(`port ${port} is in use by something that is not HQ; use --port to pick another`);
  const path = proofPath(nonce);
  const fd = openSync(path, 'wx', 0o644);
  try {
    try {
      fchmodSync(fd, 0o644); // the HQ account reads it, whatever the umask
      writeFileSync(fd, proofText(nonce, port));
    } finally { closeSync(fd); }
    const got = await post(port, '/local/sign-in', { nonce, key });
    if (got.status === 403) {
      throw new Error(`HQ's local UI is not open to ${userInfo().username} yet. An admin of this Mac can allow it with:\n\n  sudo agent-bot-hq ui allow ${userInfo().username}\n`);
    }
    const url = got.json?.url;
    // The link goes into a page openLink opens, so nothing but a link passes.
    const token = typeof url === 'string' ? url.slice(-43) : '';
    if (got.status !== 200 || !TOKEN.test(token) || url !== `http://127.0.0.1:${port}/auth?token=${token}`) throw new Error('HQ did not return a sign-in link');
    return url;
  } finally { unlinkSync(path); }
}

// Open the link in the default browser. The link goes through a private file,
// not the command line, because every account can read process arguments.
// Returns false when no browser can open it: over SSH, or when the terminal is
// signed in to another account than the desktop, which cannot read the file.
export async function openLink(url, { run, waitMs = 5000 }) {
  const dir = mkdtempSync(join(tmpdir(), 'agent-bot-hq-'));
  try {
    const page = join(dir, 'open.html');
    writeFileSync(page, `<!doctype html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=${url}">Opening HQ`, { mode: 0o600 });
    try { run('/usr/bin/open', [page], { stdio: 'ignore' }); } catch { return false; }
    await new Promise((r) => { setTimeout(r, waitMs); });
    return true;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
