// HQ's local UI: the Harbor web app built with the "hq" feature tag, served
// on 127.0.0.1 only, plus the small JSON API its HQ pages call.
//
// Sign-in is a one-time link from `agent-bot-hq ui`, given only to an
// allowed account (signin.mjs). Opening it sets an HttpOnly, SameSite=Strict
// session cookie; every /api call needs that cookie and a Host of 127.0.0.1
// or localhost on this port (so a web page that rebinds a DNS name to
// 127.0.0.1 gets nothing), and every write also needs the CSRF token from
// /api/web/session and a same-origin Origin.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { hostname, platform } from 'node:os';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAutoUpdate, SYNC_MS, TICK_MS } from './autoupdate.mjs';
import { validCask, validFormula } from './catalog.mjs';
import { hqHome, loadKey } from './keys.mjs';
import { channelDir, createMachineClient, MachineRefused } from './machine.mjs';
import { createJobs } from './packages.mjs';
import { desktopUid, HelperRefused, startSessions } from './session.mjs';
import { allowedUids, createSignIn } from './signin.mjs';
import { updaterApps, updaterOff, updaterProfile } from './updaters.mjs';

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8', '.webmanifest': 'application/manifest+json',
};
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Cross-Origin-Resource-Policy': 'same-origin',
  // The app shell carries inline scripts; nothing loads from another host.
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    + "img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};
const LINK_MS = 10 * 60_000;
const SESSION_MS = 12 * 60 * 60_000;
const MAX_BODY = 16 * 1024;
const SETTING_TYPES = new Set(['bool', 'int', 'float', 'string']);

// The UI bundle: $AGENT_BOT_HQ_UI_DIR, else ui/ next to core/.
export function uiDir(env = process.env) {
  return env.AGENT_BOT_HQ_UI_DIR || fileURLToPath(new URL('../ui/', import.meta.url));
}

// Machine changes the settings of the account it runs as, the Homebrew owner.
// True when someone else is logged in to the desktop: a change would then
// silently miss the person using the page. False when Machine's account is
// not known, as Machine's own error says more.
export function otherDesktop(channel, { os = platform(), desktop = desktopUid } = {}) {
  if (os !== 'darwin') return false;
  let machine;
  try { machine = lstatSync(join(channel, 'daemon.pub')).uid; } catch { return false; }
  return desktop() !== machine;
}

// Constant-time string compare; byte lengths are checked first, so odd
// input is a plain mismatch, not a thrown RangeError.
function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
const token = () => randomBytes(32).toString('base64url');

function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k) out[k] = v.join('=');
  }
  return out;
}

// Every reply names its type, so no text (an error message included) is
// ever read as HTML: JSON for API objects, text/plain unless told otherwise.
function send(res, status, body, headers = {}) {
  const json = typeof body !== 'string' && !Buffer.isBuffer(body);
  const type = json ? 'application/json; charset=utf-8' : (headers['Content-Type'] ?? 'text/plain; charset=utf-8');
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers, 'Content-Type': type });
  res.end(json ? JSON.stringify(body) : body);
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw Object.assign(new Error('request body is too large'), { status: 413 });
    chunks.push(c);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {
    throw Object.assign(new Error('request body is not JSON'), { status: 400 });
  }
}

// Serve one file of the bundle, or the app shell for a client-side route.
function serveStatic(res, dir, path) {
  const shell = ['_shell.html', 'index.html'].map((f) => join(dir, f)).find((f) => existsSync(f));
  if (!shell) {
    return send(res, 503, 'HQ is running, but its UI bundle is not installed. Set AGENT_BOT_HQ_UI_DIR to the built Harbor web app (hq surface).\n',
      { 'Content-Type': 'text/plain; charset=utf-8' });
  }
  // Containment is checked on real paths, so a symlink in the bundle
  // cannot serve a file from outside it.
  const root = realpathSync(dir);
  const file = normalize(join(dir, decodeURIComponent(path)));
  let real = null;
  try { real = realpathSync(file); } catch { /* missing: the shell answers */ }
  const inside = real !== null && real.startsWith(root.endsWith(sep) ? root : root + sep);
  const target = inside && statSync(real).isFile() ? real : shell;
  send(res, 200, readFileSync(target), { 'Content-Type': TYPES[extname(target)] ?? 'application/octet-stream' });
}

export async function startUi({ env = process.env, home = hqHome(env), port = 8093, machine, catalogKey, dir = uiDir(env), uids = () => allowedUids(channelDir(env), home), elsewhere = () => otherDesktop(channelDir(env)), sessionDir = env.AGENT_BOT_HQ_SESSION_DIR, desktop = desktopUid, managed, now = Date.now } = {}) {
  const sessions = new Map(); // session id -> { csrf, until, uid }
  const links = new Map(); // one-time sign-in token -> { until, uid }
  const getMachine = () => machine ?? createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
  const jobs = createJobs({ getMachine, getCatalogKey: () => catalogKey ?? loadKey(home, 'catalog') });
  const autoUpdate = createAutoUpdate({ home, jobs, getMachine, now });
  const signIn = createSignIn({ uids, port: () => server.address().port, now });
  // The login helper is an extra: without it, HQ still serves everything else.
  let helpers;
  if (sessionDir) {
    try { helpers = await startSessions({ dir: sessionDir }); } catch (e) { console.error(`agent-bot-hq: no login helper: ${e.message}`); }
  }
  // Who changes settings for the person at the desktop: their login helper,
  // else Machine when it runs as them, else nobody. Asked on every request,
  // because another person can switch to the desktop at any time.
  const settings = () => helpers?.client(desktop()) ?? (elsewhere() ? null : getMachine());
  // uid: the account that asked for the link.
  const newLink = (uid = process.getuid()) => {
    for (const [k, l] of links) if (l.until < now()) links.delete(k);
    const k = token();
    links.set(k, { until: now() + LINK_MS, uid });
    return `http://127.0.0.1:${server.address().port}/auth?token=${k}`;
  };

  const server = createServer(async (req, res) => {
    try {
      const { port: actual } = server.address();
      const host = req.headers.host ?? '';
      if (host !== `127.0.0.1:${actual}` && host !== `localhost:${actual}`) return send(res, 421, { error: 'wrong_host' });
      const url = new URL(req.url, `http://${host}`);

      if (url.pathname === '/auth') {
        const given = url.searchParams.get('token');
        const key = req.method === 'GET' ? [...links.keys()].find((k) => same(given, k)) : undefined;
        const link = links.get(key);
        links.delete(key); // one time
        if (!link || link.until < now()) return send(res, 403, 'This sign-in link was already used or has expired. Run agent-bot-hq ui for a new one.\n');
        for (const [k, s] of sessions) if (s.until < now()) sessions.delete(k);
        const id = token();
        sessions.set(id, { csrf: token(), until: now() + SESSION_MS, uid: link.uid });
        return send(res, 303, '', { Location: '/', 'Set-Cookie': `hq_session=${id}; HttpOnly; SameSite=Strict; Path=/` });
      }

      // For the agent-bot-hq command, never a browser: browsers send Origin on
      // every POST.
      if (url.pathname.startsWith('/local/')) {
        if (req.method !== 'POST' || req.headers.origin !== undefined) return send(res, 403, { error: 'forbidden' });
        if (url.pathname === '/local/challenge') return send(res, 200, signIn.challenge());
        if (url.pathname === '/local/sign-in') {
          const b = await readJson(req);
          const uid = signIn.prove(b?.nonce, b?.key);
          return uid === null ? send(res, 403, { error: 'account_not_allowed' }) : send(res, 200, { url: newLink(uid) });
        }
        return send(res, 404, { error: 'not_found' });
      }

      if (!url.pathname.startsWith('/api/')) return serveStatic(res, dir, url.pathname);

      const sid = cookies(req).hq_session;
      const session = sid ? sessions.get(sid) : undefined;
      // An account that is no longer allowed loses its sessions at once.
      const csrf = session && session.until >= now() && uids().has(session.uid) ? session.csrf : undefined;
      // Another page on this Mac (localhost on another port) counts as same
      // site, so its requests can carry the cookie. Only this app's may.
      const from = req.headers['sec-fetch-site'];
      if (from !== undefined && from !== 'same-origin' && from !== 'none') return send(res, 403, { error: 'cross_origin' });
      if (!csrf) return send(res, 401, { error: 'unauthorized', login: 'run agent-bot-hq ui for a sign-in link' });
      if (req.method !== 'GET') {
        const origin = req.headers.origin;
        if (origin !== `http://${host}` || !same(req.headers['x-csrf-token'], csrf)) return send(res, 403, { error: 'csrf' });
      }

      if (url.pathname === '/api/web/session' && req.method === 'GET') {
        return send(res, 200, { login: 'owner', csrf, surface: 'hq', machine: hostname() });
      }
      if (url.pathname === '/api/web/devices' && req.method === 'GET') {
        let machineState = 'absent';
        const m = getMachine();
        if (m.available()) {
          try { machineState = (await m.status()).state; } catch { machineState = 'unreachable'; }
        }
        return send(res, 200, { devices: [{ id: 'this-mac', name: hostname(), platform: platform(), status: 'active', kind: 'hq', machine: machineState }] });
      }
      if (url.pathname === '/api/hq/packages' && req.method === 'GET') {
        return send(res, 200, await getMachine().packages());
      }
      if (url.pathname.startsWith('/api/hq/app-updaters') && req.method === 'GET') {
        const apps = updaterApps((await getMachine().packages()).packages);
        if (url.pathname === '/api/hq/app-updaters') {
          return send(res, 200, { apps: apps.map((a) => ({ ...a, off: updaterOff(a.id, managed) })) });
        }
        if (url.pathname === '/api/hq/app-updaters/profile') {
          if (apps.length === 0) return send(res, 404, { error: 'not_found', detail: 'no app here has an updater that HQ can turn off' });
          return send(res, 200, updaterProfile(apps.map((a) => a.id)), {
            'Content-Type': 'application/x-apple-aspen-config',
            'Content-Disposition': 'attachment; filename="agent-bot-hq-app-updates.mobileconfig"',
          });
        }
      }
      if (url.pathname === '/api/hq/jobs' && req.method === 'GET') return send(res, 200, { jobs: jobs.list() });
      if (url.pathname === '/api/hq/jobs' && req.method === 'POST') {
        const b = await readJson(req);
        const kind = b?.kind ?? 'formula';
        const named = kind === 'cask' ? validCask(b?.name) : kind === 'formula' && validFormula(b?.name);
        if (!['install', 'upgrade', 'refresh'].includes(b?.action) || (b.action !== 'refresh' && !named)) {
          return send(res, 400, { error: 'invalid', detail: 'action is install, upgrade or refresh, and name is a Homebrew formula, or an app with kind cask' });
        }
        return send(res, 202, { job: b.action === 'refresh' ? jobs.start('refresh') : jobs.start(b.action, b.name, kind) });
      }
      if (url.pathname === '/api/hq/auto-update' && req.method === 'GET') return send(res, 200, autoUpdate.status());
      const owner = url.pathname.startsWith('/api/hq/settings/') ? settings() : undefined;
      if (owner === null) {
        return send(res, 409, { error: 'other_account', detail: "Machine runs as the account that owns Homebrew, which is not the one logged in to this Mac's desktop, and HQ's login helper is not running there" });
      }
      if (url.pathname === '/api/hq/settings/relaunch' && req.method === 'POST') {
        const b = await readJson(req);
        if (b?.app !== 'Dock' && b?.app !== 'Finder') return send(res, 400, { error: 'invalid', detail: 'app is Dock or Finder' });
        return send(res, 200, await owner.relaunch(b.app));
      }
      if (url.pathname === '/api/hq/settings/defaults') {
        if (req.method === 'GET') {
          const got = await owner.defaults(url.searchParams.get('domain') ?? '', url.searchParams.get('key') ?? '');
          return send(res, 200, got);
        }
        if (req.method === 'POST') {
          const b = await readJson(req);
          if (typeof b?.domain !== 'string' || typeof b?.key !== 'string' || !SETTING_TYPES.has(b?.type) || typeof b?.value !== 'string') {
            return send(res, 400, { error: 'invalid', detail: 'domain, key, type (bool, int, float or string) and value are strings' });
          }
          const got = await owner.defaults(b.domain, b.key, { type: b.type, value: b.value });
          // The write ran but Machine could not read it back: never a confirmed save.
          if (got.state === 'unconfirmed') return send(res, 502, { error: 'unconfirmed', detail: 'the setting was written but could not be read back' });
          return send(res, 200, got);
        }
      }
      return send(res, 404, { error: 'not_found' });
    } catch (e) {
      if (e instanceof MachineRefused) return send(res, 502, { error: 'machine_refused', diagnostic: e.diagnostic, detail: e.reason });
      if (e instanceof HelperRefused) return send(res, 502, { error: 'helper_refused', detail: e.message });
      // Machine may have made the change before its answer was lost.
      if (e.sent && req.method === 'POST') return send(res, 502, { error: 'unconfirmed', detail: e.message });
      return send(res, e.status ?? 500, { error: e.status ? 'invalid' : 'internal', detail: e.message });
    }
  });

  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
  const { port: bound } = server.address();
  void autoUpdate.tick();
  const timer = setInterval(() => void autoUpdate.tick(), TICK_MS);
  timer.unref();
  const watch = setInterval(() => { if (autoUpdate.sync()) void autoUpdate.tick(); }, SYNC_MS);
  watch.unref();
  return {
    url: `http://127.0.0.1:${bound}/`,
    newLink,
    jobs,
    close: async () => {
      clearInterval(timer);
      clearInterval(watch);
      await Promise.all([helpers?.close(), new Promise((r) => { server.close(r); server.closeAllConnections(); })]);
    },
  };
}
