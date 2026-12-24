// Keeps Homebrew apps up to date in the background, so that apps that update
// themselves have nothing to ask about. Off until an admin turns it on with
// `sudo agent-bot-hq auto-update on`; the page only shows it. It looks for new
// versions every few hours and queues the same upgrade jobs as the page's
// Update buttons, except that Machine refuses one while the app is open. Such
// an app is tried again at each tick.
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensureHome } from './keys.mjs';

const CHECK_MS = 6 * 60 * 60_000;
const RETRY_MS = 24 * 60 * 60_000; // for an update that failed
export const TICK_MS = 15 * 60_000;
export const SYNC_MS = 15_000;

const file = (home) => join(home, 'auto-update.json');

export function autoUpdateOn(home) {
  try { return JSON.parse(readFileSync(file(home), 'utf8')).enabled === true; } catch { return false; }
}

// The command's side. The running service sees the change at its next sync.
export function setAutoUpdate(home, on) {
  const path = file(ensureHome(home));
  writeFileSync(`${path}.new`, `${JSON.stringify({ enabled: on })}\n`, { mode: 0o600 });
  renameSync(`${path}.new`, path);
}

export function createAutoUpdate({ home, jobs, getMachine, now = Date.now, log = console.error }) {
  let enabled = autoUpdateOn(home);
  let checked = 0; // when the last look for new versions ended, or 0
  let tried = 0;
  let waiting = new Set(); // apps that were open
  const failed = new Map(); // app -> the version that failed, and when
  let running = null;

  async function ended(job) {
    await jobs.settled();
    return jobs.list().find((j) => j.id === job.id)?.state;
  }

  async function work() {
    const due = now() - tried >= CHECK_MS;
    if (!due && waiting.size === 0) return;
    if (due) {
      tried = now(); // a check that fails is not repeated at every tick
      if (await ended(jobs.start('refresh')) !== 'done') return;
      checked = now();
    }
    const { packages } = await getMachine().packages();
    const asked = waiting;
    waiting = new Set();
    for (const { kind, name, latest, outdated, upgradable } of packages) {
      if (kind !== 'cask' || !outdated || !upgradable || !(due || asked.has(name))) continue;
      const before = failed.get(name);
      if (before?.latest === latest && now() - before.at < RETRY_MS) continue;
      sync();
      if (!enabled) return; // turned off meanwhile
      const state = await ended(jobs.start('upgrade', name, 'cask', { unlessOpen: true }));
      if (state === 'waiting' && enabled) waiting.add(name);
      if (state === 'done') failed.delete(name);
      if (state === 'failed' || state === 'unknown') failed.set(name, { latest, at: now() });
    }
  }

  // Takes over what the command saved; true when that turned updates on.
  function sync() {
    const on = autoUpdateOn(home);
    if (on === enabled) return false;
    if (on) { tried = 0; failed.clear(); } else waiting = new Set();
    enabled = on;
    return on;
  }

  return {
    sync,
    status: () => ({ enabled: autoUpdateOn(home), ...(checked && { checked: new Date(checked).toISOString() }) }),
    // One round, never two at once and never in the way of a person's jobs.
    tick() {
      sync();
      if (!enabled || running || jobs.busy()) return running ?? Promise.resolve();
      running = work()
        .catch((e) => log(`agent-bot-hq: automatic app updates: ${e.message}`))
        .finally(() => { running = null; });
      return running;
    },
  };
}
