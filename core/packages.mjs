// Homebrew packages through Machine: install or upgrade one, and
// the job list behind the local UI's packages page. HQ signs a one-item
// catalog and asks Machine to plan and apply it; Machine runs Homebrew.
import { randomBytes } from 'node:crypto';
import { brewItem, caskItem, catalogDelivery, validCask } from './catalog.mjs';
import { MachineRefused } from './machine.mjs';

const MAX_QUEUED = 20;
const KEEP = 30;

// Machine upgrades only homebrew/core formulae, by their bare name.
function upgradeName(formula) {
  const name = formula.replace(/^homebrew\/core\//, '');
  if (name.includes('/')) throw new Error(`only homebrew/core formulae can be upgraded, not ${formula}`);
  return name;
}

function itemFor(action, name, kind) {
  if (kind === 'cask') return caskItem(name, action);
  return action === 'upgrade' ? brewItem(upgradeName(name), ['upgrade']) : brewItem(name);
}

// Ask Machine to install or upgrade one formula or cask. Machine reads
// Homebrew only when it applies a plan, and a name that Homebrew doesn't have
// changes nothing, so a name to install that is no formula is then tried as an
// app. onKind is told when that happens. onApply runs just before each request
// that can change the Mac is sent.
export async function brewApply({ machine, catalogKey, formula, kind = 'formula', action = 'install', unlessOpen = false, onKind = () => {}, onApply = () => {} }) {
  const apply = async (item) => {
    await machine.deliverCatalog(catalogDelivery([item], catalogKey));
    const plan = await machine.plan(item.name, 'global', item.options[0]);
    onApply();
    const state = await machine.apply(plan);
    return { ...(item.cask ? { cask: item.cask } : { formula: item.formula }), plan, state };
  };
  try {
    return await apply(unlessOpen ? caskItem(formula, 'upgrade_closed') : itemFor(action, formula, kind));
  } catch (e) {
    const missing = refusedFor(e, /No available formula/) && e.reason.includes(`"${formula}"`);
    if (action !== 'install' || kind !== 'formula' || !missing || !validCask(formula)) throw blocked(e, formula) ?? e;
  }
  try {
    onKind('cask');
    return await apply(caskItem(formula, action));
  } catch (e) {
    if (refusedFor(e, /No Cask with this name|is unavailable/)) {
      onKind('formula');
      throw noChange(`Homebrew has no package or app named ${formula}`);
    }
    if (!refusedFor(e, /refusing cask /)) throw blocked(e, formula) ?? e;
    throw noChange(`${formula} is an app that HQ can't install: ${shortReason(e.reason)}. To install it yourself, run this in the account that owns Homebrew: brew install --cask ${formula}`);
  }
}

// An error for a change that certainly did not happen.
const noChange = (message) => Object.assign(new Error(message), { noChange: true });
const refusedFor = (e, pattern) => e instanceof MachineRefused && pattern.test(e.reason);

// The error for a name on the block list that an admin keeps in Machine.
function blocked(e, name) {
  const [, by] = (e instanceof MachineRefused && e.reason.match(/an admin of this Mac blocked (\S+)/)) || [];
  if (!by) return null;
  return noChange(e.reason.includes(' depends on ') ? `${name} needs ${by}, which an admin of this Mac blocked` : `An admin of this Mac blocked ${name}`);
}

// Homebrew's own words when Machine passed them on, without the layers around
// them; the diagnostic is kept beside it.
export function shortReason(reason) {
  const cask = reason.match(/refusing cask \S+: (.*)$/s);
  if (cask) return cask[1];
  const at = reason.lastIndexOf('Error: ');
  return at >= 0 ? reason.slice(at + 7) : reason.replace(/^saved plan was not applied: /, '');
}

// Installs take minutes, longer than a browser waits for one reply, so the
// UI starts a job and polls it. Jobs run one at a time, in order, and live in
// memory only: Machine keeps the receipts.
//
// A job ends done, failed (Machine said so, or it never reached the change)
// or unknown: the change was sent and no answer came back, so it may have
// happened. unknown is never reported as success or as a plain failure. An
// automatic upgrade (auto) of an open app ends waiting: nothing was changed.
export function createJobs({ getMachine, getCatalogKey, now = Date.now }) {
  const jobs = [];
  let tail = Promise.resolve();
  const open = (j) => j.state === 'queued' || j.state === 'running';

  async function work(job) {
    let sent = false;
    job.state = 'running';
    try {
      const machine = getMachine();
      if (job.action === 'refresh') {
        sent = true;
        await machine.packages({ refresh: true });
      } else {
        await brewApply({ machine, catalogKey: getCatalogKey(), formula: job.name, kind: job.kind, action: job.action, unlessOpen: job.auto, onKind: (kind) => { job.kind = kind; sent = false; }, onApply: () => { sent = true; } });
      }
      job.state = 'done';
    } catch (e) {
      if (job.auto && refusedFor(e, /the app is open/)) job.state = 'waiting';
      else job.state = sent && !(e instanceof MachineRefused || e.noChange) ? 'unknown' : 'failed';
      job.detail = e instanceof MachineRefused ? shortReason(e.reason) : e.message;
      if (e instanceof MachineRefused) job.diagnostic = e.diagnostic;
    }
    job.finished = new Date(now()).toISOString();
  }

  return {
    list: () => jobs.map((j) => ({ ...j })),
    busy: () => jobs.some(open),
    // unlessOpen marks an upgrade of an app that nobody asked for just now.
    start(action, name = '', kind = 'formula', { unlessOpen = false } = {}) {
      if (action !== 'refresh') itemFor(action, name, kind); // refuse a bad name before queueing
      // A person's own request never becomes an automatic one, which may wait.
      const same = jobs.find((j) => open(j) && (unlessOpen || !j.auto) && j.action === action && j.name === name && (j.kind === kind || action === 'install'));
      if (same) return { ...same };
      if (jobs.filter(open).length >= MAX_QUEUED) throw Object.assign(new Error('too many package jobs are waiting'), { status: 429 });
      const job = { id: randomBytes(9).toString('base64url'), action, name, kind, state: 'queued', created: new Date(now()).toISOString(), ...(unlessOpen && { auto: true }) };
      // One line per waiting app, however often it is tried.
      const before = jobs.findIndex((j) => j.state === 'waiting' && j.name === name && j.kind === kind);
      if (before >= 0) jobs.splice(before, 1);
      jobs.unshift(job);
      while (jobs.length > KEEP && !open(jobs.at(-1))) jobs.pop();
      tail = tail.then(() => work(job));
      return { ...job };
    },
    settled: () => tail,
    // Runs fn when the jobs before it are done, and before any later one.
    exclusive(fn) {
      const done = tail.then(fn);
      tail = done.catch(() => {});
      return done;
    },
  };
}
