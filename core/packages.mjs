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

// Ask Machine to install or upgrade one formula or cask. A name to install
// that is no formula is tried as an app; planning changes nothing, so it can
// be asked twice. onKind is told when that happens. onApply runs just before
// the request that changes the Mac is sent.
export async function brewApply({ machine, catalogKey, formula, kind = 'formula', action = 'install', onKind = () => {}, onApply = () => {} }) {
  let item = itemFor(action, formula, kind);
  const planned = async () => {
    await machine.deliverCatalog(catalogDelivery([item], catalogKey));
    return machine.plan(item.name, 'global', item.options[0]);
  };
  let plan;
  try {
    plan = await planned();
  } catch (e) {
    if (action !== 'install' || kind !== 'formula' || !validCask(formula) || !refusedFor(e, /No available formula/)) throw e;
    item = caskItem(formula, action);
    try {
      plan = await planned();
    } catch (e2) {
      if (refusedFor(e2, /No Cask with this name|is unavailable/)) throw new Error(`Homebrew has no package or app named ${formula}`);
      if (!refusedFor(e2, /refusing cask /)) throw e2;
      onKind('cask');
      throw new Error(`${formula} is an app that HQ can't install: ${shortReason(e2.reason)}. To install it yourself, run this in the account that owns Homebrew: brew install --cask ${formula}`);
    }
    onKind('cask');
  }
  onApply();
  const state = await machine.apply(plan);
  return { ...(item.cask ? { cask: item.cask } : { formula: item.formula }), plan, state };
}

const refusedFor = (e, pattern) => e instanceof MachineRefused && pattern.test(e.reason);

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
// happened. unknown is never reported as success or as a plain failure.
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
        await brewApply({ machine, catalogKey: getCatalogKey(), formula: job.name, kind: job.kind, action: job.action, onKind: (kind) => { job.kind = kind; }, onApply: () => { sent = true; } });
      }
      job.state = 'done';
    } catch (e) {
      job.state = sent && !(e instanceof MachineRefused) ? 'unknown' : 'failed';
      job.detail = e instanceof MachineRefused ? shortReason(e.reason) : e.message;
      if (e instanceof MachineRefused) job.diagnostic = e.diagnostic;
    }
    job.finished = new Date(now()).toISOString();
  }

  return {
    list: () => jobs.map((j) => ({ ...j })),
    busy: () => jobs.some(open),
    start(action, name = '', kind = 'formula') {
      if (action !== 'refresh') itemFor(action, name, kind); // refuse a bad name before queueing
      const same = jobs.find((j) => open(j) && j.action === action && j.name === name && (j.kind === kind || action === 'install'));
      if (same) return { ...same };
      if (jobs.filter(open).length >= MAX_QUEUED) throw Object.assign(new Error('too many package jobs are waiting'), { status: 429 });
      const job = { id: randomBytes(9).toString('base64url'), action, name, kind, state: 'queued', created: new Date(now()).toISOString() };
      jobs.unshift(job);
      while (jobs.length > KEEP && !open(jobs.at(-1))) jobs.pop();
      tail = tail.then(() => work(job));
      return { ...job };
    },
    settled: () => tail,
  };
}
