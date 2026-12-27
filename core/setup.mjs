// One command to install, and one to remove, Machine and HQ as services on a
// Mac. Run by the Mac's admin (the account that owns Homebrew) in their own
// terminal, without sudo: each step that needs root asks through sudo.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, rmSync, statSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import * as service from './service.mjs';

const SUDO = '/usr/bin/sudo';
const PREFIX = '/opt/homebrew';
const MACHINE = `${PREFIX}/bin/managed-machine`;
// Machine up to v0.12.14 ran under the second label.
const MACHINE_LABELS = ['ai.true-line.agent-bot-machine', 'dev.qwts.agent-machine'];
const MACHINE_APP = `${PREFIX}/opt/managed-machine/Agent-Bot Machine.app`;
const SELF = [process.execPath, fileURLToPath(new URL('./main.mjs', import.meta.url))];
const TAP = 'true-line/agent-bot-machine';

const machineLabel = (deps) => MACHINE_LABELS.find((label) => deps.exists(`/Library/LaunchDaemons/${label}.plist`));

// The person sees each command's own errors and sudo's password prompt.
const real = {
  exists: existsSync,
  exec(cmd, args) {
    try {
      return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['inherit', 'pipe', 'inherit'], cwd: '/' });
    } catch (e) {
      throw new Error(reason(e.stdout) ?? e.message);
    }
  },
  say: (line) => console.error(line),
  sleep,
  accountHome: () => service.accountHome(),
  homebrewPackage: () => service.homebrewPackage(),
  clearHomebrewTraces: () => clearHomebrewTraces(),
  // Who is signed in to the desktop, when it is not the caller.
  otherDesktop() {
    const name = execFileSync('/usr/bin/stat', ['-f', '%Su', '/dev/console'], { encoding: 'utf8' }).trim();
    return [userInfo().username, 'root', '_windowserver', 'loginwindow'].includes(name) ? null : name;
  },
  env: process.env,
  checkCaller() {
    if (process.platform !== 'darwin') throw new Error('this command is for macOS');
    if (process.getuid() === 0) throw new Error('run this without sudo; it asks for your password when a step needs it');
    if (!existsSync(PREFIX) || statSync(PREFIX).uid !== process.getuid()) {
      throw new Error(`run this from the account that owns Homebrew (${PREFIX})`);
    }
  },
  async ask(question) {
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    try { return await rl.question(question); } finally { rl.close(); }
  },
};

// With --json a failing command explains itself on stdout, as HQ's "error" or
// Machine's "message". Without this the person sees only "Command failed".
export function reason(output) {
  for (const name of ['error', 'message']) {
    try { return field(output, name); } catch { /* not in this output */ }
  }
  return undefined;
}

// Every --json command prints one JSON record per line; find a field in them.
export function field(output, name) {
  const find = (v) => {
    if (v === null || typeof v !== 'object') return undefined;
    if (!Array.isArray(v) && v[name] !== undefined) return v[name];
    for (const child of Object.values(v)) {
      const got = find(child);
      if (got !== undefined) return got;
    }
    return undefined;
  };
  let parsed;
  try { parsed = JSON.parse(output); } catch { parsed = output.split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l)); }
  const got = find(parsed);
  if (got === undefined) throw new Error(`the command did not report ${name}`);
  return got;
}

// Safe to run again: after an upgrade it restarts Machine and refreshes the
// service's code, and after a failure it carries on from the first step that is not done.
export async function setup(deps = real) {
  deps.checkCaller();
  if (!deps.exists(MACHINE)) {
    deps.say('Installing Agent-Bot Machine with Homebrew');
    // The --json result is alone on stdout, so Homebrew's progress is not shown.
    deps.exec(`${PREFIX}/bin/brew`, ['install', '--formula', `${TAP}/managed-machine`]);
    if (!deps.exists(MACHINE)) throw new Error(`Homebrew did not install Agent-Bot Machine. Try it yourself, then run setup again:\n\n  brew install ${TAP}/managed-machine`);
  }
  const running = machineLabel(deps);
  if (!running) {
    deps.say('Starting Machine, which manages this Mac for HQ');
    deps.exec(MACHINE, ['daemon', 'install', '--json']);
    deps.say('Your password lets Machine start at boot (root owns /Library/LaunchDaemons)');
    deps.exec(SUDO, [MACHINE, 'system-daemon', 'install', '--json']);
  } else {
    // "brew upgrade" leaves the old program running until something restarts it.
    deps.say('Restarting Machine, so it runs the installed version (needs root)');
    // A Machine with an app installs its service again, which also gives a
    // service from before the app its proper name in System Settings.
    if (deps.exists(MACHINE_APP)) deps.exec(SUDO, [MACHINE, 'system-daemon', 'install', '--json']);
    else deps.exec(SUDO, ['/bin/launchctl', 'kickstart', '-k', `system/${running}`]);
  }
  if (!deps.accountHome()) {
    deps.say(`Creating the ${service.ACCOUNT} account HQ runs in (needs root)`);
    const plan = field(deps.exec(MACHINE, ['members', 'plan', '--json']), 'plan_id');
    deps.exec(SUDO, [MACHINE, 'members', 'apply', plan, '--admin', '--json']);
  }
  deps.say('Installing the HQ service (needs root)');
  // sudo drops the caller's environment, so name the settings to keep.
  const settings = Object.entries(service.uiSettings(deps.env)).map(([k, v]) => `${k}=${v}`);
  const installed = JSON.parse(deps.exec(SUDO, [...(settings.length ? ['/usr/bin/env', ...settings] : []), ...SELF, 'service', 'install', '--json']));
  deps.say('Pairing HQ with Machine');
  deps.exec(MACHINE, [...installed.pair.command.split(' ').slice(1), '--json']);
  const asHq = (...args) => deps.exec(SUDO, ['-u', service.ACCOUNT, '/usr/bin/env', '-i', `HOME=${installed.home}`, 'PATH=/usr/bin:/bin',
    installed.node, `${installed.code}/core/main.mjs`, ...args, '--json']);
  for (let left = 20; ; left--) {
    try {
      const machine = field(asHq('machine', 'status'), 'machine');
      const desktop = deps.otherDesktop();
      const allow = desktop !== null && !field(asHq('ui', 'accounts'), 'accounts').includes(desktop) ? desktop : undefined;
      return { account: installed.account, label: installed.label, machine: machine.state, ...(allow && { allow }) };
    } catch (e) {
      if (left === 0) throw new Error(`HQ is installed but Machine does not answer it: ${e.message}`);
      await deps.sleep(500);
    }
  }
}

export function setupText(result) {
  return `Machine and HQ are running and paired. Both start when this Mac boots.

  agent-bot-hq ui                    open HQ's web UI
  sudo -u ${result.account} -H agent-bot-hq connect
                                     connect this Mac to Harbor (optional)
${result.allow ? `
${result.allow} is signed in to the desktop and can't open the web UI yet. To allow it:

  sudo agent-bot-hq ui allow ${result.allow}

That lets ${result.allow} install and update packages and apps on this Mac.
` : ''}
To remove everything again: managed-machine uninstall --all`;
}

// "brew uninstall" keeps a formula's download, build log and lock.
export function clearHomebrewTraces(home = homedir(), prefix = PREFIX) {
  const cache = join(home, 'Library/Caches/Homebrew');
  for (const [dir, pattern] of [
    [cache, /^agent-bot-hq--/],
    [join(cache, 'downloads'), /--agent-bot-hq[-_.]/],
    [join(home, 'Library/Logs/Homebrew'), /^agent-bot-hq$/],
    [join(prefix, 'var/homebrew/locks'), /^agent-bot-hq\..*lock$/],
  ]) {
    if (!existsSync(dir)) continue;
    for (const name of readdirSync(dir)) if (pattern.test(name)) rmSync(join(dir, name), { recursive: true, force: true });
  }
}

export async function uninstall({ yes = false } = {}, deps = real) {
  deps.checkCaller();
  deps.say(`This removes Agent-Bot HQ completely: its service, the ${service.ACCOUNT} account, HQ's keys,\n`
    + 'its Harbor connection, its pairing with Machine and its Homebrew package. Machine, the secrets it\n'
    + 'holds and the packages it installed stay.');
  if (!yes && (await deps.ask('\nType remove to continue: ')).trim() !== 'remove') throw new Error('nothing was removed');
  // Machine stops trusting the key before the key's owner goes away.
  if (deps.exists(MACHINE) && machineLabel(deps) && deps.accountHome()) deps.exec(MACHINE, ['daemon', 'revoke-hq', '--json']);
  deps.say('Your password is needed: root owns the service and the account');
  deps.exec(SUDO, [...SELF, 'service', 'purge', '--json']);
  const packaged = deps.homebrewPackage();
  if (packaged) {
    // An upgrade can leave older versions installed; --force removes them all.
    deps.exec(`${PREFIX}/bin/brew`, ['uninstall', '--force', '--formula', `${TAP}/agent-bot-hq`]);
    deps.clearHomebrewTraces();
  }
  return { removed: true, package: packaged !== null };
}
