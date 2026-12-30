// Install HQ as a macOS LaunchDaemon that runs as the _agent-bot-hq
// service account. Machine creates that account (managed-machine members
// plan, then sudo managed-machine members apply <plan-id> --admin); this
// module installs HQ's code and the launchd job, prints the one command that
// pairs HQ with Machine, and removes all of it again. setup.mjs runs the
// whole sequence for a person.
//
// The code is copied to a root-owned directory, so the service account can
// run it but not change it. HQ's keys live in the account's own home.
import { execFileSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

export const LABEL = 'ai.true-line.agent-bot-hq-core';
export const ACCOUNT = '_agent-bot-hq';
export const PLIST = `/Library/LaunchDaemons/${LABEL}.plist`;
// The login helper: launchd starts it in every desktop login, where it reads
// and changes that account's settings for HQ. It reaches the service through
// a socket in a folder only root and HQ's account can write.
export const SESSION_LABEL = 'ai.true-line.agent-bot-hq-session';
export const SESSION_PLIST = `/Library/LaunchAgents/${SESSION_LABEL}.plist`;
export const SESSION_DIR = '/var/agent-bot-hq-session';
export const CODE_DIR = '/Library/Application Support/agent-bot-hq';
// macOS shows these file names in System Settings and Activity Monitor. Both
// are copies of the package's launcher (core/launcher.c), next to HQ's code.
export const PROGRAM = 'Agent-Bot HQ';
export const SESSION_PROGRAM = 'Agent-Bot HQ Login Helper';
// What Machine gives the account it creates; removal checks all of it.
const ACCOUNT_HOME = '/var/agent-bot-hq';
const ACCOUNT_ROLE = 'Agent Bot HQ';
// The parts of this package the HQ core loads. ui/ is the built web UI, which
// a source checkout does not have.
export const PARTS = ['core', 'hq', 'sdk', 'governance', 'package.json'];
const OPTIONAL_PARTS = ['ui'];

const SOURCE = dirname(dirname(fileURLToPath(import.meta.url)));
// scripts/package-core.sh compiles it into the package.
const LAUNCHER = join(SOURCE, 'launcher');

const xml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

// The Homebrew link this package runs from, or null outside Homebrew.
export function homebrewPackage(source = SOURCE, exists = existsSync) {
  for (const prefix of ['/opt/homebrew', '/usr/local']) {
    const opt = `${prefix}/opt/agent-bot-hq`;
    if (source.startsWith(`${prefix}/Cellar/agent-bot-hq/`) && exists(opt)) return opt;
  }
  return null;
}

// A plain "brew uninstall" runs none of our code, and the service runs from
// its own copy. It stops when the package has been gone for two checks in a
// row; launchd then leaves it stopped, because KeepAlive names the same path.
export async function untilPackageRemoved(path, { signal, every = 30_000, exists = existsSync } = {}) {
  for (let missing = 0; missing < 2;) {
    await sleep(every, undefined, { signal, ref: false });
    missing = exists(path) ? 0 : missing + 1;
  }
}

const keepAlive = (packagePath) => (packagePath ? `<dict><key>PathState</key><dict><key>${xml(packagePath)}</key><true/></dict></dict>` : '<true/>');
const dict = (vars) => `<dict>
${Object.entries(vars).map(([k, v]) => `    <key>${xml(k)}</key><string>${xml(v)}</string>`).join('\n')}
  </dict>`;
const array = (args) => `<array>
${args.map((a) => `    <string>${xml(a)}</string>`).join('\n')}
  </array>`;
const HEAD = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`;

// How a job starts HQ's code: through its named program, which finds node in
// its environment, or with node itself when the package has no launcher, as in
// a source checkout.
function start(name, { node, codeDir, launcher }, command) {
  return {
    args: [launcher ? join(codeDir, name) : node, join(codeDir, 'core', 'main.mjs'), command],
    vars: launcher ? { AGENT_BOT_HQ_NODE: node } : {},
  };
}

export function sessionPlist({ node, codeDir = CODE_DIR, packagePath = null, launcher = false }) {
  const { args, vars } = start(SESSION_PROGRAM, { node, codeDir, launcher }, 'session');
  return `${HEAD}  <key>Label</key><string>${SESSION_LABEL}</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProgramArguments</key>
  ${array(args)}
  <key>EnvironmentVariables</key>
  ${dict({ AGENT_BOT_HQ_SESSION_DIR: SESSION_DIR, ...vars, ...(packagePath && { AGENT_BOT_HQ_PACKAGE: packagePath }) })}
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>${keepAlive(packagePath)}
  <key>ThrottleInterval</key><integer>30</integer>
</dict>
</plist>
`;
}

export function plist({ node, codeDir = CODE_DIR, home, env = {}, packagePath = null, launcher = false }) {
  const { args, vars: found } = start(PROGRAM, { node, codeDir, launcher }, 'run');
  const vars = { HOME: home, PATH: '/usr/bin:/bin:/usr/sbin:/sbin', ...found, ...(packagePath && { AGENT_BOT_HQ_PACKAGE: packagePath }), ...env };
  return `${HEAD}  <key>Label</key><string>${LABEL}</string>
  <key>UserName</key><string>${ACCOUNT}</string>
  <key>GroupName</key><string>${ACCOUNT}</string>
  <key>ProgramArguments</key>
  ${array(args)}
  <key>EnvironmentVariables</key>
  ${dict(vars)}
  <key>WorkingDirectory</key><string>${xml(home)}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>${keepAlive(packagePath)}
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardOutPath</key><string>${xml(join(home, 'hq.log'))}</string>
  <key>StandardErrorPath</key><string>${xml(join(home, 'hq.log'))}</string>
</dict>
</plist>
`;
}

// The account's home as Directory Services records it, or null when the
// account does not exist.
export function accountHome(account = ACCOUNT, exec = execFileSync) {
  try {
    const out = exec('/usr/bin/dscl', ['.', '-read', `/Users/${account}`, 'NFSHomeDirectory'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const m = /NFSHomeDirectory:\s*(\S+)/.exec(out);
    return m ? m[1] : null;
  } catch { return null; }
}

// A node that survives "brew upgrade node": Homebrew's opt link when the
// running node is Homebrew's, otherwise the running node.
export function stableNode(execPath = process.execPath, exists = existsSync) {
  for (const prefix of ['/opt/homebrew', '/usr/local']) {
    const opt = `${prefix}/opt/node/bin/node`;
    if (execPath.startsWith(`${prefix}/`) && exists(opt)) return opt;
  }
  return execPath;
}

function copyCode(codeDir) {
  rmSync(codeDir, { recursive: true, force: true });
  mkdirSync(codeDir, { recursive: true, mode: 0o755 });
  for (const part of [...PARTS, ...OPTIONAL_PARTS.filter((p) => existsSync(join(SOURCE, p)))]) {
    cpSync(join(SOURCE, part), join(codeDir, part), {
      recursive: true,
      filter: (src) => !/(^|\/)(node_modules|\.git)(\/|$)/.test(src),
    });
  }
  const launcher = existsSync(LAUNCHER);
  if (launcher) for (const name of [PROGRAM, SESSION_PROGRAM]) cpSync(LAUNCHER, join(codeDir, name));
  execFileSync('/usr/sbin/chown', ['-R', 'root:wheel', codeDir]);
  execFileSync('/bin/chmod', ['-R', 'u=rwX,go=rX', codeDir]);
  return launcher;
}

function asAccount(home, node, codeDir, args, options = {}) {
  return execFileSync('/usr/bin/sudo', ['-u', ACCOUNT, '/usr/bin/env', '-i', `HOME=${home}`, 'PATH=/usr/bin:/bin',
    node, join(codeDir, 'core', 'main.mjs'), ...args], { encoding: 'utf8', cwd: '/', ...options });
}

// Runs a command of the installed HQ as its account, so that what it saves
// is the service's.
export function asService(args) {
  const home = accountHome();
  if (!home || !existsSync(PLIST)) throw new Error('HQ does not run as a service on this Mac yet. Run agent-bot-hq setup first');
  try { return asAccount(home, stableNode(), CODE_DIR, args, { stdio: 'pipe' }); } catch (e) {
    // With --json a command says what went wrong on stdout.
    let said = `${e.stderr ?? ''}`.trim().replace(/^agent-bot-hq: /, '');
    try { said ||= JSON.parse(e.stdout).error; } catch { /* no JSON */ }
    throw new Error(said || e.message);
  }
}

export const installed = () => existsSync(PLIST);

// The same for a command that talks to the person while it runs.
export function asServiceLive(args) {
  const home = accountHome();
  if (!home) throw new Error(`there is no ${ACCOUNT} account. Run agent-bot-hq setup first`);
  // The command has said on this terminal what went wrong.
  try { asAccount(home, stableNode(), CODE_DIR, args, { stdio: 'inherit' }); } catch (e) { process.exit(e.status ?? 1); }
}

function requireRoot() {
  if (process.platform !== 'darwin') throw new Error('service install is for macOS');
  if (process.getuid() !== 0) throw new Error('run this with sudo');
}

// The web UI settings a person may set in their shell. The service keeps them
// in its plist; a later install without them keeps what was saved.
export function uiSettings(env, saved = {}) {
  const out = {};
  for (const name of ['AGENT_BOT_HQ_UI', 'AGENT_BOT_HQ_UI_PORT']) {
    const value = env[name] ?? saved[name];
    if (value !== undefined) out[name] = value;
  }
  const port = out.AGENT_BOT_HQ_UI_PORT;
  if (port !== undefined && !(/^\d+$/.test(port) && port >= 1024 && port <= 65535)) {
    throw new Error(`AGENT_BOT_HQ_UI_PORT must be a port from 1024 to 65535, not "${port}"`);
  }
  return out;
}

// The port the local UI is on: the one set in this shell, else the one the
// installed service saved, else the default.
export function uiPort(env, saved = savedEnv) {
  return Number(env.AGENT_BOT_HQ_UI_PORT ?? saved().AGENT_BOT_HQ_UI_PORT ?? 8093);
}

function savedEnv() {
  if (!existsSync(PLIST)) return {};
  try {
    return JSON.parse(execFileSync('/usr/bin/plutil', ['-extract', 'EnvironmentVariables', 'json', '-o', '-', PLIST], { encoding: 'utf8' }));
  } catch { return {}; }
}

// The accounts signed in to the desktop now. Fast user switching allows more
// than one.
export function desktopUids(exec = execFileSync) {
  const out = exec('/usr/bin/dscl', ['.', '-list', '/Users', 'UniqueID'], { encoding: 'utf8' });
  return [...out.matchAll(/^\S+\s+(\d+)$/gm)].map((m) => m[1]).filter((uid) => Number(uid) >= 500 && quiet('/bin/launchctl', ['print', `gui/${uid}`], exec) === 0);
}

async function stopSessions() {
  for (const uid of desktopUids()) {
    const job = `gui/${uid}/${SESSION_LABEL}`;
    quiet('/bin/launchctl', ['bootout', job]);
    // bootout can return before launchd has finished stopping the job.
    for (let i = 0; quiet('/bin/launchctl', ['print', job]) === 0; i++) {
      if (i === 100) throw new Error(`launchd still has ${job}`);
      await sleep(100);
    }
  }
}

function writeRootPlist(path, text) {
  writeFileSync(path, text, { mode: 0o644 });
  // writeFileSync keeps an existing file's mode; set it on a reinstall too.
  execFileSync('/usr/sbin/chown', ['root:wheel', path]);
  chmodSync(path, 0o644);
}

export async function install({ codeDir = CODE_DIR, env = uiSettings(process.env, savedEnv()) } = {}) {
  requireRoot();
  const home = accountHome();
  if (!home) {
    throw new Error(`there is no ${ACCOUNT} account yet. As the Mac's admin (the account that owns Homebrew), run:\n\n`
      + '  managed-machine members plan\n  sudo managed-machine members apply <plan-id> --admin\n\nthen run this again');
  }
  const st = statSync(home);
  const uid = Number(execFileSync('/usr/bin/id', ['-u', ACCOUNT], { encoding: 'utf8' }).trim());
  if (st.uid !== uid || (st.mode & 0o077) !== 0) throw new Error(`${home} is not private to ${ACCOUNT}`);
  const node = stableNode();
  try {
    execFileSync('/usr/bin/sudo', ['-u', ACCOUNT, node, '--version'], { stdio: 'ignore', cwd: '/' });
  } catch {
    throw new Error(`${ACCOUNT} cannot run ${node}. Install Node with Homebrew (brew install node) and run this with that node`);
  }
  await stopSessions();
  try { execFileSync('/bin/launchctl', ['bootout', `system/${LABEL}`], { stdio: 'ignore' }); } catch { /* not loaded */ }
  const launcher = copyCode(codeDir);
  // HQ makes its channel key in its own home, as its own account.
  const pair = JSON.parse(asAccount(home, node, codeDir, ['pair', '--json']));
  const packagePath = homebrewPackage();
  rmSync(SESSION_DIR, { recursive: true, force: true });
  mkdirSync(SESSION_DIR);
  chmodSync(SESSION_DIR, 0o755);
  execFileSync('/usr/sbin/chown', [`${ACCOUNT}:${ACCOUNT}`, SESSION_DIR]);
  writeRootPlist(PLIST, plist({ node, codeDir, home, env: { ...env, AGENT_BOT_HQ_SESSION_DIR: SESSION_DIR }, packagePath, launcher }));
  writeRootPlist(SESSION_PLIST, sessionPlist({ node, codeDir, packagePath, launcher }));
  execFileSync('/bin/launchctl', ['bootstrap', 'system', PLIST]);
  // Accounts that sign in later get the helper from launchd.
  for (const uid of desktopUids()) execFileSync('/bin/launchctl', ['bootstrap', `gui/${uid}`, SESSION_PLIST]);
  return { label: LABEL, account: ACCOUNT, home, code: codeDir, node, plist: PLIST, pair };
}

export async function uninstall({ codeDir = CODE_DIR } = {}) {
  requireRoot();
  await stopSessions();
  rmSync(SESSION_PLIST, { force: true });
  try { execFileSync('/bin/launchctl', ['bootout', `system/${LABEL}`], { stdio: 'ignore' }); } catch { /* not loaded */ }
  rmSync(PLIST, { force: true });
  rmSync(codeDir, { recursive: true, force: true });
  rmSync(SESSION_DIR, { recursive: true, force: true });
  // The account and HQ's keys stay: Machine created the account, and the
  // keys are what Machine and Harbor know this HQ by.
  return { label: LABEL, removed: [PLIST, SESSION_PLIST, SESSION_DIR, codeDir] };
}

const quiet = (cmd, args, exec = execFileSync) => {
  try { exec(cmd, args, { stdio: 'ignore' }); return 0; } catch (e) { return e.status ?? -1; }
};

function accountAttr(record, name) {
  try {
    const out = execFileSync('/usr/bin/dscl', ['.', '-read', record, name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    if (/^No such key/m.test(out)) return '';
    return out.slice(out.indexOf(':') + 1).trim();
  } catch (e) {
    if (`${e.stdout}${e.stderr}`.includes('eDSRecordNotFound')) return null;
    throw e;
  }
}

function deleteRecord(record) {
  try { execFileSync('/usr/bin/dscl', ['.', '-delete', record], { stdio: 'pipe' }); } catch {
    throw new Error(`macOS refused to delete ${record}. Give your terminal Full Disk Access in System Settings > Privacy & Security, then run this again`);
  }
}

// What a removed account can leave behind. Either one stops Machine from
// creating the account again.
export function leftovers() {
  return { group: accountAttr(`/Groups/${ACCOUNT}`, 'PrimaryGroupID') !== null, home: existsSync(ACCOUNT_HOME) ? ACCOUNT_HOME : null };
}

// Remove the service and everything else HQ keeps outside its package: its
// code, and the _agent-bot-hq account with its home, keys and log. The
// account goes only while it still looks like the one Machine creates.
export async function purge() {
  await uninstall();
  const user = `/Users/${ACCOUNT}`;
  const uid = accountAttr(user, 'UniqueID');
  if (uid !== null) {
    if (!/^3\d\d$/.test(uid) || accountAttr(user, 'NFSHomeDirectory') !== ACCOUNT_HOME || accountAttr(user, 'RealName') !== ACCOUNT_ROLE) {
      throw new Error(`${ACCOUNT} is not the account Machine creates; it was kept`);
    }
    // The account's helpers, such as cfprefsd, outlive the HQ job.
    quiet('/bin/launchctl', ['bootout', `user/${uid}`]);
    for (let i = 0; quiet('/usr/bin/pkill', ['-KILL', '-U', uid]) !== 1; i++) {
      if (i === 50) throw new Error(`processes of ${ACCOUNT} are still running`);
      await sleep(100);
    }
    // macOS makes a per-account temporary directory on demand.
    const temp = '/private/var/folders';
    for (const a of readdirSync(temp)) {
      for (const b of readdirSync(join(temp, a))) {
        const dir = join(temp, a, b);
        if (lstatSync(dir).uid === Number(uid)) rmSync(dir, { recursive: true, force: true });
      }
    }
    deleteRecord(user);
  }
  rmSync(ACCOUNT_HOME, { recursive: true, force: true });
  const group = `/Groups/${ACCOUNT}`;
  const gid = accountAttr(group, 'PrimaryGroupID');
  if (gid !== null) {
    if (accountAttr(group, 'RealName') !== ACCOUNT_ROLE && (!/^3\d\d$/.test(gid) || accountAttr(group, 'GroupMembership') !== '')) {
      throw new Error(`the ${ACCOUNT} group is not the one Machine creates; it was kept. If nothing uses it, run:\n\n  sudo dscl . -delete ${group}`);
    }
    deleteRecord(group);
  }
  return { label: LABEL, removed: [PLIST, SESSION_PLIST, SESSION_DIR, CODE_DIR, ACCOUNT, ACCOUNT_HOME] };
}

export function status() {
  let state = 'not installed';
  if (existsSync(PLIST)) {
    try {
      const out = execFileSync('/bin/launchctl', ['print', `system/${LABEL}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      state = /state = (\S+)/.exec(out)?.[1] ?? 'loaded';
    } catch { state = 'installed, not loaded'; }
  }
  return { label: LABEL, state, installed: existsSync(PLIST), code: existsSync(CODE_DIR) ? readdirSync(CODE_DIR) : [] };
}
