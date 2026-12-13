// Install HQ as a macOS LaunchDaemon that runs as the _agent-bot-hq
// service account. Machine creates that account (managed-machine members
// plan, then sudo managed-machine members apply <plan-id> --admin); this
// module only installs HQ's code and the launchd job, then prints the one
// command that pairs HQ with Machine.
//
// The code is copied to a root-owned directory, so the service account can
// run it but not change it. HQ's keys live in the account's own home.
import { execFileSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const LABEL = 'ai.true-line.agent-bot-hq-core';
export const ACCOUNT = '_agent-bot-hq';
export const PLIST = `/Library/LaunchDaemons/${LABEL}.plist`;
export const CODE_DIR = '/Library/Application Support/agent-bot-hq';
// The parts of this package the HQ core loads.
export const PARTS = ['core', 'hq', 'sdk', 'governance', 'package.json'];

const SOURCE = dirname(dirname(fileURLToPath(import.meta.url)));

const xml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export function plist({ node, codeDir = CODE_DIR, home, env = {} }) {
  const args = [node, join(codeDir, 'core', 'main.mjs'), 'run'];
  const vars = { HOME: home, PATH: '/usr/bin:/bin:/usr/sbin:/sbin', ...env };
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${LABEL}</string>
  <key>UserName</key><string>${ACCOUNT}</string>
  <key>GroupName</key><string>${ACCOUNT}</string>
  <key>ProgramArguments</key>
  <array>
${args.map((a) => `    <string>${xml(a)}</string>`).join('\n')}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
${Object.entries(vars).map(([k, v]) => `    <key>${xml(k)}</key><string>${xml(v)}</string>`).join('\n')}
  </dict>
  <key>WorkingDirectory</key><string>${xml(home)}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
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
  for (const part of PARTS) {
    cpSync(join(SOURCE, part), join(codeDir, part), {
      recursive: true,
      filter: (src) => !/(^|\/)(node_modules|\.git)(\/|$)/.test(src),
    });
  }
  execFileSync('/usr/sbin/chown', ['-R', 'root:wheel', codeDir]);
  execFileSync('/bin/chmod', ['-R', 'u=rwX,go=rX', codeDir]);
}

function asAccount(home, node, codeDir, args) {
  return execFileSync('/usr/bin/sudo', ['-u', ACCOUNT, '/usr/bin/env', '-i', `HOME=${home}`, 'PATH=/usr/bin:/bin',
    node, join(codeDir, 'core', 'main.mjs'), ...args], { encoding: 'utf8', cwd: '/' });
}

function requireRoot() {
  if (process.platform !== 'darwin') throw new Error('service install is for macOS');
  if (process.getuid() !== 0) throw new Error('run this with sudo');
}

export function install({ codeDir = CODE_DIR, env = {} } = {}) {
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
  try { execFileSync('/bin/launchctl', ['bootout', `system/${LABEL}`], { stdio: 'ignore' }); } catch { /* not loaded */ }
  copyCode(codeDir);
  // HQ makes its channel key in its own home, as its own account.
  const pair = JSON.parse(asAccount(home, node, codeDir, ['pair', '--json']));
  writeFileSync(PLIST, plist({ node, codeDir, home, env }), { mode: 0o644 });
  // writeFileSync keeps an existing file's mode; set it on a reinstall too.
  execFileSync('/usr/sbin/chown', ['root:wheel', PLIST]);
  chmodSync(PLIST, 0o644);
  execFileSync('/bin/launchctl', ['bootstrap', 'system', PLIST]);
  return { label: LABEL, account: ACCOUNT, home, code: codeDir, node, plist: PLIST, pair };
}

export function uninstall({ codeDir = CODE_DIR } = {}) {
  requireRoot();
  try { execFileSync('/bin/launchctl', ['bootout', `system/${LABEL}`], { stdio: 'ignore' }); } catch { /* not loaded */ }
  rmSync(PLIST, { force: true });
  rmSync(codeDir, { recursive: true, force: true });
  // The account and HQ's keys stay: Machine created the account, and the
  // keys are what Machine and Harbor know this HQ by.
  return { label: LABEL, removed: [PLIST, codeDir] };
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
