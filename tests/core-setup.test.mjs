import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { desktopUids, homebrewPackage, plist, sessionPlist, uiPort, uiSettings, untilPackageRemoved } from '../core/service.mjs';
import { clearHomebrewTraces, field, reason, run, setup, setupText, uninstall } from '../core/setup.mjs';

const MACHINE = '/opt/homebrew/bin/managed-machine';
const DAEMON = '/Library/LaunchDaemons/dev.qwts.agent-machine.plist';

function mac({ present = [MACHINE], account = false, answer = 'remove', packaged = '/opt/homebrew/opt/agent-bot-hq', statusFailures = 0, env = {}, desktop = null, allowed = [], left = {}, fails = () => null } = {}) {
  const ran = [];
  return {
    ran,
    env,
    checkCaller() {},
    say() {},
    sleep: async () => {},
    exists: (p) => present.includes(p),
    accountHome: () => (account ? '/var/agent-bot-hq' : null),
    hqLeftovers: () => ({ group: false, home: null, ...left }),
    homebrewPackage: () => packaged,
    otherDesktop: () => desktop,
    clearHomebrewTraces: () => ran.push('clear Homebrew traces'),
    ask: async () => answer,
    exec(cmd, args) {
      const line = [cmd, ...args].join(' ').replace(process.execPath, 'node').replace(/\S*\/core\/main\.mjs/, 'hq');
      ran.push(line);
      const failure = fails(line, ran);
      if (failure) throw new Error(failure);
      if (line.includes('members plan')) return '{"plan_id":"p1"}\n';
      if (line.includes('service install')) {
        return JSON.stringify({ label: 'l', account: '_agent-bot-hq', home: '/var/agent-bot-hq', code: '/c', node: '/n', pair: { command: 'managed-machine daemon pair --client agent-daemon' } });
      }
      if (line.includes('harbor status')) return '{"enrolled":true}';
      if (line.includes('ui accounts')) return JSON.stringify({ accounts: allowed });
      if (line.includes('machine status')) {
        if (statusFailures-- > 0) throw new Error('not yet');
        return '{"machine":{"state":"reported"}}';
      }
      return '';
    },
  };
}

test('setup runs every step once on a clean Mac, and waits for Machine to answer', async () => {
  const m = mac({ statusFailures: 3 });
  assert.equal((await setup({}, m)).machine, 'reported');
  assert.deepEqual(m.ran.slice(0, 6), [
    `${MACHINE} daemon install --json`,
    `/usr/bin/sudo ${MACHINE} system-daemon install --json`,
    `${MACHINE} members plan --json`,
    `/usr/bin/sudo ${MACHINE} members apply p1 --admin --json`,
    '/usr/bin/sudo node hq service install --json',
    `${MACHINE} daemon pair --client agent-daemon --json`,
  ]);
  assert.equal(m.ran.length, 10);
});

test('setup again only restarts Machine and refreshes the service and the pairing', async () => {
  const m = mac({ present: [MACHINE, DAEMON], account: true });
  await setup({}, m);
  assert.equal(m.ran.length, 4);
  assert.equal(m.ran[0], '/usr/bin/sudo /bin/launchctl kickstart -k system/dev.qwts.agent-machine');
  assert.match(m.ran[1], /service install/);
});

test('setup installs the service again when Machine has an app, under either label', async () => {
  for (const daemon of [DAEMON, '/Library/LaunchDaemons/ai.true-line.agent-bot-machine.plist']) {
    const m = mac({ present: [MACHINE, daemon, '/opt/homebrew/opt/managed-machine/Agent-Bot Machine.app'], account: true });
    await setup({}, m);
    assert.equal(m.ran.length, 4);
    assert.equal(m.ran[0], `/usr/bin/sudo ${MACHINE} system-daemon install --json`);
    await uninstall({ yes: true }, m);
    assert.equal(m.ran[4], `${MACHINE} daemon revoke-hq --json`);
  }
});

test('setup names the command that lets the desktop account in, and does not run it', async () => {
  const m = mac({ desktop: 'user', allowed: ['other'] });
  const result = await setup({}, m);
  assert.equal(result.allow, 'user');
  assert.match(setupText(result), /^  sudo agent-bot-hq ui allow user$/m);
  assert.ok(!m.ran.some((line) => line.includes('ui allow')));
  for (const done of [mac({ desktop: 'user', allowed: ['user'] }), mac()]) assert.doesNotMatch(setupText(await setup({}, done)), /ui allow/);
});

test('setup hands the web UI settings to the service through sudo', async () => {
  const m = mac({ present: [MACHINE, DAEMON], account: true, env: { AGENT_BOT_HQ_UI_PORT: '8100', OTHER: 'x' } });
  await setup({}, m);
  assert.equal(m.ran[1], '/usr/bin/sudo /usr/bin/env AGENT_BOT_HQ_UI_PORT=8100 node hq service install --json');
});

test('the service keeps saved web UI settings until new ones are given', () => {
  const saved = { HOME: '/h', AGENT_BOT_HQ_UI: 'off', AGENT_BOT_HQ_UI_PORT: '8100' };
  assert.deepEqual(uiSettings({}, saved), { AGENT_BOT_HQ_UI: 'off', AGENT_BOT_HQ_UI_PORT: '8100' });
  assert.deepEqual(uiSettings({ AGENT_BOT_HQ_UI: 'on' }, saved), { AGENT_BOT_HQ_UI: 'on', AGENT_BOT_HQ_UI_PORT: '8100' });
  assert.deepEqual(uiSettings({}), {});
  for (const bad of ['', '80', '70000', '8100x']) assert.throws(() => uiSettings({ AGENT_BOT_HQ_UI_PORT: bad }), /must be a port/);
});

test('the ui command looks on the port the installed service saved', () => {
  const saved = () => ({ AGENT_BOT_HQ_UI_PORT: '8100' });
  assert.equal(uiPort({}, saved), 8100);
  assert.equal(uiPort({ AGENT_BOT_HQ_UI_PORT: '8200' }, saved), 8200);
  assert.equal(uiPort({}, () => ({})), 8093);
});

test('setup installs Machine first when it is missing', async () => {
  const present = [];
  const m = mac({ present });
  const { exec } = m;
  m.exec = (cmd, args) => { if (cmd.endsWith('/brew')) present.push(MACHINE); return exec(cmd, args); };
  assert.equal((await setup({}, m)).machine, 'reported');
  assert.deepEqual(m.ran.slice(0, 2), [
    '/opt/homebrew/bin/brew install --formula true-line/agent-bot-machine/managed-machine',
    `${MACHINE} daemon install --json`,
  ]);
});

test('setup stops when Homebrew leaves Machine missing', async () => {
  const m = mac({ present: [] });
  await assert.rejects(setup({}, m), /did not install Agent-Bot Machine/);
  assert.equal(m.ran.length, 1);
});

test('setup gives Machine a new key only after a yes, and then HQ trusts it', async () => {
  const orphan = "no matching private key: run 'managed-machine daemon install --new-identity'";
  const changed = "Machine's daemon key changed since HQ pinned it. Run setup";
  const fails = (line, ran) => {
    if (line === `${MACHINE} daemon install --json`) return orphan;
    if (line.includes('machine status') && !ran.some((l) => l.includes('/bin/mv'))) return changed;
    return null;
  };
  const no = mac({ fails, answer: '' });
  await assert.rejects(setup({}, no), /setup stopped/);
  assert.equal(no.ran.length, 1);
  for (const [options, answer] of [[{}, 'yes'], [{ yes: true }, 'no']]) {
    const m = mac({ fails, answer, account: true });
    const result = await setup(options, m);
    assert.equal(m.ran[1], `${MACHINE} daemon install --new-identity --json`);
    assert.deepEqual(m.ran.filter((l) => l.includes('/bin/mv')), ['/usr/bin/sudo -u _agent-bot-hq /bin/mv -f /var/agent-bot-hq/.agent-bot-hq/machine.pub /var/agent-bot-hq/.agent-bot-hq/machine.pub.old']);
    assert.match(setupText(result), /sudo agent-bot-hq connect --force/);
  }
  const old = mac({ fails: () => 'no matching private key; restore it' });
  await assert.rejects(setup({ yes: true }, old), /brew upgrade true-line\/agent-bot-machine\/managed-machine/);
  // Without a new key from this run, a changed key is a question of its own.
  const swapped = mac({ present: [MACHINE, DAEMON], account: true, answer: 'no', fails: (line) => (line.includes('machine status') ? changed : null) });
  await assert.rejects(setup({}, swapped), /setup stopped/);
  assert.ok(!swapped.ran.some((l) => l.includes('/bin/mv')));
});

test('setup clears what an HQ without its account left, and asks before it deletes keys', async () => {
  const purge = '/usr/bin/sudo node hq service purge --json';
  const group = mac({ left: { group: true }, answer: 'no' });
  await setup({}, group);
  assert.ok(group.ran.indexOf(purge) > 0 && group.ran.indexOf(purge) < group.ran.findIndex((l) => l.includes('members plan')));
  const home = { group: true, home: '/var/agent-bot-hq' };
  const no = mac({ left: home, answer: 'no' });
  await assert.rejects(setup({}, no), /setup stopped/);
  assert.ok(!no.ran.includes(purge));
  const yes = mac({ left: home, answer: 'yes' });
  await setup({}, yes);
  assert.ok(yes.ran.includes(purge));
});

test('uninstall changes nothing without the typed word', async () => {
  const m = mac({ answer: 'yes', present: [MACHINE, DAEMON], account: true });
  await assert.rejects(uninstall({}, m), /nothing was removed/);
  assert.deepEqual(m.ran, []);
});

test('uninstall revokes the pairing, purges as root, then removes the package', async () => {
  const m = mac({ present: [MACHINE, DAEMON], account: true });
  await uninstall({}, m);
  assert.deepEqual(m.ran, [
    `${MACHINE} daemon revoke-hq --json`,
    '/usr/bin/sudo node hq service purge --json',
    '/opt/homebrew/bin/brew uninstall --force --formula true-line/agent-bot-machine/agent-bot-hq',
    'clear Homebrew traces',
  ]);
  const alone = mac({ present: [], packaged: null });
  await uninstall({ yes: true }, alone);
  assert.deepEqual(alone.ran, ['/usr/bin/sudo node hq service purge --json']);
});

test('field reads nested and line-delimited JSON, and refuses a missing name', () => {
  assert.equal(field('{"a":{"plan_id":"x"}}', 'plan_id'), 'x');
  assert.equal(field('{"a":1}\n{"plan_id":"y"}\n', 'plan_id'), 'y');
  assert.throws(() => field('{}', 'plan_id'), /did not report plan_id/);
});

test('a failed step reports the reason the command gave', () => {
  assert.equal(reason('{"error":"no node"}\n'), 'no node');
  assert.equal(reason('{"diagnostic":"MM_X","message":"not paired"}\n'), 'not paired');
  assert.equal(reason('{\n  "records": []\n}\n'), undefined);
  assert.equal(reason(''), undefined);
});

test('a real command\'s failure is read from stderr and stdout', () => {
  const node = (code, readErrors) => run(process.execPath, ['-e', code], readErrors);
  // Machine writes its JSON to stderr, HQ to stdout.
  assert.throws(() => node(`console.error('{"diagnostic":"MM_X","message":"no matching private key"}'); process.exit(1)`, true), { message: 'no matching private key' });
  assert.throws(() => node(`console.log('{"error":"no node"}'); process.exit(1)`, false), { message: 'no node' });
  assert.throws(() => node('process.exit(3)', true), /^Error: Command failed: /);
  assert.throws(() => run('/nonexistent', [], true), /ENOENT/);
  assert.equal(node(`console.log('{"ok":true}')`, true), '{"ok":true}\n');
});

test('only HQ\'s own Homebrew download, log and lock are cleared', () => {
  const root = mkdtempSync(join(tmpdir(), 'hq-traces-'));
  try {
    const dirs = ['Library/Caches/Homebrew/downloads', 'Library/Logs/Homebrew', 'var/homebrew/locks'].map((d) => join(root, d));
    for (const d of dirs) mkdirSync(d, { recursive: true });
    for (const n of ['0a--agent-bot-hq-0.1.0.tar.gz', '0b--hello-2.12.tar.gz']) writeFileSync(join(dirs[0], n), '');
    for (const n of ['agent-bot-hq', 'hello']) mkdirSync(join(dirs[1], n));
    for (const n of ['agent-bot-hq.formula.lock', 'managed-machine.formula.lock']) writeFileSync(join(dirs[2], n), '');
    clearHomebrewTraces(root, root);
    assert.deepEqual(dirs.map((d) => readdirSync(d)), [['0b--hello-2.12.tar.gz'], ['hello'], ['managed-machine.formula.lock']]);
    clearHomebrewTraces(join(root, 'absent'), join(root, 'absent'));
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('a packaged service is tied to its Homebrew link', async () => {
  const opt = '/opt/homebrew/opt/agent-bot-hq';
  assert.equal(homebrewPackage('/opt/homebrew/Cellar/agent-bot-hq/0.1.0/libexec', () => true), opt);
  assert.equal(homebrewPackage('/Users/a/src/agent-bot-hq', () => true), null);
  assert.match(plist({ node: '/n', home: '/h', packagePath: opt }), /PathState<\/key><dict><key>\/opt\/homebrew\/opt\/agent-bot-hq<\/key><true\/>/);
  assert.match(plist({ node: '/n', home: '/h' }), /<key>KeepAlive<\/key><true\/>/);
  // One miss is an upgrade relinking the package; two in a row is a removal.
  const seen = [true, false, true, false, false];
  const keep = setTimeout(() => {}, 5000);
  await untilPackageRemoved(opt, { every: 1, exists: () => seen.shift() });
  clearTimeout(keep);
  assert.equal(seen.length, 0);
});

test('the login helper runs in every desktop login, from the service\'s code', () => {
  const xml = sessionPlist({ node: '/n', codeDir: '/c d', packagePath: '/opt/homebrew/opt/agent-bot-hq' });
  assert.match(xml, /<key>LimitLoadToSessionType<\/key><string>Aqua<\/string>/);
  assert.match(xml, /<string>\/n<\/string>\s*<string>\/c d\/core\/main\.mjs<\/string>\s*<string>session<\/string>/);
  assert.match(xml, /<key>AGENT_BOT_HQ_SESSION_DIR<\/key><string>\/var\/agent-bot-hq-session<\/string>/);
  assert.match(xml, /PathState/);
  assert.doesNotMatch(xml, /UserName|StandardOutPath|StandardErrorPath/);
});

test('with the packaged launcher, each service runs under its own name', () => {
  const at = { node: '/opt/node', codeDir: '/c d', launcher: true };
  for (const [xml, name, command] of [[plist({ ...at, home: '/h' }), 'Agent-Bot HQ', 'run'], [sessionPlist(at), 'Agent-Bot HQ Login Helper', 'session']]) {
    assert.match(xml, new RegExp(`<array>\\s*<string>/c d/${name}</string>\\s*<string>/c d/core/main\\.mjs</string>\\s*<string>${command}</string>`));
    assert.match(xml, /<key>AGENT_BOT_HQ_NODE<\/key><string>\/opt\/node<\/string>/);
  }
});

test('only people signed in to the desktop are found', () => {
  const exec = (cmd, args) => {
    if (cmd.endsWith('dscl')) return '_agent-bot-hq            300\nroot                     0\na                        501\nbrewadmin                502\n';
    if (args[1] !== 'gui/501') throw Object.assign(new Error('no domain'), { status: 125 });
    return '';
  };
  assert.deepEqual(desktopUids(exec), ['501']);
});
