#!/usr/bin/env node
// agent-bot-hq: the pilot HQ core. See core/README.md.
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { userInfo } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createHarbor } from './harbor.mjs';
import { ensureHome as loadHome, fingerprint, hqHome, loadKey } from './keys.mjs';
import { channelDir, createMachineClient, MachineRefused } from './machine.mjs';
import { brewApply } from './packages.mjs';
import { startLink } from './relay.mjs';
import * as service from './service.mjs';
import * as lifecycle from './setup.mjs';

const USAGE = `usage: agent-bot-hq <command> [--json]

  setup [--yes]          (macOS) start Machine and HQ as services and pair them; asks for your password,
                         and before it gives up what an earlier install left (--yes agrees)
  uninstall [--yes]      (macOS) remove HQ completely: service, account, keys, pairing and package
  pair                   show HQ's channel key and the command that pairs it with Machine
  machine status         ask Machine for its status over the signed channel
  brew install NAME      ask Machine to install one Homebrew formula or app
  brew upgrade FORMULA   ask Machine to upgrade one installed formula
  brew upgrade --cask APP    ask Machine to upgrade one installed app
  brew list [--refresh]  list installed packages; --refresh looks for new versions first
  defaults read DOMAIN KEY            read one macOS user default through Machine
  defaults write DOMAIN KEY TYPE VAL  write one (TYPE is bool, int, float or string)
  ui [--port N] [--no-open]  open the local UI, signed in, in your browser
  ui allow ACCOUNT       (macOS, sudo) let another account of this Mac open the local UI
  ui disallow ACCOUNT    (macOS, sudo) stop that, and end its open sign-ins
  ui accounts            (macOS, sudo) list those accounts
  auto-update on|off     (macOS, sudo) keep apps up to date in the background, or stop that
  auto-update            (macOS, sudo) show whether that is on
  connect [--force]      (macOS: sudo) join this Mac to Harbor; prints a code to approve there
  harbor status          (macOS: sudo) show whether this Mac is joined to Harbor
  harbor check-in        (macOS: sudo) call in to Harbor once, so it shows this Mac as active
  run                    stay running: serve the local UI, check in to Harbor and do what it asks
  service install        (macOS, sudo) run HQ as a LaunchDaemon in the _agent-bot-hq account
  service uninstall      (macOS, sudo) remove that LaunchDaemon; the account and keys stay
  service purge          (macOS, sudo) remove the LaunchDaemon, the account and the keys
  service status         show whether the LaunchDaemon is installed and running

HQ keeps its keys in $AGENT_BOT_HQ_HOME (default ~/.agent-bot-hq).
Machine's channel is found at $AGENT_MACHINE_CHANNEL or the Homebrew prefix.
Harbor is $AGENT_BOT_HARBOR (default https://agents.true-line.ai).
The Harbor device key is a file in HQ's home. AGENT_BOT_HQ_DEVICE_KEY=machine
has Machine hold and sign with it instead (needs owner-presence pairing and a
signed keyd; not part of the pilot).`;

export function pairCommand(pub) {
  return `managed-machine daemon pair --client agent-daemon --enroll ${pub.toString('hex')} --fingerprint ${fingerprint(pub)}`;
}

export async function run(argv, { env = process.env, out = console.log, harborOptions = {} } = {}) {
  const json = argv.includes('--json');
  const force = argv.includes('--force');
  const args = argv.filter((a) => a !== '--json' && a !== '--force');
  const home = hqHome(env);
  const print = (human, data) => out(json ? JSON.stringify(data) : human);
  const [cmd, sub, arg] = args;
  // Admin controls are commands, never part of the local UI. Root passes one
  // on to HQ's account, which keeps the setting; true when that is done.
  const forAdmin = () => {
    if (process.getuid() === 0) {
      out(service.asService(argv).trimEnd());
      return true;
    }
    if (userInfo().username !== service.ACCOUNT) throw new Error(`run this as an admin of this Mac: sudo agent-bot-hq ${args.join(' ')}`);
    return false;
  };

  // Joining Harbor belongs to the service: it holds the device key and checks
  // in. In any other account, connect would join a copy nothing keeps alive.
  const forService = () => {
    if (!service.installed() || userInfo().username === service.ACCOUNT) return false;
    if (process.getuid() !== 0) throw new Error(`run this as an admin of this Mac: sudo agent-bot-hq ${args.join(' ')}`);
    service.asServiceLive(argv);
    return true;
  };

  if (cmd === 'pair' && !sub) {
    const key = loadKey(home, 'channel');
    const command = pairCommand(key.publicKey);
    print(`HQ channel key ${fingerprint(key.publicKey)}\n\nAs the Mac's admin (the account that owns Homebrew), run:\n\n  ${command}\n`,
      { public_key: key.publicKey.toString('hex'), fingerprint: fingerprint(key.publicKey), command });
    return 0;
  }

  if (cmd === 'machine' && sub === 'status' && !arg) {
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
    const status = await machine.status();
    print(`Machine is ${status.state}`, { machine: status });
    return 0;
  }

  if (cmd === 'brew' && (sub === 'install' || sub === 'upgrade') && arg && args.length === 3) {
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
    const done = await brewApply({ machine, catalogKey: loadKey(home, 'catalog'), formula: arg, action: sub });
    print(`Machine ${sub === 'install' ? 'installed' : 'upgraded'} ${done.formula ?? done.cask} (plan ${done.plan})`, done);
    return 0;
  }

  if (cmd === 'brew' && sub === 'upgrade' && arg === '--cask' && args.length === 4) {
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
    const done = await brewApply({ machine, catalogKey: loadKey(home, 'catalog'), formula: args[3], kind: 'cask', action: sub });
    print(`Machine upgraded ${done.cask} (plan ${done.plan})`, done);
    return 0;
  }

  if (cmd === 'brew' && sub === 'list' && (args.length === 2 || (arg === '--refresh' && args.length === 3))) {
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
    const got = await machine.packages({ refresh: arg === '--refresh' });
    print(got.packages.map((p) => `${p.name} ${p.version}${p.outdated ? ` -> ${p.latest}` : ''}`).join('\n'), got);
    return 0;
  }

  if (cmd === 'defaults' && (sub === 'read' && args.length === 4 || sub === 'write' && args.length === 6)) {
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
    const [, , domain, key, type, value] = args;
    const got = await machine.defaults(domain, key, sub === 'write' ? { type, value } : undefined);
    if (got.state === 'unconfirmed') {
      print(`${domain} ${key}: Machine wrote it but could not read it back; run defaults read to check`, got);
      return 1;
    }
    print(got.exists ? `${domain} ${key} = ${got.value} (${got.type})` : `${domain} ${key} is not set`, got);
    return 0;
  }

  if (cmd === 'ui' && (!sub || sub === '--port' || sub === '--no-open')) {
    const i = argv.indexOf('--port');
    const port = i >= 0 ? Number(argv[i + 1]) : service.uiPort(env);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('--port takes a port number');
    const { openLink, requestLink } = await import('./signin.mjs');
    const show = async (link) => {
      print(`HQ's local UI: ${link}\n(one-time link; it works once, from this Mac)`, { url: `http://127.0.0.1:${port}/`, sign_in_url: link });
      if (!json && process.platform === 'darwin' && !argv.includes('--no-open') && !await openLink(link, { run: execFileSync })) {
        console.error('Could not open a browser from this terminal. Open the link above yourself.');
      }
    };
    // The HQ service serves the UI when it runs; without it, serve it here.
    const link = await requestLink(port);
    if (link) {
      await show(link);
      return 0;
    }
    const { startUi } = await import('./ui.mjs');
    const ui = await startUi({ home, env, port });
    await show(ui.newLink());
    await new Promise((resolve) => { for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, resolve); });
    await ui.close();
    return 0;
  }

  if (cmd === 'ui' && (['allow', 'disallow'].includes(sub) && arg && args.length === 3 || sub === 'accounts' && args.length === 2)) {
    if (forAdmin()) return 0;
    const { allowAccount, disallowAccount, uiAccounts } = await import('./accounts.mjs');
    const accounts = { allow: allowAccount, disallow: disallowAccount, accounts: uiAccounts }[sub](home, arg);
    const names = accounts.map((a) => a.name);
    print({
      allow: `${arg} can now run agent-bot-hq ui. From that page it can install and update packages and apps on this Mac.`,
      disallow: `${arg} can no longer use HQ's local UI.`,
      accounts: names.join('\n') || 'No account besides the one that owns Homebrew.',
    }[sub], { accounts: names });
    return 0;
  }

  if (cmd === 'auto-update' && (args.length === 1 || ['on', 'off'].includes(sub) && args.length === 2)) {
    if (forAdmin()) return 0;
    const { autoUpdateOn, setAutoUpdate } = await import('./autoupdate.mjs');
    if (sub) setAutoUpdate(home, sub === 'on');
    const enabled = autoUpdateOn(home);
    print(enabled ? 'HQ keeps apps up to date in the background.' : 'Automatic app updates are off.', { enabled });
    return 0;
  }

  const harbor = () => createHarbor({ home: loadHome(home), ...(env.AGENT_BOT_HARBOR && { server: env.AGENT_BOT_HARBOR }),
    ...(env.AGENT_BOT_HQ_DEVICE_KEY && { deviceKey: env.AGENT_BOT_HQ_DEVICE_KEY }), ...harborOptions });

  if (cmd === 'connect' && !sub) {
    if (forService()) return 0;
    const h = harbor();
    const grant = await h.connect({ force });
    const url = grant.verification_uri_complete ?? grant.verification_uri;
    print(`To connect this Mac to Harbor, open\n\n  ${url}\n\nand approve code ${grant.user_code}. From then on, you can install and update packages on this Mac`
      + ' from Harbor, unless you approve it as read-only.\nWaiting for approval...',
      { user_code: grant.user_code, verification_uri: url, expires_at: grant.expires_at });
    // The enrollment polls on unreferenced timers; keep this foreground
    // command alive until Harbor answers.
    const keepAlive = setInterval(() => {}, 60_000);
    try { await h.waitForApproval(); } finally { clearInterval(keepAlive); }
    const status = h.status();
    if (!status.enrolled) throw new Error(`Harbor did not approve this Mac${status.grant?.error ? `: ${status.grant.error}` : ''}`);
    const seen = await h.checkIn();
    print(`Connected. Harbor lists this Mac as ${seen.device.name} (${seen.device.id}).`, { connected: true, device: seen.device });
    return 0;
  }

  if (cmd === 'harbor' && sub === 'status' && !arg) {
    if (forService()) return 0;
    const status = harbor().status();
    print(status.enrolled ? `Connected to ${status.server} as ${status.device_id}` : `Not connected to ${status.server}`, status);
    return 0;
  }

  if (cmd === 'harbor' && sub === 'check-in' && !arg) {
    if (forService()) return 0;
    const seen = await harbor().checkIn();
    print(`Harbor saw ${seen.device.name} at ${seen.server_time}`, seen);
    return 0;
  }

  if (cmd === 'setup' && (!sub || sub === '--yes') && !arg) {
    const result = await lifecycle.setup({ yes: sub === '--yes' });
    print(lifecycle.setupText(result), result);
    return 0;
  }

  if (cmd === 'uninstall' && (!sub || sub === '--yes') && !arg) {
    const result = await lifecycle.uninstall({ yes: sub === '--yes' });
    print('HQ is removed. Machine and the packages it installed stay; "managed-machine uninstall --all" removes Machine too.\n'
      + 'If this Mac was connected to Harbor, remove it there under Devices.', result);
    return 0;
  }

  if (cmd === 'service' && ['install', 'uninstall', 'purge', 'status'].includes(sub) && !arg) {
    const result = await service[sub]();
    if (sub === 'install') {
      print(`HQ runs as ${result.account} (job ${result.label}, home ${result.home}).\n\n`
        + `As the Mac's admin (the account that owns Homebrew), pair it with Machine:\n\n  ${result.pair.command}\n`, result);
    } else if (sub === 'uninstall') {
      print(`Removed ${result.label}. The ${service.ACCOUNT} account and HQ's keys stay.`, result);
    } else if (sub === 'purge') {
      print(`Removed ${result.label}, the ${service.ACCOUNT} account and HQ's keys.`, result);
    } else {
      print(`${result.label}: ${result.state}`, result);
    }
    return 0;
  }

  // Started by launchd in each desktop login, not by a person.
  if (cmd === 'session' && !sub) {
    const { runSession } = await import('./session.mjs');
    const stop = new AbortController();
    if (env.AGENT_BOT_HQ_PACKAGE) service.untilPackageRemoved(env.AGENT_BOT_HQ_PACKAGE).then(() => stop.abort());
    await runSession({ dir: env.AGENT_BOT_HQ_SESSION_DIR, signal: stop.signal });
    return 0;
  }

  if (cmd === 'run' && !sub) {
    // The local UI is part of the service. A port in use must not stop the
    // Harbor check-ins, so it is reported and HQ carries on.
    let ui;
    if (env.AGENT_BOT_HQ_UI !== 'off') {
      const { startUi } = await import('./ui.mjs');
      try {
        ui = await startUi({ home, env, port: service.uiPort(env) });
        console.error(`agent-bot-hq: local UI on ${ui.url}`);
      } catch (e) { console.error(`agent-bot-hq: local UI did not start: ${e.message}`); }
    }
    const link = startLink({
      harbor, home,
      machine: createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) }),
      catalogKey: loadKey(home, 'catalog'),
      // In turn with the page's own package jobs: they share Machine's catalog.
      ...(ui && { exclusive: ui.jobs.exclusive }),
    });
    await new Promise((resolve) => {
      for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, resolve);
      if (env.AGENT_BOT_HQ_PACKAGE) service.untilPackageRemoved(env.AGENT_BOT_HQ_PACKAGE).then(resolve);
    });
    link.stop();
    await ui?.close();
    return 0;
  }

  out(USAGE);
  return cmd === undefined || cmd === 'help' || cmd === '--help' ? 0 : 2;
}

// Run when started as a program, also from a path with spaces or a symlink.
const isMain = () => {
  try { return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]); } catch { return false; }
};

if (isMain()) {
  run(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
    const diagnostic = e instanceof MachineRefused ? e.diagnostic : undefined;
    if (process.argv.includes('--json')) console.log(JSON.stringify({ error: e.message, diagnostic }));
    else console.error(`agent-bot-hq: ${e.message}`);
    process.exitCode = 1;
  });
}
