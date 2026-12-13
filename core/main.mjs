#!/usr/bin/env node
// agent-bot-hq: the v1 HQ core. See core/README.md.
import { brewItem, catalogDelivery } from './catalog.mjs';
import { fingerprint, hqHome, loadKey } from './keys.mjs';
import { channelDir, createMachineClient, MachineRefused } from './machine.mjs';

const USAGE = `usage: agent-bot-hq <command> [--json]

  pair                   show HQ's channel key and the command that pairs it with Machine
  machine status         ask Machine for its status over the signed channel
  brew install FORMULA   ask Machine to install one Homebrew formula

HQ keeps its keys in $AGENT_BOT_HQ_HOME (default ~/.agent-bot-hq).
Machine's channel is found at $AGENT_MACHINE_CHANNEL or the Homebrew prefix.`;

export function pairCommand(pub) {
  return `managed-machine daemon pair --client agent-daemon --enroll ${pub.toString('hex')} --fingerprint ${fingerprint(pub)}`;
}

export async function run(argv, { env = process.env, out = console.log } = {}) {
  const json = argv.includes('--json');
  const args = argv.filter((a) => a !== '--json');
  const home = hqHome(env);
  const print = (human, data) => out(json ? JSON.stringify(data) : human);
  const [cmd, sub, arg] = args;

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

  if (cmd === 'brew' && sub === 'install' && arg && args.length === 3) {
    const item = brewItem(arg);
    const machine = createMachineClient({ home, key: loadKey(home, 'channel'), dir: channelDir(env) });
    await machine.deliverCatalog(catalogDelivery([item], loadKey(home, 'catalog')));
    const planId = await machine.plan(item.name, 'global');
    const state = await machine.apply(planId);
    print(`Machine installed ${item.formula} (plan ${planId})`, { formula: item.formula, plan: planId, state });
    return 0;
  }

  out(USAGE);
  return cmd === undefined || cmd === 'help' || cmd === '--help' ? 0 : 2;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  run(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
    const diagnostic = e instanceof MachineRefused ? e.diagnostic : undefined;
    if (process.argv.includes('--json')) console.log(JSON.stringify({ error: e.message, diagnostic }));
    else console.error(`agent-bot-hq: ${e.message}`);
    process.exitCode = 1;
  });
}
