// HQ pilot core against a real Machine daemon. Opt-in: set AGENT_BOT_MACHINE_BIN
// to a managed-machine binary built from true-line/agent-bot-machine. The
// daemon and HQ run in this account, so the pairing is the legacy file
// pairing. Machine insists on the account's registered HOME and keeps its
// state in ~/.config/agent-machine: run this in a throwaway account. With
// no Homebrew in the prefix, apply is refused with MM_DAEMON_PROVIDER_MISSING
// after Machine accepted the catalog and saved the plan; with Homebrew it
// installs. AGENT_BOT_INTEROP_REQUIRE_INSTALL=1 makes the install required.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { run } from '../core/main.mjs';

const bin = process.env.AGENT_BOT_MACHINE_BIN;
const formula = process.env.AGENT_BOT_INTEROP_FORMULA || 'hello';

test('HQ pairs with a real Machine, reads status and asks for a Homebrew install', { skip: !bin && 'AGENT_BOT_MACHINE_BIN is not set' }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'hq-interop-'));
  const channel = join(root, 'channel');
  const machineEnv = { HOME: process.env.HOME, PATH: '/usr/bin:/bin', AGENT_MACHINE_CHANNEL: channel };
  execFileSync('mkdir', ['-p', channel]);
  const daemon = spawn(bin, ['daemon', 'run'], { env: machineEnv, stdio: 'ignore' });
  try {
    for (let i = 0; i < 50 && !existsSync(join(channel, 'daemon.sock')); i++) await new Promise((r) => setTimeout(r, 100));
    const env = { AGENT_BOT_HQ_HOME: join(root, 'hq'), AGENT_MACHINE_CHANNEL: channel };
    const lines = [];
    const out = (s) => lines.push(s);
    await run(['pair', '--json'], { env, out });
    const { command } = JSON.parse(lines.pop());
    // Bind the HQ key to this account, which also runs HQ here.
    execFileSync(bin, [...command.split(' ').slice(1), '--user', userInfo().username], { env: machineEnv });
    await run(['machine', 'status', '--json'], { env, out });
    assert.equal(JSON.parse(lines.pop()).machine.state, 'reported');
    try {
      await run(['brew', 'install', formula, '--json'], { env, out });
      assert.equal(JSON.parse(lines.pop()).state, 'applied');
    } catch (e) {
      if (process.env.AGENT_BOT_INTEROP_REQUIRE_INSTALL === '1') throw e;
      assert.equal(e.diagnostic, 'MM_DAEMON_PROVIDER_MISSING', e.message);
    }
  } finally { daemon.kill(); }
});
