// Harbor to HQ to Machine and back, with the real Harbor server and a real
// Machine daemon. Opt-in: AGENT_BOT_HARBOR_STATE as in
// core-harbor-interop.test.mjs and AGENT_BOT_MACHINE_BIN as in
// core-machine-interop.test.mjs, in a throwaway account. Set
// AGENT_BOT_INTEROP_FORMULA to a formula that Homebrew can install there;
// without one, Machine's signed refusal has to reach Harbor.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createHarbor } from '../core/harbor.mjs';
import { loadKey } from '../core/keys.mjs';
import { createMachineClient } from '../core/machine.mjs';
import { pairCommand } from '../core/main.mjs';
import { startLink } from '../core/relay.mjs';

const statePath = process.env.AGENT_BOT_HARBOR_STATE;
const bin = process.env.AGENT_BOT_MACHINE_BIN;
const formula = process.env.AGENT_BOT_INTEROP_FORMULA || undefined;
const pause = (ms) => new Promise((r) => { setTimeout(r, ms); });

test('Harbor asks a joined Mac for a package and gets Machine\'s answer', { skip: !(statePath && bin) && 'needs Harbor and Machine', timeout: 60_000 }, async () => {
  const st = JSON.parse(readFileSync(statePath, 'utf8'));
  const headers = { cookie: `${st.cookie_name}=${st.cookie}`, origin: st.url, 'x-csrf-token': st.csrf, 'content-type': 'application/json' };
  const web = async (method, path, body) => {
    const r = await fetch(`${st.url}/api/web/${path}`, { method, headers, ...(body && { body: JSON.stringify(body) }) });
    return { status: r.status, body: await r.json() };
  };
  const root = mkdtempSync(join(tmpdir(), 'hq-relay-'));
  const home = join(root, 'hq');
  const channel = join(root, 'channel');
  mkdirSync(channel);
  const machineEnv = { HOME: process.env.HOME, PATH: '/usr/bin:/bin', AGENT_MACHINE_CHANNEL: channel };
  const daemon = spawn(bin, ['daemon', 'run'], { env: machineEnv, stdio: 'ignore' });
  let link;
  try {
    for (let i = 0; i < 50 && !existsSync(join(channel, 'daemon.sock')); i++) await pause(100);
    const key = loadKey(home, 'channel');
    execFileSync(bin, [...pairCommand(key.publicKey).split(' ').slice(1), '--user', userInfo().username], { env: machineEnv });

    const wk = await (await fetch(`${st.url}/.well-known/agent-bot-server-key`)).json();
    const keySet = wk.keys.map((k) => ({ kid: k.kid, x: k.x, notBefore: '2020-01-01T00:00:00Z', notAfter: '2100-01-01T00:00:00Z', status: 'active' }));
    const harbor = () => createHarbor({ home, server: st.url, keySet, sleep: () => pause(100) });
    const joining = harbor();
    const grant = await joining.connect({ deviceName: 'relay-test' });
    const decided = await web('POST', `device-code/${grant.user_code}/decision`, { approve: true, harnesses: ['agent-bot-hq'], readOnly: false, name: 'relay-test' });
    assert.equal(decided.status, 200);
    await joining.waitForApproval();
    const device = joining.status().device_id;
    // Nothing can be asked of it before it has shown its keys.
    assert.equal((await web('POST', `devices/${device}/machine/requests`, { verb: 'status' })).status, 409);

    link = startLink({ harbor, home, machine: createMachineClient({ home, key, dir: channel }), catalogKey: loadKey(home, 'catalog'), idle: 200, busy: 200 });
    for (let i = 0; i < 50 && (await web('GET', `devices/${device}/machine`)).body.pairing !== 'attested'; i++) await pause(100);
    const ask = async (verb, args) => {
      const queued = await web('POST', `devices/${device}/machine/requests`, { verb, args });
      assert.equal(queued.status, 202);
      for (let i = 0; i < 150; i++) {
        const { body } = await web('GET', `devices/${device}/machine/requests/${queued.body.id}`);
        if (body.status === 'done') return body;
        await pause(100);
      }
      throw new Error(`no answer to ${verb}`);
    };
    assert.equal((await ask('status')).state, 'reported');
    const plan = await ask('plan', { name: formula ?? 'hello', target: 'global' });
    assert.equal(plan.state, 'saved');
    const applied = await ask('apply', { plan_id: plan.message });
    const listed = await ask('packages', { option: 'list' });
    if (formula) {
      assert.equal(applied.state, 'applied', JSON.stringify(applied));
      assert.ok(listed.body.packages.some((p) => p.name === formula));
      const { body } = await web('GET', `devices/${device}/machine`);
      assert.deepEqual(body.packages.list, listed.body);
    } else {
      assert.equal(applied.diagnostic, 'MM_DAEMON_PROVIDER_MISSING');
      assert.equal(listed.ok, false);
    }
  } finally {
    link?.stop();
    daemon.kill();
  }
});
