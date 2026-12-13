// HQ pilot core against a real Harbor server. Opt-in: set AGENT_BOT_HARBOR_STATE
// to the state file of agent-bot's e2e browser server, started with
//   BROWSER_SRV_STATE=/tmp/harbor.json go run -tags e2e ./e2e/browsersrv
// in true-line/agent-bot. The test enrolls HQ with the device-code grant,
// approves the code as the signed-in owner, checks in, and looks for the
// Mac on Harbor's device list. The server's clock is fixed when it starts,
// so start it shortly before the test.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { run } from '../core/main.mjs';

const statePath = process.env.AGENT_BOT_HARBOR_STATE;

test('HQ connects to Harbor, is approved, checks in and is listed', { skip: !statePath && 'AGENT_BOT_HARBOR_STATE is not set' }, async () => {
  const st = JSON.parse(readFileSync(statePath, 'utf8'));
  const cookie = `${st.cookie_name}=${st.cookie}`;
  const wk = await (await fetch(`${st.url}/.well-known/agent-bot-server-key`)).json();
  // The test server makes a fresh response-signing key at start, so the
  // release pin is replaced by that key for this run.
  const keySet = wk.keys.map((k) => ({ kid: k.kid, x: k.x, notBefore: '2020-01-01T00:00:00Z', notAfter: '2100-01-01T00:00:00Z', status: 'active' }));
  const env = { AGENT_BOT_HQ_HOME: join(mkdtempSync(join(tmpdir(), 'hq-harbor-')), 'hq'), AGENT_BOT_HARBOR: st.url };
  const lines = [];
  const out = (s) => {
    lines.push(s);
    const msg = JSON.parse(s);
    if (!msg.user_code) return;
    // The owner approves the code in Harbor.
    fetch(`${st.url}/device`, {
      method: 'POST', redirect: 'manual',
      headers: { cookie, origin: st.url, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ user_code: msg.user_code, action: 'approve', harness: 'agent-bot-hq', csrf: st.csrf }),
    }).then((r) => assert.equal(r.status, 200));
  };
  const harborOptions = { keySet, sleep: () => new Promise((r) => setTimeout(r, 200)) };
  assert.equal(await run(['connect', '--json'], { env, out, harborOptions }), 0);
  const connected = JSON.parse(lines.pop());
  assert.equal(connected.connected, true);
  assert.deepEqual(connected.device.harnesses, ['agent-bot-hq']);
  assert.equal(await run(['harbor', 'check-in', '--json'], { env, out, harborOptions }), 0);
  const listed = await (await fetch(`${st.url}/api/web/devices`, { headers: { cookie } })).json();
  const mine = listed.devices.find((d) => d.id === connected.device.id);
  assert.ok(mine, 'Harbor lists the connected Mac');
  assert.equal(mine.status, 'active');
});
