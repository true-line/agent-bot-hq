# HQ pilot core

The small HQ for step 2 of the [owner statement](https://github.com/true-line/agent-bot-platform/blob/main/docs/00-governance/owner-statement.md): HQ asks Machine for a Homebrew install over the signed local channel, the machine shows in Harbor, and a local UI changes settings. HQ is a pass-through. Machine decides what runs.

This core does not load anything under `hq/`. That tree is the earlier Stage 2a custody design and is not on the pilot path.

No dependencies; Node 20 or later.

## Pair with Machine

In the account HQ runs in (on a Mac with Machine installed, the `_agent-bot-hq` service account):

```sh
node core/main.mjs pair
```

It creates HQ's channel key in `$AGENT_BOT_HQ_HOME` (default `~/.agent-bot-hq`, 0700, keys 0600) and prints one command. The Mac's admin, the account that owns Homebrew, runs that command:

```sh
managed-machine daemon pair --client agent-daemon --enroll <public key> --fingerprint <sha256>
```

Machine pins the key and binds it to the `_agent-bot-hq` account when that account exists, so the key is refused from any other account even if copied. This is the only pairing step. The owner-presence approval comes in v1.

## Use Machine

```sh
node core/main.mjs machine status
node core/main.mjs brew install ripgrep
```

`brew install` signs a one-item catalog with HQ's catalog key, hands it to Machine with the `catalog` verb, then asks Machine to `plan` and `apply` it. Machine runs Homebrew as the prefix owner. HQ pins Machine's `daemon.pub` on first contact and refuses replies not signed by it. Add `--json` for machine-readable output.

## Connect to Harbor

```sh
node core/main.mjs connect
```

HQ makes a P-256 device key in its home (`signer/device-key.pem`, 0600) and starts Harbor's device-code grant. It prints a link and a code; approve it in Harbor. HQ then checks in once, and Harbor lists the Mac as an active device. `node core/main.mjs run` stays running and checks in every five minutes, which keeps the Mac marked active. `harbor status` and `harbor check-in` do one step each. Set `AGENT_BOT_HARBOR` to use another Harbor than `https://agents.true-line.ai`.

Every reply from Harbor is checked against Harbor's Ed25519 response-signing key pinned in `governance/server-keys.json`. In the pilot the device key lives in HQ's own account. Machine-held signing (Machine's `hq-device` verb with a keyd Secure Enclave key, PDR-0091) is kept behind a flag: set `AGENT_BOT_HQ_DEVICE_KEY=machine`. It needs Machine's owner-presence pairing and a signed keyd, so it is not part of the pilot and is not tested end to end yet.

## Modules

| Module | What it does |
|---|---|
| `keys.mjs` | HQ's Ed25519 keys as 32-byte seeds in HQ's home |
| `machine.mjs` | Machine channel client: signed requests, verified replies, the daemon key pin |
| `catalog.mjs` | The `agent-bot-catalog/1` envelope Machine accepts |
| `harbor.mjs` | Harbor enrollment and check-in, reusing `hq/enrollment.mjs` and `hq/signer.mjs` |
| `main.mjs` | The `agent-bot-hq` command |

## Tests

`tests/core.test.mjs` runs against an in-process fake Machine. `tests/core-machine-interop.test.mjs` runs against a real Machine daemon when `AGENT_BOT_MACHINE_BIN` names a `managed-machine` binary; run it in a throwaway account, because Machine keeps its state in that account's home. `tests/core-harbor-interop.test.mjs` runs against agent-bot's e2e Harbor server when `AGENT_BOT_HARBOR_STATE` names its state file.
