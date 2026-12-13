# HQ v1 core

The small HQ for step 2 of the [owner statement](https://github.com/true-line/agent-bot-platform/blob/main/docs/00-governance/owner-statement.md): HQ asks Machine for a Homebrew install over the signed local channel, the machine shows in Harbor, and a local UI changes settings. HQ is a pass-through. Machine decides what runs.

This core does not load anything under `hq/`. That tree is the earlier Stage 2a custody design and is not on the v1 path.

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

Machine pins the key and binds it to the `_agent-bot-hq` account when that account exists, so the key is refused from any other account even if copied. This is the only pairing step. The owner-presence approval is post-v1.

## Use Machine

```sh
node core/main.mjs machine status
node core/main.mjs brew install ripgrep
```

`brew install` signs a one-item catalog with HQ's catalog key, hands it to Machine with the `catalog` verb, then asks Machine to `plan` and `apply` it. Machine runs Homebrew as the prefix owner. HQ pins Machine's `daemon.pub` on first contact and refuses replies not signed by it. Add `--json` for machine-readable output.

## Modules

| Module | What it does |
|---|---|
| `keys.mjs` | HQ's Ed25519 keys as 32-byte seeds in HQ's home |
| `machine.mjs` | Machine channel client: signed requests, verified replies, the daemon key pin |
| `catalog.mjs` | The `agent-bot-catalog/1` envelope Machine accepts |
| `main.mjs` | The `agent-bot-hq` command |

## Tests

`tests/core.test.mjs` runs against an in-process fake Machine. `tests/core-machine-interop.test.mjs` runs against a real Machine daemon when `AGENT_BOT_MACHINE_BIN` names a `managed-machine` binary; run it in a throwaway account, because Machine keeps its state in that account's home.
