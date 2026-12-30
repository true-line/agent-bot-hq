# HQ pilot core

The small HQ for step 2 of the [owner statement](https://github.com/true-line/agent-bot-platform/blob/main/docs/00-governance/owner-statement.md): HQ asks Machine for a Homebrew install over the signed local channel, the machine shows in Harbor, and a local UI changes settings. HQ is a pass-through. Machine decides what runs.

This core does not load anything under `hq/`. That tree is the earlier Stage 2a custody design and is not on the pilot path.

No dependencies; Node 20 or later.

## Install (macOS)

On a Mac with Homebrew:

```sh
brew tap true-line/agent-bot-machine https://github.com/true-line/agent-bot-machine.git
brew install true-line/agent-bot-machine/agent-bot-hq
agent-bot-hq setup
agent-bot-hq ui
```

On a Mac without Homebrew, run [Machine's installer](https://github.com/true-line/agent-bot-machine#install-on-a-fresh-mac) first. It installs Homebrew, Machine and the tap.

Run these in the account that owns Homebrew. To try a local change instead, `scripts/package-core.sh` and `scripts/core-formula.sh` build a package from source. `setup` installs Machine with Homebrew when it is missing, starts it, creates the `_agent-bot-hq` account, installs the HQ service and pairs the two. It asks for a password through `sudo` for three things: Machine's LaunchDaemon, the account, and HQ's LaunchDaemon. Run `setup` again after `brew upgrade` to restart Machine on the new version and refresh the service's code, or after a failure to carry on. To move the web UI to another port, run `AGENT_BOT_HQ_UI_PORT=8100 agent-bot-hq setup`; `AGENT_BOT_HQ_UI=off` turns it off and `on` brings it back. The service remembers both. The sections below describe the same steps one at a time.

## Uninstall (macOS)

| Command | What goes |
|---|---|
| `managed-machine uninstall --all` | Machine and HQ, with everything below, and Machine's secrets, keys and state |
| `agent-bot-hq uninstall` | HQ only: its service, login helper, account, keys, Harbor connection, pairing and package |
| `brew uninstall agent-bot-hq` | The package only. The service notices within about a minute and stops, but its files and account stay |

The first two list what will be destroyed and wait for you to type `remove`; `--yes` skips the question. Packages Machine installed for you stay. After a plain `brew uninstall`, install the package again and run the full command to clear the rest. macOS may refuse to delete the account unless the terminal has Full Disk Access.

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

`brew install` signs a one-item catalog with HQ's catalog key, hands it to Machine with the `catalog` verb, then asks Machine to `plan` and `apply` it. A name that is no formula is tried as an app: Machine installs it only when Homebrew pins the download, the install just places one app or links command-line tools, and Apple notarized the app. It never replaces an app Homebrew didn't install. `brew upgrade ripgrep` updates one installed homebrew/core formula the same way, through the item's `upgrade` option. `brew upgrade --cask vlc` updates one installed app: Machine only does it when Homebrew pins the download, the update just swaps the app, and the same developer signed the installed copy and the new one. `brew list` shows what is installed and `brew list --refresh` updates Homebrew's index first. Machine runs Homebrew as the prefix owner. HQ pins Machine's `daemon.pub` on first contact and refuses replies not signed by it. Add `--json` for machine-readable output.

## Connect to Harbor

```sh
sudo agent-bot-hq connect
```

The service holds the device key and checks in, so with the service installed this runs as its account, and an account that is not root is told to use `sudo`. Without the service, leave `sudo` out.

HQ makes a P-256 device key in its home (`signer/device-key.pem`, 0600) and starts Harbor's device-code grant. It prints a link and a code; approve it in Harbor, in any browser. Harbor then lists the Mac as an active device. `harbor status` and `harbor check-in` do one step each. Set `AGENT_BOT_HARBOR` to use another Harbor than `https://agents.true-line.ai`.

### What Harbor can ask for

While the service runs, it asks Harbor for requests about once a minute, and every five seconds for five minutes after one. The owner can ask for Machine's status and receipts, the list of Homebrew packages, and to install or update one. HQ passes each request to Machine and sends Machine's signed answer back. Machine still refuses what it would refuse locally, such as a package on the admin's block list. Settings can't be read or changed from Harbor yet.

- Before the first request, HQ shows Harbor its own public key and Machine's, in one exchange that both signed. Harbor checks every answer against them.
- A request is written down as taken before it runs, so it never runs twice. If HQ stops halfway, that request gets no answer.
- An answer that Harbor could not take is kept in `relay.json` in HQ's home and sent again.
- A Mac approved as read-only gets no requests.

Every reply from Harbor is checked against Harbor's Ed25519 response-signing key pinned in `governance/server-keys.json`. In the pilot the device key lives in HQ's own account. Machine-held signing (Machine's `hq-device` verb with a keyd Secure Enclave key, PDR-0091) is kept behind a flag: set `AGENT_BOT_HQ_DEVICE_KEY=machine`. It needs Machine's owner-presence pairing and a signed keyd, so it is not part of the pilot and is not tested end to end yet.

## Run as a service (macOS)

With Machine installed, HQ runs as a LaunchDaemon in its own `_agent-bot-hq` account. Machine creates the account; the Mac's admin (the account that owns Homebrew) approves it by running the apply with sudo:

```sh
managed-machine members plan
sudo managed-machine members apply <plan-id> --admin
sudo agent-bot-hq service install
```

`service install` copies HQ's code to `/Library/Application Support/agent-bot-hq` (owned by root, so the service account can't change it), makes HQ's channel key in the account's home, starts the job `ai.true-line.agent-bot-hq-core`, adds the login helper to every desktop login, and prints the `managed-machine daemon pair` command for the admin to run. macOS lists the two as Agent-Bot HQ and Agent-Bot HQ Login Helper: each runs in a copy of a small program, `launcher.c`, that loads Homebrew's Node library into itself. If that library can't be loaded, the service runs as plain `node`. A source checkout has no compiled launcher and also uses `node`. `service status` shows the job, and `sudo agent-bot-hq service uninstall` removes the job and code but keeps the account and keys; `service purge` removes those too. To run an HQ command as the service account, use `sudo -u _agent-bot-hq -H agent-bot-hq <command>`.

## Local UI

The HQ service (`run`) serves HQ's local UI on `127.0.0.1:8093` (`AGENT_BOT_HQ_UI_PORT` to change, `AGENT_BOT_HQ_UI=off` to turn it off). `agent-bot-hq ui`, run from your own account, gets a one-time sign-in link from the service and opens it (`--no-open` only prints it). It looks on the port the installed service saved, unless `--port` or `AGENT_BOT_HQ_UI_PORT` names another. With no service running, the command serves the UI itself.

Every account on the Mac can reach that port, so the service gives a link only to an account that proves who it is, by creating a file the service names in `/private/tmp`. The file also holds the port the command asked, so another server can't pass on HQ's challenge as its own. The account Machine runs as (the Homebrew owner), root and HQ's own account are allowed. An admin can allow another account, normally the one at the desktop, with `sudo agent-bot-hq ui allow ACCOUNT`. Programs that run as that account can then ask for installs and updates too. `ui disallow ACCOUNT` ends its open sign-ins, and `ui accounts` lists the allowed ones. The page itself can't change the list. When `ui` can't open a browser, for example in a terminal signed in to another account than the desktop, open the link it prints. Links expire after 10 minutes and sessions after 12 hours.

One limit: browsers send a cookie to every port on the same host. If you open a page that another account on this Mac serves on `127.0.0.1`, that server receives HQ's session cookie.

The UI is the Harbor web app built with the `hq` feature tag; point `AGENT_BOT_HQ_UI_DIR` at that build. Its HQ API:

| Route | What it does |
|---|---|
| `GET /api/web/session` | The session's CSRF token and `surface: "hq"` |
| `GET /api/web/devices` | This Mac, and whether Machine answers |
| `GET /api/hq/packages` | Installed formulae and casks, with newer versions Homebrew knows of |
| `GET /api/hq/jobs` | Recent package jobs: `queued`, `running`, `done`, `failed` or `unknown`; an automatic update of an open app is `waiting` |
| `POST /api/hq/jobs` | Start one: `{action, name}`, action `install`, `upgrade` or `refresh`; add `kind: "cask"` to upgrade an app |
| `GET /api/hq/app-updaters` | Apps whose own updater a profile can turn off, and whether it is off |
| `GET /api/hq/app-updaters/profile` | That configuration profile, to download |
| `GET /api/hq/auto-update` | Whether HQ updates apps by itself, and when it last looked. Off until an admin runs `sudo agent-bot-hq auto-update on` |
| `GET /api/hq/settings/defaults?domain=&key=` | Read one macOS user default of the person at the desktop |
| `POST /api/hq/settings/defaults` | Write one: `{domain, key, type, value}`, type `bool`, `int`, `float` or `string` |
| `POST /api/hq/settings/relaunch` | Restart the Dock or Finder so a change shows: `{app}` |

Only Host `127.0.0.1` or `localhost` on that port is answered. The API needs the session cookie from the sign-in link, and writes also need the CSRF token and a same-origin `Origin`. Requests a browser marks as coming from another origin are refused. The same settings are on the command line: `agent-bot-hq defaults read DOMAIN KEY` and `agent-bot-hq defaults write DOMAIN KEY TYPE VALUE`. Machine writes them for the account it runs as, which owns Homebrew.

### The login helper

The settings page is for the person at the desktop, who may not be the Homebrew owner. `agent-bot-hq session` runs in each desktop login, as that person, from `/Library/LaunchAgents/ai.true-line.agent-bot-hq-session.plist`. HQ asks it to read or write one default, or to restart the Dock or Finder, within the same limits as Machine. It runs nothing else, needs no root and keeps no files.

HQ and the helper meet at a socket in `$AGENT_BOT_HQ_SESSION_DIR`, a folder only root and HQ's account can write to. The helper checks that before it takes orders, and HQ checks the helper's account with a proof file, as sign-in does. For every request HQ picks the helper of the account at the desktop. Without one, Machine changes the settings if it runs as that account. Otherwise the settings routes answer 409 `other_account` and change nothing.

## Modules

| Module | What it does |
|---|---|
| `keys.mjs` | HQ's Ed25519 keys as 32-byte seeds in HQ's home |
| `ui.mjs` | The local UI server and its HQ API |
| `autoupdate.mjs` | Updates closed apps in the background, when switched on (off by default, needs a Machine that knows `upgrade_closed`) |
| `updaters.mjs` | Makes the profile that turns off apps' own updaters |
| `accounts.mjs` | The accounts an admin lets use the local UI |
| `signin.mjs` | Which account may open the local UI, and the `ui` command's side of it |
| `session.mjs` | The login helper that changes settings as the person at the desktop, and HQ's side of it |
| `packages.mjs` | Install, upgrade and refresh jobs through Machine |
| `service.mjs` | The macOS LaunchDaemon install in the `_agent-bot-hq` account |
| `launcher.c` | The program both services run in, so that macOS shows HQ's name and not `node` |
| `setup.mjs` | `setup` and `uninstall`: Machine, the account, the service and pairing in one command |
| `machine.mjs` | Machine channel client: signed requests, verified replies, the daemon key pin |
| `catalog.mjs` | The `agent-bot-catalog/1` envelope Machine accepts |
| `relay.mjs` | Harbor's requests: takes them, passes them to Machine and answers |
| `harbor.mjs` | Harbor enrollment and check-in, reusing `hq/enrollment.mjs` and `hq/signer.mjs` |
| `main.mjs` | The `agent-bot-hq` command |

## Tests

`tests/core.test.mjs` runs against an in-process fake Machine. `tests/core-machine-interop.test.mjs` runs against a real Machine daemon when `AGENT_BOT_MACHINE_BIN` names a `managed-machine` binary; run it in a throwaway account, because Machine keeps its state in that account's home. `tests/core-harbor-interop.test.mjs` runs against agent-bot's e2e Harbor server when `AGENT_BOT_HARBOR_STATE` names its state file. `tests/core-relay-interop.test.mjs` needs both.
