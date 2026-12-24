#!/bin/bash
# Disposable macOS runner only: Machine creates the _agent-bot-hq account,
# HQ installs itself as a LaunchDaemon in it, the admin pairs it, and HQ in
# its service account asks Machine for a Homebrew install. Needs
# AGENT_BOT_MACHINE_BIN, Homebrew owned by this account, and sudo.
set -euo pipefail
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo 'expected a disposable runner' >&2; exit 1; }
MM="$AGENT_BOT_MACHINE_BIN"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORMULA="${AGENT_BOT_INTEROP_FORMULA:-hello}"
LABEL=ai.true-line.agent-bot-hq-core
CODE='/Library/Application Support/agent-bot-hq'
step() { echo "--- $*"; }

step 'Homebrew Node, which the service account can run'
brew list node >/dev/null 2>&1 || brew install node
NODE_BIN=/opt/homebrew/bin/node
node() { "$NODE_BIN" "$@"; }
"$NODE_BIN" --version

step 'Machine daemon on the Homebrew prefix channel'
"$MM" daemon run >"$RUNNER_TEMP/machine.log" 2>&1 &
DAEMON=$!
trap 'kill $DAEMON 2>/dev/null || true; sudo launchctl bootout system/$LABEL 2>/dev/null || true; cat "$RUNNER_TEMP/machine.log" || true; sudo cat /var/agent-bot-hq/hq.log 2>/dev/null || true' EXIT
for _ in $(seq 50); do [[ -S /opt/homebrew/var/agent-machine/daemon.sock ]] && break; sleep 0.1; done
[[ -S /opt/homebrew/var/agent-machine/daemon.sock ]]

step 'HQ refuses to install before Machine created its account'
if sudo "$NODE_BIN" "$ROOT/core/main.mjs" service install 2>"$RUNNER_TEMP/err"; then exit 1; fi
grep -q 'members apply <plan-id> --admin' "$RUNNER_TEMP/err"

step 'Machine creates _agent-bot-hq: one plan, one admin sudo apply'
PLAN="$("$MM" members plan --json | tee /dev/stderr | jq -r '.. | .plan_id? // empty' | head -1)"
[[ -n "$PLAN" ]]
sudo "$MM" members apply "$PLAN" --admin --json
HOME_DIR="$(dscl . -read /Users/_agent-bot-hq NFSHomeDirectory | awk '{print $2}')"
echo "account home $HOME_DIR"

step 'HQ installs itself as a LaunchDaemon in that account'
OUT="$(sudo "$NODE_BIN" "$ROOT/core/main.mjs" service install --json)" || { echo "$OUT"; sudo ls -la "$HOME_DIR"; exit 1; }
echo "$OUT" | jq .
[[ "$(stat -f %Su "$CODE/core/main.mjs")" == root ]]
! sudo -u _agent-bot-hq test -w "$CODE/core/main.mjs"
[[ "$(sudo stat -f '%Su %Lp' "$HOME_DIR/.agent-bot-hq/channel.key")" == '_agent-bot-hq 600' ]]

step 'The admin pairs it: Machine binds the key to _agent-bot-hq'
PAIR="$(echo "$OUT" | jq -r .pair.command)"
"$MM" ${PAIR#managed-machine }

step 'The service is running'
for _ in $(seq 30); do sudo launchctl print "system/$LABEL" | grep -q 'state = running' && break; sleep 1; done
sudo launchctl print "system/$LABEL" | grep -E 'state =|pid ='
node "$ROOT/core/main.mjs" service status --json | jq -e '.state == "running"'

step 'HQ, as its service account, asks Machine for a Homebrew install'
NODE="$(echo "$OUT" | jq -r .node)"
as_hq() { sudo -u _agent-bot-hq /usr/bin/env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin "$NODE" "$CODE/core/main.mjs" "$@"; }
( cd / && as_hq machine status --json ) | jq -e '.machine.state == "reported"'
brew uninstall --force "$FORMULA" >/dev/null 2>&1 || true
( cd / && as_hq brew install "$FORMULA" --json ) | jq -e '.state == "applied"'
brew list --versions "$FORMULA"

step 'HQ, as its service account, writes and reads one default through Machine'
( cd / && as_hq defaults write ai.true-line.agent-bot-hq.ci Probe string "set by HQ" --json ) | jq -e '.state == "written" and .value == "set by HQ"'
[[ "$(defaults read ai.true-line.agent-bot-hq.ci Probe)" == 'set by HQ' ]]
( cd / && as_hq defaults read ai.true-line.agent-bot-hq.ci Probe --json ) | jq -e '.exists and .type == "string"'
defaults delete ai.true-line.agent-bot-hq.ci

step 'The running service serves the local UI to the Homebrew owner and nobody else'
UI=http://127.0.0.1:8093
JAR="$RUNNER_TEMP/hq.cookies"
LINK="$(node "$ROOT/core/main.mjs" ui --json | jq -r .sign_in_url)"
curl -fsS -o /dev/null -c "$JAR" "$LINK"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "$LINK")" == 403 ]]
[[ "$(curl -s -o /dev/null -w '%{http_code}' "$UI/api/hq/packages")" == 401 ]]
if ( cd / && sudo -u nobody /usr/bin/env -i HOME=/var/empty PATH=/usr/bin:/bin "$NODE" "$CODE/core/main.mjs" ui --json ) >"$RUNNER_TEMP/nobody" 2>&1; then cat "$RUNNER_TEMP/nobody"; exit 1; fi
grep -q 'account that owns Homebrew' "$RUNNER_TEMP/nobody"
[[ -z "$(ls /private/tmp | grep agent-bot-hq-signin || true)" ]]

CSRF="$(curl -fsS -b "$JAR" "$UI/api/web/session" | jq -r .csrf)"
job() { # action name expected-state
  local id state
  id="$(curl -fsS -b "$JAR" -H "Origin: $UI" -H "X-CSRF-Token: $CSRF" -d "{\"action\":\"$1\",\"name\":\"$2\"}" "$UI/api/hq/jobs" | jq -r .job.id)"
  for _ in $(seq 300); do
    state="$(curl -fsS -b "$JAR" "$UI/api/hq/jobs" | jq -r --arg id "$id" '.jobs[] | select(.id == $id) | .state')"
    [[ "$state" == queued || "$state" == running ]] || break
    sleep 1
  done
  curl -fsS -b "$JAR" "$UI/api/hq/jobs" | jq -c --arg id "$id" '.jobs[] | select(.id == $id)'
  [[ "$state" == "$3" ]]
}
package() { curl -fsS -b "$JAR" "$UI/api/hq/packages" | jq -c --arg n "$1" '.packages[] | select(.name == $n)'; }

step 'The UI API installs a package through Machine'
brew uninstall --force "$FORMULA"
[[ -z "$(package "$FORMULA")" ]]
job install "$FORMULA" done
package "$FORMULA" | jq -e '.requested and (.outdated | not)'
brew list --versions "$FORMULA"
job install no-such-formula-agent-bot failed

step 'The UI API updates an outdated package through Machine'
# Make the installed one look old: rename its keg to version 0.0.1.
NEW="$(brew list --versions "$FORMULA" | awk '{print $2}')"
CELLAR="$(brew --cellar "$FORMULA")"
brew unlink "$FORMULA"
mv "$CELLAR/$NEW" "$CELLAR/0.0.1"
brew link "$FORMULA"
package "$FORMULA" | tee /dev/stderr | jq -e '.version == "0.0.1" and .outdated and .upgradable'
job upgrade "$FORMULA" done
package "$FORMULA" | jq -e --arg v "$NEW" '.version == $v and (.outdated | not)'
[[ "$(brew list --versions "$FORMULA")" == *"$NEW"* ]]
job refresh '' done

step 'The UI API changes real Dock and Finder settings and restarts both'
post() { curl -fsS -b "$JAR" -H "Origin: $UI" -H "X-CSRF-Token: $CSRF" -d "$2" "$UI/api/hq/settings/$1"; }
setting() { post defaults "{\"domain\":\"$1\",\"key\":\"$2\",\"type\":\"$3\",\"value\":\"$4\"}" | jq -c .; }
# A default that is not set reads as not set, not as an error.
curl -fsS -b "$JAR" "$UI/api/hq/settings/defaults?domain=com.apple.dock&key=agent-bot-ci-unset" | jq -e '.exists == false'
curl -fsS -b "$JAR" "$UI/api/hq/settings/defaults?domain=ai.true-line.agent-bot-hq.unset&key=x" | jq -e '.exists == false'
setting com.apple.dock orientation string left
setting com.apple.dock autohide bool true
setting com.apple.finder ShowPathbar bool true
setting NSGlobalDomain AppleShowAllExtensions bool true
[[ "$(defaults read com.apple.dock orientation)" == left ]]
[[ "$(defaults read com.apple.dock autohide)" == 1 ]]
[[ "$(defaults read com.apple.finder ShowPathbar)" == 1 ]]
[[ "$(defaults read NSGlobalDomain AppleShowAllExtensions)" == 1 ]]
for app in Dock Finder; do
  old="$(pgrep -u "$(id -u)" -x "$app")" || { echo "$app is not running here" >&2; exit 1; }
  post relaunch "{\"app\":\"$app\"}" | jq -e '.state == "relaunched"'
  new=''
  for _ in $(seq 30); do new="$(pgrep -u "$(id -u)" -x "$app" || true)"; [[ -n "$new" && "$new" != "$old" ]] && break; sleep 1; done
  [[ -n "$new" && "$new" != "$old" ]] || { echo "$app did not start again" >&2; exit 1; }
done
# The restarted Dock and Finder kept what was saved.
[[ "$(defaults read com.apple.dock orientation)" == left ]]
[[ "$(defaults read com.apple.finder ShowPathbar)" == 1 ]]

step 'An HQ key Machine has not paired is refused'
if "$NODE" "$ROOT/core/main.mjs" machine status --json >/dev/null 2>&1; then echo 'unpaired account reached Machine' >&2; exit 1; fi

step 'Uninstall removes the job and code, keeps the account and keys'
sudo "$NODE_BIN" "$ROOT/core/main.mjs" service uninstall --json
! sudo launchctl print "system/$LABEL" >/dev/null 2>&1
[[ ! -e "$CODE" && ! -e "/Library/LaunchDaemons/$LABEL.plist" ]]
[[ ! -e /Library/LaunchAgents/ai.true-line.agent-bot-hq-session.plist && ! -e /var/agent-bot-hq-session ]]
sudo test -f "$HOME_DIR/.agent-bot-hq/channel.key"
echo 'PASS'
