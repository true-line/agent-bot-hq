#!/bin/bash
# Disposable macOS runner only: the whole life of the two Homebrew packages.
# Install both, run "agent-bot-hq setup", have HQ install a package through
# Machine, then remove HQ alone, set it up again, and remove everything. The
# Mac must end as it began, except for the package HQ installed.
# Run through agent-bot-machine's tests/fixtures/with-keyd-test-keychain.sh.
set -euo pipefail
# The keychain wrapper sets 077. Homebrew needs the macOS default, or the
# service account cannot run the node it installs.
umask 022
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && $# == 1 ]] || { echo 'expected a disposable runner and a Machine checkout' >&2; exit 1; }
MACHINE_SRC=$1
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
P=/opt/homebrew
TAP=true-line/agent-bot-machine
WORK="$(mktemp -d)"
MM=$P/bin/managed-machine
HQ=$P/bin/agent-bot-hq
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_CLEANUP=1
step() { echo "--- $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
trap 'code=$?; [[ $code == 0 ]] || { sudo cat /var/agent-bot-hq/hq.log 2>/dev/null; sudo launchctl list | grep agent; ls -la /Library/LaunchDaemons; } || true; rm -rf "$WORK"; exit $code' EXIT

step 'Build both packages from source into a local tap'
version="$(cat "$MACHINE_SRC/VERSION")"
mkdir -p "$WORK/machine" "$WORK/tap/Formula"
(cd "$MACHINE_SRC" && CGO_ENABLED=0 go build -ldflags "-X main.version=$version" -o "$WORK/machine/managed-machine" ./cmd/managed-machine)
"$MACHINE_SRC/scripts/build-darwin-keyd" "$WORK/machine/agent-bot-keyd"
tar -czf "$WORK/managed-machine-$version.tar.gz" -C "$WORK" machine
cat > "$WORK/tap/Formula/managed-machine.rb" <<RUBY
class ManagedMachine < Formula
  desc "Source build of Machine for this check"
  homepage "https://github.com/true-line/agent-bot-machine"
  url "file://$WORK/managed-machine-$version.tar.gz"
  version "$version"
  sha256 "$(shasum -a 256 "$WORK/managed-machine-$version.tar.gz" | awk '{print $1}')"
  def install
    bin.install "managed-machine", "agent-bot-keyd"
    bin.install_symlink "managed-machine" => "agent-machine"
  end
  def post_install
    chmod 0700, bin/"agent-bot-keyd"
  end
end
RUBY
sha="$("$ROOT/scripts/package-core.sh" 0.0.1 "$WORK/agent-bot-hq-0.0.1.tar.gz")"
"$ROOT/scripts/core-formula.sh" 0.0.1 "file://$WORK/agent-bot-hq-0.0.1.tar.gz" "$sha" > "$WORK/tap/Formula/agent-bot-hq.rb"
git -C "$WORK/tap" init -q
git -C "$WORK/tap" add .
git -C "$WORK/tap" -c user.name=ci -c user.email=ci@invalid -c commit.gpgsign=false commit -qm 'Local packages'

snapshot() {
  {
    sudo find /Library /private/etc /private/tmp /private/var "$HOME" "$P" \
      \( -path "$HOME/work" -o -path "$HOME/go" -o -path "$HOME/.cargo" -o -path "$HOME/.rustup" -o -path /private/var/folders \
         -o -path /private/var/db/uuidtext -o -path /private/var/db/diagnostics -o -path "$P/Library/Homebrew" \) -prune -o -print 2>/dev/null
    dscl . -list /Users; dscl . -list /Groups
    sudo launchctl list | awk '{print $3}'; launchctl list | awk '{print $3}'
    security list-keychains -d user
  } | sort -u
}
ours() { snapshot | grep -Ei 'agent-?bot|agent-machine|managed-machine|true-line|keyd' || true; }

brew list node >/dev/null 2>&1 || brew install node
brew uninstall --force hello >/dev/null 2>&1 || true
ours > "$WORK/before"

step 'Install both packages'
brew tap "$TAP" "file://$WORK/tap"
brew install "$TAP/managed-machine" "$TAP/agent-bot-hq"
brew test "$TAP/agent-bot-hq"

step 'One command starts and pairs both services'
"$HQ" setup --json | tee "$WORK/setup.json"
jq -e '.machine == "reported"' "$WORK/setup.json"
[[ "$("$HQ" service status --json | jq -r .state)" == running ]] || fail 'HQ is not running'

step 'HQ installs a package through Machine'
as_hq() { (cd / && sudo -u _agent-bot-hq -H "$HQ" "$@"); }
as_hq brew install hello --json | jq -e '.state == "applied"'
brew list --versions hello

step 'Setup is safe to run again'
saved_port() { plutil -extract EnvironmentVariables.AGENT_BOT_HQ_UI_PORT raw /Library/LaunchDaemons/ai.true-line.agent-bot-hq-core.plist; }
AGENT_BOT_HQ_UI_PORT=8100 "$HQ" setup --json | jq -e '.machine == "reported"'
[[ "$(saved_port)" == 8100 ]] || fail 'the web UI port was not saved'
"$HQ" setup --json | jq -e '.machine == "reported"'
[[ "$(saved_port)" == 8100 ]] || fail 'setup forgot the web UI port'
for _ in $(seq 30); do curl -s -o /dev/null http://127.0.0.1:8100/ && break; sleep 1; done
curl -s -o /dev/null http://127.0.0.1:8100/ || fail 'the web UI is not on the saved port'
"$HQ" ui --json | jq -e '.url == "http://127.0.0.1:8100/"'

step 'Removing HQ alone leaves nothing of HQ, and Machine running'
if echo no | "$HQ" uninstall; then fail 'removed HQ without agreement'; fi
echo remove | "$HQ" uninstall
# What is Machine's stays: its own names, its state directory, and the tap,
# which holds HQ's formula too.
not_machine() { grep -vE 'managed-machine|agent-machine|keyd|/\.local/state/agent-bot$|/Library/Taps/' || true; }
ours | not_machine > "$WORK/now"
if comm -13 <(not_machine < "$WORK/before") "$WORK/now" | grep .; then fail 'HQ left something behind'; fi
"$MM" system-daemon status --json | jq -e '.. | .state? // empty | select(. == "running")'

step 'HQ comes back with a new key'
brew install "$TAP/agent-bot-hq"
"$HQ" setup --json | jq -e '.machine == "reported"'
as_hq machine status --json | jq -e '.machine.state == "reported"'

step 'Remove everything'
echo remove | "$MM" uninstall --all
ours > "$WORK/after"
if comm -13 "$WORK/before" "$WORK/after" | grep .; then fail 'the removal left something behind'; fi
brew list --versions hello || fail 'the package installed on request was removed'
echo PASS
