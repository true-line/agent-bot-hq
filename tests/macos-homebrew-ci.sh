#!/bin/bash
# Disposable macOS runner only: the whole life of the two Homebrew packages.
# Install both, run "agent-bot-hq setup", have HQ install a package through
# Machine, then remove HQ alone, set it up again, and remove everything. The
# Mac must end as it began, except for the package HQ installed.
# With a Machine checkout, both packages are built from source; run it through
# that checkout's tests/fixtures/with-keyd-test-keychain.sh. With "published",
# they come from the public installer and tap, as a person installs them.
set -euo pipefail
# The keychain wrapper sets 077. Homebrew needs the macOS default, or the
# service account cannot run the node it installs.
umask 022
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && $# == 1 ]] || { echo 'expected a disposable runner and a Machine checkout, or "published"' >&2; exit 1; }
MACHINE_SRC=$1
[[ "$MACHINE_SRC" == published ]] || MACHINE_SRC="$(cd "$MACHINE_SRC" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
P=/opt/homebrew
TAP=true-line/agent-bot-machine
WORK="$(mktemp -d)"
MM=$P/bin/managed-machine
HQ=$P/bin/agent-bot-hq
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_CLEANUP=1
step() { echo "--- $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
crashes() {
  local f
  for f in "$HOME"/Library/Logs/DiagnosticReports/agent-bot-*.ips "$HOME"/Library/Logs/DiagnosticReports/managed-machine*.ips; do
    [[ -f "$f" ]] || continue
    echo "crash report: ${f##*/}"
    tail -n +2 "$f" | jq -c '{captureTime, procLaunch, parentProc, exception, termination, asi, frames: (.usedImages as $images | [.threads[] | select(.triggered) | .frames[:25][] | {symbol, image: $images[.imageIndex].name}])}' || cat "$f"
  done
}
trap 'code=$?; [[ $code == 0 ]] || { crashes; sudo cat /var/agent-bot-hq/hq.log 2>/dev/null; sudo launchctl list | grep agent; ls -la /Library/LaunchDaemons; } || true; rm -rf "$WORK"; exit $code' EXIT

if [[ "$MACHINE_SRC" != published ]]; then
step 'Build both packages from source into a local tap'
version="$(cat "$MACHINE_SRC/VERSION")"
mkdir -p "$WORK/machine" "$WORK/tap/Formula"
(cd "$MACHINE_SRC" && CGO_ENABLED=0 go build -ldflags "-X main.version=$version" -o "$WORK/machine/managed-machine" ./cmd/managed-machine)
"$MACHINE_SRC/scripts/build-darwin-keyd" "$WORK/machine/agent-bot-keyd"
app=''
if [[ -x "$MACHINE_SRC/scripts/build-darwin-app" ]]; then
  "$MACHINE_SRC/scripts/build-darwin-app" "$version" "$WORK/machine"
  app='prefix.install "Agent-Bot Machine.app"'
fi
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
    $app
  end
  def post_install
    chmod 0700, bin/"agent-bot-keyd"
  end
end
RUBY
# The published HQ comes first, so that this build is an upgrade.
curl --proto '=https' -fsSL https://raw.githubusercontent.com/true-line/agent-bot-machine/main/Formula/agent-bot-hq.rb -o "$WORK/tap/Formula/agent-bot-hq.rb"
sha="$("$ROOT/scripts/package-core.sh" 99.0.0 "$WORK/agent-bot-hq-99.0.0.tar.gz")"
"$ROOT/scripts/core-formula.sh" 99.0.0 "file://$WORK/agent-bot-hq-99.0.0.tar.gz" "$sha" > "$WORK/agent-bot-hq.rb"
git -C "$WORK/tap" init -q
git -C "$WORK/tap" add .
git -C "$WORK/tap" -c user.name=ci -c user.email=ci@invalid -c commit.gpgsign=false commit -qm 'Local packages'
fi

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
if [[ "$MACHINE_SRC" == published ]]; then
  curl --proto '=https' --proto-redir '=https' -fsSL https://raw.githubusercontent.com/true-line/agent-bot-machine/main/install.sh -o "$WORK/install.sh"
  /bin/bash "$WORK/install.sh"
  brew install "$TAP/agent-bot-hq"
else
  brew tap "$TAP" "file://$WORK/tap"
  brew install "$TAP/agent-bot-hq" # setup installs Machine
fi
brew test "$TAP/agent-bot-hq"

step 'One command starts and pairs both services'
"$HQ" setup --json | tee "$WORK/setup.json"
jq -e '.machine == "reported"' "$WORK/setup.json"
brew list --versions managed-machine agent-bot-hq
[[ "$("$HQ" service status --json | jq -r .state)" == running ]] || fail 'HQ is not running'

if [[ "$MACHINE_SRC" != published ]]; then
  CORE=ai.true-line.agent-bot-hq-core HELPER=ai.true-line.agent-bot-hq-session
  # The names macOS gives a launchd job: in the background items list, and as
  # a process, which Activity Monitor shows.
  item_name() { sudo sfltool dumpbtm | awk -v id="$1" '$1 == "Name:" { sub(/^ *Name: /, ""); name = $0 } $1 == "Identifier:" && $2 ~ ("\\." id "$") { print name }' | sort -u; }
  process_name() { ps -o ucomm= -p "$(sudo launchctl print "$1" | awk '$1 == "pid" { print $3; exit }')" | sed 's/ *$//'; }
  desktop="gui/$(stat -f %u /dev/console)"
  names() { echo "$(item_name "$CORE")|$(process_name "system/$CORE")|$(item_name "$HELPER")|$(process_name "$desktop/$HELPER")"; }

  step 'After an upgrade, macOS shows both services under their own names'
  echo "published: $(names)"
  cp "$WORK/agent-bot-hq.rb" "$(brew --repository "$TAP")/Formula/agent-bot-hq.rb"
  brew upgrade --formula "$TAP/agent-bot-hq"
  brew list --versions agent-bot-hq | grep -F 99.0.0
  "$HQ" setup --json | tee "$WORK/setup.json"
  jq -e '.machine == "reported"' "$WORK/setup.json"
  for _ in $(seq 20); do got="$(names)" || got=''; [[ "$got" == 'Agent-Bot HQ|Agent-Bot HQ|Agent-Bot HQ Login Helper|Agent-Bot HQ Log' ]] && break; sleep 1; done
  echo "now: $got" # ps cuts a name at 16 characters
  [[ "$got" == 'Agent-Bot HQ|Agent-Bot HQ|Agent-Bot HQ Login Helper|Agent-Bot HQ Log' ]] || fail 'macOS shows other names'

  step 'HQ still starts when it cannot load the Node library'
  code='/Library/Application Support/agent-bot-hq'
  mkdir -p "$WORK/plain/bin"
  printf '#!/bin/sh\necho "plain node: $1"\n' > "$WORK/plain/bin/node"
  chmod 755 "$WORK/plain/bin/node"
  [[ "$(AGENT_BOT_HQ_NODE="$WORK/plain/bin/node" "$code/Agent-Bot HQ" hello)" == 'plain node: hello' ]] || fail 'no fallback to node'
fi

step 'HQ installs a package through Machine'
as_hq() { (cd / && sudo -u _agent-bot-hq -H "$HQ" "$@"); }
as_hq brew install hello --json | jq -e '.state == "applied"'
brew list --versions hello

if [[ "$MACHINE_SRC" != published ]]; then
  step 'Joining Harbor is for the service, through sudo'
  if said="$("$HQ" connect 2>&1)"; then fail 'connect joined a copy outside the service'; fi
  grep -F 'sudo agent-bot-hq connect' <<< "$said" || fail "unclear: $said"
  sudo "$HQ" harbor status --json | jq -e '.enrolled == false'
fi

person="$(stat -f %Su /dev/console)"
if [[ "$MACHINE_SRC" != published ]]; then
  jq -e --arg p "$person" --arg me "$(id -un)" 'if $p == $me then has("allow") | not else .allow == $p end' "$WORK/setup.json"
fi
if [[ "$MACHINE_SRC" != published && "$person" != "$(id -un)" ]]; then
  step 'The desktop account opens the UI once an admin allows it'
  person_ui() { (cd / && sudo -H -u "$person" "$HQ" ui --json); }
  if said="$(person_ui 2>&1)"; then fail 'an account that nobody allowed got a link'; fi
  grep -F "sudo agent-bot-hq ui allow $person" <<< "$said" || fail "unclear: $said"
  if (cd / && sudo -H -u "$person" "$HQ" ui allow "$person"); then fail 'the desktop account allowed itself'; fi
  sudo "$HQ" ui allow "$person"
  sudo "$HQ" ui accounts --json | jq -e --arg p "$person" '.accounts == [$p]'
  link="$(person_ui | jq -r .sign_in_url)"
  curl -fsS -o /dev/null -c "$WORK/person" "$link"
  curl -fsS -b "$WORK/person" "${link%%/auth*}/api/hq/packages" | jq -e '.packages | length > 0'
  sudo "$HQ" ui disallow "$person"
  [[ "$(curl -sS -o /dev/null -w '%{http_code}' -b "$WORK/person" "${link%%/auth*}/api/hq/packages")" == 401 ]] || fail 'the session outlived the permission'
  if person_ui; then fail 'the account still gets a link'; fi
fi

if [[ "$MACHINE_SRC" != published ]]; then
  step 'HQ updates an outdated app through Machine, which runs as a LaunchDaemon'
  app='' cask=''
  # A small app that is only an app, so that Machine's policy takes it.
  for cask in db-browser-for-sqlite the-unarchiver cyberduck vlc; do
    app="$(brew info --json=v2 --cask "$cask" 2>/dev/null | jq -r '.casks[0] | select((.auto_updates | not) and (.deprecated or .disabled | not)
      and (.sha256 | test("^[0-9a-f]{64}$")) and (.url | startswith("https:"))
      and ([.artifacts[] | keys[]] - ["app", "target", "zap", "uninstall"] == [])
      and ([.artifacts[].uninstall? // [] | .[] | keys[]] - ["quit", "signal", "on_upgrade"] == [])
      and ([.artifacts[] | select(.app)] | length == 1)) | .artifacts[] | select(.app) | .app[0] | strings')" || app=''
    [[ -n "$app" ]] && brew install --cask "$cask" && codesign -dv "/Applications/$app" 2>&1 | grep -E '^TeamIdentifier=[A-Z0-9]{10}$' && break
    app=''
  done
  [[ -n "$app" ]] || fail 'no app in the list fits this check'
  # What this Mac says about its notarization, in case Machine refuses it.
  spctl --status || true
  spctl -a -t exec -vv "/Applications/$app" || true
  codesign -v --check-notarization -R=notarized "/Applications/$app" || true
  # Makes the installed $cask look old, links included.
  make_old() {
    new="$(brew list --cask --versions "$cask" | awk '{print $2}')"
    room="$P/Caskroom/$cask"
    mv "$room/$new" "$room/0.0.1"
    mv "$room/.metadata/$new" "$room/.metadata/0.0.1"
    find "$P/bin" -type l -lname "$room/$new/*" | while read -r link; do ln -sfn "$(readlink "$link" | sed "s|^$room/$new/|$room/0.0.1/|")" "$link"; done
    # What Machine reads about the installed version, in case it refuses.
    find "$room/.metadata" -type f
    jq -c '{uninstall_flight_blocks, uninstall_artifacts}' "$room/.metadata/INSTALL_RECEIPT.json"
  }
  make_old
  before="$(stat -f '%i' "/Applications/$app/Contents/Info.plist")"
  installed() { as_hq brew list --json | jq -c --arg n "$cask" '.packages[] | select(.name == $n and .kind == "cask")'; }
  installed | tee /dev/stderr | jq -e '.version == "0.0.1" and .outdated and .upgradable'
  as_hq brew upgrade --cask "$cask" --json | tee /dev/stderr | jq -e '.state == "applied"'
  installed | jq -e --arg v "$new" '.version == $v and (.outdated | not)'
  [[ "$(stat -f '%i' "/Applications/$app/Contents/Info.plist")" != "$before" ]] || fail 'the app was not replaced'

  step 'Automatic updates wait for an open app, then update it'
  make_old
  xattr -dr com.apple.quarantine "/Applications/$app" # no question at the first launch
  uid="$(stat -f %u /dev/console)"
  app_pids() { pgrep -f "^/Applications/$app/Contents/MacOS/"; }
  (cd / && sudo launchctl asuser "$uid" sudo -H -u "$person" open -g "/Applications/$app")
  for _ in $(seq 30); do app_pids >/dev/null && break; sleep 1; done
  app_pids || fail 'the app did not open'
  UI="$("$HQ" ui --json | jq -r '.url | rtrimstr("/")')"
  curl -fsS -o /dev/null -c "$WORK/cookies" "$("$HQ" ui --json | jq -r .sign_in_url)"
  # The state of the last job for the app, once HQ has no open job.
  job_state() {
    curl -fsS -b "$WORK/cookies" "$UI/api/hq/jobs" | jq -r --arg n "$cask" \
      'if any(.jobs[]; .state == "queued" or .state == "running") then "busy" else first(.jobs[] | select(.name == $n) | .state) // "none" end'
  }
  jobs_are() {
    for _ in $(seq 120); do [[ "$(job_state)" == "$1" ]] && return; sleep 5; done
    curl -fsS -b "$WORK/cookies" "$UI/api/hq/jobs" | jq -c '.jobs[]'
    fail "the app's automatic update is not $1"
  }
  sudo "$HQ" auto-update on --json | jq -e .enabled
  curl -fsS -b "$WORK/cookies" "$UI/api/hq/auto-update" | jq -e .enabled
  jobs_are waiting
  installed | jq -e '.version == "0.0.1"'
  app_pids || fail 'the open app was closed'
  app_pids | xargs sudo kill
  for _ in $(seq 30); do app_pids >/dev/null || break; sleep 1; done
  sudo "$HQ" auto-update off --json | jq -e '.enabled | not'
  sleep 30 # HQ sees it, and the round that was running ends
  sudo "$HQ" auto-update on # starts a new round now, not in 15 minutes
  jobs_are 'done'
  installed | jq -e '.outdated | not'
  sudo "$HQ" auto-update off

  step 'HQ leaves an app alone when another account owns it'
  make_old
  sudo chown -R root "/Applications/$app"
  before="$(stat -f '%i' "/Applications/$app/Contents/Info.plist")"
  installed | tee /dev/stderr | jq -e '.why == "owner" and (.upgradable | not)'
  if as_hq brew upgrade --cask "$cask" --json; then fail 'an app of another account was updated'; fi
  [[ "$(stat -f '%i' "/Applications/$app/Contents/Info.plist")" == "$before" ]] || fail 'the refused app was changed'

  step 'The Homebrew owner takes over the apps that Homebrew manages, and no others'
  source "$ROOT/scripts/own-brew-apps.sh"
  sudo mkdir -p "/Applications/Not Homebrew.app/Contents"
  sudo ln -s /etc/hosts "/Applications/$app/Contents/ci-link"
  sudo ln "/Applications/$app/Contents/Info.plist" "$WORK/ci-hard-link"
  list="$(own_brew_apps)"
  echo "$list"
  grep -Fx "root	/Applications/$app" <<< "$list" || fail 'the app is not listed'
  if grep -F 'Not Homebrew' <<< "$list"; then fail 'an app that Homebrew does not manage is listed'; fi
  own_brew_apps change | tee /dev/stderr | grep -F "skipped /Applications/$app"
  sudo rm "$WORK/ci-hard-link"
  zsh -fc 'source "$1"; own_brew_apps change' zsh "$ROOT/scripts/own-brew-apps.sh" | tee /dev/stderr | grep -Fx "changed /Applications/$app"
  [[ "$(own_brew_apps)" != *"/Applications/$app"* ]] || fail 'the app still belongs to another account'
  [[ "$(stat -f %Su "/Applications/$app/Contents/ci-link")" == "$(id -un)" ]] || fail 'the link kept its owner'
  [[ "$(stat -Lf %Su /etc/hosts)" == root && "$(stat -f %Su '/Applications/Not Homebrew.app')" == root ]] || fail 'something else changed owner'
  rm "/Applications/$app/Contents/ci-link"
  sudo rmdir "/Applications/Not Homebrew.app/Contents" "/Applications/Not Homebrew.app"
  installed | tee /dev/stderr | jq -e '.outdated and .upgradable'
  brew uninstall --cask "$cask"

  step 'HQ installs an app by its name'
  as_hq brew install "$cask" --json | tee /dev/stderr | jq -e --arg c "$cask" '.state == "applied" and .cask == $c'
  codesign --verify --deep "/Applications/$app"
  installed | jq -e '.outdated | not'
  brew uninstall --cask "$cask"
  # An app that Homebrew did not install stays.
  mkdir "/Applications/$app"
  if as_hq brew install "$cask" --json; then fail 'an app that Homebrew did not install was replaced'; fi
  rmdir "/Applications/$app"

  step 'HQ says why a name cannot be installed'
  if said="$(as_hq brew install perplexity 2>&1)"; then fail 'an app without a checksum was installed'; fi
  grep -F 'brew install --cask perplexity' <<< "$said" || fail "unclear: $said"
  if said="$(as_hq brew install agent-bot-no-such-name 2>&1)"; then fail 'a missing name was installed'; fi
  grep -F 'no package or app named agent-bot-no-such-name' <<< "$said" || fail "unclear: $said"

  step 'A package or app that an admin blocked is not installed'
  refused() { # NAME WORDS
    if said="$(as_hq brew install "$1" 2>&1)"; then fail "$1 was installed"; fi
    grep -F "$2" <<< "$said" || fail "unclear: $said"
  }
  if (cd / && sudo -u _agent-bot-hq -H "$MM" daemon block figlet); then fail 'the account HQ runs in changed the list'; fi
  "$MM" daemon block "$cask"
  "$MM" daemon block figlet
  refused "$cask" "An admin of this Mac blocked $cask"
  refused figlet 'An admin of this Mac blocked figlet'
  [[ ! -e "/Applications/$app" && ! -e "$P/Cellar/figlet" ]] || fail 'something was installed'
  "$MM" daemon unblock figlet
  as_hq brew install figlet
  brew uninstall figlet
  dep=''
  for formula in jp2a w3m lynx aalib; do
    dep="$(for d in $(brew deps --formula "$formula"); do [[ -e "$P/Cellar/$d" ]] || echo "$d"; done | sed -n 1p)"
    [[ -z "$dep" || -e "$P/Cellar/$formula" ]] || break
    dep=''
  done
  [[ -n "$dep" ]] || fail 'every formula in the list has its dependencies'
  "$MM" daemon block "$dep"
  refused "$formula" "$formula needs $dep, which an admin of this Mac blocked"
  [[ ! -e "$P/Cellar/$formula" ]] || fail 'something was installed'
  "$MM" daemon unblock "$dep"
  "$MM" daemon unblock "$cask"
  "$MM" daemon blocked --json | tee /dev/stderr | jq -e '(.blocked // "") == ""'

  step 'A profile turns off the updater of an app that HQ keeps up to date'
  id=''
  for cask in rectangle iina vlc; do
    brew install --cask "$cask" || continue
    id="$(installed | tee /dev/stderr | jq -r '.sparkle_id // empty')"
    [[ -z "$id" ]] || break
    brew uninstall --cask "$cask"
  done
  [[ -n "$id" ]] || fail 'no app in the list updates itself with Sparkle'
  updater_off() { curl -fsS -b "$WORK/cookies" "$UI/api/hq/app-updaters" | jq --arg n "$cask" '.apps[] | select(.name == $n) | .off'; }
  [[ "$(updater_off)" == false ]] || fail 'the updater is off before the profile'
  curl -fsS -b "$WORK/cookies" -o "$WORK/updaters.mobileconfig" "$UI/api/hq/app-updaters/profile"
  plutil -lint "$WORK/updaters.mobileconfig"
  # Only a person can approve a profile, so this puts its settings where macOS
  # puts those of an approved one.
  managed="/Library/Managed Preferences/$id.plist"
  python3 - "$WORK/updaters.mobileconfig" "$id" > "$WORK/managed.plist" <<'PY'
import plistlib, sys
profile = plistlib.load(open(sys.argv[1], 'rb'))
settings = profile['PayloadContent'][0]['PayloadContent'][sys.argv[2]]['Forced'][0]['mcx_preference_settings']
sys.stdout.buffer.write(plistlib.dumps(settings))
PY
  sudo install -d -m 755 "${managed%/*}"
  sudo install -m 644 "$WORK/managed.plist" "$managed"
  sudo killall cfprefsd || true
  [[ "$(updater_off)" == true ]] || fail 'HQ does not see that the updater is off'
  cat > "$WORK/forced.swift" <<'SWIFT'
import Foundation
let id = CommandLine.arguments[1] as CFString
for key in ["SUEnableAutomaticChecks", "SUAutomaticallyUpdate"] {
  let value = CFPreferencesCopyAppValue(key as CFString, id) as? Bool
  print(key, value.map(String.init) ?? "unset", CFPreferencesAppValueIsForced(key as CFString, id) ? "forced" : "free")
}
SWIFT
  swiftc -o "$WORK/forced" "$WORK/forced.swift"
  # The person cannot turn the updater back on.
  defaults write "$id" SUEnableAutomaticChecks -bool true
  "$WORK/forced" "$id" | tee /dev/stderr | grep -c 'false forced' | grep -Fx 2 || fail 'macOS does not enforce the settings'
  sudo rm "$managed"
  defaults delete "$id" || true
  sudo killall cfprefsd || true
  [[ "$(updater_off)" == false ]] || fail 'the updater stays off without the profile'
  brew uninstall --cask "$cask"

  step 'HQ updates a command-line tool that is a cask'
  cask=junie
  brew install --cask "$cask"
  make_old
  installed | tee /dev/stderr | jq -e '.outdated and .upgradable'
  as_hq brew upgrade --cask "$cask" --json | tee /dev/stderr | jq -e '.state == "applied"'
  installed | jq -e --arg v "$new" '.version == $v and (.outdated | not)'
  find "$P/bin" -type l -lname "$room/$new/*" | grep -q . || fail 'the tool is not linked'
  brew uninstall --cask "$cask"
fi

if [[ "$MACHINE_SRC" == published ]]; then
  step 'Machine stores secrets'
  for store in file keychain; do printf 'a secret' | "$MM" secret put "ci-$store" --store "$store"; done
  launchctl print "gui/$(id -u)/dev.qwts.agent-bot.keyd" | grep -E 'state =|last exit|runs =' || true
  crashes

  step 'The web UI is in the package and signs in'
  link="$("$HQ" ui --json | jq -r .sign_in_url)"
  curl -fsSL -c "$WORK/cookies" -b "$WORK/cookies" "$link" > "$WORK/page"
  grep -qi '<html' "$WORK/page" || fail 'the web UI page did not load'
  curl -fsS -b "$WORK/cookies" "${link%%/auth*}/api/web/devices" | jq -e '.devices[0].machine == "reported"'
fi

step 'Setup is safe to run again'
saved_port() { plutil -extract EnvironmentVariables.AGENT_BOT_HQ_UI_PORT raw /Library/LaunchDaemons/ai.true-line.agent-bot-hq-core.plist; }
AGENT_BOT_HQ_UI_PORT=8100 "$HQ" setup --json | jq -e '.machine == "reported"'
[[ "$(saved_port)" == 8100 ]] || fail 'the web UI port was not saved'
machine_label=ai.true-line.agent-bot-machine
[[ -e "/Library/LaunchDaemons/$machine_label.plist" ]] || machine_label=dev.qwts.agent-machine
machine_pid() { sudo launchctl print "system/$machine_label" | awk '$1 == "pid" { print $3; exit }'; }
old="$(machine_pid)"
"$HQ" setup --json | jq -e '.machine == "reported"'
[[ -n "$old" && "$(machine_pid)" != "$old" ]] || fail 'setup did not restart Machine'
[[ "$(saved_port)" == 8100 ]] || fail 'setup forgot the web UI port'
for _ in $(seq 30); do curl -s -o /dev/null http://127.0.0.1:8100/ && break; sleep 1; done
curl -s -o /dev/null http://127.0.0.1:8100/ || fail 'the web UI is not on the saved port'
# HQ 0.1.0 needs to be told the port; without it, ui serves the UI itself and waits.
if [[ "$MACHINE_SRC" == published ]]; then port=(--port 8100); else port=(); fi
"$HQ" ui ${port[@]+"${port[@]}"} --json | jq -e '.url == "http://127.0.0.1:8100/"'
if [[ "$(stat -f %u /dev/console)" != "$(id -u)" ]]; then
  step 'The link stays usable when this account cannot open a browser on the desktop'
  "$HQ" ui ${port[@]+"${port[@]}"} > "$WORK/ui" 2>&1 || { cat "$WORK/ui"; fail 'ui quit because no browser opened'; }
  grep -q 'http://127.0.0.1:8100/auth?token=' "$WORK/ui" && grep 'Could not open a browser' "$WORK/ui"
fi
if [[ "$MACHINE_SRC" != published ]]; then
  step 'Settings change for the person at the desktop, through their login helper'
  person="$(stat -f %Su /dev/console)" uid="$(stat -f %u /dev/console)"
  helper="gui/$uid/ai.true-line.agent-bot-hq-session"
  as_person() { (cd / && sudo launchctl asuser "$uid" sudo -H -u "$person" "$@"); }
  sudo launchctl print "$helper" | grep -E 'state =|pid =' || fail "the helper is not in ${person}'s login"
  UI=http://127.0.0.1:8100
  curl -fsS -o /dev/null -c "$WORK/cookies" "$("$HQ" ui --json | jq -r .sign_in_url)"
  csrf="$(curl -fsS -b "$WORK/cookies" "$UI/api/web/session" | jq -r .csrf)"
  setting="$UI/api/hq/settings/defaults?domain=com.apple.dock&key=agent-bot-ci-probe"
  post() { curl -fsS -b "$WORK/cookies" -H "Origin: $UI" -H "X-CSRF-Token: $csrf" -d "$2" "$UI/api/hq/settings/$1"; }
  for _ in $(seq 30); do curl -fs -o /dev/null -b "$WORK/cookies" "$setting" && break; sleep 1; done
  curl -sS -b "$WORK/cookies" "$setting" | jq -e '.exists == false'
  post defaults '{"domain":"com.apple.dock","key":"agent-bot-ci-probe","type":"float","value":"0.25"}' | jq -e '.state == "written"'
  [[ "$(as_person defaults read com.apple.dock agent-bot-ci-probe)" == 0.25 ]] || fail "${person}'s setting did not change"
  old="$(pgrep -u "$uid" -x Dock)"
  post relaunch '{"app":"Dock"}' | jq -e '.state == "relaunched"'
  for _ in $(seq 30); do new="$(pgrep -u "$uid" -x Dock || true)"; [[ -n "$new" && "$new" != "$old" ]] && break; sleep 1; done
  [[ -n "$new" && "$new" != "$old" ]] || fail "${person}'s Dock did not restart"
  if [[ "$uid" != "$(id -u)" ]]; then
    if defaults read com.apple.dock agent-bot-ci-probe 2>/dev/null; then fail 'the setting changed for the Homebrew owner too'; fi
    step 'Without the helper, settings of another account are refused'
    sudo launchctl bootout "$helper"
    for _ in $(seq 30); do sudo launchctl print "$helper" >/dev/null 2>&1 || break; sleep 1; done
    curl -sS -b "$WORK/cookies" "$setting" | jq -e '.error == "other_account"'
    sudo launchctl bootstrap "gui/$uid" /Library/LaunchAgents/ai.true-line.agent-bot-hq-session.plist
  fi
  as_person defaults delete com.apple.dock agent-bot-ci-probe
fi
no_helper() { ! sudo launchctl print "gui/$(stat -f %u /dev/console)/ai.true-line.agent-bot-hq-session" >/dev/null 2>&1 || fail 'the login helper is still loaded'; }

step 'Removing HQ alone leaves nothing of HQ, and Machine running'
if echo no | "$HQ" uninstall; then fail 'removed HQ without agreement'; fi
echo remove | "$HQ" uninstall
no_helper
# What is Machine's stays: its own names, its state directory, and the tap,
# which holds HQ's formula too.
not_machine() { grep -vE 'managed-machine|agent-machine|agent-bot-machine|keyd|/\.local/state/agent-bot$|/Library/Taps/' || true; }
ours | not_machine > "$WORK/now"
if comm -13 <(not_machine < "$WORK/before") "$WORK/now" | grep .; then fail 'HQ left something behind'; fi
"$MM" system-daemon status --json | jq -e '.. | .state? // empty | select(. == "running")'

if [[ "$MACHINE_SRC" != published ]]; then
  step 'Setup clears what an HQ without its account left, after a yes'
  brew install "$TAP/agent-bot-hq"
  sudo dscl . -create /Groups/_agent-bot-hq
  gid=399 # macOS refuses an id that another group has
  while dscl . -list /Groups PrimaryGroupID | awk -v id="$gid" '$NF == id { used = 1 } END { exit !used }'; do gid=$((gid - 1)); done
  sudo dscl . -create /Groups/_agent-bot-hq PrimaryGroupID "$gid"
  "$HQ" setup --json < /dev/null | jq -e '.machine == "reported"' # a group alone holds nothing to ask about
  sudo dscl . -delete /Users/_agent-bot-hq
  if echo no | "$HQ" setup; then fail 'setup went on without agreement'; fi
  sudo test -e /var/agent-bot-hq/.agent-bot-hq/machine.pub || fail 'setup deleted the keys without agreement'
  echo yes | "$HQ" setup
  as_hq machine status --json | jq -e '.machine.state == "reported"'

  step 'Setup gives Machine a new key when the old private key is gone, after a yes'
  channel=$P/var/agent-machine
  sudo "$MM" system-daemon uninstall
  cp "$channel/daemon.pub" "$WORK/old.pub"
  rm -rf "$HOME/.config/agent-machine"
  if echo no | "$HQ" setup; then fail 'setup went on without agreement'; fi
  cmp "$channel/daemon.pub" "$WORK/old.pub" || fail 'setup changed the key without agreement'
  echo yes | "$HQ" setup
  if cmp -s "$channel/daemon.pub" "$WORK/old.pub"; then fail 'the old key is still in use'; fi
  as_hq machine status --json | jq -e '.machine.state == "reported"'
  echo remove | "$HQ" uninstall
fi

step 'HQ comes back with a new key'
brew install "$TAP/agent-bot-hq"
"$HQ" setup --json | jq -e '.machine == "reported"'
as_hq machine status --json | jq -e '.machine.state == "reported"'

step 'Remove everything'
echo remove | "$MM" uninstall --all
no_helper
ours > "$WORK/after"
if comm -13 "$WORK/before" "$WORK/after" | grep .; then fail 'the removal left something behind'; fi
# The installer asks Homebrew to trust the tap, which a file's name won't show.
if { grep -rl "$TAP" "$HOME/.homebrew" "$HOME/.config/homebrew" "$P/etc" 2>/dev/null || true; } | grep .; then fail 'Homebrew still names the tap'; fi
brew list --versions hello || fail 'the package installed on request was removed'
echo PASS
