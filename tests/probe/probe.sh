#!/bin/bash
# Disposable macOS runner only.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1
sw_vers
brew update >/dev/null 2>&1; brew list node >/dev/null 2>&1 || brew install node >/dev/null 2>&1; brew upgrade node >/dev/null 2>&1
N=/opt/homebrew/opt/node
ls -la $N/bin/node $N/lib | head -20; $N/bin/node --version; otool -L $N/bin/node | head; codesign -dv $N/bin/node 2>&1 | grep -E 'Identifier|Signature'
R="/Library/Application Support/abprobe"
sudo mkdir -p "$R"
cat > /tmp/p.mjs <<'J'
import http from 'node:http';
import { execFileSync } from 'node:child_process';
console.log(process.version, process.execPath, process.argv.join('|'), execFileSync('/bin/echo', ['child ok']).toString().trim());
new Function('return 1')(); await fetch('http://127.0.0.1:1').catch(() => {});
http.createServer((q, s) => s.end('x')).listen(0, '127.0.0.1');
J
sudo cp /tmp/p.mjs "$R/p.mjs"
printf '#!/bin/sh\nexec %s/bin/node "$@"\n' $N > /tmp/s; sudo install -m 755 /tmp/s "$R/Agent-Bot Script"
sudo ln -s $N/bin/node "$R/Agent-Bot Symlink"
cc -O2 -Wall -o /tmp/l "$here/launcher.c"
sudo install -m 755 /tmp/l "$R/Agent-Bot Launch"
sudo install -m 755 /tmp/l "$R/Agent-Bot HQ Login Helper"
app="$R/Agent-Bot Bundle.app"
sudo mkdir -p "$app/Contents/MacOS"; sudo install -m 755 /tmp/l "$app/Contents/MacOS/Agent-Bot InApp"
cat > /tmp/Info.plist <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>ai.true-line.probe-bundle</string>
<key>CFBundleName</key><string>Agent-Bot BundleName</string>
<key>CFBundleDisplayName</key><string>Agent-Bot BundleName</string>
<key>CFBundleExecutable</key><string>Agent-Bot InApp</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSUIElement</key><true/>
</dict></plist>
P
sudo cp /tmp/Info.plist "$app/Contents/Info.plist"; sudo codesign -f -s - "$app"
LS=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
sudo $LS -f "$app"; $LS -f "$app"

# One team's signed command line tool, and its app, as a stand-in for ours.
brew install --cask 1password-cli >/dev/null 2>&1; OP="$(readlink -f /opt/homebrew/bin/op)"
brew fetch --cask 1password >/dev/null 2>&1; z="$(brew --cache --cask 1password)"; ls -la "$z"
mkdir /tmp/op; ditto -x -k "$z" /tmp/op; ls /tmp/op
sudo cp "$OP" "$R/op"; codesign -dv --verbose=2 "$R/op" 2>&1 | grep -E 'Team|Authority|Identifier'
sudo mv /tmp/op/1Password.app "$R/"; BID="$(defaults read "$R/1Password.app/Contents/Info" CFBundleIdentifier)"; echo "$BID"

job() { # kind label user assoc program args...
  local kind=$1 label=$2 user=$3 assoc=$4; shift 4
  local f="/Library/$kind/$label.plist"
  { echo '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
    echo "<key>Label</key><string>$label</string><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>30</integer>"
    [[ -z "$user" ]] || echo "<key>UserName</key><string>$user</string>"
    [[ -z "$assoc" ]] || echo "<key>AssociatedBundleIdentifiers</key><string>$assoc</string>"
    echo "<key>StandardErrorPath</key><string>/tmp/$label.log</string><key>StandardOutPath</key><string>/tmp/$label.log</string><key>ProgramArguments</key><array>"
    for a in "$@"; do echo "<string>$a</string>"; done
    echo '</array></dict></plist>'; } > /tmp/j
  sudo install -m 644 -o root -g wheel /tmp/j "$f"
  if [[ $kind == LaunchDaemons ]]; then sudo launchctl bootstrap system "$f"; else sudo launchctl bootstrap "gui/$(id -u)" "$f"; fi
}
A=ai.true-line.probe
job LaunchDaemons $A.node runner '' $N/bin/node "$R/p.mjs" node
job LaunchDaemons $A.script runner '' "$R/Agent-Bot Script" "$R/p.mjs" script
job LaunchDaemons $A.symlink runner '' "$R/Agent-Bot Symlink" "$R/p.mjs" symlink
job LaunchDaemons $A.launch _www '' "$R/Agent-Bot Launch" "$R/p.mjs" launch
job LaunchDaemons $A.inapp _www "ai.true-line.probe-bundle" "$app/Contents/MacOS/Agent-Bot InApp" "$R/p.mjs" inapp
job LaunchAgents $A.helper '' '' "$R/Agent-Bot HQ Login Helper" "$R/p.mjs" helper
job LaunchDaemons $A.op-plain '' '' "$R/op" --version
job LaunchDaemons $A.op-unregistered '' "$BID" "$R/op" --version
sleep 5
sudo $LS -f "$R/1Password.app"
job LaunchDaemons $A.op-rootreg '' "$BID" "$R/op" --version
sleep 5
$LS -f "$R/1Password.app"
job LaunchDaemons $A.op-userreg '' "$BID" "$R/op" --version
sleep 10
echo '=== output'; for f in /tmp/$A.*.log; do echo "$f: $(head -c 400 "$f")"; done
echo '=== processes'; ps -axo pid,user,ucomm,comm | grep -iE 'node|agent-bot' | grep -v grep
for p in $(pgrep -f p.mjs); do swift - "$p" <<'W'
import Darwin
let p = Int32(CommandLine.arguments[1])!
var b = [CChar](repeating: 0, count: 256); proc_name(p, &b, 256)
print(p, "proc_name:", String(cString: b))
W
done
echo '=== btm'; sudo sfltool dumpbtm > /tmp/btm.txt 2>&1; grep -nE 'Records for UID|^ #|Name:|Type:|Identifier:|URL:|Assoc|Team|Parent|Executable|Disposition' /tmp/btm.txt | grep -v '(null)' | head -250
sudo log show --last 5m --style compact --predicate 'process == "backgroundtaskmanagementd"' 2>/dev/null | grep -iE 'assoc|team|probe' | head -40
echo '=== screens'
mkdir -p /tmp/shots
defaults write com.apple.ActivityMonitor ShowCategory -int 100
defaults write com.apple.ActivityMonitor SortColumn -string Command
defaults write com.apple.ActivityMonitor SortDirection -int 1
open 'x-apple.systempreferences:com.apple.LoginItems-Settings.extension'; sleep 12
osascript -e 'tell application "System Events" to tell process "System Settings" to set size of window 1 to {720, 1000}' || true
sleep 2; screencapture -x /tmp/shots/settings.png
osascript -e 'tell application "System Events" to key code 119' || true; sleep 2; screencapture -x /tmp/shots/settings2.png
killall 'System Settings'; open -a 'Activity Monitor'; sleep 12; screencapture -x /tmp/shots/activity.png
ls -la /tmp/shots
