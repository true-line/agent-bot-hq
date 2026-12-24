// Turns off the updaters built into apps that HQ keeps up to date, the way a
// managed Mac does it: with a configuration profile. macOS lets nobody but a
// person install one, so HQ only makes the file and sees whether its settings
// are in force. Removing the profile turns the updaters back on.
//
// Covered are apps that update themselves with Sparkle, because they all read
// the same two settings. Machine names them, and only when it can upgrade
// them itself, so that no app is left without updates.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';

const PROFILE_ID = 'ai.true-line.agent-bot-hq.app-updaters';
const OFF = ['SUEnableAutomaticChecks', 'SUAutomaticallyUpdate'];
export const MANAGED = '/Library/Managed Preferences';
const DOMAIN = /^[A-Za-z0-9][A-Za-z0-9.-]{0,154}$/;

export const updaterApps = (packages) => packages
  .filter((p) => p.kind === 'cask' && DOMAIN.test(p.sparkle_id ?? ''))
  .map((p) => ({ name: p.name, id: p.sparkle_id }));

// Whether macOS enforces both settings for an app. dir holds what installed
// profiles enforce for the whole Mac, one file for each app.
export function updaterOff(id, { dir = MANAGED, exec = execFileSync } = {}) {
  const path = join(dir, `${id}.plist`);
  if (!existsSync(path)) return false;
  try {
    return OFF.every((key) => exec('/usr/bin/plutil', ['-extract', key, 'raw', '-o', '-', path], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() === 'false');
  } catch { return false; }
}

// A UUID that stays the same for the same list of apps.
function uuid(text) {
  const h = createHash('sha256').update(text).digest('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`.toUpperCase();
}

export function updaterProfile(ids) {
  const list = [...new Set(ids)].filter((id) => DOMAIN.test(id)).sort();
  const settings = OFF.map((key) => `<key>${key}</key><false/>`).join('');
  const apps = list.map((id) => `
        <key>${id}</key>
        <dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict>${settings}</dict></dict></array></dict>`).join('');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadIdentifier</key><string>${PROFILE_ID}</string>
  <key>PayloadUUID</key><string>${uuid(`profile ${list.join(' ')}`)}</string>
  <key>PayloadScope</key><string>System</string>
  <key>PayloadDisplayName</key><string>Agent-Bot HQ: app updates</string>
  <key>PayloadDescription</key><string>Turns off the built-in updaters of ${list.length} apps that Agent-Bot HQ keeps up to date. Remove this profile to turn them back on.</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.ManagedClient.preferences</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>${PROFILE_ID}.settings</string>
      <key>PayloadUUID</key><string>${uuid(`settings ${list.join(' ')}`)}</string>
      <key>PayloadDisplayName</key><string>App updaters</string>
      <key>PayloadContent</key>
      <dict>${apps}
      </dict>
    </dict>
  </array>
</dict>
</plist>
`;
}
