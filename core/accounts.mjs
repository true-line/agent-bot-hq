// The accounts an admin lets use the local UI, besides the Homebrew owner:
// normally the one at the desktop, which asks for changes that the owner
// makes. The list is a file in HQ's own home, so the accounts on it cannot
// change it, and removing HQ removes it. Only the command line edits it.
import { execFileSync } from 'node:child_process';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensureHome } from './keys.mjs';

const NAME = /^[A-Za-z][A-Za-z0-9._-]{0,63}$/;
const file = (home) => join(home, 'ui-accounts.json');

export function accountUid(name, exec = execFileSync) {
  if (!NAME.test(name)) return null;
  try {
    const uid = exec('/usr/bin/id', ['-u', name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    return /^\d+$/.test(uid) ? Number(uid) : null;
  } catch { return null; }
}

export function uiAccounts(home) {
  let text;
  try { text = readFileSync(file(home), 'utf8'); } catch (e) { if (e.code === 'ENOENT') return []; throw e; }
  return JSON.parse(text).accounts;
}

function save(home, accounts) {
  const path = file(ensureHome(home));
  writeFileSync(`${path}.new`, JSON.stringify({ accounts }), { mode: 0o600 });
  renameSync(`${path}.new`, path);
  return accounts;
}

export function allowAccount(home, name, uidOf = accountUid) {
  const uid = uidOf(name);
  if (uid === null) throw new Error(`there is no account named ${name} on this Mac`);
  if (uid < 500) throw new Error(`${name} is not a person's account`);
  return save(home, [...uiAccounts(home).filter((a) => a.name !== name), { name, uid }]);
}

export function disallowAccount(home, name) {
  const accounts = uiAccounts(home);
  if (!accounts.some((a) => a.name === name)) throw new Error(`${name} is not on the list`);
  return save(home, accounts.filter((a) => a.name !== name));
}

// macOS gives a deleted account's number to the next new one, so an entry
// counts only while its name still has that number.
export const uiAccountUids = (home, uidOf = accountUid) => uiAccounts(home).filter((a) => uidOf(a.name) === a.uid).map((a) => a.uid);
