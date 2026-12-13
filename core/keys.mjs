// HQ's own Ed25519 keys, kept as 32-byte seeds in HQ's home (0700, files
// 0600). The channel key signs requests to Machine and is the key Machine
// pins at pairing. The catalog key signs the software catalog HQ hands
// Machine. Both stay in HQ's account: with Machine installed that is the
// _agent-bot-hq service account, so agents in other accounts can't read them.
import { createHash, createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, lstatSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');

export function hqHome(env = process.env) {
  return env.AGENT_BOT_HQ_HOME || join(homedir(), '.agent-bot-hq');
}

// Create HQ's home at 0700, or check that an existing one is a private
// directory owned by this account.
export function ensureHome(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  if (!st.isDirectory()) throw new Error(`${dir} is not a directory`);
  if (process.getuid && st.uid !== process.getuid()) throw new Error(`${dir} belongs to another account`);
  if ((st.mode & 0o077) !== 0) chmodSync(dir, 0o700);
  return dir;
}

function readSeed(path) {
  let st;
  try { st = lstatSync(path); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  if (!st.isFile()) throw new Error(`${path} is not a regular file`);
  if ((st.mode & 0o077) !== 0) throw new Error(`${path} is readable by other accounts; expected mode 0600`);
  const seed = readFileSync(path);
  if (seed.length !== 32) throw new Error(`${path} is not a 32-byte Ed25519 seed`);
  return seed;
}

function writeSeed(path, seed) {
  const fd = openSync(path, 'wx', 0o600);
  try { writeSync(fd, seed); } finally { closeSync(fd); }
}

export function keyFromSeed(seed) {
  const der = Buffer.concat([PKCS8, seed]);
  try {
    const privateKey = createPrivateKey({ key: der, type: 'pkcs8', format: 'der' });
    const raw = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(SPKI.length);
    return { privateKey, publicKey: Buffer.from(raw) };
  } finally { der.fill(0); }
}

export function publicKeyFromRaw(raw) {
  return createPublicKey({ key: Buffer.concat([SPKI, raw]), type: 'spki', format: 'der' });
}

// Load a named key, creating it on first use.
export function loadKey(dir, name) {
  ensureHome(dir);
  const path = join(dir, `${name}.key`);
  let seed = readSeed(path);
  if (!seed) {
    seed = randomBytes(32);
    try { writeSeed(path, seed); } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      seed = readSeed(path);
    }
  }
  try { return keyFromSeed(seed); } finally { seed.fill(0); }
}

export const fingerprint = (raw) => createHash('sha256').update(raw).digest('hex');
