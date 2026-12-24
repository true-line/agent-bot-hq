// The software catalog HQ hands Machine. Machine installs only what is in
// the catalog it holds, and it accepts a catalog only inside a request signed
// by the paired HQ, signed again by a catalog key (agent-bot-machine
// internal/daemon/catalog_envelope.go, format agent-bot-catalog/1). Machine
// keeps the catalog in memory, so HQ delivers it before each plan.
//
// HQ is a pass-through: a local request adds one Homebrew formula to the
// catalog it delivers. Machine still decides whether to run it.
import { createHash, sign } from 'node:crypto';

export const CATALOG_FORMAT = 'agent-bot-catalog/1';
const FORMULA = /^[a-z0-9][a-z0-9@._+-]{0,127}(\/[a-z0-9][a-z0-9._+-]{0,127}){0,2}$/;

export function validFormula(name) {
  return typeof name === 'string' && FORMULA.test(name);
}

// Machine's item name is a plain catalog name; a tap-qualified formula keeps
// its last segment as the name.
// options: ["upgrade"] lets the plan ask for an upgrade of an installed one.
export function brewItem(formula, options = []) {
  if (!validFormula(formula)) throw new Error(`"${formula}" is not a Homebrew formula name`);
  return { name: formula.split('/').pop(), options, targets: ['global'], provider: 'brew', formula };
}

// A Homebrew app (cask) to upgrade or install. It names no signer: Machine
// keeps an installed app with the team that signed it, and wants a new one
// notarized by Apple.
export function caskItem(token, action = 'upgrade') {
  if (!validCask(token)) throw new Error(`"${token}" is not a Homebrew cask name`);
  return { name: token, options: [action], targets: ['global'], provider: 'brew', cask: token };
}

export const validCask = (name) => validFormula(name) && !name.includes('/');

export const keyId = (raw) => createHash('sha256').update(raw).digest('hex').slice(0, 16);

export function signedBytes(id, version, issuedAt, catalog) {
  const sum = createHash('sha256').update(catalog).digest('hex');
  return Buffer.from(`${CATALOG_FORMAT}\n${id}\n${version}\n${issuedAt}\n${sum}\n`);
}

// One catalog delivery: the catalog key, its floor and the signed envelope.
// Versions are milliseconds, so each delivery is newer than the last.
export function catalogDelivery(items, catalogKey, { now = Date.now } = {}) {
  const ms = now();
  const version = ms;
  const issuedAt = Math.floor(ms / 1000);
  const doc = Buffer.from(JSON.stringify({ items, version: 1 }));
  const id = keyId(catalogKey.publicKey);
  const sig = sign(null, signedBytes(id, version, issuedAt, doc), catalogKey.privateKey);
  return {
    catalog_key: { public_key: `ed25519:${catalogKey.publicKey.toString('base64')}`, key_id: id },
    envelope: { format: CATALOG_FORMAT, key_id: id, version, issued_at: issuedAt,
      catalog: doc.toString('base64'), sig: sig.toString('base64') },
  };
}
