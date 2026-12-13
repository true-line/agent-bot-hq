// HQ's link to Harbor (agents.true-line.ai). HQ enrolls this Mac as a
// device with the device-code grant, then calls in with a short-lived
// sender-constrained token so Harbor keeps the device marked active.
//
// The device key is a P-256 key file in HQ's home (v1: HQ's own service
// account; a Machine-held key is post-v1). Enrollment reuses hq/enrollment.mjs
// and hq/signer.mjs. Every authenticated reply must carry Harbor's Ed25519
// signature over its status, body digest and this request's nonce, checked
// against the release pin in governance/server-keys.json.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { join } from 'node:path';
import { createEnrollment, DEFAULT_IDENTITY_SERVICE, GRANT_JWT_BEARER } from '../hq/enrollment.mjs';
import { releaseServerKeys, signatureBytes } from '../hq/identity-service.mjs';
import { createSigner, softwareKeyBackend } from '../hq/signer.mjs';

export const HQ_HARNESS = 'agent-bot-hq';
const WHOAMI = '/api/daemon/whoami';
const TIMEOUT_MS = 20_000;
const MAX_BODY = 256 * 1024;
const b64url = (v) => Buffer.from(v).toString('base64url');

export function createHarbor({ home, server = DEFAULT_IDENTITY_SERVICE, fetchImpl = globalThis.fetch,
  keySet, clock = { now: () => Date.now() }, sleep } = {}) {
  const signer = createSigner({ home, backend: softwareKeyBackend({ dir: join(home, 'signer') }), clock });
  const enrollment = createEnrollment({ home, signer, server, fetchImpl, clock, ...(sleep && { sleep }) });
  const keys = keySet ?? releaseServerKeys(server);

  function ensureKey() {
    if (!signer.report().available) signer.createKey();
  }

  // One request whose reply must be signed by a pinned Harbor key for `jti`.
  async function signedRequest(path, init, jti) {
    const res = await fetchImpl(`${server}${path}`, { ...init, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
    const bytes = Buffer.from(await res.arrayBuffer());
    if (bytes.length > MAX_BODY) throw new Error(`Harbor answered ${path} with too much data`);
    const now = clock.now();
    const key = keys.find((k) => k.kid === res.headers.get('agent-bot-key-id'));
    const sig = res.headers.get('agent-bot-signature') ?? '';
    if (!key || key.status === 'retired' || now < Date.parse(key.notBefore) || now >= Date.parse(key.notAfter)
      || res.headers.get('agent-bot-request-jti') !== jti || Buffer.from(sig, 'base64url').length !== 64
      || !verify(null, signatureBytes(res.status, bytes, jti), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' }),
        Buffer.from(sig, 'base64url'))) {
      throw new Error(`Harbor's reply to ${path} is not signed by a pinned Harbor key`);
    }
    let body;
    try { body = JSON.parse(bytes.toString('utf8')); } catch { throw new Error(`Harbor's reply to ${path} is not JSON`); }
    if (body?.error === 'device_revoked' || body?.error_description === 'device_revoked') {
      enrollment.markRevoked('device_revoked');
      throw new Error('Harbor revoked this device. Run `agent-bot-hq connect --force` to enroll again.');
    }
    return { status: res.status, body };
  }

  // A fresh DPoP key per token: the token is bound to it through cnf.jwk.
  async function accessToken() {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const { kty, crv, x, y } = publicKey.export({ format: 'jwk' });
    const ephemeralJwk = { kty, crv, x, y };
    const assertion = await enrollment.assertion({ ephemeralJwk });
    const jti = JSON.parse(Buffer.from(assertion.split('.')[1], 'base64url')).jti;
    const out = await signedRequest('/oauth/token', {
      method: 'POST', headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: GRANT_JWT_BEARER, assertion }).toString(),
    }, jti);
    if (out.status !== 200 || out.body?.token_type !== 'DPoP' || typeof out.body.access_token !== 'string') {
      throw new Error(`Harbor refused an access token: ${out.body?.error ?? `HTTP ${out.status}`}`);
    }
    return { token: out.body.access_token, privateKey, ephemeralJwk };
  }

  function dpopProof({ privateKey, ephemeralJwk, token }, method, path, jti) {
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: ephemeralJwk };
    const ath = createHash('sha256').update(token).digest('base64url');
    const claims = { jti, htm: method, htu: server + path, iat: Math.floor(clock.now() / 1000), ath };
    const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
    return `${input}.${b64url(sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`;
  }

  return {
    server,
    // Starts the grant and returns the code the owner approves in Harbor.
    async connect({ force = false, deviceName } = {}) {
      ensureKey();
      return enrollment.enroll({ harnesses: [HQ_HARNESS], force, ...(deviceName && { device_name: deviceName }) });
    },
    // Resolves once the owner approved or the grant failed.
    waitForApproval: () => enrollment.settled(),
    status() {
      const p = enrollment.progress();
      return { server, enrolled: Boolean(p.device_id) && !p.revoked_at, ...p };
    },
    // Calls in to Harbor. Harbor updates the device's last_seen on every
    // authenticated daemon call, which is what shows the Mac as active.
    async checkIn() {
      const access = await accessToken();
      const jti = randomBytes(24).toString('base64url');
      const out = await signedRequest(WHOAMI, {
        method: 'GET', headers: { accept: 'application/json', authorization: `DPoP ${access.token}`, DPoP: dpopProof(access, 'GET', WHOAMI, jti) },
      }, jti);
      if (out.status !== 200 || typeof out.body?.device?.id !== 'string') throw new Error(`Harbor check-in failed: ${out.body?.error ?? `HTTP ${out.status}`}`);
      return { device: out.body.device, server_time: out.body.server_time };
    },
  };
}
