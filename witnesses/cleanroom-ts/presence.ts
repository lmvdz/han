// Clean-room P-18 passkey presence (DECISIONS-g2): the assertion's shape, its challenge and its verification.
import { createHash, createPublicKey, verify } from "node:crypto";
import { jcs } from "./wire.js";

type A = any;
export const PASSKEY_ALG = "webauthn-es256";
const B64 = /^[A-Za-z0-9_-]*$/;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

const sha = (b: Uint8Array) => new Uint8Array(createHash("sha256").update(b).digest());
const enc = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const big = (b: Uint8Array) => b.length === 0 ? 0n : BigInt("0x" + Buffer.from(b).toString("hex"));

/** Canonical base64url (§2), or null. */
export function b64d(s: unknown): Uint8Array | null {
  if (typeof s !== "string" || !B64.test(s) || s.length % 4 === 1) return null;
  const raw = new Uint8Array(Buffer.from(s, "base64url"));
  return enc(raw) === s ? raw : null;
}

/** G4: 2 to 32 own challenges (canonical base64url of 32 bytes), strictly ascending. */
function badBatch(b: A): boolean {
  if (!Array.isArray(b) || b.length < 2 || b.length > 32) return true;
  for (let i = 0; i < b.length; i++) {
    const d = b64d(b[i]);
    if (!d || d.length !== 32 || (i > 0 && !(b[i - 1] < b[i]))) return true;
  }
  return false;
}

/** G4: sha256("han-presence-batch-v1\n" ‖ JCS(batch)), what one assertion signs for every entry of a grouped approval. */
export function batchChallenge(batch: string[]): Uint8Array {
  return sha(Buffer.concat([Buffer.from("han-presence-batch-v1\n"), Buffer.from(jcs(batch), "utf8")]));
}

/** han.ts Presence: canonical base64url of 37–1024, 1–1024 and 1–72 bytes. */
export function badPresence(p: A, isKeyId: (x: unknown) => boolean): string | null {
  if (typeof p !== "object" || p === null || Array.isArray(p)) return "presence";
  const keys = Object.keys(p).filter((k) => k !== "batch").sort().join(",");
  if (keys !== "authenticatorData,clientDataJSON,keyId,signature" || !isKeyId(p.keyId)) return "presence fields";
  if ("batch" in p && badBatch(p.batch)) return "presence.batch";
  const ad = b64d(p.authenticatorData), cd = b64d(p.clientDataJSON), sig = b64d(p.signature);
  if (!ad || ad.length < 37 || ad.length > 1024) return "presence.authenticatorData";
  if (!cd || cd.length < 1 || cd.length > 1024) return "presence.clientDataJSON";
  if (!sig || sig.length < 1 || sig.length > 72) return "presence.signature";
  return null;
}

export const isPasskey = (k: A) => k?.alg === PASSKEY_ALG;
/** P-18: a human whose profile holds a passkey, valid or revoked. */
export const passkeyBound = (view: A) => !!view && view.actorKind === "human" && Object.values(view.keys ?? {}).some(isPasskey);
const PRESENCE_KINDS = ["effect.approve", "policy.set", "space.move", "agent.unguard", "member.set", "key.add", "key.revoke"];
export function needsPresence(e: A, view: A): boolean {
  const b = e.body;
  if (e.kind === "member.set" && b.actor === e.author && b.role === "none") return false;
  return PRESENCE_KINDS.includes(e.kind) && passkeyBound(view);
}

/** sha256("han-presence-v1\n" ‖ JCS(entry minus sig, its body's presence replaced by {keyId})); a vector's `id` is left out. */
export function challenge(e: A): Uint8Array {
  const x: A = {};
  for (const k of Object.keys(e)) if (k !== "sig" && k !== "id") x[k] = e[k];
  x.body = { ...e.body, presence: { keyId: e.body.presence.keyId } };
  return sha(Buffer.concat([Buffer.from("han-presence-v1\n"), Buffer.from(jcs(x), "utf8")]));
}

/** Strict DER: SEQUENCE of two minimal positive INTEGERs, short lengths, nothing after. */
function parseDer(sig: Uint8Array): [bigint, bigint] | null {
  if (sig.length < 8 || sig[0] !== 0x30 || sig[1] !== sig.length - 2 || sig[1] >= 0x80) return null;
  const out: bigint[] = [];
  let i = 2;
  for (let n = 0; n < 2; n++) {
    if (i + 2 > sig.length || sig[i] !== 0x02) return null;
    const len = sig[i + 1];
    if (len === 0 || len >= 0x80 || i + 2 + len > sig.length) return null;
    const v = sig.subarray(i + 2, i + 2 + len);
    if (v[0] & 0x80) return null;
    if (len > 1 && v[0] === 0 && !(v[1] & 0x80)) return null;
    out.push(big(v));
    i += 2 + len;
  }
  return i === sig.length ? [out[0], out[1]] : null;
}

function onCurve(pk: Uint8Array): boolean {
  if (pk.length !== 65 || pk[0] !== 4) return false;
  const x = big(pk.subarray(1, 33)), y = big(pk.subarray(33));
  if (x >= P || y >= P) return false;
  return ((y * y - (x * x * x - 3n * x + B)) % P + P) % P === 0n;
}

/** null if `p` is an assertion by the passkey `key` ({publicKey, rpId}) over `chal`; else why not. */
export function verifyPresence(key: A, chal: Uint8Array, p: A): string | null {
  const pk = b64d(key.publicKey), ad = b64d(p.authenticatorData)!, cd = b64d(p.clientDataJSON)!, sig = b64d(p.signature)!;
  if (!pk || !onCurve(pk)) return "the passkey's public key is not a P-256 point";
  if (Buffer.compare(Buffer.from(ad.subarray(0, 32)), Buffer.from(sha(Buffer.from(key.rpId, "ascii")))) !== 0) return "authenticatorData is for another rpId";
  if (!(ad[32] & 0x01)) return "the user was not present (UP)";
  if (!(ad[32] & 0x04)) return "the user was not verified (UV)";
  const prefix = Buffer.from(`{"type":"webauthn.get","challenge":"${enc(chal)}"`, "ascii");
  if (cd.length < prefix.length || Buffer.compare(Buffer.from(cd.subarray(0, prefix.length)), prefix) !== 0) return "clientDataJSON is not a webauthn.get over this entry";
  const rs = parseDer(sig);
  if (!rs) return "signature is not strict DER";
  const [r, s] = rs;
  if (r < 1n || r >= N || s < 1n || s >= N) return "signature out of range";
  if (s > (N - 1n) / 2n) return "signature is not low-S";
  const jwk = { kty: "EC", crv: "P-256", x: enc(pk.subarray(1, 33)), y: enc(pk.subarray(33)) };
  const msg = Buffer.concat([Buffer.from(ad), Buffer.from(sha(cd))]);
  const good = verify("sha256", msg, { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "der" }, Buffer.from(sig));
  return good ? null : "signature does not verify";
}

/** P-18, common step 3a, given the author's view (the space's own state in its own profile space, §4.3). null when it passes. */
export function presenceCheck(e: A, view: A): string | null {
  const b = e.body;
  if (isPasskey(view?.keys?.[e.keyId])) return "a passkey signs no entry (R-12)";
  const pres = b.presence;
  const addsPasskey = e.kind === "key.add" && "alg" in b && !e.author.startsWith("@:");
  if (pres === undefined) return needsPresence(e, view) || addsPasskey ? "a passkey assertion is required (P-18)" : null;
  const valid: Record<string, A> = {};
  for (const [kid, k] of Object.entries(view?.keys ?? {}) as [string, A][]) if (isPasskey(k) && k.status === "valid") valid[kid] = k;
  let key: A;
  if (addsPasskey && pres.keyId === b.keyId) {
    if (Object.keys(valid).length) return "a new passkey needs the assertion of a valid one (P-18)";
    key = { publicKey: b.publicKey, rpId: b.rpId };
  } else {
    key = valid[pres.keyId];
    if (!key) return "presence names no valid passkey of the author (P-18)";
  }
  let chal = challenge(e);
  if (pres.batch !== undefined) {   // G4: the batch holds this entry's own challenge, and the assertion is over the batch
    if (!pres.batch.includes(enc(chal))) return "presence: the batch does not hold this entry (G4)";
    chal = batchChallenge(pres.batch);
  }
  const why = verifyPresence(key, chal, pres);
  return why ? `presence: ${why} (P-18)` : null;
}

/** P-18, E3: an approval counts while its passkey is valid in the author's view, or, made without one, while its author is not bound. */
export function presenceHolds(view: A, x: A): boolean {
  if (x.presence !== undefined) { const k = view?.keys?.[x.presence]; return isPasskey(k) && k.status === "valid"; }
  return !passkeyBound(view);
}
