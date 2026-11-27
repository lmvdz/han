// HAN web face: the pure helpers (no DOM, no network), shared by the page (app.js) and its tests
// (tests/js/lib.test.mjs, run with node or bun).

// ---------------------------------------------------------------- base64url

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Bytes (Uint8Array or ArrayBuffer) as unpadded base64url. */
export function b64uEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64[n >> 18] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += B64[n >> 18] + B64[(n >> 12) & 63];
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64[n >> 18] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63];
  }
  return out;
}

/** Unpadded (or padded) base64url as bytes; throws on a character outside the alphabet. */
export function b64uDecode(text) {
  const s = String(text).replace(/=+$/, "");
  if (s.length % 4 === 1) throw new Error("base64url: bad length");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const c of s) {
    const v = B64.indexOf(c);
    if (v < 0) throw new Error("base64url: bad character");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out;
}

// ---------------------------------------------------------------- WebAuthn shapes

/** The DER prefix of a P-256 public key in SubjectPublicKeyInfo form; the 65-byte point follows it. */
const P256_SPKI_PREFIX = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
  0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/** The uncompressed P-256 point (65 bytes) of `response.getPublicKey()`, or null for any other key. */
export function p256PointFromSpki(spki) {
  const b = spki instanceof Uint8Array ? spki : new Uint8Array(spki);
  if (b.length !== P256_SPKI_PREFIX.length + 65) return null;
  for (let i = 0; i < P256_SPKI_PREFIX.length; i++) if (b[i] !== P256_SPKI_PREFIX[i]) return null;
  const point = b.slice(P256_SPKI_PREFIX.length);
  return point[0] === 0x04 ? point : null;
}

/**
 * Which option of a PasskeyRequest to sign: one of a credential this browser made (`known`: credential ids,
 * base64url), else the first. Each option has its own challenge, so one `get` answers one option.
 */
export function pickOption(request, known = []) {
  const options = (request && request.options) || [];
  return options.find((o) => known.includes(o.credential_id)) || options[0] || null;
}

/** The `publicKey` member of `navigator.credentials.get` for one option of a PasskeyRequest. */
export function getOptions(request, option) {
  return {
    challenge: b64uDecode(option.challenge),
    rpId: request.rp_id,
    allowCredentials: [{ type: "public-key", id: b64uDecode(option.credential_id) }],
    userVerification: "required",
    timeout: 120000,
  };
}

/** A PasskeyAssertion (the node's JSON) from an AuthenticatorAssertionResponse's three byte strings. */
export function assertionJson(pending, keyId, response) {
  return {
    pending,
    key_id: keyId,
    authenticator_data: b64uEncode(response.authenticatorData),
    client_data_json: b64uEncode(response.clientDataJSON),
    signature: b64uEncode(response.signature),
  };
}

/** A key id for a new passkey: `web-` and 8 hex characters of `random` (4 bytes). */
export function newKeyId(random) {
  return "web-" + Array.from(random.slice(0, 4), (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------- views

/**
 * A view's rows as the node's ViewMirror folds them: `apply(event)` returns false when the face missed an
 * event (or the view ended for good) and must subscribe again.
 */
export class Mirror {
  constructor() {
    this.rows = [];
    this.seq = 0;
    this.total = 0;
    this.failed = null;
  }

  apply(event) {
    switch (event.type) {
      case "snapshot":
        this.seq = event.seq;
        this.rows = event.rows.slice();
        this.total = event.total;
        return true;
      case "resnapshot":
        if (event.seq !== this.seq + 1) return false;
        this.seq = event.seq;
        this.rows = event.rows.slice();
        this.total = event.total;
        return true;
      case "diff":
        if (event.seq !== this.seq + 1) return false;
        this.seq = event.seq;
        this.total = event.total;
        for (const op of event.ops) {
          if (op.op === "remove") {
            this.rows = this.rows.filter((r) => rowKey(r) !== op.key);
          } else if (op.op === "update") {
            const i = this.rows.findIndex((r) => rowKey(r) === rowKey(op.row));
            if (i >= 0) this.rows[i] = op.row;
          } else if (op.op === "insert") {
            this.rows.splice(Math.min(op.index, this.rows.length), 0, op.row);
          } else if (op.op === "move") {
            const i = this.rows.findIndex((r) => rowKey(r) === op.key);
            if (i >= 0) {
              const [r] = this.rows.splice(i, 1);
              this.rows.splice(Math.min(op.index, this.rows.length), 0, r);
            }
          }
        }
        return true;
      case "end":
        return true;
      case "failed":
        this.failed = event.error;
        return false;
      default: // resync
        return false;
    }
  }

  /** The rows of one kind (`talk`, `contact`, `approval`, ...), unwrapped. */
  of(view) {
    return this.rows.filter((r) => r.view === view).map((r) => r.row);
  }
}

function rowKey(r) {
  return r && r.row ? r.row.key : undefined;
}

// ---------------------------------------------------------------- the conversation

/** Money in millionths as text: `12.50 USD`. */
export function formatPrice(micros, currency) {
  const n = BigInt(micros);
  const whole = n / 1000000n;
  const frac = (n % 1000000n).toString().padStart(6, "0").replace(/0+$/, "");
  const shown = frac.length === 0 ? `${whole}.00` : `${whole}.${frac.length === 1 ? frac + "0" : frac}`;
  return `${shown} ${currency}`;
}

/** Seconds since the epoch as a short UTC date and time. */
export function formatDue(secs) {
  return new Date(secs * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

export const isNodeID = (id) => /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(id);

/**
 * The composer accepts `@contact[/agent] text` or `node:<id> text`. `@name` alone finds the one
 * contact whose actor is `@name:...`. Returns `{cmd}` or `{error}`.
 */
export function parseComposer(input, contacts = []) {
  const text = String(input).trim();
  const direct = /^node:([^\s]+)\s+([\s\S]+)$/.exec(text);
  if (direct) {
    return isNodeID(direct[1])
      ? { cmd: { type: "talk_send", to: direct[1], text: direct[2].trim() } }
      : { error: "invalid HAN node id" };
  }
  const m = /^(@[^\s/]+)(?:\/([^\s]+))?\s+([\s\S]+)$/.exec(text);
  if (!m) return { error: "write @contact[/agent] and your message" };
  let to = m[1];
  if (!to.includes(":")) {
    const found = contacts.filter((c) => c.actor.startsWith(to + ":"));
    if (found.length === 0) return { error: `no contact ${to}` };
    if (found.length > 1) return { error: `${to} is ambiguous: write the whole @name:server` };
    to = found[0].actor;
  }
  const cmd = { type: "talk_send", to, text: m[3].trim() };
  if (m[2]) cmd.agent = m[2];
  return { cmd };
}

/** Who to answer a message that arrived: its contact, else the node it came from. */
export function senderOf(row) {
  return row.actor || row.from;
}

/**
 * Accepting a quote: a request to the quote's sender, for the agent the original request was for, with the
 * same terms, in reply to the quote.
 */
export function acceptQuoteCommand(quote, sent = []) {
  const original = sent.find((s) => s.id === quote.in_reply_to);
  const cmd = {
    type: "talk_send",
    to: senderOf(quote),
    text: `I accept your quote: ${quote.terms.criteria}`,
    terms: quote.terms,
    in_reply_to: quote.id,
  };
  if (original && original.agent) cmd.agent = original.agent;
  return cmd;
}

function timeOf(at) {
  const t = Date.parse(at);
  return Number.isNaN(t) ? 0 : t;
}

/**
 * One timeline from the messages that arrived (Talk rows), the ones this browser sent, and the approvals
 * waiting for the person: oldest first. Approvals sort by when the page first saw them.
 */
export function buildTimeline({ talk = [], sent = [], approvals = [], seen = {} }) {
  const items = [];
  for (const row of talk) items.push({ kind: "in", key: "in:" + row.id, at: row.at, row });
  for (const msg of sent) items.push({ kind: "out", key: "out:" + msg.id, at: msg.at, msg });
  for (const row of approvals) {
    items.push({ kind: "approval", key: "ap:" + row.key, at: seen[row.key] || "", row });
  }
  return items
    .map((it, i) => ({ it, i }))
    .sort((a, b) => timeOf(a.it.at) - timeOf(b.it.at) || a.i - b.i)
    .map(({ it }) => it);
}

/**
 * What a message card offers: accept/decline a held request, accept a quote, reply. A question the person's
 * gatekeeper asks (`ask`) is answered by accepting or declining the held request it is about (`about`).
 */
export function actionsFor(row, about = null) {
  const out = [];
  if (row.state === "ask") {
    if (about && about.state === "held") out.push("accept_about", "decline_about");
    return out;
  }
  if (row.state === "held") out.push("accept", "decline");
  if (row.state === "reply" && row.terms) out.push("accept_quote");
  if (row.state !== "reply" && row.state !== "declined" && !row.replied) out.push("reply");
  return out;
}

/** What an own message offers: a quote accepted with a credits hold is confirmed (paid) or released. */
export function sentActions(msg) {
  return msg.hold && !msg.hold_closed ? ["capture", "release"] : [];
}

/**
 * Waits until a followed space's first records arrived. `call` sends one command to the node; its
 * `space_await` answers within the node's own bound, and while what it still waits for is this space
 * (`pending: {what: "space"}`), it is asked again, until `limitMs` passed. `progress(ms)` hears how long it has
 * waited after each such answer. Any other error, or the last one once `limitMs` passed, is thrown as it came.
 */
export async function awaitSpace(call, space, limitMs, progress = () => {}, now = Date.now) {
  const start = now();
  for (;;) {
    const left = Math.max(0, limitMs - (now() - start));
    try {
      return await call({ type: "space_await", space, timeout_ms: left });
    } catch (e) {
      const waited = now() - start;
      const forThis = e && e.pending && e.pending.what === "space" && e.pending.space === space;
      if (!forThis || waited >= limitMs) throw e;
      progress(waited);
    }
  }
}

/** The plan of an approval row, pretty, or null when the face must not offer to sign it. */
export function approvalPlan(row) {
  if (!row.plan || !row.digest_verified) return null;
  try {
    return JSON.stringify(JSON.parse(row.plan), null, 2);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- QR code (byte mode, ISO/IEC 18004)

const ECC_PER_BLOCK = {
  L: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  M: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
};
const ECC_BLOCKS = {
  L: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
  M: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
};
const ECL_BITS = { L: 1, M: 0 };

function rawModules(ver) {
  let n = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const align = Math.floor(ver / 7) + 2;
    n -= (25 * align - 10) * align - 55;
    if (ver >= 7) n -= 36;
  }
  return n;
}

function dataCodewords(ver, ecl) {
  return Math.floor(rawModules(ver) / 8) - ECC_PER_BLOCK[ecl][ver] * ECC_BLOCKS[ecl][ver];
}

function gfMul(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function rsDivisor(degree) {
  const r = new Array(degree).fill(0);
  r[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < r.length; j++) {
      r[j] = gfMul(r[j], root);
      if (j + 1 < r.length) r[j] ^= r[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return r;
}

function rsRemainder(data, divisor) {
  const r = new Array(divisor.length).fill(0);
  for (const b of data) {
    const factor = b ^ r.shift();
    r.push(0);
    divisor.forEach((coef, i) => (r[i] ^= gfMul(coef, factor)));
  }
  return r;
}

function withEcc(data, ver, ecl) {
  const blocks = ECC_BLOCKS[ecl][ver];
  const eccLen = ECC_PER_BLOCK[ecl][ver];
  const raw = Math.floor(rawModules(ver) / 8);
  const shortBlocks = blocks - (raw % blocks);
  const shortLen = Math.floor(raw / blocks);
  const div = rsDivisor(eccLen);
  const all = [];
  for (let i = 0, k = 0; i < blocks; i++) {
    const dat = data.slice(k, k + shortLen - eccLen + (i < shortBlocks ? 0 : 1));
    k += dat.length;
    const ecc = rsRemainder(dat, div);
    if (i < shortBlocks) dat.push(0);
    all.push(dat.concat(ecc));
  }
  const out = [];
  for (let i = 0; i < all[0].length; i++) {
    all.forEach((blk, j) => {
      if (i !== shortLen - eccLen || j >= shortBlocks) out.push(blk[i]);
    });
  }
  return out;
}

function alignmentPositions(ver) {
  if (ver === 1) return [];
  const n = Math.floor(ver / 7) + 2;
  const step = ver === 32 ? 26 : Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
  const out = [6];
  for (let pos = ver * 4 + 17 - 7; out.length < n; pos -= step) out.splice(1, 0, pos);
  return out;
}

function maskBit(mask, x, y) {
  switch (mask) {
    case 0: return (x + y) % 2 === 0;
    case 1: return y % 2 === 0;
    case 2: return x % 3 === 0;
    case 3: return (x + y) % 3 === 0;
    case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

function penalty(m) {
  const n = m.length;
  let p = 0;
  const runs = (get) => {
    for (let a = 0; a < n; a++) {
      let run = 1;
      for (let b = 1; b <= n; b++) {
        if (b < n && get(a, b) === get(a, b - 1)) run++;
        else {
          if (run >= 5) p += run - 2;
          run = 1;
        }
      }
    }
  };
  runs((y, x) => m[y][x]);
  runs((x, y) => m[y][x]);
  for (let y = 0; y + 1 < n; y++)
    for (let x = 0; x + 1 < n; x++) {
      const c = m[y][x];
      if (c === m[y][x + 1] && c === m[y + 1][x] && c === m[y + 1][x + 1]) p += 3;
    }
  const finder = [true, false, true, true, true, false, true];
  const like = (get, a, b) => {
    for (let i = 0; i < 7; i++) if (get(a, b + i) !== finder[i]) return false;
    const light = (from) => {
      for (let i = 0; i < 4; i++) {
        const v = from + i;
        if (v >= 0 && v < n && get(a, v)) return false;
      }
      return true;
    };
    return light(b - 4) || light(b + 7);
  };
  for (let a = 0; a < n; a++)
    for (let b = 0; b + 7 <= n; b++) {
      if (like((y, x) => m[y][x], a, b)) p += 40;
      if (like((x, y) => m[y][x], a, b)) p += 40;
    }
  let dark = 0;
  for (const row of m) for (const c of row) if (c) dark++;
  const k = Math.ceil(Math.abs(dark * 20 - n * n * 10) / (n * n)) - 1;
  return p + Math.max(0, k) * 10;
}

/**
 * Encodes `text` (UTF-8, byte mode) as a QR code: `{version, size, modules}` where `modules[y][x]` is true for
 * dark. `opts.ecl` is `M` (default) or `L`; `opts.version` and `opts.mask` force those (tests).
 */
export function qrEncode(text, opts = {}) {
  const ecl = opts.ecl || "M";
  const bytes = Array.from(new TextEncoder().encode(text));
  let ver = opts.version || 1;
  for (; ; ver++) {
    if (ver > 40) throw new Error("qr: too long");
    const need = 4 + (ver <= 9 ? 8 : 16) + bytes.length * 8;
    if (need <= dataCodewords(ver, ecl) * 8) break;
    if (opts.version) throw new Error("qr: does not fit the version");
  }
  const bits = [];
  const put = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  put(4, 4);
  put(bytes.length, ver <= 9 ? 8 : 16);
  for (const b of bytes) put(b, 8);
  const capacity = dataCodewords(ver, ecl) * 8;
  put(0, Math.min(4, capacity - bits.length));
  put(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11) put(pad, 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    data.push(b);
  }
  const codewords = withEcc(data, ver, ecl);

  const size = ver * 4 + 17;
  const m = Array.from({ length: size }, () => new Array(size).fill(false));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, dark) => {
    m[y][x] = dark;
    fn[y][x] = true;
  };
  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dy = -4; dy <= 4; dy++)
      for (let dx = -4; dx <= 4; dx++) {
        const d = Math.max(Math.abs(dx), Math.abs(dy));
        const x = cx + dx;
        const y = cy + dy;
        if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4);
      }
  }
  const al = alignmentPositions(ver);
  for (let i = 0; i < al.length; i++)
    for (let j = 0; j < al.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === al.length - 1) || (i === al.length - 1 && j === 0)) continue;
      for (let dy = -2; dy <= 2; dy++)
        for (let dx = -2; dx <= 2; dx++) set(al[i] + dx, al[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  const format = (mask) => {
    const d = (ECL_BITS[ecl] << 3) | mask;
    let rem = d;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const f = ((d << 10) | rem) ^ 0x5412;
    const bit = (i) => ((f >>> i) & 1) !== 0;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6));
    set(8, 8, bit(7));
    set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  format(0);
  if (ver >= 7) {
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const v = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((v >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(a, b, dark);
      set(b, a, dark);
    }
  }
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++)
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const up = ((right + 1) & 2) === 0;
        const y = up ? size - 1 - vert : vert;
        if (!fn[y][x] && i < codewords.length * 8) {
          m[y][x] = ((codewords[i >>> 3] >>> (7 - (i & 7))) & 1) !== 0;
          i++;
        }
      }
  }
  const applyMask = (mask) => {
    for (let y = 0; y < size; y++)
      for (let x = 0; x < size; x++) if (!fn[y][x] && maskBit(mask, x, y)) m[y][x] = !m[y][x];
  };
  let mask = opts.mask;
  if (mask === undefined) {
    let best = Infinity;
    for (let k = 0; k < 8; k++) {
      applyMask(k);
      format(k);
      const p = penalty(m);
      if (p < best) {
        best = p;
        mask = k;
      }
      applyMask(k);
    }
  }
  applyMask(mask);
  format(mask);
  return { version: ver, size, modules: m };
}

/** The dark modules as one SVG path (`M x y h1v1h-1z` per module), for a viewBox with a 4-module margin. */
export function qrPath(qr) {
  let d = "";
  for (let y = 0; y < qr.size; y++)
    for (let x = 0; x < qr.size; x++) if (qr.modules[y][x]) d += `M${x + 4} ${y + 4}h1v1h-1z`;
  return d;
}
