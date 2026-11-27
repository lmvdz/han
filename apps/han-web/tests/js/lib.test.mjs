// The page's pure helpers. Run: `node apps/han-web/tests/js/lib.test.mjs` (or `bun`); `cargo test -p han-web`
// runs it too when node or bun is on PATH. Exits non-zero on the first failure.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  Mirror,
  acceptQuoteCommand,
  actionsFor,
  approvalPlan,
  assertionJson,
  awaitSpace,
  b64uDecode,
  b64uEncode,
  buildTimeline,
  formatPrice,
  getOptions,
  newKeyId,
  p256PointFromSpki,
  parseComposer,
  pickOption,
  qrEncode,
  qrPath,
  sentActions,
} from "../../assets/lib.mjs";

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("base64url round-trips every length and rejects bad input", () => {
  for (let n = 0; n < 40; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
    const text = b64uEncode(bytes);
    assert.ok(!/[+/=]/.test(text));
    assert.deepEqual(Array.from(b64uDecode(text)), Array.from(bytes));
  }
  assert.equal(b64uEncode(new TextEncoder().encode("han")), "aGFu");
  assert.equal(b64uEncode(Uint8Array.of(0xfb, 0xff)), "-_8");
  assert.throws(() => b64uDecode("a+b"));
  assert.throws(() => b64uDecode("abcde"));
});

test("the P-256 point comes out of a SubjectPublicKeyInfo", () => {
  const prefix = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ];
  const point = [0x04, ...Array.from({ length: 64 }, (_, i) => i)];
  assert.deepEqual(Array.from(p256PointFromSpki(Uint8Array.from([...prefix, ...point]))), point);
  assert.equal(p256PointFromSpki(Uint8Array.from([...prefix, ...point.slice(1)])), null);
  const other = prefix.slice();
  other[10] = 0;
  assert.equal(p256PointFromSpki(Uint8Array.from([...other, ...point])), null);
});

test("a passkey request becomes credentials.get options and an assertion", () => {
  const request = {
    pending: "p1",
    rp_id: "web.example",
    summary: "unlock",
    options: [
      { key_id: "a", credential_id: "AQID", challenge: b64uEncode(new Uint8Array(32).fill(7)) },
      { key_id: "b", credential_id: "BAUG", challenge: b64uEncode(new Uint8Array(32).fill(9)) },
    ],
  };
  assert.equal(pickOption(request, ["BAUG"]).key_id, "b");
  assert.equal(pickOption(request, []).key_id, "a");
  assert.equal(pickOption({ options: [] }), null);
  const o = getOptions(request, request.options[1]);
  assert.equal(o.rpId, "web.example");
  assert.equal(o.userVerification, "required");
  assert.deepEqual(Array.from(o.challenge), new Array(32).fill(9));
  assert.deepEqual(Array.from(o.allowCredentials[0].id), [4, 5, 6]);
  const a = assertionJson("p1", "b", {
    authenticatorData: Uint8Array.of(1).buffer,
    clientDataJSON: Uint8Array.of(2).buffer,
    signature: Uint8Array.of(3).buffer,
  });
  assert.deepEqual(a, {
    pending: "p1",
    key_id: "b",
    authenticator_data: "AQ",
    client_data_json: "Ag",
    signature: "Aw",
  });
  assert.equal(newKeyId(Uint8Array.of(0xab, 1, 2, 3, 4)), "web-ab010203");
});

test("the composer names a contact, an agent and the text", () => {
  const contacts = [{ actor: "@sam:b.example" }, { actor: "@sammy:c.example" }, { actor: "@lee:b.example" }];
  assert.deepEqual(parseComposer("@sam/gatekeeper fix the flaky test", contacts), {
    cmd: { type: "talk_send", to: "@sam:b.example", agent: "gatekeeper", text: "fix the flaky test" },
  });
  assert.deepEqual(parseComposer("@lee:b.example  hi\nthere ", contacts), {
    cmd: { type: "talk_send", to: "@lee:b.example", text: "hi\nthere" },
  });
  assert.ok(parseComposer("@nobody hi", contacts).error);
  assert.ok(parseComposer("hello", contacts).error);
  assert.ok(parseComposer("@sam", contacts).error);
  const dup = [{ actor: "@sam:b.example" }, { actor: "@sam:c.example" }];
  assert.match(parseComposer("@sam hi", dup).error, /ambiguous/);
  const node = "a".repeat(42) + "A";
  assert.deepEqual(parseComposer(`node:${node}  hello `, []), {
    cmd: { type: "talk_send", to: node, text: "hello" },
  });
  assert.match(parseComposer(`node:${"a".repeat(43)} hello`, []).error, /invalid HAN node id/);
});

test("prices are exact", () => {
  assert.equal(formatPrice(12500000, "USD"), "12.50 USD");
  assert.equal(formatPrice(1, "EUR"), "0.000001 EUR");
  assert.equal(formatPrice(3000000, "USD"), "3.00 USD");
  assert.equal(formatPrice(1230000, "USD"), "1.23 USD");
});

test("a mirror folds snapshot and diffs, and asks again on a gap", () => {
  const row = (key, text) => ({ view: "talk", row: { key, text } });
  const m = new Mirror();
  assert.ok(m.apply({ type: "snapshot", seq: 1, rows: [row("1", "a"), row("2", "b")], total: 2, offset: 0 }));
  assert.ok(
    m.apply({
      type: "diff",
      seq: 2,
      total: 2,
      offset: 0,
      ops: [
        { op: "update", row: row("1", "A") },
        { op: "insert", index: 2, row: row("3", "c") },
        { op: "remove", key: "2" },
        { op: "move", key: "3", index: 0 },
      ],
    }),
  );
  assert.deepEqual(m.of("talk").map((r) => r.key + r.text), ["3c", "1A"]);
  assert.equal(m.apply({ type: "diff", seq: 4, ops: [], total: 2, offset: 0 }), false);
  assert.equal(m.apply({ type: "resync", seq: 3 }), false);
  assert.equal(m.apply({ type: "failed", seq: 3, error: { code: "denied", message: "x" } }), false);
  assert.equal(m.failed.code, "denied");
});

test("the timeline interleaves what arrived, what was sent and approvals", () => {
  const talk = [
    { id: "t2", at: "2026-11-24T10:00:05Z", state: "reply", text: "quote" },
    { id: "t1", at: "2026-11-24T10:00:01Z", state: "held", text: "hi" },
  ];
  const sent = [{ id: "s1", at: "2026-11-24T10:00:03.500Z", text: "ask" }];
  const approvals = [{ key: "sp/p1" }];
  const seen = { "sp/p1": "2026-11-24T10:00:04Z" };
  const keys = buildTimeline({ talk, sent, approvals, seen }).map((i) => i.key);
  assert.deepEqual(keys, ["in:t1", "out:s1", "ap:sp/p1", "in:t2"]);
});

test("cards offer what the message allows", () => {
  assert.deepEqual(actionsFor({ state: "held", replied: false }), ["accept", "decline", "reply"]);
  assert.deepEqual(actionsFor({ state: "runnable", replied: true }), []);
  assert.deepEqual(actionsFor({ state: "reply", terms: { price_micros: 1 } }), ["accept_quote"]);
  assert.deepEqual(actionsFor({ state: "reply" }), []);
  // the gatekeeper's question is answered on the held request it is about, while that is still held
  const ask = { state: "ask", in_reply_to: "r1" };
  assert.deepEqual(actionsFor(ask, { id: "r1", state: "held" }), ["accept_about", "decline_about"]);
  assert.deepEqual(actionsFor(ask, { id: "r1", state: "runnable" }), []);
  assert.deepEqual(actionsFor(ask, null), []);
});

test("an accepted quote's hold is paid or released once", () => {
  assert.deepEqual(sentActions({ id: "m1", hold: "h1" }), ["capture", "release"]);
  assert.deepEqual(sentActions({ id: "m1", hold: "h1", hold_closed: "paid" }), []);
  assert.deepEqual(sentActions({ id: "m2" }), []);
});

test("accepting a quote repeats its terms in reply to it, for the original agent", () => {
  const terms = { price_micros: 5000000, currency: "USD", criteria: "CI green", due: 1800000000 };
  const quote = { id: "q1", from: "nodeS", actor: "@sam:b", state: "reply", in_reply_to: "r1", terms };
  const sent = [{ id: "r1", to: "@sam:b", agent: "gatekeeper", text: "please fix" }];
  assert.deepEqual(acceptQuoteCommand(quote, sent), {
    type: "talk_send",
    to: "@sam:b",
    agent: "gatekeeper",
    text: "I accept your quote: CI green",
    terms,
    in_reply_to: "q1",
  });
  assert.equal(acceptQuoteCommand({ ...quote, actor: undefined }, []).to, "nodeS");
});

test("an approval's plan is shown only when the node verified it", () => {
  const row = { plan: '{"action":"git_push","target":"github:o/r"}', digest_verified: true };
  assert.match(approvalPlan(row), /"action": "git_push"/);
  assert.equal(approvalPlan({ ...row, digest_verified: false }), null);
  assert.equal(approvalPlan({ digest_verified: true }), null);
});

// python qrcode (byte mode, border 0) made these for the same text, version, mask and level.
const QR_V2 = [
  "1111111010100111001111111", "1000001011101100101000001", "1011101001100000101011101",
  "1011101011010011001011101", "1011101001100010101011101", "1000001001011101101000001",
  "1111111010101010101111111", "0000000011110001100000000", "1011011100110101001001011",
  "1010000001010111010000101", "1110101111100100110000000", "0110110000011000110011110",
  "0101011110011011011011011", "0010110111011010111111110", "0111111011010101100000110",
  "1011000011010010111000001", "0011001111101011111110011", "0000000010100010100011000",
  "1111111011100111101010111", "1000001011010110100010000", "1011101001100110111110011",
  "1011101010000000111011001", "1011101011000010011110010", "1000001000111110000101100",
  "1111111011110000000011111",
];
const QR_V8 = [
  "1111111000001110101010000101111010000100101111111", "1000001001010000100011101011000001101011101000001",
  "1011101011101111100011000001101011000001101011101", "1011101010101101110101111010000101111101001011101",
  "1011101010001010100001111111111010000100001011101", "1000001010001100011100100011000001101010001000001",
  "1111111010101010101010101010101010101010101111111", "0000000010000100001000100011101011000001000000000",
  "1011111000100001100011111110000101111011101111100", "0111010000111000101101000101111010000100011011000",
  "1111001101010111000011101011000001101011100001111", "1001100001110000001000000001101011000001001010000",
  "0011101010000000000001111010000101111011100101101", "0111110111101000000111000101111010000100011011000",
  "1001011101101011000011101011000001101011100001111", "0011010101101000101110000001101011000001001010000",
  "1000111010101001100011111010000101111011100101101", "1011010111010001100101000101111010000100011011000",
  "0011011101110011101011101011000001101011100001111", "0010110100010110100000000001101011000001001010000",
  "0000011101011111001011111010000101111011100101101", "1000000110011101011101000101111010000100011011000",
  "1000111110010101010010111111000001101011111111111", "1111100010010101111001100011101011000000100010000",
  "1110101011001110010011101010000101111011101011101", "0110100010011100111100100011111010000101100011000",
  "1100111111101011000010111111000001101011111111111", "0000000100011001001001001011101011000000100000000",
  "0010111111010011001000000000000101111011001011101", "0100110111000001100001011011111010000100000101000",
  "0101011001001000000010100101000001101011011011111", "0110010001110101000001001011101011000000100000000",
  "1010001101100100111010000000000101111011001011111", "1011100110000000001101011011111010000100000101000",
  "1110111110101001100010100101000001101011011011111", "0111100011100011001001001011101011000000100000000",
  "1110101110001101011010000000000101111011001011101", "0000010010000001010101011011111010000100000101000",
  "0100011110111100011010100101000001101011011011111", "0111000111011011000001001011101011000000100000000",
  "1110001001010010111011111110000101111011111111101", "0000000010110000000100100011111010000101100011000",
  "1111111001100001000011101011000001101010101011111", "1000001011001010110001100011101011000001100010000",
  "1011101010110001000010111110000101111011111111101", "1011101010011010011101100001111010000101101011011",
  "1011101010001111000011011011000001101010000101100", "1000001000011101100001100101101011000001111010001",
  "1111111010110000111010001010000101111011000001111",
];

const bitsOf = (qr) => qr.modules.map((r) => r.map((b) => (b ? "1" : "0")).join(""));

test("the QR encoder matches a reference encoder module for module", () => {
  assert.deepEqual(bitsOf(qrEncode("HELLO han1abc", { version: 2, mask: 3, ecl: "M" })), QR_V2);
  // version 8: four blocks of error correction and the version information blocks
  assert.deepEqual(bitsOf(qrEncode("b".repeat(150), { version: 8, mask: 2, ecl: "M" })), QR_V8);
});

test("the QR encoder picks the smallest version and a mask on its own", () => {
  const small = qrEncode("HELLO han1abc");
  assert.equal(small.version, 1);
  assert.equal(qrEncode("b".repeat(150)).version, 8);
  const ticket = "han1" + "k".repeat(600);
  const big = qrEncode(ticket);
  assert.equal(big.size, big.version * 4 + 17);
  assert.throws(() => qrEncode("x".repeat(3000)));
  assert.match(qrPath(small), /^M\d+ \d+h1v1h-1z/);
});

test("every element the page script names is in the page, Join and the Agents drawer among them", () => {
  const here = new URL("../../assets/", import.meta.url);
  const html = readFileSync(new URL("index.html", here), "utf8");
  const js = readFileSync(new URL("app.js", here), "utf8");
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
  const named = new Set([...js.matchAll(/\$\("([^"]+)"\)/g)].map((m) => m[1]));
  for (const id of named) assert.ok(ids.has(id), `app.js names #${id}, which index.html lacks`);
  for (const id of ["join-text", "join-go", "agents", "open-agents", "confirm-go", "member-space", "start-space", "space-repo"]) {
    assert.ok(named.has(id), `the page script does not use #${id}`);
  }
  for (const cmd of ["space_join", "member_set", "agent_start", "space_create_trusted"]) {
    assert.ok(js.includes(`type: "${cmd}"`), `the page never sends ${cmd}`);
  }
});

test("an agent's profile still on its way is waited for, with progress, within a bound", async () => {
  const space = "profile:@exec:h.example";
  const pending = { code: "unavailable", message: "not yet", pending: { what: "space", space } };
  // the node answers `pending` twice, then the records are there; each answer takes 30 s of the clock
  let t = 0;
  let left = 2;
  const sent = [];
  const call = async (cmd) => {
    sent.push(cmd);
    t += 30_000;
    if (left-- > 0) throw pending;
    return { type: "space", space };
  };
  const told = [];
  const ok = await awaitSpace(call, space, 300_000, (ms) => told.push(ms), () => t);
  assert.deepEqual(ok, { type: "space", space });
  assert.deepEqual(told, [30_000, 60_000]);
  assert.deepEqual(
    sent.map((c) => [c.type, c.timeout_ms]),
    [["space_await", 300_000], ["space_await", 270_000], ["space_await", 240_000]],
  );
  // past the bound, the node's last answer is what the person sees
  t = 0;
  left = Infinity;
  await assert.rejects(awaitSpace(call, space, 60_000, () => {}, () => t), (e) => e === pending);
  // another error is not waited out
  const denied = { code: "denied", message: "no" };
  await assert.rejects(
    awaitSpace(async () => { throw denied; }, space, 60_000),
    (e) => e === denied,
  );
  // pending on another space is not this one
  const other = { ...pending, pending: { what: "space", space: "profile:@x:h.example" } };
  await assert.rejects(awaitSpace(async () => { throw other; }, space, 60_000), (e) => e === other);
});

let failed = 0;
for (const [name, fn] of tests) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n${e && e.stack ? e.stack : e}`);
  }
}
console.log(`${tests.length - failed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
