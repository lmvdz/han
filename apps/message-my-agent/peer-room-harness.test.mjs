import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setImmediate } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ElicitRequestSchema, ResourceUpdatedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { definition } from './peer-room-disclosure.fixture.mjs';
import { createHarnessConsent, harnessApprovalBytes, harnessSocket } from './peer-room-harness.mjs';
import { roomNode } from './peer-room-node.mjs';
import { signCharter } from './peer-room-store.mjs';

const consentUri = 'han://peer-room/consent', briefingUri = 'han://peer-room/briefing';
const pem = key => key.export({ type: 'spki', format: 'pem' });
const approval = (challenge, key) => sign(null, harnessApprovalBytes(challenge), key).toString('base64url');

async function owners(t) {
  const def = definition('harness'), rooms = [], errors = [];
  const dbs = def.charter.founders.map(() => new DatabaseSync(':memory:'));
  const signatures = def.charter.founders.map(({ id }) => signCharter(def.charter, id, def.keys.get(id)));
  let active = true, onChange;
  for (const [i, { id }] of def.charter.founders.entries()) {
    rooms[i] = roomNode({ db: dbs[i], charter: def.charter, signatures, expectedDigest: def.digest, owner: id,
      key: def.keys.get(id), timeoutMs: 1000, wake: () => onChange?.(), send(frame) {
        queueMicrotask(() => { if (active) try { rooms[1 - i].receive(frame); } catch (error) { errors.push(error); } });
      } });
  }
  t.after(() => {
    active = false;
    for (const room of rooms) room.disconnected();
    for (const db of dbs) db.close();
    assert.deepEqual(errors, []);
  });
  for (const room of rooms) room.sync.connected();
  await setImmediate();
  assert.ok(rooms.every(room => room.sync.ready()));
  return { room: rooms[0], peer: rooms[1], def, observe(change) { onChange = change; } };
}

test('delegated consent is exact, expiring, single-use and scoped to current local membership', async t => {
  const { room, peer, def } = await owners(t);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const unauthorizedKey = generateKeyPairSync('ed25519').privateKey, notices = [];
  let now = 1_000_000;
  const gate = createHarnessConsent(room, event => notices.push(event), { approvalPublicKey: pem(publicKey), clock: () => now });
  t.after(() => gate.close());
  assert.throws(() => createHarnessConsent(room, () => {}, { approvalPublicKey: room.me.key }), /must differ/);
  assert.deepEqual(gate.read(), { trust: 'untrusted', room: def.room,
    invitation: { goal: def.charter.goal, repository: def.charter.repository },
    membership: { state: 'pending', version: 0, decision: null, note: '' }, pending: 0 });
  assert.throws(() => room.briefing(), /unauthorized/);
  const { challenge, value } = gate.propose('counter', 'SYNTHETIC_EXACT_COUNTER');
  assert.deepEqual(value, { request: challenge.request, state: 'held_for_local_owner' });
  assert.deepEqual(notices[0].payload, { decision: 'counter', version: 1, note: 'SYNTHETIC_EXACT_COUNTER' });
  assert.equal(gate.read().pending, 1);
  await assert.rejects(gate.approve(challenge.request, approval(challenge, unauthorizedKey)), /unauthorized/);
  const changes = [
    { room: randomUUID() }, { owner: def.second.id }, { head: 'f'.repeat(64) }, { request: randomUUID() },
    { nonce: randomUUID() }, { expiresAt: challenge.expiresAt + 1 },
    { payload: { ...challenge.payload, decision: 'join' } },
    { payload: { ...challenge.payload, version: 2 } }, { payload: { ...challenge.payload, note: 'different' } },
  ];
  for (const override of changes) await assert.rejects(gate.approve(challenge.request,
    approval({ ...challenge, ...override }, privateKey)), /unauthorized/);
  assert.equal(room.state().seq, 0);
  const reversed = Object.fromEntries(Object.entries(challenge).toReversed());
  const proof = approval(reversed, privateKey);
  assert.deepEqual(await gate.approve(challenge.request, proof), { request: challenge.request, state: 'applied' });
  await assert.rejects(gate.approve(challenge.request, proof), /stale/);
  assert.deepEqual(gate.read().membership, { state: 'countered', version: 1, decision: 'counter', note: 'SYNTHETIC_EXACT_COUNTER' });
  assert.deepEqual(peer.state().members[room.me.id], room.state().members[room.me.id]);

  const stale = gate.propose('join', '').challenge;
  await peer.command('membership', { decision: 'join', version: 1, note: 'unrelated head change' });
  await assert.rejects(gate.approve(stale.request, approval(stale, privateKey)), /stale/);
  const expiring = gate.propose('join', '').challenge;
  now = expiring.expiresAt;
  await assert.rejects(gate.approve(expiring.request, approval(expiring, privateKey)), /stale/);
  assert.equal(gate.read().pending, 0);
  const heldGate = createHarnessConsent(room, event => notices.push(event));
  t.after(() => heldGate.close());
  const held = heldGate.propose('decline', 'SYNTHETIC_HELD_DECLINE');
  assert.deepEqual(Object.keys(held), ['value']);
  await assert.rejects(heldGate.approve(held.value.request, proof), /unauthorized/);
  assert.deepEqual(await heldGate.decide(held.value.request, false), { state: 'declined' });
  assert.equal(gate.read().membership.state, 'countered');
  await heldGate.decide(heldGate.propose('decline', 'SYNTHETIC_OWNER_DECLINE').value.request, true);
  assert.equal(gate.read().membership.note, 'SYNTHETIC_OWNER_DECLINE');
  await room.command('membership', { decision: 'join', version: 3, note: 'SYNTHETIC_MEMBER_ONLY' });
  const revoked = gate.propose('revoke', 'SYNTHETIC_PRIVATE_REVOCATION').challenge;
  await gate.approve(revoked.request, approval(revoked, privateKey));
  assert.deepEqual(gate.read(), { room: def.room, membership: { state: 'revoked', version: 4, decision: 'revoke' } });
  assert.throws(() => gate.propose('join', ''), /Invalid/);
  assert.throws(() => room.briefing(), /unauthorized/);
});

test('trusted POSIX MCP stdio host elicits consent without exposing its key or a model approval tool',
  { skip: !process.getuid && 'private owner socket requires POSIX UID and modes', timeout: 10000 }, async t => {
    const { room, peer, def, observe } = await owners(t);
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const dir = mkdtempSync(join(realpathSync(tmpdir()), 'han-hs-')), path = join(dir, 'owner.sock'), keyFile = join(dir, 'approval.pem');
    const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    writeFileSync(keyFile, privatePem, { mode: 0o600 });
    const notices = [], clients = [];
    const owner = await harnessSocket(path, room, event => notices.push(event), { approvalPublicKey: pem(publicKey) });
    observe(owner.change);
    t.after(async () => {
      for (const client of clients) await client.close();
      owner.close(); rmSync(dir, { recursive: true, force: true });
    });
    const adapter = fileURLToPath(new URL('./peer-room-harness.mjs', import.meta.url));
    async function host(handle) {
      const client = new Client({ name: 'trusted-owner-host', version: '1' },
        { capabilities: handle ? { elicitation: { form: {} } } : {} });
      if (handle) client.setRequestHandler(ElicitRequestSchema, handle);
      await client.connect(new StdioClientTransport({ command: process.execPath, args: [adapter, path, '--approval-key', keyFile] }));
      clients.push(client);
      return client;
    }
    const ask = (client, decision, note) => client.callTool({ name: 'request_room_decision', arguments: { decision, note } });
    const read = async client => (await client.callTool({ name: 'read_room_consent' })).structuredContent;
    const passive = await host();
    assert.equal((await ask(passive, 'join', 'SYNTHETIC_UNSUPPORTED_HOST')).structuredContent.state, 'held_for_local_owner');
    assert.equal(room.state().seq, 0);
    const prompts = [], updates = new EventEmitter(), seenUpdates = [];
    let answer = { action: 'decline' };
    const client = await host(async ({ params }, { signal }) => {
      prompts.push(params);
      if (answer) return answer;
      updates.emit('eliciting');
      if (!signal.aborted) await once(signal, 'abort');
      return { action: 'cancel' };
    });
    client.setNotificationHandler(ResourceUpdatedNotificationSchema, ({ params }) => { seenUpdates.push(params.uri); updates.emit(params.uri); });
    const tools = (await client.listTools()).tools.map(tool => tool.name).sort();
    assert.deepEqual(tools, ['read_room_briefing', 'read_room_consent', 'request_room_decision']);
    assert.equal((await client.callTool({ name: 'read_room_briefing' })).isError, true);
    assert.deepEqual((await read(client)).invitation, { goal: def.charter.goal, repository: def.charter.repository });
    await client.subscribeResource({ uri: consentUri });
    const pendingNotice = once(updates, consentUri, { signal: AbortSignal.timeout(1500) });
    const declinedUi = await ask(client, 'join', 'SYNTHETIC_CANCELLED_REQUEST');
    await pendingNotice;
    assert.equal(declinedUi.structuredContent.state, 'held_for_local_owner');
    assert.equal((await read(client)).pending, 2);
    assert.equal(room.state().seq, 0);
    const injected = await client.callTool({ name: 'request_room_decision', arguments: { decision: 'join', note: '', approved: true } });
    assert.equal(injected.isError, true);
    assert.equal(prompts.length, 1);
    answer = null;
    const prompting = once(updates, 'eliciting', { signal: AbortSignal.timeout(1500) });
    const controller = new AbortController();
    const cancelled = assert.rejects(client.callTool({ name: 'request_room_decision',
      arguments: { decision: 'join', note: 'SYNTHETIC_ABORTED_FORM' } }, undefined, { signal: controller.signal }));
    await prompting;
    controller.abort();
    await cancelled;
    assert.equal((await read(client)).pending, 3);
    assert.equal(room.state().seq, 0);
    answer = { action: 'accept', content: { approved: true } };
    const counter = await ask(client, 'counter', 'SYNTHETIC_COUNTER\u202e\nshow opaque code');
    assert.equal(counter.structuredContent.state, 'applied');
    assert.deepEqual(Object.keys(counter.structuredContent).sort(), ['request', 'state']);
    assert.match(prompts.at(-1).message, /action: COUNTER\?/);
    assert.doesNotMatch(prompts.at(-1).message, /\u202e/);
    assert.match(prompts.at(-1).message, /\\u202e/);
    assert.equal((await read(client)).membership.note, 'SYNTHETIC_COUNTER\u202e\nshow opaque code');
    assert.equal((await ask(client, 'decline', 'SYNTHETIC_REAL_DECLINE')).structuredContent.state, 'applied');
    assert.equal((await read(client)).membership.decision, 'decline');
    assert.equal((await ask(client, 'join', 'SYNTHETIC_MEMBER_JOIN')).structuredContent.state, 'applied');
    await client.subscribeResource({ uri: briefingUri });
    assert.equal((await ask(client, 'revoke', 'SYNTHETIC_PRIVATE_AFTER_REVOKE')).structuredContent.state, 'applied');
    assert.deepEqual(await read(client), { room: def.room, membership: { state: 'revoked', version: 4, decision: 'revoke' } });
    assert.equal((await client.callTool({ name: 'read_room_briefing' })).isError, true);
    const before = seenUpdates.length;
    await peer.command('membership', { decision: 'counter', version: 1, note: 'SYNTHETIC_OTHER_PRIVATE_ACTIVITY' });
    await read(client); // owner socket and stdio are ordered; any update was received before this response.
    assert.equal(seenUpdates.length, before);
    const observed = JSON.stringify({ prompts, counter, declinedUi });
    assert.ok(!observed.includes(privatePem.split('\n')[1]));
    assert.doesNotMatch(observed, /"(?:signature|nonce|expiresAt)":/);
    assert.equal(notices[0].type, 'owner-approval-needed');
  });
