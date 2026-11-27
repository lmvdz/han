import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { auth, definition, joinBoth, request, storage, voteBoth } from './peer-room-disclosure.fixture.mjs';
import { milestoneExportBytes } from './peer-room-disclosure.mjs';
import { openMilestoneLinks } from './peer-room-milestone-link.mjs';

const wait = (bus, type) => once(bus, type, { signal: AbortSignal.timeout(5000) }).then(([data]) => data);
const openAddress = '127.0.0.1:0';
function packetFor(from, to, disclosure, summary) {
  const milestone = { commit: '1'.repeat(40), summary };
  const body = { sourceRoom: from.room, sourceCharter: from.digest, destinationRoom: to.room,
    destinationCharter: to.digest, milestone };
  return disclosure.exportMilestone({ ...request(from), destination: to.charter, milestone,
    votes: voteBoth(from, milestoneExportBytes(body)) });
}

// The real bridge is also used to originate hostile application frames, so the
// receiver's checks are exercised independently of the normal sender's checks.
function rawCarrier(t, carrier, deviceFile, remote, direct) {
  const bus = new EventEmitter();
  const child = spawn(carrier, ['--key-file', deviceFile, '--peer', remote, '--bind', openAddress, '--peer-direct', direct],
    { stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true });
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  lines.on('line', line => { const event = JSON.parse(line); bus.emit(event.type, event); });
  child.once('error', error => bus.emit('error', error));
  const ended = once(child, 'close');
  t.after(() => { if (!child.stdin.destroyed) child.stdin.end(); });
  return { bus, send(session, packet) {
    const payload = Buffer.from(JSON.stringify({ version: 1, type: 'milestone', packet })).toString('base64url');
    child.stdin.write(JSON.stringify({ type: 'send', session, payload }) + '\n');
  }, async close() { child.stdin.end(); assert.equal((await ended)[0], 0); } };
}

// Run with HAN_ROOM_CARRIER set to the absolute path of the built han-room-carrier binary.
test('configured native links exchange only a verified, opted-in point-to-point milestone', { timeout: 12000 }, async t => {
  const carrier = process.env.HAN_ROOM_CARRIER;
  assert.ok(carrier && isAbsolute(carrier), 'Set HAN_ROOM_CARRIER to the built native carrier');
  const source = definition('sending'), dest = definition('receiving'), other = definition('unrelated');
  const store = storage(t), from = store('from', source), to = store('to', dest);
  joinBoth(source, from);
  joinBoth(dest, to);
  to.disclosure.pinSourceCharter({ ...request(dest), charter: source.charter, digest: source.digest });
  const dir = mkdtempSync(join(tmpdir(), 'han-milestone-device-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  function device(def) {
    const path = join(dir, `${def.room}.key`);
    writeFileSync(path, def.deviceSeeds.get(def.first.id), { mode: 0o600 });
    return path;
  }
  const fromKey = device(source), toKey = device(dest), unrelatedKey = device(other);
  const incoming = new EventEmitter(), outgoing = new EventEmitter(), received = [];
  function open(def, local, deviceFile, remote, peerDirect, bus) {
    const link = openMilestoneLinks({ room: def.room, charter: def.charter, owner: def.first.id,
      routes: [{ destinationCharter: remote.charter, remoteFounder: remote.first.id, bind: openAddress, peerDirect }],
      carrier, deviceFile, disclosure: local.disclosure,
      notify(event) { if (event.type === 'milestone-received') received.push(event); bus.emit(event.type, event); } });
    t.after(() => link.close());
    return link;
  }
  const wrongBus = new EventEmitter();
  const wrong = open(dest, to, unrelatedKey, source, undefined, wrongBus);
  assert.equal((await wait(wrongBus, 'milestone-route-unavailable')).destinationDigest, source.digest);
  assert.throws(() => wrong.send(source.digest, undefined), /unavailable/);
  const toLink = open(dest, to, toKey, source, undefined, incoming);
  const ready = await wait(incoming, 'milestone-route-ready');
  assert.equal(ready.destinationDigest, source.digest);
  const addr = ready.addrs.find(a => a.startsWith('127.0.0.1:'));
  assert.ok(addr);
  const accepting = wait(incoming, 'milestone-route-connected');
  const fromLink = open(source, from, fromKey, dest, addr, outgoing);
  await Promise.all([accepting, wait(outgoing, 'milestone-route-connected')]);
  const packet = packetFor(source, dest, from.disclosure, 'SYNTHETIC_POINT_TO_POINT_MILESTONE');
  const differentDestination = packetFor(source, other, from.disclosure, 'SYNTHETIC_NOT_FOR_THIS_RECEIVER');
  assert.throws(() => fromLink.send(other.digest, packet), /No pinned/);
  assert.throws(() => fromLink.send(dest.digest, differentDestination), { status: 403 });
  assert.throws(() => fromLink.send(dest.digest, { ...packet, votes: packet.votes.slice(0, 1) }), { status: 403 });
  const notice = wait(incoming, 'milestone-received');
  assert.deepEqual(fromLink.send(dest.digest, packet), { digest: packet.digest });
  assert.deepEqual(await notice, { type: 'milestone-received', sourceDigest: source.digest, packet });
  const disconnection = wait(incoming, 'milestone-route-disconnected');
  fromLink.close();
  await disconnection;

  const raw = rawCarrier(t, carrier, fromKey, dest.first.node, addr);
  const { session } = await wait(raw.bus, 'connected');
  const fence = packetFor(source, dest, from.disclosure, 'SYNTHETIC_SECOND_INTENDED_EXPORT');
  const next = wait(incoming, 'milestone-received');
  raw.send(session, packet); // A retry is permitted but must not duplicate an owner notification.
  raw.send(session, differentDestination);
  raw.send(session, { ...fence, grants: [{ marker: 'SYNTHETIC_NOT_AUTHORITY' }] });
  raw.send(session, { ...fence, votes: [packet.votes[0], fence.votes[1]] });
  raw.send(session, fence); // QUIC stream order fences all prior negative probes.
  assert.deepEqual((await next).packet, fence);
  assert.deepEqual(received.map(({ packet }) => packet.digest), [packet.digest, fence.digest]);
  assert.deepEqual(to.disclosure.listMilestones(request(dest)), []);
  const state = to.state(dest);
  assert.equal(to.disclosure.importMilestone({ ...request(dest), packet, acceptance: auth(dest, packet) }).digest, packet.digest);
  assert.deepEqual(to.state(dest), state);
  await raw.close();
  toLink.close();
});
