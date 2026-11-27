import assert from 'node:assert/strict';
import test from 'node:test';
import { milestoneExportBytes } from './peer-room-disclosure.mjs';
import { charterDigest } from './peer-room-store.mjs';
import { auth, decide, definition, hash, joinBoth, request, storage, vote, voteBoth } from './peer-room-disclosure.fixture.mjs';

test('evidence needs a joined identity in this charter; retained copies verify bytes after uploader loss', t => {
  const source = definition('evidence'), other = definition('unrelated');
  const open = storage(t), uploader = open('uploader', source), peer = open('peer', source, other);
  const bytes = Buffer.from('SYNTHETIC_ROOM_ONLY_ARTIFACT'), digest = hash(bytes);
  const read = { ...request(source, source.second), digest };
  assert.throws(() => uploader.disclosure.putArtifact({ ...request(source), bytes }), { status: 403 });
  joinBoth(source, uploader, peer);
  joinBoth(other, peer);
  assert.deepEqual(uploader.disclosure.putArtifact({ ...request(source), bytes }), { digest, size: bytes.length });
  assert.throws(() => uploader.disclosure.getArtifact({ ...read, member: other.first }), { status: 403 });
  assert.throws(() => uploader.disclosure.getArtifact({ ...read, member: { ...source.second, node: other.second.node } }), { status: 403 });
  assert.throws(() => uploader.disclosure.getArtifact({ ...read, member: { ...source.second, key: source.charter.grants[2].publicKey } }), { status: 403 });
  assert.equal(peer.disclosure.getArtifact({ ...request(other), digest }), null);
  assert.equal(peer.disclosure.getArtifact(read), null);
  const fetched = uploader.disclosure.getArtifact(read);
  assert.deepEqual(fetched, bytes);
  const altered = Buffer.from(fetched);
  altered[0] ^= 1;
  assert.throws(() => peer.disclosure.putArtifact({ ...read, bytes: altered }), { status: 409 });
  assert.equal(peer.disclosure.getArtifact({ ...read, digest: hash(altered) }), null);
  assert.deepEqual(peer.disclosure.putArtifact({ ...read, bytes: fetched }), { digest, size: bytes.length });
  decide(source, [uploader, peer], source.first, 'revoke');
  uploader.close();
  peer.close();
  const recovered = open('peer', source, other);
  assert.throws(() => recovered.disclosure.getArtifact({ ...request(source), digest }), { status: 403 });
  assert.throws(() => recovered.disclosure.putArtifact({ ...request(source), bytes }), { status: 403 });
  assert.deepEqual(recovered.disclosure.getArtifact(read), bytes);
  recovered.db.prepare('UPDATE peer_room_artifacts SET bytes=? WHERE scope=? AND digest=?').run(altered, source.digest, digest);
  assert.throws(() => recovered.disclosure.getArtifact(read), { status: 409 });
});

test('artifact size, room byte quota and room count quota are bounded; duplicates use no quota', t => {
  const large = definition('large'), small = definition('small'), local = storage(t)('quota', large, small);
  joinBoth(large, local);
  joinBoth(small, local);
  const { putArtifact, getArtifact } = local.disclosure;
  assert.throws(() => putArtifact({ ...request(large), bytes: Buffer.alloc(128 * 1024 + 1) }), { status: 413 });
  assert.throws(() => putArtifact({ ...request(large), bytes: Buffer.alloc(0) }), { status: 400 });
  const bytes = Buffer.alloc(128 * 1024);
  let last;
  for (let i = 0; i < 64; i++) {
    bytes[0] = i;
    last = putArtifact({ ...request(large), bytes });
  }
  assert.deepEqual(putArtifact({ ...request(large), bytes }), last);
  bytes[0]++;
  assert.throws(() => putArtifact({ ...request(large), bytes }), { status: 507 });
  assert.equal(getArtifact({ ...request(large), digest: hash(bytes) }), null);
  for (let i = 0; i < 128; i++) putArtifact({ ...request(small), bytes: Uint8Array.of(i) });
  assert.throws(() => putArtifact({ ...request(small), bytes: Uint8Array.of(128) }), { status: 507 });
  assert.deepEqual(local.db.prepare('SELECT count(*) AS n FROM peer_room_artifacts').get().n, 192);
});

test('only explicit dual-founder export and pinned, signed recipient acceptance imports a milestone', t => {
  const source = definition('source'), dest = definition('destination'), outsider = definition('nonrecipient');
  const open = storage(t), from = open('source', source), to = open('recipient', dest), other = open('outsider', outsider);
  joinBoth(source, from);
  joinBoth(dest, to);
  joinBoth(outsider, other);
  const put = from.disclosure.putArtifact({ ...request(source), bytes: Buffer.from('SYNTHETIC_DO_NOT_EXPORT_ARTIFACT') });
  const milestone = { commit: 'f'.repeat(40), summary: 'SYNTHETIC_OPTED_IN_MILESTONE' };
  const body = { sourceRoom: source.room, sourceCharter: source.digest, destinationRoom: dest.room,
    destinationCharter: dest.digest, milestone };
  const votes = voteBoth(source, milestoneExportBytes(body));
  const make = { ...request(source), destination: dest.charter, milestone, votes };
  assert.throws(() => from.disclosure.exportMilestone({ ...make, votes: votes.slice(0, 1) }), { status: 403 });
  assert.throws(() => from.disclosure.exportMilestone({ ...make, votes: [votes[0], votes[0]] }), { status: 403 });
  assert.throws(() => from.disclosure.exportMilestone({ ...make, destination: outsider.charter }), { status: 403 });
  const packet = from.disclosure.exportMilestone(make);
  assert.deepEqual(from.disclosure.exportMilestone({ ...make, votes: votes.toReversed() }), packet);
  assert.equal(packet.digest, hash(milestoneExportBytes(body)));
  const wire = JSON.stringify(packet);
  assert.doesNotMatch(wire, /SYNTHETIC_(?:PRIVATE|DO_NOT_EXPORT)/);
  assert.ok(!wire.includes(put.digest));
  assert.ok(!wire.includes('providerPrincipalId'));
  const incoming = { ...request(dest), packet: JSON.parse(wire), acceptance: auth(dest, packet) };
  assert.throws(() => to.disclosure.importMilestone(incoming), { status: 403 });
  assert.throws(() => to.disclosure.pinSourceCharter({ ...request(dest), charter: source.charter, digest: dest.digest }), { status: 409 });
  const pin = { charter: source.charter, digest: source.digest };
  other.disclosure.pinSourceCharter({ ...request(outsider), ...pin });
  assert.throws(() => other.disclosure.importMilestone({ ...incoming, ...request(outsider), acceptance: auth(outsider, packet) }), { status: 403 });
  assert.deepEqual(other.disclosure.listMilestones(request(outsider)), []);
  to.disclosure.pinSourceCharter({ ...request(dest), ...pin });
  const alternate = { ...source.charter, founders: source.charter.founders.toReversed() };
  assert.throws(() => to.disclosure.pinSourceCharter({ ...request(dest), charter: alternate, digest: charterDigest(alternate) }), { status: 409 });
  const relabeled = { ...body, sourceCharter: charterDigest(alternate) };
  const relabeledBytes = milestoneExportBytes(relabeled);
  const relabeledPacket = { body: relabeled, digest: hash(relabeledBytes), votes: voteBoth(source, relabeledBytes) };
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, packet: relabeledPacket,
    acceptance: auth(dest, relabeledPacket) }), { status: 403 });
  const alternateDest = { ...dest.charter, founders: dest.charter.founders.toReversed() };
  const otherScope = { ...body, destinationCharter: charterDigest(alternateDest) };
  const otherScopePacket = from.disclosure.exportMilestone({ ...make, destination: alternateDest,
    votes: voteBoth(source, milestoneExportBytes(otherScope)) });
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, packet: otherScopePacket,
    acceptance: auth(dest, otherScopePacket) }), { status: 403 });
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, acceptance: undefined }), { status: 403 });
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, acceptance: { ...incoming.acceptance, votes: incoming.acceptance.votes.slice(0, 1) } }), { status: 403 });
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, acceptance: { ...incoming.acceptance, votes } }), { status: 403 });
  const forged = { ...packet, votes: [vote(source.first.id, dest.keys.get(dest.first.id), milestoneExportBytes(body)), votes[1]] };
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, packet: forged }), { status: 403 });
  const tampered = { ...packet, body: { ...body, milestone: { ...milestone, summary: 'altered marker' } } };
  const tamperedBytes = milestoneExportBytes(tampered.body);
  const newPacket = { body: tampered.body, digest: hash(tamperedBytes), votes: voteBoth(source, tamperedBytes) };
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, packet: newPacket,
    acceptance: { ...incoming.acceptance, digest: newPacket.digest } }), { status: 403 });
  assert.throws(() => to.disclosure.importMilestone({ ...incoming, packet: tampered }), { status: 409 });
  for (const field of ['work', 'claims', 'grants', 'transcript', 'artifacts']) {
    assert.throws(() => to.disclosure.importMilestone({ ...incoming, packet: { ...packet, [field]: [] } }), { status: 400 });
    assert.throws(() => milestoneExportBytes({ ...body, milestone: { ...milestone, [field]: [] } }), { status: 400 });
  }
  assert.deepEqual(to.disclosure.listMilestones(request(dest)), []);
  const before = to.state(dest), accepted = { digest: packet.digest, ...body };
  assert.deepEqual(to.disclosure.importMilestone(incoming), accepted);
  assert.deepEqual(to.disclosure.importMilestone(incoming), accepted);
  assert.deepEqual(to.state(dest), before);
  to.close();
  const recovered = open('recipient', dest);
  assert.deepEqual(recovered.disclosure.listMilestones(request(dest, dest.second)), [accepted]);
  assert.equal(recovered.disclosure.getArtifact({ ...request(dest), digest: put.digest }), null);
  decide(dest, [recovered], dest.second, 'revoke');
  assert.throws(() => recovered.disclosure.importMilestone(incoming), { status: 403 });
  assert.throws(() => recovered.disclosure.listMilestones(request(dest, dest.second)), { status: 403 });
});
