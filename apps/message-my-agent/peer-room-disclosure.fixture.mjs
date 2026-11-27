import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { milestoneAcceptanceBytes, openPeerRoomDisclosure } from './peer-room-disclosure.mjs';
import { charterDigest, createReplica, signCharter } from './peer-room-store.mjs';
import { peerState, signPeerAction } from './peer-room-state.mjs';

export const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const pem = key => key.export({ type: 'spki', format: 'pem' });
const keyPair = () => generateKeyPairSync('ed25519');
export const vote = (id, key, bytes) => ({ id, signature: sign(null, bytes, key).toString('base64url') });
export const voteBoth = (def, bytes) => def.charter.founders.map(({ id }) => vote(id, def.keys.get(id), bytes));

export function definition(label) {
  const room = randomUUID(), goal = `Synthetic ${label} milestone.`;
  const repository = 'owner/fixture', keys = new Map(), deviceSeeds = new Map();
  const founders = ['alice', 'bravo'].map(id => {
    const { privateKey, publicKey } = keyPair(), device = keyPair();
    keys.set(id, privateKey);
    deviceSeeds.set(id, Buffer.from(device.privateKey.export({ format: 'jwk' }).d, 'base64url').toString('hex'));
    return { id, key: pem(publicKey), node: device.publicKey.export({ format: 'jwk' }).x };
  });
  const grants = ['builder', 'tester', 'reviewer', 'publisher'].map((role, i) => ({
    room, role, owner: founders[i >> 1].id, providerPrincipalId: (i >> 1) + 10,
    policyVersion: hash(role), repository, repoId: 7, baseRef: 'main', base: '1'.repeat(40),
    requirementDigest: hash(goal), expiresAt: Date.now() + 60_000, publicKey: pem(keyPair().publicKey),
    ...(role !== 'publisher' && { image: `fixture.invalid/${role}@sha256:${hash(role)}` }),
  }));
  const charter = { version: 1, room, goal, repository, founders, grants };
  return { charter, keys, deviceSeeds, room, first: founders[0], second: founders[1], digest: charterDigest(charter) };
}

export function storage(t) {
  const dir = mkdtempSync(join(tmpdir(), 'han-disclosure-')), open = new Set();
  t.after(() => {
    for (const db of open) db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return (name, ...defs) => {
    const db = new DatabaseSync(join(dir, `${name}.sqlite`));
    open.add(db);
    const replicas = new Map(defs.map(def => [def.room, createReplica(db, def.charter,
      def.charter.founders.map(({ id }) => signCharter(def.charter, id, def.keys.get(id))), def.digest,
      (event, history) => peerState(def.charter, [...history, event]))]));
    const state = def => peerState(def.charter, replicas.get(def.room).events());
    const disclosure = openPeerRoomDisclosure(db, { roomAuthority: room => {
      const def = defs.find(d => d.room === room);
      if (def && !replicas.get(room).status().conflicted) return { charter: def.charter,
        members: Object.values(state(def).members).filter(member => member.state === 'joined') };
    } });
    return { db, replicas, state, disclosure, close() { db.close(); open.delete(db); } };
  };
}

export function decide(def, locals, member, decision, note = '') {
  const r = locals[0].replicas.get(def.room), version = locals[0].state(def).members[member.id].version + 1;
  const event = signPeerAction(r.propose('membership', { actor: member.id, payload: { decision, version, note } }), def.keys.get(member.id));
  const cert = { event, votes: def.charter.founders.map(({ id }) => r.vote(event, id, def.keys.get(id))) };
  for (const local of locals) local.replicas.get(def.room).ingest(cert);
}
export function joinBoth(def, ...locals) {
  decide(def, locals, def.first, 'join', 'SYNTHETIC_PRIVATE_ROOM_NOTE');
  decide(def, locals, def.second, 'join');
}

export const request = (def, member = def.first) => ({ room: def.room, member });
export const auth = (dest, packet) => {
  const body = { room: dest.room, charter: dest.digest, digest: packet.digest };
  return { ...body, votes: voteBoth(dest, milestoneAcceptanceBytes(body)) };
};
