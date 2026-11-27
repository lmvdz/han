import { createHash, createPublicKey, verify } from 'node:crypto';
import { canonicalJson, charterDigest } from './peer-room-store.mjs';

const artifactMax = 128 * 1024;
const roomArtifactBytes = 8 * 1024 * 1024, ownerArtifactBytes = 64 * 1024 * 1024;
const roomArtifactCount = 128, ownerArtifactCount = 1024;
const roomPinCount = 32, ownerPinCount = 512;
const roomMilestoneCount = 256, ownerMilestoneCount = 4096;
const hash = value => createHash('sha256').update(value).digest('hex');
const hex = (value, length) => typeof value === 'string' && value.length === length && !/[^a-f0-9]/.test(value);
const exact = (value, fields) => value !== null && typeof value === 'object' &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Reflect.ownKeys(value).length === fields.length &&
  fields.every(key => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    return field?.enumerable && Object.hasOwn(field, 'value');
  });
const roomName = value => typeof value === 'string' && value.length === 36 &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
const denied = () => fail(403, 'Disclosure authorization unavailable.');
const invalid = () => fail(400, 'Invalid disclosure request.');
const conflict = () => fail(409, 'Disclosure digest or charter does not match.');
const full = () => fail(507, 'Owner-local disclosure storage limit reached.');
const sameIdentity = (a, b) => a.id === b.id && a.key === b.key && a.node === b.node;

// The schema has no authority-bearing, transcript, or artifact-transfer fields.
function checkMilestone(milestone) {
  if (!exact(milestone, ['commit', 'summary']) || !hex(milestone.commit, 40) ||
      typeof milestone.summary !== 'string' || milestone.summary.length > 2048 ||
      Buffer.byteLength(milestone.summary) > 2048 || !milestone.summary.trim() ||
      /[\x00-\x1f\x7f]/.test(milestone.summary)) invalid();
}

export function milestoneExportBytes(body) {
  if (!exact(body, ['sourceRoom', 'sourceCharter', 'destinationRoom', 'destinationCharter', 'milestone']) ||
      !roomName(body.sourceRoom) || !roomName(body.destinationRoom) || body.sourceRoom === body.destinationRoom ||
      !hex(body.sourceCharter, 64) || !hex(body.destinationCharter, 64)) invalid();
  checkMilestone(body.milestone);
  return Buffer.from(canonicalJson(['han.peer-room.milestone.export.v1', body]));
}

export function milestoneAcceptanceBytes(body) {
  if (!exact(body, ['room', 'charter', 'digest']) || !roomName(body.room) ||
      !hex(body.charter, 64) || !hex(body.digest, 64)) invalid();
  return Buffer.from(canonicalJson(['han.peer-room.milestone.accept.v1', body]));
}

function approved(charter, votes, bytes, members) {
  if (!Array.isArray(votes) || votes.length !== charter.founders.length) denied();
  return charter.founders.map(founder => {
    const vote = votes.find(v => v?.id === founder.id);
    if (!exact(vote, ['id', 'signature']) || typeof vote.signature !== 'string' ||
        !/^[A-Za-z0-9_-]{86}$/.test(vote.signature) ||
        (members && !members.some(member => sameIdentity(member, founder)))) denied();
    const signature = Buffer.from(vote.signature, 'base64url');
    if (signature.toString('base64url') !== vote.signature) denied();
    const key = createPublicKey(founder.key);
    if (key.asymmetricKeyType !== 'ed25519' || !verify(null, bytes, key, signature)) denied();
    return { id: vote.id, signature: vote.signature };
  });
}

// `roomAuthority(room)` is a synchronous local projection of verified state,
// returning the charter and current joined identities. `member` is an already
// authenticated principal supplied by the adapter, never one taken from a request.
// Only artifact put/get belong in peer sync; pins and milestones are local commands.
export function openPeerRoomDisclosure(db, { roomAuthority }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS peer_room_artifacts (
      scope TEXT NOT NULL, digest TEXT NOT NULL, size INTEGER NOT NULL, bytes BLOB NOT NULL,
      PRIMARY KEY (scope, digest), CHECK (size = length(bytes) AND size BETWEEN 1 AND ${artifactMax})
    ) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_milestone_pins (
      scope TEXT NOT NULL, source_room TEXT NOT NULL, digest TEXT NOT NULL, charter TEXT NOT NULL,
      PRIMARY KEY (scope, source_room)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS peer_room_milestones (
      scope TEXT NOT NULL, digest TEXT NOT NULL, packet TEXT NOT NULL, acceptance TEXT NOT NULL,
      PRIMARY KEY (scope, digest)
    ) STRICT;
  `);
  const insertArtifact = db.prepare(`INSERT INTO peer_room_artifacts (scope, digest, size, bytes)
    SELECT $scope, $digest, $size, $bytes
    WHERE NOT EXISTS (SELECT 1 FROM peer_room_artifacts WHERE scope=$scope AND digest=$digest)
    AND (SELECT count(*) < ${ownerArtifactCount} AND coalesce(sum(size),0) <= ${ownerArtifactBytes} - $size
      AND count(*) FILTER (WHERE scope=$scope) < ${roomArtifactCount}
      AND coalesce(sum(size) FILTER (WHERE scope=$scope),0) <= ${roomArtifactBytes} - $size
      FROM peer_room_artifacts)`);
  const artifact = db.prepare('SELECT size, bytes FROM peer_room_artifacts WHERE scope=? AND digest=?');
  const insertPin = db.prepare(`INSERT INTO peer_room_milestone_pins (scope, source_room, digest, charter)
    SELECT $scope, $room, $digest, $charter
    WHERE NOT EXISTS (SELECT 1 FROM peer_room_milestone_pins WHERE scope=$scope AND source_room=$room)
    AND (SELECT count(*) < ${ownerPinCount} AND count(*) FILTER (WHERE scope=$scope) < ${roomPinCount}
      FROM peer_room_milestone_pins)`);
  const pin = db.prepare('SELECT digest, charter FROM peer_room_milestone_pins WHERE scope=? AND source_room=?');
  const insertMilestone = db.prepare(`INSERT INTO peer_room_milestones (scope, digest, packet, acceptance)
    SELECT $scope, $digest, $packet, $acceptance
    WHERE NOT EXISTS (SELECT 1 FROM peer_room_milestones WHERE scope=$scope AND digest=$digest)
    AND (SELECT count(*) < ${ownerMilestoneCount} AND count(*) FILTER (WHERE scope=$scope) < ${roomMilestoneCount}
      FROM peer_room_milestones)`);
  const hasMilestone = db.prepare('SELECT 1 FROM peer_room_milestones WHERE scope=? AND digest=?');
  const milestones = db.prepare('SELECT digest, packet FROM peer_room_milestones WHERE scope=? ORDER BY digest');

  function authority(room, member, founderOnly = false) {
    if (!roomName(room) || !member) denied();
    let live;
    try { live = roomAuthority(room); } catch { denied(); }
    if (live?.charter?.room !== room || !live.members.some(m => sameIdentity(m, member)) ||
        (founderOnly && !live.charter.founders.some(f => sameIdentity(f, member)))) denied();
    return { ...live, scope: charterDigest(live.charter) };
  }

  function readArtifact(scope, digest) {
    const row = artifact.get(scope, digest);
    if (!row) return null;
    const bytes = Buffer.from(row.bytes.buffer, row.bytes.byteOffset, row.bytes.byteLength);
    if (bytes.length !== row.size || hash(bytes) !== digest) conflict();
    return bytes;
  }

  function packetBytes(packet) {
    if (!exact(packet, ['body', 'digest', 'votes']) || !hex(packet.digest, 64)) invalid();
    const bytes = milestoneExportBytes(packet.body);
    if (hash(bytes) !== packet.digest) conflict();
    return bytes;
  }

  function verifyIncoming(room, scope, packet) {
    const bytes = packetBytes(packet);
    const { body, digest, votes } = packet;
    if (body.destinationRoom !== room || body.destinationCharter !== scope) denied();
    const pinned = pin.get(scope, body.sourceRoom);
    if (!pinned || pinned.digest !== body.sourceCharter) denied();
    const source = JSON.parse(pinned.charter);
    if (source.room !== body.sourceRoom || charterDigest(source) !== pinned.digest) conflict();
    return { body, digest, votes: approved(source, votes, bytes) };
  }

  return {
    putArtifact({ room, member, bytes, digest }) {
      const { scope } = authority(room, member);
      if (!(bytes instanceof Uint8Array) || bytes.buffer instanceof SharedArrayBuffer || !bytes.byteLength ||
          (digest !== undefined && !hex(digest, 64))) invalid();
      const size = bytes.byteLength;
      if (size > artifactMax) fail(413, 'Artifact exceeds 128 KiB.');
      const observed = hash(bytes);
      if (digest !== undefined && digest !== observed) conflict();
      // Quota and insert share one SQLite write statement across owner processes.
      if (!insertArtifact.run({ scope, digest: observed, size, bytes }).changes && !readArtifact(scope, observed)) full();
      return { digest: observed, size };
    },

    getArtifact({ room, member, digest }) {
      const { scope } = authority(room, member);
      if (!hex(digest, 64)) invalid();
      return readArtifact(scope, digest);
    },

    // Call only after independently obtaining the expected digest. Import never
    // installs or replaces a pin, and a pin for one destination grants no others.
    pinSourceCharter({ room, member, charter, digest }) {
      const { scope } = authority(room, member, true);
      if (!hex(digest, 64) || charterDigest(charter) !== digest) conflict();
      const sourceRoom = charter.room;
      if (sourceRoom === room) invalid();
      if (!insertPin.run({ scope, room: sourceRoom, digest, charter: canonicalJson(charter) }).changes) {
        const existing = pin.get(scope, sourceRoom);
        if (!existing) full();
        if (existing.digest !== digest) conflict();
      }
      return { room, sourceRoom, digest };
    },

    exportMilestone({ room, member, destination, milestone, votes }) {
      const { charter, members, scope } = authority(room, member, true);
      const body = { sourceRoom: room, sourceCharter: scope, destinationRoom: destination?.room,
        destinationCharter: charterDigest(destination), milestone };
      const bytes = milestoneExportBytes(body);
      return { body, digest: hash(bytes), votes: approved(charter, votes, bytes, members) };
    },

    // A route may replay an immutable export but cannot mint packets from its
    // own device identity. Authorization is checked again against live state.
    verifyMilestoneExport({ room, member, destination, packet }) {
      const { charter, members, scope } = authority(room, member, true);
      const bytes = packetBytes(packet);
      const { body, digest, votes } = packet;
      if (body.sourceRoom !== room || body.sourceCharter !== scope || body.destinationRoom !== destination?.room ||
          body.destinationCharter !== charterDigest(destination)) denied();
      return { body, digest, votes: approved(charter, votes, bytes, members) };
    },

    // A preview is an owner notification only; it never performs a write or
    // interprets the packet as authorization from the intended recipient.
    previewMilestone({ room, member, packet }) {
      const { scope } = authority(room, member, true);
      return verifyIncoming(room, scope, packet);
    },

    importMilestone({ room, member, packet, acceptance }) {
      const { charter, members, scope } = authority(room, member, true);
      const { body, digest, votes: sourceVotes } = verifyIncoming(room, scope, packet);
      if (!exact(acceptance, ['room', 'charter', 'digest', 'votes'])) denied();
      const accepted = { room, charter: scope, digest };
      if (acceptance.room !== room || acceptance.charter !== scope || acceptance.digest !== digest) denied();
      const recipientVotes = approved(charter, acceptance.votes, milestoneAcceptanceBytes(accepted), members);
      if (!insertMilestone.run({ scope, digest, packet: canonicalJson({ body, votes: sourceVotes }),
        acceptance: canonicalJson({ ...accepted, votes: recipientVotes }) }).changes && !hasMilestone.get(scope, digest)) full();
      return { digest, ...body };
    },

    listMilestones({ room, member }) {
      const { scope } = authority(room, member);
      return milestones.all(scope).map(({ digest, packet }) => {
        const { body } = JSON.parse(packet);
        if (body.destinationRoom !== room || body.destinationCharter !== scope || hash(milestoneExportBytes(body)) !== digest) conflict();
        return { digest, ...body };
      });
    },
  };
}
