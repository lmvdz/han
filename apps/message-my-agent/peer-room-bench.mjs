import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { peerState, signPeerAction } from './peer-room-state.mjs';
import { charterDigest, createReplica, signCharter } from './peer-room-store.mjs';

// Keep even the largest accepted run local and bounded: projection replays history.
const limits = {
  passiveRooms: [8, 0, 24],
  activeRooms: [2, 1, 8],
  coldPeers: [3, 1, 6],
  eventsPerRoom: [6, 4, 16],
  fanout: [2, 1, 6],
  batchSize: [2, 1, 8],
};
const flags = new Map(Object.keys(limits).map(key => [key.replace(/[A-Z]/g, c => `-${c.toLowerCase()}`), key]));
const maxIngests = 256;

function configFor(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw Error('Expected benchmark options');
  const config = Object.fromEntries(Object.entries(limits).map(([key, [value]]) => [key, value]));
  for (const [key, value] of Object.entries(options)) {
    if (!Object.hasOwn(limits, key)) throw Error(`Unknown benchmark option: ${key}`);
    const [, min, max] = limits[key];
    if (!Number.isSafeInteger(value) || value < min || value > max) throw Error(`${key} must be an integer in ${min}..${max}`);
    config[key] = value;
  }
  if (config.activeRooms * config.eventsPerRoom * (config.coldPeers + 2) > maxIngests) {
    throw Error(`Workload exceeds ${maxIngests} certificate ingests; reduce active rooms, events or cold peers`);
  }
  return config;
}

const sha = (text, encoding = 'hex') => createHash('sha256').update(text).digest(encoding);
const uuid = (namespace, ordinal) => `${namespace}-0000-4000-8000-${ordinal.toString(16).padStart(12, '0')}`;

// Public, benchmark-only Ed25519 seeds. Never use these identities outside this fixture.
function fixtureKey(label) {
  const privateKey = createPrivateKey({
    key: Buffer.from(`302e020100300506032b657004220420${sha(`HAN/peer-room-bench/${label}`)}`, 'hex'),
    format: 'der', type: 'pkcs8',
  });
  return { privateKey, pem: createPublicKey(privateKey).export({ format: 'pem', type: 'spki' }) };
}

function fixture(index, dbs) {
  const room = uuid('be000001', index);
  const task = uuid('be000002', index);
  const goal = `Benchmark room ${index}: check résumé rendering`;
  const repository = 'bench-fixture/isolated';
  const publisher = 'bench-alice';
  const builder = 'bench-bob';
  const founderKeys = [publisher, builder].map(id => fixtureKey(`${room}/founder/${id}`));
  const founders = [publisher, builder].map((id, i) => ({ id, key: founderKeys[i].pem, node: sha(`${room}/node/${id}`, 'base64url') }));
  const builderSeat = fixtureKey(`${room}/seat/builder`);
  const grants = ['builder', 'tester', 'reviewer', 'publisher'].map((role, i) => ({
    room, role, owner: i < 2 ? builder : publisher, policyVersion: sha(`${room}/policy/${role}`),
    repository, repoId: 1, baseRef: 'main', base: 'a'.repeat(40), requirementDigest: sha(goal),
    expiresAt: Date.UTC(2100, 0, 1), providerPrincipalId: i < 2 ? 1 : 2,
    ...(role === 'publisher' ? {} : { image: `bench-fixture/${role}@sha256:${sha(`image/${role}`)}` }),
    publicKey: (role === 'builder' ? builderSeat : fixtureKey(`${room}/seat/${role}`)).pem,
  }));
  const charter = { version: 1, room, goal, repository, founders, grants };
  const digest = charterDigest(charter);
  const signatures = founders.map(({ id }, i) => signCharter(charter, id, founderKeys[i].privateKey));
  const validate = (event, priorEvents) => { peerState(charter, [...priorEvents, event]); };
  const [source, hot, ...cold] = dbs.map(db => createReplica(db, charter, signatures, digest, validate));
  const assignment = { task, attempt: 1, revision: 1, seatEpoch: 1 };
  const action = ordinal => {
    if (ordinal < 2) return ['membership', founders[ordinal].id, { decision: 'join', version: 1, note: 'Résumé fixture' }, founderKeys[ordinal].privateKey];
    if (ordinal === 2) return ['start', publisher, { task }, founderKeys[0].privateKey];
    if (ordinal === 3) return ['claim', 'builder', assignment, builderSeat.privateKey];
    return ['guard', 'builder', { ...assignment, nonce: uuid('be000003', 16 * index + ordinal) }, builderSeat.privateKey];
  };
  return { charter, source, hot, cold, founderKeys, action };
}

function summarize(samples) {
  const sorted = samples.toSorted((a, b) => a - b);
  const n = sorted.length;
  const percentile = p => n === 0 ? null : sorted[Math.ceil(p * n) - 1];
  return { samples: n, p50: percentile(0.50), p95: percentile(0.95), p99: percentile(0.99), max: sorted.at(-1) ?? null };
}

const traffic = () => ({
  batches: 0, rounds: 0, peakFanout: 0, maxBatchSize: 0, payloadBytes: 0, deliveredEvents: 0,
  pendingEvents: 0, peakBacklogEvents: 0, batchMs: [], ingestMs: [],
});
const trafficReport = lane => ({ ...lane, batchMs: summarize(lane.batchMs), ingestMs: summarize(lane.ingestMs) });

function queue(lane, count) {
  lane.pendingEvents += count;
  lane.peakBacklogEvents = Math.max(lane.peakBacklogEvents, lane.pendingEvents);
}

function recordRound(lane, fanout) {
  lane.rounds++;
  lane.peakFanout = Math.max(lane.peakFanout, fanout);
}

function timedIngest(replica, cert, samples) {
  const started = performance.now();
  replica.ingest(cert);
  samples.push(performance.now() - started);
}

function deliver({ charter, source }, target, limit, lane) {
  const started = performance.now();
  const before = target.status().seq;
  const batch = source.exportSince(before, limit);
  assert(batch.length > 0 && batch.length <= limit, `${charter.room}: invalid catch-up batch size at ${before}`);
  const wire = Buffer.from(JSON.stringify(batch), 'utf8');
  const received = JSON.parse(wire.toString('utf8'));
  for (const cert of received) timedIngest(target, cert, lane.ingestMs);
  assert.equal(target.status().seq, before + received.length, `${charter.room}: replica failed to advance through catch-up batch`);
  lane.batchMs.push(performance.now() - started);
  lane.maxBatchSize = Math.max(lane.maxBatchSize, received.length);
  lane.batches++;
  lane.payloadBytes += wire.byteLength;
  lane.deliveredEvents += received.length;
  lane.pendingEvents -= received.length;
  assert(lane.pendingEvents >= 0, 'Delivered more certificates than were queued');
}

function project(room, replica, samples) {
  const started = performance.now();
  const events = replica.events();
  const state = peerState(room.charter, events);
  samples.push(performance.now() - started);
  return { events, state, status: replica.status() };
}

function checkRoom(room, expectedSeq, samples, checksum) {
  const { charter, source, hot, cold } = room;
  const expected = project(room, source, samples);
  assert.equal(expected.status.seq, expectedSeq, `${charter.room}: unexpected source head sequence`);
  assert.equal(expected.status.conflicted, false, `${charter.room}: source is conflicted`);
  assert.equal(expected.events.length, expectedSeq, `${charter.room}: unexpected committed history length`);
  assert.equal(expected.state.seq, expectedSeq, `${charter.room}: unexpected projected sequence`);
  assert.equal(expected.state.head, expected.status.head, `${charter.room}: projected and stored heads diverged`);
  for (const [i, replica] of [hot, ...cold].entries()) {
    assert.deepEqual(project(room, replica, samples), expected, `${charter.room}: ${i ? `cold peer ${i}` : 'hot peer'} diverged`);
  }
  checksum.update(`${charter.room}:${expected.status.head}\n`);
}

export function runPeerRoomBench(options = {}) {
  const config = configFor(options);
  const { passiveRooms, activeRooms, coldPeers, eventsPerRoom, fanout, batchSize } = config;
  const replicaCount = coldPeers + 2;
  const started = performance.now();
  const dbs = [];
  try {
    for (let i = 0; i < replicaCount; i++) dbs.push(new DatabaseSync(':memory:'));
    const setup = (count, offset) => {
      const setupMs = [];
      const rooms = Array.from({ length: count }, (_, i) => {
        const before = performance.now();
        const room = fixture(offset + i + 1, dbs);
        setupMs.push(performance.now() - before);
        return room;
      });
      return { rooms, setupMs: summarize(setupMs), stateReadMs: [] };
    };
    const passive = setup(passiveRooms, 0);
    const active = setup(activeRooms, passiveRooms);
    const hot = traffic(), cold = traffic(), publishMs = [], sourceIngestMs = [];

    for (let ordinal = 0; ordinal < eventsPerRoom; ordinal++) {
      for (const room of active.rooms) {
        const before = performance.now();
        const [kind, actor, payload, key] = room.action(ordinal);
        const event = signPeerAction(room.source.propose(kind, { actor, payload }), key);
        const [first, second] = room.charter.founders;
        const votes = [room.source.vote(event, first.id, room.founderKeys[0].privateKey), room.hot.vote(event, second.id, room.founderKeys[1].privateKey)];
        timedIngest(room.source, { event, votes }, sourceIngestMs);
        publishMs.push(performance.now() - before);
        assert.equal(room.source.status().seq, ordinal + 1, `${room.charter.room}: source failed to commit certificate`);
        queue(hot, 1);
        queue(cold, coldPeers);
        deliver(room, room.hot, 1, hot);
        recordRound(hot, 1);
      }
    }

    // Drain one room at a time. Each synchronous round serves up to `fanout`
    // different peers for that room; each transfer has its own bounded cursor.
    for (const room of active.rooms) {
      while (room.cold[0].status().seq < eventsPerRoom) {
        for (let offset = 0; offset < coldPeers; offset += fanout) {
          const end = Math.min(offset + fanout, coldPeers);
          for (let i = offset; i < end; i++) deliver(room, room.cold[i], batchSize, cold);
          recordRound(cold, end - offset);
        }
      }
    }
    const committedEvents = activeRooms * eventsPerRoom;
    assert.equal(hot.deliveredEvents, committedEvents, 'Hot peer delivery count diverged');
    assert.equal(cold.deliveredEvents, committedEvents * coldPeers, 'Cold peer delivery count diverged');
    assert.equal(hot.pendingEvents + cold.pendingEvents, 0, 'Benchmark backlog did not drain');

    const checksum = createHash('sha256');
    for (const room of passive.rooms) checkRoom(room, 0, passive.stateReadMs, checksum);
    for (const room of active.rooms) checkRoom(room, eventsPerRoom, active.stateReadMs, checksum);
    return {
      config, workloadDigest: checksum.digest('hex'), elapsedMs: performance.now() - started,
      rooms: {
        passive: { rooms: passiveRooms, replicas: passiveRooms * replicaCount, committedEvents: 0, setupMs: passive.setupMs, stateReadMs: summarize(passive.stateReadMs) },
        active: { rooms: activeRooms, replicas: activeRooms * replicaCount, committedEvents, setupMs: active.setupMs, stateReadMs: summarize(active.stateReadMs), publishMs: summarize(publishMs), sourceIngestMs: summarize(sourceIngestMs) },
      },
      replication: { hot: trafficReport(hot), cold: trafficReport(cold) },
      limitations: [
        'In-process, synchronous Node SQLite :memory: only; no disk durability, transport, network, concurrency, or provider operations measured.',
        'Hot peers vote and follow each commit. Cold peers already have the charter but receive no events until catch-up; this is not a process or machine cold start.',
        'Bytes are UTF-8 JSON certificate batch payloads actually encoded and decoded, excluding charter exchange, requests and protocol overhead.',
        'Batch latency is local export, JSON round trip and verified ingestion; nearest-rank percentiles describe these samples only, without warmup.',
        'Backlog counts undelivered certificate-recipient pairs, not memory or transport queue depth; fanout counts recipients in a synchronous room round.',
        'This fixture does not estimate production, regional, or provider capacity.',
      ],
    };
  } finally {
    for (const db of dbs) db.close();
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const args = process.argv.slice(2);
  try {
    if (args.length === 1 && args[0] === '--help') {
      console.log('Usage: node peer-room-bench.mjs [--option=N ...]\nLocal Node 24+ benchmark; writes one JSON report.');
      for (const [name, key] of flags) {
        const [value, min, max] = limits[key];
        console.log(`  --${name}=N (${min}..${max}; default ${value})`);
      }
      console.log(`  At most ${maxIngests} certificate ingests across the workload.`);
    } else {
      const options = {};
      for (const arg of args) {
        const [, name, value] = /^--([a-z-]+)=(\d+)$/.exec(arg) ?? [];
        const key = flags.get(name);
        if (!key || Object.hasOwn(options, key)) throw Error(`Unknown, malformed or repeated option: ${arg}. See --help.`);
        options[key] = Number(value);
      }
      console.log(JSON.stringify(runPeerRoomBench(options), null, 2));
    }
  } catch (err) {
    console.error(`Peer-room benchmark failed: ${err.message}`);
    process.exitCode = 1;
  }
}
