import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runPeerRoomBench } from './peer-room-bench.mjs';

const cli = fileURLToPath(new URL('./peer-room-bench.mjs', import.meta.url));
const invoke = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 20_000 });

function checkTiming(timing, samples) {
  assert.equal(timing.samples, samples);
  for (const value of [timing.p50, timing.p95, timing.p99, timing.max]) assert(Number.isFinite(value) && value >= 0);
  assert(timing.p50 <= timing.p95 && timing.p95 <= timing.p99 && timing.p99 <= timing.max);
}

test('bench measures passive rooms, per-commit followers and bounded catch-up on real replicas', () => {
  const config = { passiveRooms: 2, activeRooms: 2, coldPeers: 3, eventsPerRoom: 5, fanout: 2, batchSize: 2 };
  const report = runPeerRoomBench(config);
  assert.deepEqual(report.config, config);
  assert.match(report.workloadDigest, /^[0-9a-f]{64}$/);
  const { passive, active } = report.rooms;
  assert.equal(passive.committedEvents, 0);
  assert.equal(active.committedEvents, 10);
  assert.equal(passive.replicas, 10);
  assert.equal(active.replicas, 10);
  checkTiming(passive.setupMs, 2);
  checkTiming(active.setupMs, 2);
  checkTiming(passive.stateReadMs, 10);
  checkTiming(active.stateReadMs, 10);
  checkTiming(active.publishMs, 10);
  checkTiming(active.sourceIngestMs, 10);

  const { hot, cold } = report.replication;
  assert.equal(hot.deliveredEvents, 10);
  assert.equal(hot.batches, 10);
  assert.equal(hot.rounds, 10);
  assert.equal(hot.peakFanout, 1);
  assert.equal(hot.maxBatchSize, 1);
  assert.equal(hot.peakBacklogEvents, 1);
  assert.equal(cold.deliveredEvents, 30);
  assert.equal(cold.batches, 18);
  assert.equal(cold.rounds, 12);
  assert.equal(cold.peakFanout, 2);
  assert.equal(cold.maxBatchSize, 2);
  assert.equal(cold.peakBacklogEvents, 30);
  assert(hot.payloadBytes > 10);
  // Combining single-certificate JSON arrays removes one byte per joined pair.
  assert.equal(cold.payloadBytes, 3 * hot.payloadBytes - (cold.deliveredEvents - cold.batches));
  for (const lane of [hot, cold]) {
    assert.equal(lane.pendingEvents, 0);
    checkTiming(lane.batchMs, lane.batches);
    checkTiming(lane.ingestMs, lane.deliveredEvents);
  }
  assert(report.limitations.some(text => /does not estimate.*capacity/.test(text)));

  const result = invoke('--passive-rooms=2', '--active-rooms=2', '--cold-peers=3', '--events-per-room=5', '--fanout=2', '--batch-size=2');
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const repeated = JSON.parse(result.stdout);
  assert.deepEqual(repeated.config, config);
  assert.equal(repeated.workloadDigest, report.workloadDigest);
  assert.equal(repeated.replication.hot.payloadBytes, hot.payloadBytes);
  assert.equal(repeated.replication.cold.payloadBytes, cold.payloadBytes);
});

test('bench rejects unsafe or misspelled scale settings before creating fixtures', () => {
  assert.throws(() => runPeerRoomBench({ activeRooms: 0 }), /activeRooms must be an integer/);
  assert.throws(() => runPeerRoomBench({ fanout: 1.5 }), /fanout must be an integer/);
  assert.throws(() => runPeerRoomBench({ activeRooms: 8, eventsPerRoom: 16, coldPeers: 6 }), /exceeds 256 certificate ingests/);
  assert.throws(() => runPeerRoomBench({ peers: 2 }), /Unknown benchmark option/);
  const result = invoke('--cold-peers=1000');
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /coldPeers must be an integer/);
});
