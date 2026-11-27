import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { classifyWakes, ownerObservation } from './peer-room-fleet.probe.mjs';

const cli = fileURLToPath(new URL('./peer-room-fleet.probe.mjs', import.meta.url));
const sample = () => ({ transport: { sentMessages: 2, sentBytes: 241, receivedMessages: 1, receivedBytes: 120, peakQueuedBytes: 0 },
  workflowWakes: 6, workerDispatches: 0, memoryBytes: 8192, cpuMicros: 7, resources: ['Timeout', 'PipeWrap'], databaseBytes: 1024,
});

test('probe never substitutes missing observations or treats no-op wakes as new assignments', () => {
  assert.deepEqual(classifyWakes(6, 8, 1), { before: 6, after: 8, observed: 2, useful: 1, redundant: 1 });
  assert.deepEqual(classifyWakes(0, 1, 0), { before: 0, after: 1, observed: 1, useful: 0, redundant: 1 });
  assert.throws(() => classifyWakes(6, 5, 0), /Incomplete/);
  assert.throws(() => classifyWakes(6, 6, 1), /Incomplete/);
  assert.deepEqual(ownerObservation(sample()).resources, ['PipeWrap', 'Timeout']);
  assert.equal(ownerObservation(sample()).transport.peakQueuedBytes, 0);
  assert.throws(() => ownerObservation({ ...sample(), databaseBytes: undefined }), /Incomplete/);
  assert.throws(() => ownerObservation({ ...sample(), workerDispatches: 1 }), /Unexpected worker dispatch/);
});

test('CLI does not inspect or launch a carrier without explicit opt-in', () => {
  const help = spawnSync(process.execPath, [cli], {
    timeout: 2_000, encoding: 'utf8', env: { ...process.env, HAN_ROOM_CARRIER: 'must-not-open.exe' },
  });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /No owner processes are started by default/);
  const unsupported = spawnSync(process.execPath, [cli, '--rooms', '32'], { timeout: 2_000, encoding: 'utf8' });
  assert.equal(unsupported.status, 1);
  assert.match(unsupported.stderr, /--execute/);
});
