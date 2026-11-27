import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { aggregateRegional, regionalContract } from './peer-room-regional.mjs';

const cli = fileURLToPath(new URL('./peer-room-regional.mjs', import.meta.url));
const exec = promisify(execFile);
const run = args => exec(process.execPath, [cli, ...args], { timeout: 10_000, maxBuffer: 256 * 1024 });
const planned = region => ({ region, concurrency: 2, timeoutMs: 1_000,
  rooms: [{ alias: 'hot-room', mix: 'hot', samples: 2 }, { alias: 'cold-room', mix: 'cold', samples: 1 }],
  ceilings: { p95Ms: 50, p99Ms: 100, errorBps: 0, maxSampleBytes: 4_096 },
});
const plan = (...regions) => ({ version: 1, runId: 'candidate-small', candidateSha256: 'a'.repeat(64),
  regions: regions.map(planned),
});
const response = (ordinal, alias, startedNs, elapsedNs, outcome = 'ok') => ({ type: 'sample', ordinal, alias,
  startedNs, elapsedNs, outcome, requestBytes: Buffer.byteLength(JSON.stringify({
    jsonrpc: '2.0', id: ordinal, method: 'resources/read', params: { uri: 'han://peer-room/briefing' },
  }) + '\n'), responseBytes: outcome === 'timeout' ? 0 : 150 + ordinal,
});

// Deterministic parser fixtures; not probe output or deployment evidence.
function evidence(contract, region) {
  const contractSha256 = createHash('sha256').update(JSON.stringify(regionalContract(contract))).digest('hex');
  return [{ type: 'run', source: 'han-owner-mcp-resource/v1', runId: contract.runId, contractSha256, region },
    response(1, 'hot-room', 0, 10_000_000), response(2, 'cold-room', 100, 20_000_000),
    response(3, 'hot-room', 40_000_000, 5_000_000), { type: 'end', status: 'complete' }];
}

function local(t, contract) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'han-rp-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const contractFile = join(dir, 'contract.json');
  writeFileSync(contractFile, JSON.stringify(contract));
  return { contractFile, dir };
}

const ndjson = output => output.trimEnd().split('\n').map(line => JSON.parse(line));

test('percentiles and error counts describe only matching complete regional loads', () => {
  const contract = plan('east', 'west');
  const east = evidence(contract, 'east'), west = evidence(contract, 'west');
  const report = aggregateRegional(contract, [west, east]);
  assert.equal(report.status, 'measured');
  assert.deepEqual(report.regions.map(region => region.region), ['east', 'west']);
  const [first] = report.regions;
  assert.deepEqual(first.latencyNs, { p50: 10_000_000, p95: 20_000_000, p99: 20_000_000, max: 20_000_000 });
  assert.equal(first.responseBytes, 456);
  assert.equal(first.sampleBytes.max, 153 + east[3].requestBytes);
  assert.equal(first.rooms.find(room => room.mix === 'hot').samples, 2);
  assert.equal(first.rooms.find(room => room.mix === 'cold').samples, 1);
  east[1].elapsedNs = 150_000_000;
  east[3] = response(3, 'hot-room', 150_000_000, 5_000_000, 'mcp_error');
  const exceeded = aggregateRegional(contract, [east, west]);
  assert.equal(exceeded.status, 'ceiling_exceeded');
  assert.deepEqual(exceeded.regions[0].exceeded, ['p95Ms', 'p99Ms', 'errorBps']);
  assert.equal(exceeded.regions[0].errors.mcp_error, 1);
});

test('missing regional access and budget do not become a measured run', () => {
  const contract = plan('east', 'west');
  const east = evidence(contract, 'east'), west = evidence(contract, 'west');
  assert.deepEqual(aggregateRegional(contract, [east]).unavailable, ['west']);
  west.splice(1, 1);
  assert.equal(aggregateRegional(contract, [east, west]).status, 'unavailable');
  const noCold = evidence(contract, 'west');
  noCold[2] = response(2, 'cold-room', 100, 20_000_000, 'timeout');
  assert.deepEqual(aggregateRegional(contract, [east, noCold]).unavailable, ['west']);
});

test('rejects wrong run, mock provenance, room mix and concurrency or undeclared diagnostics', () => {
  const contract = plan('east');
  const modify = fn => { const rows = evidence(contract, 'east'); fn(rows); return [rows]; };
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[0].runId = 'other'; })), /contract mismatch/);
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[0].source = 'mock'; })), /contract mismatch/);
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[2].alias = 'hot-room'; })), /Inconsistent/);
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[2].startedNs = 10_000_000; })), /concurrency/);
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[1].body = 'secret'; })), /Inconsistent/);
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[1].responseBytes = 0; })), /Inconsistent/);
  assert.throws(() => aggregateRegional(contract, modify(rows => { rows[0].region = 'west'; })), /Unplanned/);
  const wrongContract = plan('east');
  wrongContract.regions[0].ceilings.errorBps = 1;
  assert.throws(() => aggregateRegional(wrongContract, [evidence(contract, 'east')]), /contract mismatch/);
  wrongContract.regions[0].rooms[1].mix = 'hot';
  assert.throws(() => regionalContract(wrongContract), /Inconsistent or excessive/);
});

test('CLI has no default access and produces unavailable evidence, not probe samples', async t => {
  const contract = plan('east');
  const { dir, contractFile } = local(t, contract);
  const attempt = await run(['probe', contractFile, 'east']).catch(error => error);
  assert.equal(attempt.code, 2);
  const output = ndjson(attempt.stdout);
  assert.deepEqual(output, [evidence(contract, 'east')[0], { type: 'end', status: 'unavailable' }]);
  const file = join(dir, 'east.ndjson');
  writeFileSync(file, attempt.stdout);
  const result = await run(['aggregate', contractFile, file]).catch(error => error);
  assert.equal(result.code, 2);
  assert.equal(JSON.parse(result.stdout).status, 'unavailable');
});

test('owner opt-in uses the shipped MCP read and omits briefing data and private paths', { skip: !process.getuid }, async t => {
  const { harnessSocket } = await import('./peer-room-harness.mjs');
  const { peerMemberBriefing } = await import('./peer-room-state.mjs');
  const contract = plan('east');
  contract.regions[0].timeoutMs = 4_000;
  const { dir, contractFile } = local(t, contract);
  const targets = [], reads = [0, 0], servers = [];
  // Disposable local room surfaces only. No external host or production data is used.
  try {
    for (const [i, room] of contract.regions[0].rooms.entries()) {
      const roomId = `54cbe7c0-0000-4000-8000-00000000000${i}`;
      const socket = join(dir, `${i}.sock`);
      const state = { room: roomId, seq: 2, head: 'b'.repeat(64), goal: 'PRIVATE_BRIEFING_MARKER',
        repository: 'fixture/room', members: { alice: { state: 'joined' } },
      };
      servers.push(await harnessSocket(socket, { briefing() { reads[i]++; return peerMemberBriefing(state, 'alice'); } },
        () => assert.fail('probe invoked an owner action')));
      targets.push({ alias: room.alias, roomId, socket });
    }
    const allowlist = join(dir, 'owner.json');
    writeFileSync(allowlist, JSON.stringify({ version: 1, kind: 'deployed-owner', region: 'east',
      candidateSha256: contract.candidateSha256, targets }), { mode: 0o600 });
    const attempt = await run(['probe', contractFile, 'east', '--execute', allowlist]);
    const rows = ndjson(attempt.stdout);
    assert.equal(rows.at(-1).status, 'complete');
    assert.deepEqual(reads, [2, 1]);
    assert.ok(rows.slice(1, -1).every(row => row.outcome === 'ok' && row.responseBytes > 0));
    assert.doesNotMatch(attempt.stdout, /PRIVATE_BRIEFING_MARKER|fixture\/room|\.sock|54cbe7c0/);
    const report = aggregateRegional(contract, [rows]);
    assert.equal(report.unavailable.length, 0);
  } finally {
    for (const server of servers) server.close();
  }
});
