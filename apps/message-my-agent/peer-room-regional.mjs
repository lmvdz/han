import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const source = 'han-owner-mcp-resource/v1';
const uri = 'han://peer-room/briefing';
const harness = fileURLToPath(new URL('./peer-room-harness.mjs', import.meta.url));
const protocolVersion = '2025-11-25';
const maxReply = 512 * 1024;
const maxSamples = 256;
const maxRunNs = 125_000_000_000;
const outcomes = ['ok', 'timeout', 'transport', 'mcp_error', 'protocol'];
const label = /^[a-z0-9][a-z0-9-]{0,47}$/;
const digest = /^[0-9a-f]{64}$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const text = (pattern, value) => typeof value === 'string' && pattern.exec(value)?.[0] === value;
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const exact = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const requireThat = (condition, reason) => { if (!condition) throw Error(reason); };
const unique = values => new Set(values).size === values.length;

export function regionalContract(input) {
  requireThat(exact(input, ['version', 'runId', 'candidateSha256', 'regions']) && input.version === 1
    && text(label, input.runId) && text(digest, input.candidateSha256) && Array.isArray(input.regions)
    && integer(input.regions.length, 1, 16), 'Invalid regional contract');
  const { runId, candidateSha256 } = input;
  const regions = input.regions.map(region => {
    requireThat(exact(region, ['region', 'concurrency', 'timeoutMs', 'rooms', 'ceilings'])
      && text(label, region.region) && integer(region.concurrency, 1, 8) && integer(region.timeoutMs, 1, 10_000)
      && Array.isArray(region.rooms) && integer(region.rooms.length, 2, 16), 'Invalid regional load');
    const { concurrency, timeoutMs, ceilings } = region;
    const rooms = region.rooms.map(room => {
      requireThat(exact(room, ['alias', 'mix', 'samples']) && text(label, room.alias)
        && ['hot', 'cold'].includes(room.mix) && integer(room.samples, 1, maxSamples), 'Invalid room mixture');
      return { alias: room.alias, mix: room.mix, samples: room.samples };
    });
    const total = rooms.reduce((n, room) => n + room.samples, 0);
    requireThat(unique(rooms.map(room => room.alias)) && rooms.some(room => room.mix === 'hot')
      && rooms.some(room => room.mix === 'cold') && integer(total, concurrency, maxSamples)
      && Math.ceil(total / concurrency) * timeoutMs <= 120_000, 'Inconsistent or excessive regional load');
    requireThat(exact(ceilings, ['p95Ms', 'p99Ms', 'errorBps', 'maxSampleBytes'])
      && integer(ceilings.p95Ms, 1, timeoutMs) && integer(ceilings.p99Ms, ceilings.p95Ms, timeoutMs)
      && integer(ceilings.errorBps, 0, 10_000)
      && integer(ceilings.maxSampleBytes, 1, maxReply + 256), 'Invalid regional ceilings');
    return { region: region.region, concurrency, timeoutMs, rooms, ceilings: {
      p95Ms: ceilings.p95Ms, p99Ms: ceilings.p99Ms, errorBps: ceilings.errorBps, maxSampleBytes: ceilings.maxSampleBytes,
    } };
  });
  requireThat(unique(regions.map(region => region.region)), 'Duplicate region');
  return { version: 1, runId, candidateSha256, regions };
}

function workload(region) {
  const total = region.rooms.reduce((n, room) => n + room.samples, 0);
  const used = region.rooms.map(() => 0);
  // Schedule proportionally across the run rather than exhausting all cold samples first.
  return Array.from({ length: total }, (_, i) => {
    let choice = -1;
    let best = -Infinity;
    for (const [j, room] of region.rooms.entries()) {
      const priority = (i + 1) * room.samples - used[j] * total;
      if (used[j] < room.samples && priority > best) { choice = j; best = priority; }
    }
    used[choice]++;
    return region.rooms[choice].alias;
  });
}

const fingerprint = contract => createHash('sha256').update(JSON.stringify(contract)).digest('hex');
const header = (contract, region) => ({
  type: 'run', source, runId: contract.runId, contractSha256: fingerprint(contract), region,
});
const framed = request => Buffer.from(JSON.stringify({ jsonrpc: '2.0', ...request }) + '\n');
const briefingRequest = id => framed({ id, method: 'resources/read', params: { uri } });

function jsonFile(file, limit, reason, ownerOnly = false) {
  try { return JSON.parse(fileText(file, limit, ownerOnly)); } catch { throw Error(reason); }
}

function fileText(file, limit, ownerOnly = false) {
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)
    | (ownerOnly ? constants.O_NOFOLLOW : 0));
  try {
    const stat = fstatSync(fd);
    requireThat(stat.isFile() && stat.size <= limit && (!ownerOnly
      || (process.getuid && stat.uid === process.getuid() && !(stat.mode & 0o077))), 'Invalid input file');
    const bytes = Buffer.allocUnsafe(limit + 1);
    let length = 0;
    while (length < bytes.length) {
      const read = readSync(fd, bytes, length, bytes.length - length);
      if (!read) break;
      length += read;
    }
    requireThat(length <= limit, 'Input exceeds size limit');
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
  } finally { closeSync(fd); }
}

function localTargets(file, contract, region) {
  if (!process.getuid || !constants.O_NOFOLLOW) return null;
  let local;
  try { local = JSON.parse(fileText(file, 32 * 1024, true)); } catch { return null; }
  requireThat(exact(local, ['version', 'kind', 'region', 'candidateSha256', 'targets']) && local.version === 1
    && local.kind === 'deployed-owner' && local.region === region.region && local.candidateSha256 === contract.candidateSha256
    && Array.isArray(local.targets) && local.targets.length === region.rooms.length, 'Invalid deployed owner allowlist');
  const aliases = new Set(region.rooms.map(room => room.alias));
  for (const target of local.targets) {
    requireThat(exact(target, ['alias', 'roomId', 'socket']) && aliases.delete(target.alias)
      && text(uuid, target.roomId) && typeof target.socket === 'string' && target.socket.length <= 1024
      && !target.socket.includes('\0') && isAbsolute(target.socket), 'Invalid deployed owner targets');
  }
  requireThat(unique(local.targets.map(target => target.roomId)) && unique(local.targets.map(target => target.socket)),
    'Deployed rooms must be distinct');
  return local.targets;
}

function validBriefing(result, roomId) {
  if (!Array.isArray(result?.contents) || result.contents.length !== 1) return false;
  const [item] = result.contents;
  if (item?.uri !== uri || item.mimeType !== 'application/json' || typeof item.text !== 'string') return false;
  try {
    const info = JSON.parse(item.text);
    return info?.room === roomId && info.trust === 'untrusted' && info.membershipState === 'joined'
      && integer(info.seq, 0, Number.MAX_SAFE_INTEGER) && text(digest, info.roomHead);
  } catch { return false; }
}

class OwnerMcp {
  pending = new Map();
  scratch = Buffer.allocUnsafe(maxReply);
  used = 0;
  closed = false;

  constructor(target, timeoutMs) {
    this.target = target;
    this.timeoutMs = timeoutMs;
    // No remote URLs, configurable executables, shell, or child stderr in evidence.
    this.child = spawn(process.execPath, [harness, target.socket], { env: {}, stdio: ['pipe', 'pipe', 'ignore'] });
    this.child.on('error', () => this.close());
    this.child.on('exit', () => this.close());
    this.child.stdin.on('error', () => this.close());
    this.child.stdout.on('error', () => this.close());
    this.child.stdout.on('end', () => this.close());
    this.child.stdout.on('data', chunk => this.read(chunk));
  }

  close(outcome = 'transport') {
    if (this.closed) return;
    this.closed = true;
    this.scratch.fill(0, 0, this.used);
    this.child.stdin.destroy();
    this.child.stdout.destroy();
    this.child.kill('SIGKILL');
    for (const id of this.pending.keys()) this.finish(id, outcome);
  }

  finish(id, outcome, responseBytes = 0) {
    const p = this.pending.get(id);
    this.pending.delete(id);
    clearTimeout(p.timer);
    p.resolve({ outcome, requestBytes: responseBytes ? p.size : p.written, responseBytes });
  }

  read(chunk) {
    for (let offset = 0; !this.closed && offset < chunk.length;) {
      const newline = chunk.indexOf(10, offset);
      const end = newline < 0 ? chunk.length : newline;
      if (this.used + end - offset >= maxReply) { this.close('protocol'); return; }
      chunk.copy(this.scratch, this.used, offset, end);
      this.used += end - offset;
      if (newline < 0) return;
      const bytes = this.used + 1;
      let packet;
      try {
        packet = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(this.scratch.subarray(0, this.used)));
      } catch { this.close('protocol'); return; }
      this.scratch.fill(0, 0, this.used);
      this.used = 0;
      offset = end + 1;
      const p = this.pending.get(packet?.id);
      if (packet?.jsonrpc !== '2.0' || !p || Object.hasOwn(packet, 'result') === Object.hasOwn(packet, 'error')) {
        this.close('protocol'); return;
      }
      const outcome = Object.hasOwn(packet, 'error') ? 'mcp_error' : p.check(packet.result) ? 'ok' : 'protocol';
      this.finish(packet.id, outcome, bytes);
    }
  }

  request(id, frame, check) {
    if (this.closed) return Promise.resolve({ outcome: 'transport', requestBytes: 0, responseBytes: 0 });
    return new Promise(resolve => {
      const p = { size: frame.length, written: 0, check, resolve, timer: setTimeout(() => {
        this.finish(id, 'timeout');
        this.close();
      }, this.timeoutMs) };
      this.pending.set(id, p);
      this.child.stdin.write(frame, error => { if (error) this.close(); else p.written = frame.length; });
    });
  }

  async initialize() {
    const frame = framed({ id: 0, method: 'initialize', params: {
      protocolVersion, capabilities: {}, clientInfo: { name: 'han-owner-regional-probe', version: '1' },
    } });
    const result = await this.request(0, frame, value => value?.protocolVersion === protocolVersion
      && value.serverInfo?.name === 'han-peer-room' && value.serverInfo.version === '1' && !!value.capabilities?.resources);
    if (result.outcome !== 'ok' || this.closed) return false;
    return new Promise(resolve => {
      this.child.stdin.write(framed({ method: 'notifications/initialized' }), error => resolve(!error && !this.closed));
    });
  }
}

async function probe(contract, region, allowlist, emit) {
  await emit(header(contract, region.region));
  const footer = async status => { await emit({ type: 'end', status }); return status; };
  if (!allowlist) return footer('unavailable');
  const targets = localTargets(allowlist, contract, region);
  if (!targets) return footer('unavailable');
  const adapters = new Map();
  try {
    for (const target of targets) {
      adapters.set(target.alias, new OwnerMcp(target, region.timeoutMs));
    }
    if (!(await Promise.all([...adapters.values()].map(adapter => adapter.initialize()))).every(Boolean)) {
      return footer('unavailable');
    }
    const aliases = workload(region);
    const origin = process.hrtime.bigint();
    for (let i = 0; i < aliases.length; i += region.concurrency) {
      const batch = aliases.slice(i, i + region.concurrency);
      const samples = await Promise.all(batch.map(async (alias, j) => {
        const ordinal = i + j + 1;
        const adapter = adapters.get(alias);
        const frame = briefingRequest(ordinal);
        const start = process.hrtime.bigint();
        const result = await adapter.request(ordinal, frame, value => validBriefing(value, adapter.target.roomId));
        return { type: 'sample', ordinal, alias, startedNs: Number(start - origin),
          elapsedNs: Number(process.hrtime.bigint() - start), ...result };
      }));
      for (const sample of samples) await emit(sample);
    }
    return footer('complete');
  } finally {
    for (const adapter of adapters.values()) adapter.close();
  }
}

function percentiles(values) {
  const sorted = values.toSorted((a, b) => a - b);
  const rank = p => sorted[Math.ceil(p * sorted.length) - 1];
  return { p50: rank(0.5), p95: rank(0.95), p99: rank(0.99), max: sorted.at(-1) };
}

function stats(rows) {
  const errors = Object.fromEntries(outcomes.slice(1).map(kind => [kind, 0]));
  let requestBytes = 0, responseBytes = 0, failures = 0;
  for (const row of rows) {
    if (row.outcome !== 'ok') { failures++; errors[row.outcome]++; }
    requestBytes += row.requestBytes;
    responseBytes += row.responseBytes;
  }
  return { samples: rows.length, failures, errorBps: failures * 10_000 / rows.length, errors, requestBytes, responseBytes,
    latencyNs: percentiles(rows.map(row => row.elapsedNs)),
    sampleBytes: percentiles(rows.map(row => row.requestBytes + row.responseBytes)),
  };
}

function sampleMatches(row, alias, ordinal) {
  const bytes = briefingRequest(ordinal).length;
  return exact(row, ['type', 'ordinal', 'alias', 'startedNs', 'elapsedNs', 'outcome', 'requestBytes', 'responseBytes'])
    && row.type === 'sample' && row.ordinal === ordinal && row.alias === alias && outcomes.includes(row.outcome)
    && integer(row.startedNs, 0, maxRunNs) && integer(row.elapsedNs, 1, 15_000_000_000)
    && [0, bytes].includes(row.requestBytes) && integer(row.responseBytes, 0, maxReply)
    && (row.responseBytes === 0 || row.requestBytes === bytes)
    && (!['ok', 'mcp_error'].includes(row.outcome) || row.responseBytes > 0)
    && (!['timeout', 'transport'].includes(row.outcome) || row.responseBytes === 0);
}

function checkRegion(region, rows) {
  const aliases = workload(region);
  if (rows.length < aliases.length) return null;
  requireThat(rows.length === aliases.length, 'Excess regional sample budget');
  let previousEnd = 0;
  for (let i = 0; i < rows.length; i += region.concurrency) {
    const batch = rows.slice(i, i + region.concurrency);
    let lastStart = previousEnd, firstEnd = Infinity, lastEnd = 0;
    for (const [j, row] of batch.entries()) {
      requireThat(sampleMatches(row, aliases[i + j], i + j + 1) && row.startedNs >= lastStart, 'Inconsistent regional sample');
      lastStart = row.startedNs;
      const end = row.startedNs + row.elapsedNs;
      firstEnd = Math.min(firstEnd, end);
      lastEnd = Math.max(lastEnd, end);
    }
    requireThat(lastStart < firstEnd, 'Regional concurrency not observed');
    previousEnd = lastEnd;
  }
  const rooms = region.rooms.map(({ alias, mix }) => ({ alias, mix, ...stats(rows.filter(row => row.alias === alias)) }));
  const totals = stats(rows);
  const { p95Ms, p99Ms, errorBps, maxSampleBytes } = region.ceilings;
  return { region: region.region, concurrency: region.concurrency, timeoutMs: region.timeoutMs, rooms, ...totals,
    available: rooms.every(room => room.failures < room.samples),
    ceilings: region.ceilings,
    exceeded: [totals.latencyNs.p95 > p95Ms * 1e6 && 'p95Ms', totals.latencyNs.p99 > p99Ms * 1e6 && 'p99Ms',
      totals.failures * 10_000 > totals.samples * errorBps && 'errorBps', totals.sampleBytes.max > maxSampleBytes && 'maxSampleBytes'].filter(Boolean),
  };
}

export function aggregateRegional(input, batches) {
  const contract = regionalContract(input);
  requireThat(batches.length <= contract.regions.length, 'Too many regional files');
  const reports = new Map();
  for (const [start, ...body] of batches) {
    requireThat(exact(start, ['type', 'source', 'runId', 'contractSha256', 'region']) && start.type === 'run'
      && start.source === source && start.runId === contract.runId && start.contractSha256 === fingerprint(contract), 'Regional evidence contract mismatch');
    const region = contract.regions.find(plan => plan.region === start.region);
    requireThat(region && !reports.has(start.region), 'Unplanned or duplicate region');
    const end = body.pop();
    requireThat(exact(end, ['type', 'status']) && end.type === 'end' && ['unavailable', 'complete'].includes(end.status), 'Missing regional completion record');
    requireThat(end.status !== 'unavailable' || body.length === 0, 'Invalid unavailable regional record');
    reports.set(start.region, end.status === 'complete' ? checkRegion(region, body) : null);
  }
  const regions = contract.regions.map(({ region }) => reports.get(region)).filter(Boolean);
  const unavailable = contract.regions.filter(({ region }) => !reports.get(region)?.available).map(({ region }) => region);
  const status = unavailable.length ? 'unavailable' : regions.some(region => region.exceeded.length) ? 'ceiling_exceeded' : 'measured';
  return { status, source, runId: contract.runId, candidateSha256: contract.candidateSha256,
    contractSha256: fingerprint(contract), unavailable, regions,
    scope: 'Operator-collected local MCP briefing reads only; no independent provenance or capacity extrapolation.',
  };
}

const emit = value => new Promise((yes, no) => process.stdout.write(JSON.stringify(value) + '\n', e => e ? no(e) : yes()));
const usage = 'peer-room-regional.mjs probe CONTRACT REGION [--execute OWNER_ALLOWLIST] | aggregate CONTRACT [REGION_NDJSON ...]';

async function cli([command, file, ...args]) {
  if (command === '--help' && !file) { console.log(usage); return; }
  requireThat(['probe', 'aggregate'].includes(command) && file, usage);
  const contract = regionalContract(jsonFile(file, 64 * 1024, 'Regional contract unavailable'));
  if (command === 'probe') {
    const [name, execute, allowlist] = args;
    const region = contract.regions.find(({ region }) => region === name);
    requireThat(region && (args.length === 1 || (args.length === 3 && execute === '--execute' && allowlist)), usage);
    if (await probe(contract, region, allowlist, emit) !== 'complete') process.exitCode = 2;
    return;
  }
  requireThat(args.length <= contract.regions.length, 'Too many regional files');
  const batches = args.map(path => {
    try {
      const raw = fileText(path, 128 * 1024);
      requireThat(raw.endsWith('\n'), 'Incomplete NDJSON');
      return raw.slice(0, -1).split('\n').map(line => JSON.parse(line));
    } catch { throw Error('Regional NDJSON unavailable or malformed'); }
  });
  const report = aggregateRegional(contract, batches);
  await emit(report);
  if (report.status !== 'measured') process.exitCode = report.status === 'unavailable' ? 2 : 1;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try { await cli(process.argv.slice(2)); }
  catch (error) {
    // Application-level errors are constant labels; never print OS diagnostics, JSON input, or briefing text.
    console.error(error.constructor === Error && !error.code ? error.message : 'Regional probe failed');
    process.exitCode = 1;
  }
}
