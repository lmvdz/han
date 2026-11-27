// Disposable direct-loopback workload. This is not a qualification or provider trial.
import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { eventDigest, signCharter } from './peer-room-store.mjs';

const server = fileURLToPath(new URL('./peer-room.mjs', import.meta.url));
const defaultCarrier = fileURLToPath(new URL(`../../target/debug/han-room-carrier${process.platform === 'win32' ? '.exe' : ''}`, import.meta.url));
const levels = [1, 3];
const idleMs = 125;
const deadlineMs = 8_000;
const maxEvents = 192;
const exec = promisify(execFile);
const counterKeys = ['sentMessages', 'sentBytes', 'receivedMessages', 'receivedBytes', 'peakQueuedBytes'];
const requireThat = (condition, reason) => { if (!condition) throw Error(reason); };
const natural = n => Number.isSafeInteger(n) && n >= 0;

export function ownerObservation(value) {
  requireThat(value?.transport && counterKeys.every(key => natural(value.transport[key]))
    && ['workerDispatches', 'workflowWakes', 'memoryBytes', 'cpuMicros', 'databaseBytes'].every(key => natural(value[key]))
    && Array.isArray(value.resources) && value.resources.every(resource => typeof resource === 'string'),
  'Incomplete owner metrics');
  requireThat(value.workerDispatches === 0, 'Unexpected worker dispatch');
  return {
    transport: Object.fromEntries(counterKeys.map(key => [key, value.transport[key]])),
    workerDispatches: value.workerDispatches, workflowWakes: value.workflowWakes,
    memoryBytes: value.memoryBytes, cpuMicros: value.cpuMicros, databaseBytes: value.databaseBytes,
    resources: value.resources.toSorted(),
  };
}

export function classifyWakes(before, after, useful) {
  requireThat([before, after, useful].every(natural) && after >= before && after - before >= useful, 'Incomplete wake observations');
  return { before, after, observed: after - before, useful, redundant: after - before - useful };
}

// No resource inspection of unrelated processes. Platform gaps are explicit.
function openDescriptors(pid) {
  if (process.platform !== 'linux') return { kind: 'unavailable' };
  try { return { kind: 'linux-proc-fd', count: readdirSync(`/proc/${pid}/fd`).length }; }
  catch { return { kind: 'unavailable' }; }
}

function launch(file, clock, signal, incarnation) {
  signal.throwIfAborted();
  const launchedNs = clock();
  const child = spawn(process.execPath, [server, 'serve', file], {
    stdio: ['pipe', 'pipe', 'ignore'], detached: process.platform !== 'win32', windowsHide: true,
    env: process.platform === 'win32' && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {},
  });
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const events = [], waits = new Set();
  let failure, result, serial = 0;
  function fail(error) {
    failure ??= error;
    for (const waiter of waits) waiter.finish(failure);
  }
  const abort = () => fail(signal.reason);
  signal.addEventListener('abort', abort, { once: true });
  const closed = new Promise(done => child.once('close', (code, termination) => {
    result = { code, termination };
    lines.close();
    signal.removeEventListener('abort', abort);
    fail(Error('Owner process stopped'));
    done(result);
  }));
  child.on('error', () => fail(Error('Owner process failed to spawn')));
  child.stdin.on('error', () => fail(Error('Owner command pipe failed')));
  child.stdout.on('error', () => fail(Error('Owner output pipe failed')));
  lines.on('line', line => {
    if (failure) return;
    try {
      requireThat(line.length <= 64 * 1024 && events.length < maxEvents, 'Owner output bound exceeded');
      const value = JSON.parse(line);
      requireThat(value && (typeof value.type === 'string' || typeof value.id === 'string'), 'Malformed owner output');
      requireThat(!['carrier-protocol-error', 'peer-message-refused', 'worker-interrupted'].includes(value.type), 'Owner reported unexpected protocol or worker failure');
      const record = { ns: clock(), value };
      if (!value.id) events.push(record);
      for (const waiter of waits) if (waiter.match(record)) waiter.finish(null, record);
    } catch { fail(Error('Invalid owner observation')); }
  });
  function wait(match, description) {
    if (failure) return Promise.reject(failure);
    const saved = events.find(match);
    if (saved) return Promise.resolve(saved);
    return new Promise((yes, no) => {
      const timer = setTimeout(() => waiter.finish(Error(`Missing owner ${description}`)), description==='ready'?30_000:deadlineMs);
      const waiter = { match, finish(error, record) {
        waits.delete(waiter);
        clearTimeout(timer);
        if (error) no(error); else yes(record);
      } };
      waits.add(waiter);
    });
  }
  return {
    launchedNs, incarnation, pid: child.pid, events,
    wait(type, fromNs = 0, seq) {
      return wait(({ ns, value }) => ns >= fromNs && value.type === type && (seq === undefined || value.seq === seq), type);
    },
    async command(op, data = {}) {
      if (failure) throw failure;
      const id = String(++serial);
      const reply = wait(({ value }) => value.id === id, `${op} response`);
      child.stdin.write(JSON.stringify({ id, op, ...data }) + '\n');
      const { value } = await reply;
      requireThat(!value.error && Object.hasOwn(value, 'value'), `Owner refused ${op}`);
      return value.value;
    },
    async stop() {
      if (!result && !child.stdin.destroyed) child.stdin.end();
      const clean = await settledWithin(closed, 3_000);
      if (clean) {
        requireThat(clean.code === 0, 'Owner process did not exit normally');
        return;
      }
      // Do not orphan the native child on forced cleanup. This targets only our process group/tree.
      if (!result && child.pid) {
        if (process.platform === 'win32') {
          try { await exec('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], { timeout: 3_000, windowsHide: true }); }
          catch { if (!result) child.kill('SIGKILL'); }
        } else {
          try { process.kill(-child.pid, 'SIGKILL'); } catch (e) { if (e.code !== 'ESRCH') throw e; }
        }
      }
      requireThat(await settledWithin(closed, 3_000), 'Owner process tree did not stop');
      throw Error('Owner process required forced cleanup');
    },
  };
}

async function settledWithin(promise, ms) {
  const controller = new AbortController();
  try { return await Promise.race([promise, delay(ms, null, { signal: controller.signal })]); }
  finally { controller.abort(); }
}

function setup(root, label, fixture, carrier) {
  const { charter, keys, digest: expectedDigest, deviceSeeds } = fixture;
  const signatures = charter.founders.map(({ id }) => signCharter(charter, id, keys.get(id)));
  const dir = join(root, label);
  mkdirSync(dir, { mode: 0o700 });
  const owners = charter.founders.map(({ id: owner, node }, i) => {
    const ownerDir = join(dir, owner);
    mkdirSync(ownerDir, { mode: 0o700 });
    const bundle = join(ownerDir, 'charter.json'), signerFile = join(ownerDir, 'signer.pem');
    const deviceFile = join(ownerDir, 'device.key'), file = join(ownerDir, 'owner.json');
    writeFileSync(bundle, JSON.stringify({ charter, signatures }), { mode: 0o600 });
    writeFileSync(signerFile, keys.get(owner).export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    writeFileSync(deviceFile, deviceSeeds.get(owner), { mode: 0o600 });
    return { file, node, peer: charter.founders[1 - i].node, config: {
      carrier, expectedDigest, owner, bundle, signerFile, deviceFile,
      database: join(ownerDir, 'room.sqlite'), bind: '127.0.0.1:0', workers: [],
    } };
  });
  return { label, roomId: charter.room, charterDigest: expectedDigest, owners, snapshots: [], reconnect: {} };
}

async function waitReady(target, owner) {
  const { ns, value } = await owner.wait('ready');
  const [address] = value.addrs ?? [];
  requireThat(value.node === target.node && value.peer === target.peer && !value.relay && value.addrs.length === 1
    && /^127\.0\.0\.1:[1-9]\d{0,4}$/.test(address), 'Unexpected loopback carrier identity or address');
  return { ns, address };
}

async function snapshot(room, phase, clock, owners = ['a', 'b']) {
  const entries = await Promise.all(owners.map(async owner => {
    const child = room[owner];
    const observation = ownerObservation(await child.command('metrics'));
    return { owner, incarnation: child.incarnation, pid: child.pid, observedNs: clock(),
      openDescriptors: openDescriptors(child.pid), ...observation };
  }));
  room.snapshots.push({ phase, owners: entries });
  return Object.fromEntries(entries.map(entry => [entry.owner, entry]));
}

async function briefing(owner, state, seq, head) {
  const brief = await owner.command('briefing');
  requireThat(brief?.membershipState === 'joined' && brief.state === state && brief.seq === seq
    && (head === undefined || brief.roomHead === head), 'Unexpected owner briefing projection');
  return brief;
}

function timestamps(child, type, fromNs, untilNs, seq) {
  return child.events.flatMap(({ ns, value }) => ns >= fromNs && ns <= untilNs && value.type === type
    && (seq === undefined || value.seq === seq) ? [ns] : []);
}

async function localLevel(root, fixtures, size, clock, signal, carrier) {
  const folder = join(root, `level-${size}`), processes = new Set();
  mkdirSync(folder, { mode: 0o700 });
  const phaseStartNs = clock();
  const rooms = fixtures.slice(0, size).map((fixture, i) => setup(folder, `room-${i + 1}`, fixture, carrier));
  function start(room, index, incarnation) {
    const target = room.owners[index];
    if (incarnation === 'initial') writeFileSync(target.file, JSON.stringify(target.config), { mode: 0o600 });
    const child = launch(target.file, clock, signal, incarnation);
    processes.add(child);
    return child;
  }
  async function stop(owner) {
    try { await owner.stop(); } finally { processes.delete(owner); }
  }
  async function all(fn) {
    // Drain siblings before cleanup: a listener ready in another room may still be spawning its dialer.
    const results = await Promise.allSettled(rooms.map(fn));
    const failed = results.find(result => result.status === 'rejected');
    if (failed) throw failed.reason;
  }
  try {
    for (const room of rooms) room.a = start(room, 0, 'initial');
    await all(async room => {
      const a = await waitReady(room.owners[0], room.a);
      room.owners[1].config.peerDirect = a.address;
      room.b = start(room, 1, 'initial');
      const b = await waitReady(room.owners[1], room.b);
      const synced = await Promise.all([room.a, room.b].map(owner => owner.wait('synchronized', 0, 0)));
      room.startup = { a: { launchNs: room.a.launchedNs, readyNs: a.ns, synchronizedNs: synced[0].ns },
        b: { launchNs: room.b.launchedNs, readyNs: b.ns, synchronizedNs: synced[1].ns } };
      for (const owner of [room.a, room.b]) {
        await owner.command('membership', { payload: { version: 1, decision: 'join', note: 'Disposable capacity probe' } });
      }
      await Promise.all([room.a, room.b].map(owner => owner.wait('synchronized', 0, 2)));
      room.idleBefore = await snapshot(room, 'before-passive-read', clock);
      room.passiveReads = await Promise.all(['a', 'b'].map(async owner => {
        const startedNs = clock();
        const brief = await briefing(room[owner], 'not_started', 2);
        return { owner, startedNs, finishedNs: clock(), seq: brief.seq, head: brief.roomHead };
      }));
      requireThat(room.passiveReads[0].head === room.passiveReads[1].head, 'Passive room heads disagree');
    });
    await delay(idleMs, undefined, { signal });
    await all(async room => {
      room.idleAfter = await snapshot(room, 'idle-after-passive-read', clock);
      requireThat(room.idleAfter.a.workflowWakes === room.idleBefore.a.workflowWakes
        && room.idleAfter.b.workflowWakes === room.idleBefore.b.workflowWakes, 'Passive workload triggered a workflow wake');
      const task = randomUUID();
      const startedNs = clock();
      const certificate = await room.b.command('start', { task });
      const acknowledgedNs = clock();
      requireThat(certificate?.event?.room === room.roomId && certificate.event.kind === 'start' && certificate.event.seq === 3
        && certificate.event.data?.payload?.task === task
        && Array.isArray(certificate.votes) && certificate.votes.length === 2
        && room.owners.every(owner => certificate.votes.some(vote => vote.id === owner.config.owner)), 'Missing signed handoff certificate');
      const head = eventDigest(certificate.event);
      const sync = await Promise.all([room.a, room.b].map(owner => owner.wait('synchronized', startedNs, 3)));
      const projected = await Promise.all([room.a, room.b].map(owner => briefing(owner, 'ready', 3, head)));
      requireThat(projected.every(brief => brief.activeRole === 'builder'), 'Handoff did not expose a builder assignment');
      const beforeRestart = await snapshot(room, 'after-signed-handoff', clock);
      room.handoff = { task, head, seq: 3, startedNs, acknowledgedNs,
        owners: ['a', 'b'].map((owner, i) => ({ owner, synchronizedNs: sync[i].ns,
          advisoryWakes: classifyWakes(room.idleAfter[owner].workflowWakes, beforeRestart[owner].workflowWakes, 1) })) };
      const prior = await room.b.command('notes', { page: { author: room.owners[0].config.owner } });
      requireThat(prior?.streams?.length === 1 && prior.streams[0].notes.length === 0, 'Unexpected receiver suffix before disconnect');
    });

    const outageStartNs = clock();
    await all(async room => {
      await stop(room.b);
      room.reconnect.disconnectedNs = (await room.a.wait('disconnected', outageStartNs)).ns;
      const status = await room.a.command('status');
      requireThat(status?.synchronized === false && status.head === room.handoff.head, 'Partition was not observed');
      await briefing(room.a, 'ready', 3, room.handoff.head);
      const draft = await room.a.command('draft', { payload: { kind: 'note', text: 'Disposable signed suffix' } });
      const note = await room.a.command('share-draft', { draft: draft.id });
      requireThat(note?.seq === 1 && /^[a-f0-9]{64}$/.test(note.digest), 'Offline suffix was not committed');
      room.reconnect.note = { digest: note.digest, seq: note.seq, committedNs: clock() };
      room.offline = await snapshot(room, 'offline-after-signed-note', clock, ['a']);
    });
    const reconnectBatchNs = clock();
    for (const room of rooms) room.b = start(room, 1, 'restarted');
    await all(async room => {
      const b = await waitReady(room.owners[1], room.b);
      const observed = await Promise.all([
        room.a.wait('synchronized', reconnectBatchNs, 3),
        room.b.wait('synchronized', reconnectBatchNs, 3),
        room.b.wait('notes-updated', reconnectBatchNs),
      ]);
      await Promise.all([room.a, room.b].map(owner => briefing(owner, 'ready', 3, room.handoff.head)));
      const inbox = await room.b.command('notes', { page: { author: room.owners[0].config.owner } });
      const notes = inbox?.streams?.[0]?.notes;
      requireThat(inbox?.streams?.length === 1 && notes?.length === 1 && notes[0].digest === room.reconnect.note.digest
        && notes[0].seq === room.reconnect.note.seq && !inbox.streams[0].conflict, 'Receiver did not converge on exactly one signed note');
      const verifiedNs = clock();
      const recovered = await snapshot(room, 'reconnected-after-catch-up', clock);
      const wakes = timestamps(room.b, 'notes-updated', reconnectBatchNs, recovered.b.observedNs);
      room.reconnect = { ...room.reconnect, launchNs: room.b.launchedNs, readyNs: b.ns, synchronizedNs: { a: observed[0].ns, b: observed[1].ns },
        firstNoteWakeNs: observed[2].ns, verifiedNs, catchUpNs: verifiedNs - reconnectBatchNs,
        noteWakes: { receiveNs: wakes, ...classifyWakes(0, wakes.length, 1) },
        workflowWakes: { a: classifyWakes(room.offline.a.workflowWakes, recovered.a.workflowWakes, 0),
          b: classifyWakes(0, recovered.b.workflowWakes, 0) } };
    });
    return { size, phaseStartNs, reconnectBatchNs, completedNs: clock(), rooms: rooms.map(room => ({
      room: room.label, roomId: room.roomId, charterDigest: room.charterDigest, startup: room.startup,
      passiveReads: room.passiveReads, handoff: room.handoff, reconnect: room.reconnect, snapshots: room.snapshots,
    })) };
  } finally {
    const cleanup = await Promise.allSettled([...processes].map(stop));
    const failed = cleanup.find(result => result.status === 'rejected');
    if (failed) throw failed.reason;
  }
}

async function runFleet(carrierArg, signal) {
  const carrier = resolve(carrierArg ?? process.env.HAN_ROOM_CARRIER ?? defaultCarrier);
  requireThat(statSync(carrier, { throwIfNoEntry: false })?.isFile(), 'Build or select the native han-room-carrier first');
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'han-fleet-')));
  const origin = process.hrtime.bigint(), clock = () => Number(process.hrtime.bigint() - origin);
  try {
    // Same three disposable charter definitions, fresh local databases at each startup level.
    const {definition}=await import('./peer-room-disclosure.fixture.mjs');
    const fixtures = Array.from({ length: levels.at(-1) }, (_, i) => definition(`local fleet ${i + 1}`));
    const observations = [];
    for (const size of levels) observations.push(await localLevel(root, fixtures, size, clock, signal, carrier));
    return { kind: 'han-local-room-envelope/v1', platform: process.platform, nodeVersion: process.version,
      carrier: 'han-room-carrier', network: 'direct-loopback-only', clock: 'observer monotonic nanoseconds',
      idleMs, workersConfigured: 0, workerDispatchesObserved: 0, providerSpendMeasured: false, observations,
      scope: 'Fixed one-/three-room disposable process trial; no inter-region, saturation, cost, or qualification inference.' };
  } finally { rmSync(root, { recursive: true, force: true, maxRetries: 3 }); }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const args = process.argv.slice(2);
  const usage = 'peer-room-fleet.probe.mjs --execute [--carrier PATH]';
  const controller = new AbortController();
  const abort = () => controller.abort(Error('Probe interrupted'));
  try {
    if (!args.length || (args.length === 1 && args[0] === '--help')) console.log(`${usage}\nNo owner processes are started by default.`);
    else {
      requireThat(args[0] === '--execute' && (args.length === 1 || (args.length === 3 && args[1] === '--carrier' && args[2])), usage);
      process.once('SIGINT', abort);
      process.once('SIGTERM', abort);
      const report = await runFleet(args[2], controller.signal);
      console.log(JSON.stringify(report));
    }
  } catch (error) {
    console.error(error.code ? 'Local envelope probe failed while accessing a fixture or process' : error.message);
    process.exitCode = 1;
  } finally {
    process.removeListener('SIGINT', abort);
    process.removeListener('SIGTERM', abort);
  }
}
