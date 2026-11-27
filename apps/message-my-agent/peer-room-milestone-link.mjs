import { spawn } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { canonicalJson, charterDigest } from './peer-room-store.mjs';

const maxRoutes = 16, maxSeen = 128, maxFrame = 8192, writeLimit = 64 * 1024;
const base64Limit = Math.ceil(maxFrame * 4 / 3);
const decoder = new TextDecoder('utf-8', { fatal: true });
const routeFlags = [['bind', '--bind'], ['peerDirect', '--peer-direct'], ['relay', '--relay'], ['peerRelay', '--peer-relay']];

function prepareRoutes(routes, local, room, carrier, deviceFile) {
  if (!Array.isArray(routes) || routes.length > maxRoutes || (routes.length &&
      (typeof carrier !== 'string' || !isAbsolute(carrier) || typeof deviceFile !== 'string' || !isAbsolute(deviceFile)))) {
    throw new Error('Invalid milestone link configuration');
  }
  const scopes = new Set();
  return routes.map(route => {
    const digest = charterDigest(route.destinationCharter);
    const destination = JSON.parse(canonicalJson(route.destinationCharter));
    const remote = destination.founders.find(f => f.id === route.remoteFounder);
    if (!remote || remote.node === local.node || destination.room === room || scopes.has(destination.room)) {
      throw new Error('Milestone route must pin a remote founder in another room');
    }
    scopes.add(destination.room);
    const args = ['--key-file', deviceFile, '--peer', remote.node];
    for (const [key, flag] of routeFlags) {
      if (route[key] === undefined) continue;
      if (typeof route[key] !== 'string' || !route[key] || route[key].length > 2048) throw new Error('Invalid milestone route address');
      args.push(flag, route[key]);
    }
    return { destination, digest, remote, args };
  });
}

function wirePacket(payload) {
  if (typeof payload !== 'string' || !payload.length || payload.length > base64Limit || /[^A-Za-z0-9_-]/.test(payload)) return null;
  const bytes = Buffer.from(payload, 'base64url');
  if (bytes.length > maxFrame || bytes.toString('base64url') !== payload) return null;
  const frame = JSON.parse(decoder.decode(bytes));
  if (frame?.version !== 1 || frame.type !== 'milestone' || Object.keys(frame).length !== 3) return null;
  return frame.packet;
}

// These independent, local-configured links do not join either room's sync
// protocol. A device identity proves the peer endpoint, not an approval by a
// founder. `notify` is synchronous; throw before accepting if the sink is full.
export function openMilestoneLinks({ routes, room, charter, owner, disclosure, carrier, deviceFile, notify }) {
  const homeDigest = charterDigest(charter);
  const founder = charter.founders.find(f => f.id === owner);
  if (!founder || charter.room !== room || typeof notify !== 'function') throw new Error('Invalid local milestone link authority');
  const local = { ...founder }, slots = new Map();
  const config = prepareRoutes(routes, local, room, carrier, deviceFile);
  const notifyRoute = (type, destinationDigest, extra) => {
    // Route state stays usable even if a local observer is backpressured.
    try { notify({ type, destinationDigest, ...extra }); } catch { /* local notice not accepted */ }
  };

  function start(route) {
    const { destination, digest, remote, args } = route;
    const child = spawn(carrier, args, { stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true });
    const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
    const seen = new Set();
    let ready = false, closed = false, session = null, lastSession = 0;
    function stop(unavailable = false) {
      if (closed) return;
      closed = true;
      session = null;
      lines.close();
      child.stdout.resume();
      child.stdin.end();
      if (unavailable) notifyRoute('milestone-route-unavailable', digest);
    }
    child.once('error', () => stop(true));
    child.once('close', () => stop(true));
    child.stdin.on('error', () => stop(true));
    child.stdout.on('error', () => stop(true));
    lines.on('line', line => {
      if (closed || line.length > base64Limit + 512) return;
      let event;
      try { event = JSON.parse(line); } catch { stop(true); return; }
      if (event?.type === 'ready') {
        if (ready || event.node !== local.node || event.peer !== remote.node ||
            !Array.isArray(event.addrs) || event.addrs.some(a => typeof a !== 'string')) { stop(true); return; }
        ready = true;
        notifyRoute('milestone-route-ready', digest, { addrs: event.addrs });
        return;
      }
      if (!ready || !Number.isSafeInteger(event?.session) || event.session <= 0) { stop(true); return; }
      if (event.type === 'connected') {
        if (session !== null || event.session <= lastSession) { stop(true); return; }
        session = lastSession = event.session;
        notifyRoute('milestone-route-connected', digest);
        return;
      }
      if (event.session !== session) return;
      if (event.type === 'disconnected') {
        session = null;
        notifyRoute('milestone-route-disconnected', digest);
        return;
      }
      if (event.type !== 'message') { stop(true); return; }
      try {
        const packet = wirePacket(event.payload);
        if (packet?.body?.sourceRoom !== destination.room || packet.body.sourceCharter !== digest ||
            packet.body.destinationRoom !== room || packet.body.destinationCharter !== homeDigest || seen.has(packet.digest)) return;
        const preview = disclosure.previewMilestone({ room, member: local, packet });
        notify({ type: 'milestone-received', sourceDigest: digest, packet: preview });
        if (seen.size >= maxSeen) seen.delete(seen.values().next().value);
        seen.add(preview.digest);
      } catch { /* Neither a denied packet nor local sink backpressure grants an import. */ }
    });
    return {
      stop,
      send(packet) {
        if (closed || session === null || child.stdin.destroyed || child.stdin.writableEnded) throw new Error('Milestone route unavailable');
        const exported = disclosure.verifyMilestoneExport({ room, member: local, destination, packet });
        const bytes = Buffer.from(JSON.stringify({ version: 1, type: 'milestone', packet: exported }));
        if (bytes.length > maxFrame) throw new Error('Milestone exceeds link frame limit');
        const line = JSON.stringify({ type: 'send', session, payload: bytes.toString('base64url') }) + '\n';
        if (child.stdin.writableLength + line.length > writeLimit) throw new Error('Milestone route backpressure');
        child.stdin.write(line);
        return { digest: exported.digest };
      },
    };
  }

  try { for (const route of config) slots.set(route.digest, start(route)); }
  catch (error) { for (const slot of slots.values()) slot.stop(); throw error; }
  return {
    send(destinationDigest, packet) {
      const slot = slots.get(destinationDigest);
      if (!slot) throw new Error('No pinned milestone route');
      return slot.send(packet);
    },
    close() {
      for (const slot of slots.values()) slot.stop();
      slots.clear();
    },
  };
}
