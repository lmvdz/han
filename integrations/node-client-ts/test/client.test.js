import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';

import { applyDiff, connect, hostEndpoint, NodeRpcError, pipePath } from '../src/index.js';
import { FakeNodeError, startFakeNode, startFakeTalkNode, uniqueEndpoint } from '../src/testing.js';

const until = async (cond, ms = 2000) => {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await sleep(5);
  }
};

test('call resolves with the result and rejects with the NodeError code', async (t) => {
  const node = await startFakeNode({
    onCall(cmd) {
      if (cmd.type === 'talk_claim') throw new FakeNodeError('conflict', 'already claimed');
      return { type: 'talk_sent', id: 'm1', held: false };
    },
  });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  t.after(() => c.close());
  assert.deepEqual(await c.call({ type: 'talk_reply', id: 'x', text: 'hi' }), { type: 'talk_sent', id: 'm1', held: false });
  const err = await c.call({ type: 'talk_claim', id: 'x' }).catch((e) => e);
  assert.ok(err instanceof NodeRpcError);
  assert.equal(err.code, 'conflict');
  assert.equal(err.message, 'already claimed');
  assert.equal(err.rpcCode, -32000);
});

test('concurrent calls are matched to their responses by id', async (t) => {
  const node = await startFakeNode({
    async onCall(cmd) {
      await sleep(cmd.delay);
      return { type: 'echo', n: cmd.n };
    },
  });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  t.after(() => c.close());
  const results = await Promise.all([30, 1, 15].map((delay, n) => c.call({ type: 'echo', delay, n })));
  assert.deepEqual(results.map((r) => r.n), [0, 1, 2]);
});

test('view delivers events and unsubscribe stops it on the node', async (t) => {
  let stopped = false;
  let emit;
  const node = await startFakeNode({
    onCall: () => ({ type: 'done' }),
    onView(query, e) {
      emit = e;
      e({ type: 'snapshot', seq: 1, rows: [], total: 0, offset: 0, now_ms: 0, q: query.type });
      return () => (stopped = true);
    },
  });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  t.after(() => c.close());
  const events = [];
  const unsub = c.view({ type: 'talk', window: {} }, (ev) => events.push(ev));
  assert.equal(typeof unsub, 'function');
  await until(() => events.length === 1);
  assert.equal(events[0].q, 'talk');
  emit({ type: 'diff', seq: 2, ops: [], total: 0, offset: 0, now_ms: 0 });
  await until(() => events.length === 2);
  unsub();
  await until(() => stopped);
  emit({ type: 'diff', seq: 3, ops: [], total: 0, offset: 0, now_ms: 0 });
  await sleep(30);
  assert.equal(events.length, 2);
});

test('a refused view arrives as a failed event', async (t) => {
  const node = await startFakeNode({ onCall: () => ({ type: 'done' }) }); // no views at all
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  t.after(() => c.close());
  const events = [];
  c.view({ type: 'board' }, (ev) => events.push(ev));
  await until(() => events.length === 1);
  assert.equal(events[0].type, 'failed');
  assert.equal(events[0].error.code, 'invalid');
});

test('follow keeps rows across diffs and subscribes again on resync or a seq gap', async (t) => {
  const node = await startFakeTalkNode({ rows: [{ text: 'a' }] });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  t.after(() => c.close());
  let rows = [];
  let subscriptions = 0;
  const conn = () => [...node.connections][0];
  c.follow({ type: 'talk', window: { limit: 100 } }, (r, ev) => {
    if (ev.type === 'snapshot') subscriptions++;
    rows = r;
  });
  await until(() => rows.length === 1);
  const added = node.addRow({ text: 'b' });
  await until(() => rows.length === 2);
  node.update(added.id, { state: 'held' });
  await until(() => rows[1].row.state === 'held');
  assert.equal(subscriptions, 1);

  // resync: the client takes a new snapshot
  for (const stop of conn().views.values()) stop?.(); // the fake's view stops sending diffs
  const [sub] = conn().views.keys();
  conn().socket.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'view.event', params: { sub, event: { type: 'resync', seq: 4 } } })}\n`);
  await until(() => subscriptions === 2);
  node.addRow({ text: 'c' });
  await until(() => rows.length === 3);

  // a gap in seq: the client subscribes again rather than applying the diff
  const [sub2] = [...conn().views.keys()].slice(-1);
  conn().socket.write(
    `${JSON.stringify({ jsonrpc: '2.0', method: 'view.event', params: { sub: sub2, event: { type: 'diff', seq: 99, ops: [{ op: 'remove', key: rows[0].row.key }], total: 2, offset: 0, now_ms: 0 } } })}\n`,
  );
  await until(() => subscriptions === 3);
  assert.equal(rows.length, 3);
  assert.deepEqual(rows.map((r) => r.row.text), ['a', 'b', 'c']);
});

test('losing the node rejects pending calls, fails views and resolves closed', async (t) => {
  const node = await startFakeNode({
    onCall: () => undefined, // never answers
    onView: (q, e) => {
      e({ type: 'snapshot', seq: 1, rows: [], total: 0, offset: 0, now_ms: 0 });
      return () => {};
    },
  });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  const events = [];
  c.view({ type: 'talk' }, (ev) => events.push(ev));
  await until(() => events.length === 1);
  const pending = c.call({ type: 'talk_reply', id: 'x', text: 'y' });
  await until(() => node.connections.size === 1 && [...node.connections][0].calls.length === 1);
  node.dropConnections();
  const err = await pending.catch((e) => e);
  assert.equal(err.code, 'unavailable');
  await until(() => events.length === 2);
  assert.equal(events[1].type, 'failed');
  assert.equal(events[1].error.code, 'unavailable');
  const closedWith = await c.closed;
  assert.equal(closedWith.code, 'unavailable');
  assert.equal(c.isClosed, true);
  assert.equal((await c.call({ type: 'x' }).catch((e) => e)).code, 'unavailable');
});

test('close resolves closed with null and rejects later calls', async (t) => {
  const node = await startFakeNode({ onCall: () => ({ type: 'done' }) });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  c.close();
  c.close();
  assert.equal(await c.closed, null);
  assert.equal((await c.call({ type: 'done' }).catch((e) => e)).code, 'unavailable');
});

test('connect to an endpoint nobody serves rejects unavailable', async () => {
  const err = await connect(uniqueEndpoint('han-nobody'), { connectTimeoutMs: 2000 }).catch((e) => e);
  assert.ok(err instanceof NodeRpcError);
  assert.equal(err.code, 'unavailable');
});

test('responses split across writes and several per write are framed by newline', async (t) => {
  const endpoint = uniqueEndpoint();
  const server = net.createServer((s) => {
    s.setEncoding('utf8');
    let buf = '';
    s.on('data', async (d) => {
      buf += d;
      const lines = buf.split('\n');
      if (lines.length < 3) return; // wait for two requests
      const [a, b] = lines.slice(0, 2).map((l) => JSON.parse(l));
      const ra = JSON.stringify({ jsonrpc: '2.0', id: a.id, result: { type: 'one', text: 'é'.repeat(5000) } });
      const rb = JSON.stringify({ jsonrpc: '2.0', id: b.id, result: { type: 'two' } });
      const all = Buffer.from(`${ra}\n${rb}\n`);
      s.write(all.subarray(0, 7));
      await sleep(10);
      s.write(all.subarray(7, 6001)); // splits a multi-byte character
      await sleep(10);
      s.write(all.subarray(6001));
    });
  });
  await new Promise((r) => server.listen(pipePath(endpoint), r));
  const c = await connect(endpoint);
  t.after(() => {
    c.close();
    return new Promise((r) => server.close(r));
  });
  const [one, two] = await Promise.all([c.call({ type: 'a' }), c.call({ type: 'b' })]);
  assert.equal(one.type, 'one');
  assert.equal(one.text, 'é'.repeat(5000));
  assert.equal(two.type, 'two');
});

test('applyDiff removes, updates, inserts and moves by key', () => {
  const r = (key, v = 0) => ({ view: 'talk', row: { key, v } });
  const rows = [r('1'), r('2'), r('3')];
  const out = applyDiff(rows, [
    { op: 'remove', key: '2' },
    { op: 'update', row: r('3', 9) },
    { op: 'insert', index: 0, row: r('0') },
    { op: 'move', key: '1', index: 2 },
  ]);
  assert.deepEqual(out.map((x) => [x.row.key, x.row.v]), [['0', 0], ['3', 9], ['1', 0]]);
  assert.equal(rows.length, 3, 'the input is not changed');
});

test('helpers name endpoints the way the node does', () => {
  assert.equal(hostEndpoint('han-node-0123'), 'han-node-0123-host');
  if (process.platform === 'win32') {
    assert.equal(pipePath('han-node-0123-host'), '\\\\.\\pipe\\han-node-0123-host');
    assert.equal(pipePath('\\\\.\\pipe\\x'), '\\\\.\\pipe\\x');
  } else {
    assert.equal(pipePath('/data/node.sock-host'), '/data/node.sock-host');
  }
});

test('the fake talk node claims once and refuses Face commands', async (t) => {
  const node = await startFakeTalkNode({ rows: [{ text: 'go' }, { state: 'held' }] });
  t.after(() => node.close());
  const c = await connect(node.endpoint);
  t.after(() => c.close());
  const [run, held] = node.rows;
  assert.deepEqual(await c.call({ type: 'talk_claim', id: run.id }), { type: 'done' });
  assert.equal((await c.call({ type: 'talk_claim', id: run.id }).catch((e) => e)).code, 'conflict');
  assert.equal((await c.call({ type: 'talk_claim', id: held.id }).catch((e) => e)).code, 'invalid');
  assert.equal((await c.call({ type: 'talk_accept', id: held.id }).catch((e) => e)).code, 'denied');
});
