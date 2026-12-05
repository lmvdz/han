// Fake HAN nodes for tests: a JSON-RPC server on a local pipe/socket speaking the node's wire, and a host-class
// `talk` model on top of it (TalkClaim exactly once, TalkReply, TalkAsk, Face commands refused) to run bridges against.

import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { pipePath } from './index.js';

let counter = 0;

/** A fresh endpoint: a pipe name on Windows, a socket path in the OS temp dir elsewhere. */
export function uniqueEndpoint(prefix = 'han-test') {
  const name = `${prefix}-${process.pid}-${++counter}-${Math.random().toString(36).slice(2, 8)}`;
  return process.platform === 'win32' ? name : path.join(os.tmpdir(), `${name}.sock`);
}

/** An error a fake handler throws to answer with a NodeError. */
export class FakeNodeError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/**
 * A JSON-RPC server on `endpoint`. `onCall(cmd, conn)` returns (or resolves to) a CallResult or throws a
 * FakeNodeError; `onView(query, emit, conn)` emits ViewEvents and returns a function that stops the view.
 */
export async function startFakeNode({ endpoint = uniqueEndpoint(), onCall, onView }) {
  const conns = new Set();
  const server = net.createServer((socket) => {
    const conn = { socket, views: new Map(), calls: [] };
    conns.add(conn);
    let buf = '';
    const send = (msg) => {
      if (!socket.destroyed) socket.write(`${JSON.stringify(msg)}\n`);
    };
    const err = (e) =>
      e instanceof FakeNodeError
        ? { code: -32000, message: `${e.code}: ${e.message}`, data: { code: e.code, message: e.message } }
        : { code: -32000, message: String(e?.message ?? e), data: { code: 'unavailable', message: String(e?.message ?? e), retry_after_ms: null } };
    const handle = async (msg) => {
      const { id, method, params } = msg;
      if (method === 'call') {
        conn.calls.push(params);
        try {
          const result = await onCall(params, conn);
          if (result !== undefined) send({ jsonrpc: '2.0', id, result });
        } catch (e) {
          send({ jsonrpc: '2.0', id, error: err(e) });
        }
      } else if (method === 'view') {
        if (!onView) {
          send({ jsonrpc: '2.0', id, error: err(new FakeNodeError('invalid', 'no views')) });
          return;
        }
        send({ jsonrpc: '2.0', id, result: { sub: id } });
        const stop = onView(params, (event) => send({ jsonrpc: '2.0', method: 'view.event', params: { sub: id, event } }), conn);
        conn.views.set(id, stop);
      } else if (method === 'unsubscribe') {
        conn.views.get(params?.sub)?.();
        conn.views.delete(params?.sub);
      } else if (id !== undefined) {
        send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found' } });
      }
    };
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        handle(msg);
      }
    });
    const gone = () => {
      for (const stop of conn.views.values()) stop?.();
      conn.views.clear();
      conns.delete(conn);
    };
    socket.on('close', gone);
    socket.on('error', gone);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(pipePath(endpoint), resolve);
  });
  return {
    endpoint,
    connections: conns,
    /** Drops every client connection (the node going away), keeping the server up. */
    dropConnections() {
      for (const c of conns) c.socket.destroy();
    },
    close() {
      for (const c of conns) c.socket.destroy();
      return new Promise((r) => server.close(() => r()));
    },
  };
}

/** Commands a host-class connection may never send (Face class): the node refuses them with `denied`. */
export const FACE_COMMANDS = new Set([
  'talk_accept',
  'talk_decline',
  'contact_set',
  'level_set',
  'invite_level_set',
  'trust_book_get',
  'effect_approve',
  'effect_approve_many',
  'effect_cancel',
  'session_input',
  'task_cancel',
  'card_publish',
  'card_remove',
  'pay_hold',
  'pay_capture',
  'policy_set',
  'member_set',
]);

/**
 * A fake node with a `talk` view. Rows are TalkRows; missing fields take defaults (a runnable request to `coven`).
 * `claim` semantics: once per runnable row (`conflict` after), `invalid` for any other state.
 */
export async function startFakeTalkNode({ endpoint, rows = [] } = {}) {
  let nextKey = 0;
  let nextMsg = 0;
  const talk = [];
  const views = new Set();
  const model = {
    rows: talk,
    replies: [],
    asks: [],
    claims: [],
    /** Set to lose the next claim's answer: the claim lands, the caller gets `unavailable`. */
    loseNextClaimAck: false,
    row: (id) => talk.find((r) => r.id === id),
    addRow,
    update,
    calls: [],
  };

  function fill(r) {
    const n = ++nextKey;
    return {
      key: String(n).padStart(20, '0'),
      id: `msg-${n}`,
      from: 'node-peer',
      actor: '@peer:example',
      level: 'friend',
      auto_run: true,
      effects: 'ask',
      state: 'runnable',
      to: 'coven',
      text: 'do a thing',
      at: new Date().toISOString(),
      replied: false,
      started: false,
      claimed: false,
      ...r,
    };
  }
  const wrap = (r) => ({ view: 'talk', row: { ...r } });
  const broadcast = (ops) => {
    for (const v of views) v.emit({ type: 'diff', seq: ++v.seq, ops, total: talk.length, offset: 0, now_ms: Date.now() });
  };
  function addRow(r) {
    const row = fill(r);
    talk.push(row);
    broadcast([{ op: 'insert', index: talk.length - 1, row: wrap(row) }]);
    return row;
  }
  function update(id, patch) {
    const row = model.row(id);
    Object.assign(row, patch);
    broadcast([{ op: 'update', row: wrap(row) }]);
    return row;
  }
  for (const r of rows) talk.push(fill(r));

  const node = await startFakeNode({
    endpoint,
    onCall(cmd, conn) {
      model.calls.push(cmd);
      const need = (id) => {
        const row = model.row(id);
        if (!row) throw new FakeNodeError('not_found', `no message ${id}`);
        return row;
      };
      if (FACE_COMMANDS.has(cmd.type)) throw new FakeNodeError('denied', `a host connection may not send ${cmd.type}`);
      switch (cmd.type) {
        case 'talk_claim': {
          const row = need(cmd.id);
          if (row.state !== 'runnable') throw new FakeNodeError('invalid', `message ${cmd.id} is ${row.state}, not runnable`);
          if (row.claimed) throw new FakeNodeError('conflict', `message ${cmd.id} is already claimed`);
          model.claims.push(cmd.id);
          update(cmd.id, { claimed: true });
          if (model.loseNextClaimAck) {
            // as the node's conformance recorder does: the claim lands, its answer is lost on the way back
            model.loseNextClaimAck = false;
            throw new FakeNodeError('unavailable', 'the connection was lost');
          }
          return { type: 'done' };
        }
        case 'talk_reply': {
          const row = need(cmd.id);
          if (row.state === 'reply' || row.state === 'ask' || row.state === 'joined') {
            throw new FakeNodeError('invalid', `message ${cmd.id} is not a request`);
          }
          model.replies.push({ id: cmd.id, text: cmd.text, at: Date.now() });
          update(cmd.id, { replied: true });
          return { type: 'talk_sent', id: `out-${++nextMsg}`, held: false };
        }
        case 'talk_ask': {
          if (!cmd.text) throw new FakeNodeError('invalid', 'an ask needs text');
          model.asks.push({ about: cmd.about, text: cmd.text });
          const row = addRow({ state: 'ask', to: '', from: '', actor: undefined, text: cmd.text, in_reply_to: cmd.about, auto_run: false });
          return { type: 'talk_sent', id: row.id, held: false };
        }
        default:
          throw new FakeNodeError('invalid', `unknown variant \`${cmd.type}\``);
      }
    },
    onView(query, emit) {
      if (query?.type !== 'talk') {
        emit({ type: 'failed', seq: 0, error: { code: 'invalid', message: `the fake node has no ${query?.type} view` } });
        return () => {};
      }
      const v = { emit, seq: 1 };
      emit({ type: 'snapshot', seq: 1, rows: talk.map(wrap), total: talk.length, offset: 0, now_ms: Date.now() });
      views.add(v);
      return () => views.delete(v);
    },
  });
  return Object.assign(model, node);
}
