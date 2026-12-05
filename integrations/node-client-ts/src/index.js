// A client of the HAN node API: JSON-RPC 2.0, one message per line, over the node's named pipe (Windows) or Unix
// socket. Methods `call` (params: a Command, result: a CallResult) and `view` (params: a Query, result `{sub}`, then
// `view.event` notifications `{sub, event}` until `unsubscribe`). See crates/han-node/src/rpc/mod.rs.

import net from 'node:net';

/** The longest message, in bytes, either side accepts (the node's `MAX_LINE`). */
export const MAX_LINE = 4 * 1024 * 1024;

/** The JSON-RPC error code that carries a NodeError in `data`. */
const NODE_ERROR = -32000;

/**
 * The OS path of a node endpoint: `\\.\pipe\<endpoint>` on Windows (unless it is already a pipe path), the socket
 * path itself elsewhere.
 */
export function pipePath(endpoint) {
  if (process.platform === 'win32' && !endpoint.startsWith('\\\\')) return `\\\\.\\pipe\\${endpoint}`;
  return endpoint;
}

/** The endpoint of the host-class connection (integrations and bridges): `<endpoint>-host`. */
export function hostEndpoint(endpoint) {
  return `${endpoint}-host`;
}

/** A call or a view refused, or the connection lost. `code` is the NodeError's code, or `rpc` for a protocol error. */
export class NodeRpcError extends Error {
  constructor(code, message, { rpcCode = NODE_ERROR, data } = {}) {
    super(message);
    this.name = 'NodeRpcError';
    this.code = code;
    this.rpcCode = rpcCode;
    this.data = data;
  }

  /** The error as the node's NodeError JSON (what a `failed` view event carries). */
  toNodeError() {
    return this.data ?? { code: this.code, message: this.message };
  }
}

function fromErrorObject(e) {
  const data = e && typeof e.data === 'object' && e.data !== null ? e.data : undefined;
  const code = typeof data?.code === 'string' ? data.code : 'rpc';
  const message = typeof data?.message === 'string' ? data.message : String(e?.message ?? 'error');
  return new NodeRpcError(code, message, { rpcCode: typeof e?.code === 'number' ? e.code : NODE_ERROR, data });
}

function unavailable(message) {
  return new NodeRpcError('unavailable', message, {
    data: { code: 'unavailable', message, retry_after_ms: null },
  });
}

/**
 * Connects to a node endpoint (a pipe name on Windows, a socket path elsewhere).
 * @returns {Promise<NodeClient>}
 */
export function connect(endpoint, { connectTimeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(pipePath(endpoint));
    const timer = setTimeout(() => {
      socket.destroy();
      reject(unavailable(`could not reach the node at ${endpoint}: timed out`));
    }, connectTimeoutMs);
    const onError = (e) => {
      clearTimeout(timer);
      reject(unavailable(`could not reach the node at ${endpoint}: ${e.message}`));
    };
    socket.once('error', onError);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.off('error', onError);
      resolve(new NodeClient(socket));
    });
  });
}

/** Applies a diff's ops to rows ordered by key (removes, then updates, then inserts, in the order given). */
export function applyDiff(rows, ops) {
  const out = rows.slice();
  const find = (key) => out.findIndex((r) => rowKey(r) === key);
  for (const op of ops) {
    switch (op.op) {
      case 'remove': {
        const i = find(op.key);
        if (i >= 0) out.splice(i, 1);
        break;
      }
      case 'update': {
        const i = find(rowKey(op.row));
        if (i >= 0) out[i] = op.row;
        break;
      }
      case 'insert':
        out.splice(Math.min(op.index, out.length), 0, op.row);
        break;
      case 'move': {
        const i = find(op.key);
        if (i >= 0) {
          const [r] = out.splice(i, 1);
          out.splice(Math.min(op.index, out.length), 0, r);
        }
        break;
      }
      default:
        break;
    }
  }
  return out;
}

/** The key of a view row (`{view, row: {key, …}}`). */
export function rowKey(row) {
  return row?.row?.key ?? row?.key;
}

export class NodeClient {
  #socket;
  #nextId = 1;
  /** id → {resolve, reject} for calls, or {view: true} for a view's own response. */
  #pending = new Map();
  /** sub → onEvent */
  #views = new Map();
  #parts = [];
  #partLen = 0;
  #closed = false;
  #resolveClosed;

  /** Resolves when the connection ends: `null` after `close()`, the error when the node went away. */
  closed;

  constructor(socket) {
    this.#socket = socket;
    this.closed = new Promise((r) => (this.#resolveClosed = r));
    socket.on('data', (chunk) => this.#onData(chunk));
    socket.on('error', (e) => this.#lost(unavailable(`the node connection failed: ${e.message}`)));
    socket.on('close', () => this.#lost(unavailable('the node closed the connection')));
  }

  /** Whether the connection has ended. */
  get isClosed() {
    return this.#closed;
  }

  /**
   * Sends a command; resolves with its CallResult, rejects with a NodeRpcError.
   * @returns {Promise<any>}
   */
  call(cmd) {
    if (this.#closed) return Promise.reject(unavailable('the node closed the connection'));
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      const err = this.#send({ jsonrpc: '2.0', id, method: 'call', params: cmd });
      if (err) {
        this.#pending.delete(id);
        reject(err);
      }
    });
  }

  /**
   * Opens a view: `onEvent` gets every ViewEvent (a snapshot first, then diffs). A refusal, or the connection
   * lost, arrives as a `failed` event. Returns the function that unsubscribes.
   */
  view(query, onEvent) {
    const id = this.#nextId++;
    let open = true;
    const failed = (e) => ({ type: 'failed', seq: 0, error: e.toNodeError() });
    if (this.#closed) {
      queueMicrotask(() => open && onEvent(failed(unavailable('the node closed the connection'))));
    } else {
      this.#views.set(id, onEvent);
      this.#pending.set(id, { view: true });
      const err = this.#send({ jsonrpc: '2.0', id, method: 'view', params: query });
      if (err) {
        this.#views.delete(id);
        this.#pending.delete(id);
        queueMicrotask(() => open && onEvent(failed(err)));
      }
    }
    return () => {
      if (!open) return;
      open = false;
      this.#pending.delete(id);
      if (this.#views.delete(id) && !this.#closed) {
        this.#send({ jsonrpc: '2.0', method: 'unsubscribe', params: { sub: id } });
      }
    };
  }

  /**
   * Follows a view as rows: keeps the window from the snapshot and diffs, and subscribes again on a resync or a
   * gap in `seq`. `onRows(rows, event)` runs after every change; `onEnd(error)` once when the view stops (`null`
   * when the node ended it cleanly). Returns the function that stops following.
   */
  follow(query, onRows, onEnd) {
    let rows = [];
    let seq = 0;
    let stop = null;
    let done = false;
    const end = (error) => {
      if (done) return;
      done = true;
      stop?.();
      onEnd?.(error);
    };
    const subscribe = () => {
      stop?.();
      seq = 0;
      stop = this.view(query, (ev) => {
        if (done) return;
        const gap = seq > 0 && ev.seq > 0 && ev.seq !== seq + 1;
        switch (ev.type) {
          case 'snapshot':
            rows = ev.rows ?? [];
            break;
          case 'resnapshot':
            if (gap) return subscribe();
            rows = ev.rows ?? [];
            break;
          case 'diff':
            if (gap) return subscribe();
            rows = applyDiff(rows, ev.ops ?? []);
            break;
          case 'resync':
            return subscribe();
          case 'end':
            return end(null);
          case 'failed':
            return end(ev.error ?? { code: 'unavailable', message: 'the view failed' });
          default:
            return undefined;
        }
        seq = ev.seq ?? 0;
        onRows(rows, ev);
        return undefined;
      });
    };
    subscribe();
    return () => {
      done = true;
      stop?.();
    };
  }

  /** Closes the connection: pending calls reject, views end without an event. Idempotent. */
  close() {
    if (this.#closed) return;
    this.#views.clear();
    this.#finish(unavailable('the client closed the connection'), null);
    this.#socket.end();
  }

  #send(msg) {
    const line = JSON.stringify(msg);
    if (Buffer.byteLength(line) > MAX_LINE) {
      return new NodeRpcError('invalid', 'the message is longer than the node accepts', { rpcCode: -32600 });
    }
    this.#socket.write(`${line}\n`);
    return null;
  }

  #onData(chunk) {
    let start = 0;
    for (;;) {
      const nl = chunk.indexOf(10, start);
      if (nl === -1) break;
      let line = chunk.subarray(start, nl);
      if (this.#partLen) {
        this.#parts.push(line);
        line = Buffer.concat(this.#parts, this.#partLen + line.length);
        this.#parts = [];
        this.#partLen = 0;
      }
      start = nl + 1;
      if (line.length > MAX_LINE) return this.#tooLong();
      this.#onLine(line);
      if (this.#closed) return undefined;
    }
    if (start < chunk.length) {
      const rest = chunk.subarray(start);
      this.#parts.push(rest);
      this.#partLen += rest.length;
      if (this.#partLen > MAX_LINE) return this.#tooLong();
    }
    return undefined;
  }

  #tooLong() {
    this.#lost(unavailable('the node sent a message that is too long'));
    this.#socket.destroy();
  }

  #onLine(line) {
    let msg;
    try {
      msg = JSON.parse(line.toString('utf8'));
    } catch {
      return; // a malformed line: skipped, as the node's own client does
    }
    if (msg?.method === 'view.event') {
      const sub = msg.params?.sub;
      const onEvent = this.#views.get(sub);
      if (onEvent && msg.params?.event) onEvent(msg.params.event);
      return;
    }
    if (typeof msg?.id !== 'number') return;
    const p = this.#pending.get(msg.id);
    if (!p) return;
    this.#pending.delete(msg.id);
    if (p.view) {
      if (msg.error) {
        const onEvent = this.#views.get(msg.id);
        this.#views.delete(msg.id);
        onEvent?.({ type: 'failed', seq: 0, error: fromErrorObject(msg.error).toNodeError() });
      }
      return;
    }
    if (msg.error) p.reject(fromErrorObject(msg.error));
    else p.resolve(msg.result ?? null);
  }

  #lost(error) {
    if (this.#closed) return;
    const views = [...this.#views.values()];
    this.#views.clear();
    this.#finish(error, error);
    const ev = { type: 'failed', seq: 0, error: error.toNodeError() };
    for (const onEvent of views) onEvent(ev);
  }

  #finish(error, closedWith) {
    this.#closed = true;
    const pending = [...this.#pending.values()];
    this.#pending.clear();
    for (const p of pending) if (!p.view) p.reject(error);
    this.#resolveClosed(closedWith);
  }
}
