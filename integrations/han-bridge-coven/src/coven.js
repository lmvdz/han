// A client of the local Coven daemon (`coven.daemon.v1`, HTTP/1.1 under /api/v1) over its same-user IPC endpoint:
// `<COVEN_HOME>/coven.sock` on Unix, the owner-only named pipe the daemon records in `<COVEN_HOME>/daemon.json` on
// Windows (clients must not derive the Windows pipe name themselves).

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

export const API_VERSION = 'coven.daemon.v1';

/** A Coven request that failed: `code` is the daemon's error code, or `unreachable` when no daemon answered. */
export class CovenError extends Error {
  constructor(code, message, { status = 0, details } = {}) {
    super(message);
    this.name = 'CovenError';
    this.code = code;
    this.status = status;
    this.details = details;
  }

  get unreachable() {
    return this.code === 'unreachable';
  }
}

/** The Coven home: `COVEN_HOME`, else `~/.coven`. */
export function covenHome(env = process.env) {
  return env.COVEN_HOME || path.join(os.homedir(), '.coven');
}

/** The daemon's IPC endpoint for a Coven home, or throws `unreachable` when no daemon has recorded one. */
export function discoverEndpoint(home) {
  if (process.platform !== 'win32') return path.join(home, 'coven.sock');
  let meta;
  try {
    meta = JSON.parse(fs.readFileSync(path.join(home, 'daemon.json'), 'utf8'));
  } catch (e) {
    throw new CovenError('unreachable', `no Coven daemon is running for ${home} (${e.code ?? e.message})`);
  }
  const socket = typeof meta?.socket === 'string' ? meta.socket : '';
  if (!socket) throw new CovenError('unreachable', `the Coven daemon record in ${home} names no endpoint`);
  return socket.startsWith('\\\\') ? socket : `\\\\.\\pipe\\${socket}`;
}

export class CovenClient {
  #endpoint;
  #home;
  #timeoutMs;

  /** `endpoint` (a socket path or a pipe path) wins over discovery from `home`. */
  constructor({ endpoint, home = covenHome(), timeoutMs = 15000 } = {}) {
    this.#endpoint = endpoint;
    this.#home = home;
    this.#timeoutMs = timeoutMs;
  }

  /** Where requests go now (discovered on every request, so a restarted daemon is found again). */
  endpoint() {
    return this.#endpoint ?? discoverEndpoint(this.#home);
  }

  request(method, urlPath, body) {
    let socketPath;
    try {
      socketPath = this.endpoint();
    } catch (e) {
      return Promise.reject(e);
    }
    const data = body === undefined ? undefined : JSON.stringify(body);
    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          socketPath,
          method,
          path: urlPath,
          headers: {
            host: 'localhost',
            accept: 'application/json',
            ...(data === undefined ? {} : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) }),
          },
          timeout: this.#timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('error', (e) => reject(new CovenError('unreachable', `the Coven daemon connection failed: ${e.message}`)));
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let json;
            try {
              json = text ? JSON.parse(text) : null;
            } catch {
              json = undefined;
            }
            if (res.statusCode >= 400) {
              const e = json?.error;
              reject(
                new CovenError(e?.code ?? `http_${res.statusCode}`, e?.message ?? `HTTP ${res.statusCode}`, {
                  status: res.statusCode,
                  details: e?.details,
                }),
              );
            } else if (json === undefined) {
              reject(new CovenError('invalid_response', `the Coven daemon answered ${method} ${urlPath} with non-JSON`, { status: res.statusCode }));
            } else {
              resolve(json);
            }
          });
        },
      );
      req.on('timeout', () => req.destroy(new Error('timed out')));
      req.on('error', (e) => reject(new CovenError('unreachable', `the Coven daemon did not answer at ${socketPath}: ${e.message}`)));
      if (data !== undefined) req.write(data);
      req.end();
    });
  }

  /** `GET /api/v1/health`, checked: the `coven.daemon.v1` contract, `ok`, and the session and event groups. */
  async health() {
    const h = await this.request('GET', '/api/v1/health');
    if (h?.apiVersion !== API_VERSION) {
      throw new CovenError('unsupported_contract', `the Coven daemon speaks ${h?.apiVersion ?? 'an unknown contract'}, not ${API_VERSION}`);
    }
    if (h.ok !== true) throw new CovenError('unhealthy', 'the Coven daemon reports it is not healthy');
    if (h.capabilities?.sessions !== true || h.capabilities?.events !== true) {
      throw new CovenError('unsupported_contract', 'the Coven daemon does not offer sessions and events');
    }
    return h;
  }

  /** `POST /api/v1/sessions`: launches an unbound project-scoped harness session; the SessionRecord. */
  launch({ projectRoot, harness, prompt, title, model, launchMode = 'nonInteractive' }) {
    const body = { projectRoot, harness, prompt, title, launchMode };
    if (model) body.model = model;
    return this.request('POST', '/api/v1/sessions', body);
  }

  /** `GET /api/v1/sessions`: every SessionRecord. */
  sessions() {
    return this.request('GET', '/api/v1/sessions');
  }

  /** `GET /api/v1/sessions/:id`. */
  session(id) {
    return this.request('GET', `/api/v1/sessions/${encodeURIComponent(id)}`);
  }

  /** `GET /api/v1/events?sessionId&afterSeq&limit`: `{events, nextCursor, hasMore}`. */
  events(sessionId, afterSeq = 0, limit = 500) {
    const q = new URLSearchParams({ sessionId, afterSeq: String(afterSeq), limit: String(limit) });
    return this.request('GET', `/api/v1/events?${q}`);
  }

  /** `POST /api/v1/sessions/:id/kill`. */
  kill(id) {
    return this.request('POST', `/api/v1/sessions/${encodeURIComponent(id)}/kill`);
  }
}

/** Session statuses after which nothing more happens (`idle` ends a one-shot run: it waits for more work). */
export const SETTLED = new Set(['completed', 'failed', 'killed', 'orphaned', 'idle']);
