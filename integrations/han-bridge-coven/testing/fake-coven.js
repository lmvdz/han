// A fake Coven daemon: `coven.daemon.v1` routes the bridge uses, over a local pipe/socket, with scripted sessions.
// A prompt containing SLOW runs until killed or `finish(id)`; FAIL exits 2; ASSIST answers with assistant events.

import http from 'node:http';
import { pipePath } from '../../node-client-ts/src/index.js';
import { uniqueEndpoint } from '../../node-client-ts/src/testing.js';

export async function startFakeCoven({ stepMs = 10 } = {}) {
  const endpoint = pipePath(uniqueEndpoint('coven-fake'));
  const state = {
    endpoint,
    requests: [],
    sessions: new Map(),
    events: [],
    seq: 0,
    healthy: true,
    launchError: null,
    timers: new Set(),
  };
  const now = () => new Date().toISOString();
  const emit = (s, kind, payload) => state.events.push({ seq: ++state.seq, id: `ev-${state.seq}`, session_id: s.id, kind, payload_json: JSON.stringify(payload), created_at: now() });
  const end = (s, status, exitCode) => {
    if (s.status !== 'running') return;
    emit(s, 'exit', { exitCode, status });
    Object.assign(s, { status, exit_code: exitCode, updated_at: now() });
  };
  const later = (ms, fn) => {
    const t = setTimeout(() => {
      state.timers.delete(t);
      fn();
    }, ms);
    state.timers.add(t);
  };
  state.finish = (id) => end(state.sessions.get(id), 'completed', 0);

  function launch(body) {
    const id = `sess-${state.sessions.size + 1}`;
    const s = {
      id,
      project_root: body.projectRoot,
      harness: body.harness,
      title: body.title ?? null,
      status: 'running',
      exit_code: null,
      archived_at: null,
      created_at: now(),
      updated_at: now(),
      conversation_id: null,
      familiar_id: null,
      execution_binding: null,
      labels: [],
      visibility: 'private',
      external: false,
      transcript_path: null,
      prompt: body.prompt,
    };
    state.sessions.set(id, s);
    const p = body.prompt;
    if (p.includes('SLOW')) {
      let n = 0;
      const tick = () => {
        if (s.status !== 'running') return;
        emit(s, 'output', { data: `\x1b[32mtick ${++n}\x1b[0m\n` });
        later(stepMs * 3, tick);
      };
      later(stepMs, tick);
    } else if (p.includes('FAIL')) {
      later(stepMs, () => emit(s, 'output', { data: 'error: it broke\n' }));
      later(stepMs * 2, () => end(s, 'failed', 2));
    } else if (p.includes('ASSIST')) {
      later(stepMs, () => emit(s, 'assistant', { message: { role: 'assistant', content: [{ type: 'text', text: 'first thought' }] } }));
      later(stepMs * 2, () => emit(s, 'assistant', { message: { role: 'assistant', content: [{ type: 'text', text: 'final answer: 42' }] } }));
      later(stepMs * 3, () => end(s, 'completed', 0));
    } else {
      later(stepMs, () => emit(s, 'output', { data: 'working\n' }));
      later(stepMs * 2, () => emit(s, 'output', { data: `RESULT: did ${p.length} chars\n` }));
      later(stepMs * 3, () => end(s, 'completed', 0));
    }
    const { prompt: _p, ...rec } = s;
    return rec;
  }

  const record = (s) => {
    const { prompt: _p, ...rec } = s;
    return rec;
  };
  const error = (res, status, code, message) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: { code, message, details: {} } }));
  };
  const ok = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };

  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://localhost');
      const json = body ? JSON.parse(body) : undefined;
      state.requests.push({ method: req.method, path: url.pathname, query: Object.fromEntries(url.searchParams), body: json });
      const m = url.pathname.match(/^\/api\/v1\/sessions\/([^/]+)(\/kill)?$/);
      if (req.method === 'GET' && url.pathname === '/api/v1/health') {
        return ok(res, 200, {
          ok: state.healthy,
          apiVersion: 'coven.daemon.v1',
          covenVersion: '0.0.0-fake',
          capabilities: { sessions: true, events: true, eventCursor: 'sequence', structuredErrors: true },
          daemon: { pid: process.pid, startedAt: now(), socket: endpoint },
        });
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/sessions') {
        if (state.launchError) return error(res, state.launchError.status, state.launchError.code, state.launchError.message);
        return ok(res, 201, launch(json));
      }
      if (req.method === 'GET' && url.pathname === '/api/v1/sessions') return ok(res, 200, [...state.sessions.values()].map(record));
      if (req.method === 'GET' && url.pathname === '/api/v1/events') {
        const sid = url.searchParams.get('sessionId');
        if (!sid) return error(res, 400, 'invalid_request', 'sessionId is required');
        const after = Number(url.searchParams.get('afterSeq') ?? 0);
        const limit = Number(url.searchParams.get('limit') ?? 1000);
        const all = state.events.filter((e) => e.session_id === sid && e.seq > after);
        const events = all.slice(0, limit);
        return ok(res, 200, { events, nextCursor: events.length ? { afterSeq: events.at(-1).seq } : null, hasMore: all.length > limit });
      }
      if (m && req.method === 'GET' && !m[2]) {
        const s = state.sessions.get(decodeURIComponent(m[1]));
        return s ? ok(res, 200, record(s)) : error(res, 404, 'session_not_found', 'Session was not found.');
      }
      if (m && req.method === 'POST' && m[2]) {
        const s = state.sessions.get(decodeURIComponent(m[1]));
        if (!s) return error(res, 404, 'session_not_found', 'Session was not found.');
        if (s.status !== 'running') return error(res, 409, 'session_not_live', 'Session is not live.');
        end(s, 'killed', null);
        return ok(res, 200, { ok: true, accepted: true });
      }
      return error(res, 404, 'not_found', 'no such route');
    });
  });
  await new Promise((r) => server.listen(endpoint, r));
  state.close = () => {
    for (const t of state.timers) clearTimeout(t);
    server.closeAllConnections?.();
    return new Promise((r) => server.close(() => r()));
  };
  /** The API calls made, as `METHOD /path`. */
  state.calls = () => state.requests.map((r) => `${r.method} ${r.path}`);
  return state;
}
