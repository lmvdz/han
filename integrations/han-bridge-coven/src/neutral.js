// Coven's objects in the bridge vocabulary (docs/bridges.md): Workspace, Work, Actor, Gate, Message, Artifact. Each
// keeps Coven's own id as provenance (`source`), and replies carry it so a reader can find the original.
//
//   Workspace  a Coven project (`project_root`)
//   Work       a Coven session (one per HAN request)
//   Actor      the familiar that ran it, else the harness
//   Message    an assistant event, or the session's output
//   Artifact   a session artifact an event names (`artifactId`)
//   Gate       a decision the person owns; Coven's daemon API exposes none for an unbound session, so the bridge's
//              own gate is a HAN ask (TalkAsk) about the request

const src = (type, id) => ({ system: 'coven', type, id });

export function workspace(projectRoot) {
  return { kind: 'workspace', id: `coven:project:${projectRoot}`, source: src('project', projectRoot) };
}

export function work(session) {
  return {
    kind: 'work',
    id: `coven:session:${session.id}`,
    title: session.title ?? '',
    status: session.status,
    source: src('session', session.id),
  };
}

export function actor(session) {
  return session.familiar_id
    ? { kind: 'actor', id: `coven:familiar:${session.familiar_id}`, source: src('familiar', session.familiar_id) }
    : { kind: 'actor', id: `coven:harness:${session.harness}`, source: src('harness', session.harness) };
}

export function message(event, text) {
  return { kind: 'message', id: `coven:event:${event.id}`, seq: event.seq, text, source: src('event', event.id) };
}

export function artifact(event, artifactId) {
  return {
    kind: 'artifact',
    id: `coven:artifact:${event.session_id}/${artifactId}`,
    source: src('artifact', artifactId),
  };
}

export function gate(about, question) {
  return { kind: 'gate', id: `han:ask:${about}`, question, source: { system: 'han', type: 'talk', id: about } };
}

/** The provenance line every reply ends with. */
export function provenance(session, name) {
  const w = work(session);
  return `— Work ${w.id} (${w.status}) · Actor ${actor(session).id} · Workspace ${workspace(session.project_root).id} · via HAN bridge ${name}`;
}

/** Terminal escapes and carriage-return redraws taken out of PTY output. */
export function plainText(s) {
  return s
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b[@-_]/g, '')
    .split('\n')
    .map((line) => {
      const parts = line.split('\r');
      return parts.length > 1 && parts[parts.length - 1] === '' ? parts[parts.length - 2] : parts[parts.length - 1];
    })
    .join('\n');
}

/** The last `max` characters of `s`, marked when cut. */
export function tail(s, max) {
  return s.length <= max ? s : `…${s.slice(s.length - max + 1)}`;
}

/** The text of an event's payload: `output` data, an assistant message, or nothing. */
export function eventText(event) {
  let p;
  try {
    p = typeof event.payload_json === 'string' ? JSON.parse(event.payload_json) : event.payload ?? {};
  } catch {
    return { kind: 'other' };
  }
  switch (event.kind) {
    case 'output':
      return { kind: 'output', text: typeof p.data === 'string' ? p.data : typeof p.text === 'string' ? p.text : '' };
    case 'assistant': {
      const content = p.message?.content ?? p.content;
      const text =
        typeof p.text === 'string'
          ? p.text
          : Array.isArray(content)
            ? content.filter((c) => c?.type === 'text').map((c) => c.text).join('')
            : typeof content === 'string'
              ? content
              : '';
      return { kind: 'assistant', text };
    }
    case 'exit':
      return { kind: 'exit', status: p.status, exitCode: p.exitCode ?? p.exit_code ?? null };
    default:
      return { kind: 'other', artifactId: typeof p.artifactId === 'string' ? p.artifactId : undefined };
  }
}
