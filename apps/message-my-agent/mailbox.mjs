import { nodePattern } from './store.mjs';

// Runs under the box's node user, against its Host socket. It never opens the Face socket.
// Only the fixed RPC shapes below are serialized. User text is base64url data, never shell syntax.
export function boxProgram(endpoint = '/home/node/.han/person/node.sock-host') {
  const { createConnection } = require('node:net');
  const { createHash } = require('node:crypto');
  const { createInterface } = require('node:readline');
  const req = JSON.parse(Buffer.from(process.argv[1], 'base64url').toString());
  const socket = createConnection(endpoint);
  const lines = createInterface({ input: socket });
  let watching = false;
  const timer = setTimeout(() => finish(watching ? { result: null }
    : { error: 'HAN operation did not finish. Check the inbox before sending again.' }), 12000);
  let done = false;
  function finish(value) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    lines.close();
    socket.destroy();
    process.stdout.write(JSON.stringify(value));
  }
  socket.on('error', () => finish({ error: 'The hosted HAN node is unavailable.' }));
  socket.on('close', () => finish({ error: 'The hosted HAN node closed the connection.' }));
  socket.on('connect', () => socket.write(JSON.stringify({ jsonrpc: '2.0', id: 1, ...req.rpc }) + '\n'));
  lines.on('line', (line) => {
    try {
      const msg = JSON.parse(line);
      if (msg.id === 1 && msg.error) return finish({ error: msg.error.message || 'The HAN node refused this operation.' });
      if (req.rpc.method === 'call' && msg.id === 1) return finish({ result: msg.result });
      if (msg.method !== 'view.event' || msg.params?.sub !== 1) return;
      const event = msg.params.event;
      if (req.mode === 'activity') {
        if (watching && ['diff', 'resnapshot', 'resync'].includes(event.type)) {
          return finish({ result: { changed: true } });
        }
        if (event.type !== 'snapshot') return finish({ error: 'HAN inbox snapshot unavailable.' });
        const rows = event.rows.filter(({ view }) => view === 'talk').slice(-64).map(({ row }) => ({
          id: row.id, from: row.from, actor: row.actor, state: row.state, in_reply_to: row.in_reply_to,
          at: row.at, replied: row.replied, started: row.started, text: row.text.slice(0, 4000),
        }));
        const cursor = createHash('sha256').update(JSON.stringify(rows)).digest('base64url');
        if (cursor !== req.cursor) return finish({ result: { cursor, rows } });
        watching = true;
        return;
      }
      if (event.type !== 'snapshot') return finish({ error: 'HAN inbox snapshot unavailable.' });
      const rows = event.rows.filter(({ view }) => view === 'talk').map(({ row }) => row).filter((row) => req.mode === 'replies'
        ? row.state === 'reply' && (!req.request || row.in_reply_to === req.request)
        : ['held', 'runnable'].includes(row.state) && !row.replied);
      finish({ result: rows.reverse().slice(0, 30).map((row) => ({ id: row.id, from: row.from, actor: row.actor,
        state: row.state, in_reply_to: row.in_reply_to, at: row.at, text: row.text.slice(0, 4000) })) });
    } catch { finish({ error: 'Unexpected response from the hosted HAN node.' }); }
  });
}

const encodedProgram = Buffer.from(`(${boxProgram.toString()})()`).toString('base64url');
const runner = `node -e 'eval(Buffer.from("${encodedProgram}", "base64url").toString())'`;
const messageId = /^[A-Za-z0-9_-]{22}$/;

export function mailbox(agentKey, send = fetch) {
  async function run(instance, data) {
    if (!/^[a-zA-Z0-9_-]+$/.test(instance)) throw new Error('Invalid Agent37 instance ID');
    const command = `${runner} ${Buffer.from(JSON.stringify(data)).toString('base64url')}`;
    let res;
    try {
      res = await send(`https://sandbox.agent37.app/v1/instances/${instance}/exec`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(17000), headers: {
          'X-Agent37-Key': agentKey, 'Content-Type': 'application/json',
        }, body: JSON.stringify({ command }),
      });
    } catch { throw new Error('The box did not confirm the operation. Check the inbox before sending again.'); }
    if (!res.ok) throw new Error(`Agent37 mailbox unavailable (${res.status}).`);
    const answer = await res.json();
    if (answer.exit_code !== 0 || typeof answer.stdout !== 'string') throw new Error('The box could not run the mailbox connector.');
    const value = JSON.parse(answer.stdout);
    if (value.error) throw new Error(value.error);
    return value.result;
  }
  function textOk(text) {
    if (typeof text !== 'string' || !text.trim() || Buffer.byteLength(text) > 12_000) throw new Error('Provide a message of 1–12,000 bytes.');
    return text.trim();
  }
  async function transmit(instance, params) {
    const r = await run(instance, { rpc: { method: 'call', params } });
    if (r?.type !== 'talk_sent' || !messageId.test(r.id) || typeof r.held !== 'boolean') {
      throw new Error('HAN did not confirm delivery. Check the inbox before sending again.');
    }
    return { id: r.id, held: r.held };
  }
  return {
    send(instance, to, text) {
      if (!nodePattern.test(to)) throw new Error('Recipient is not a valid HAN node.');
      return transmit(instance, { type: 'talk_send', to, text: textOk(text) });
    },
    reply(instance, id, text) {
      if (!messageId.test(id)) throw new Error('Use the inbox message ID.');
      return transmit(instance, { type: 'talk_reply', id, text: textOk(text) });
    },
    view(instance, mode, request) {
      if (request && !messageId.test(request)) throw new Error('Use the message ID returned when sending.');
      return run(instance, { mode, request, rpc: { method: 'view', params: { type: 'talk', window: { limit: 64, from_end: true } } } });
    },
    activity(instance, cursor) {
      return run(instance, { mode: 'activity', cursor,
        rpc: { method: 'view', params: { type: 'talk', window: { limit: 64, from_end: true } } } });
    },
  };
}
