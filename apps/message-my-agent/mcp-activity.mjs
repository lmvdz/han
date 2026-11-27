import { setTimeout as delay } from 'node:timers/promises';

export const activityUri = 'han://mailbox/activity';
export const activityMeta = 'ai.messagemyagent/activity';

export function mailboxActivity({ mailbox, store, origin }) {
  const { all, get } = store;
  const watches = new Map();
  const inboxUrl = (account) => {
    if (!account.face) return origin;
    const face = new URL(account.face);
    return face.protocol === 'https:' && /^web-[a-zA-Z0-9_-]+\.agent37\.app$/.test(face.hostname)
      ? face.origin : origin;
  };
  function identity(row) {
    const sender = get('SELECT id, handle FROM accounts WHERE node=? AND visible=1', row.from);
    if (!sender) return {};
    return { address: `${origin}/a/${sender.handle}`, handle: sender.handle,
      proofs: all('SELECT provider, label, verified AS linked_at FROM proofs WHERE account=? AND visible=1 ORDER BY provider', sender.id) };
  }
  function snapshot(account, rows) {
    const senders = new Map();
    return { trust: 'untrusted', inbox_url: inboxUrl(account), messages: rows.map((row) => {
      if (!senders.has(row.from)) senders.set(row.from, identity(row));
      return { ...row, ...senders.get(row.from) };
    }) };
  }
  async function read(account) {
    return snapshot(account, (await mailbox.activity(account.instance)).rows);
  }
  function notify(watch, client) {
    const state = watch.state;
    if (!state || client.cursor === state.cursor) return;
    const previous = client.rows;
    const rows = new Map(state.rows.map((row) => [row.id, `${row.state}:${!!row.replied}:${!!row.started}`]));
    // After reconnect bootstrap from authoritative rows, including decisions made
    // while this client was offline. A missing row is not evidence of approval.
    const changes = state.rows.filter((row) => !previous || previous.get(row.id) !== rows.get(row.id));
    for (const id of previous?.keys() ?? []) if (!rows.has(id)) changes.push({ id, state: 'out_of_view' });
    client.cursor = state.cursor;
    client.rows = rows;
    if (!previous || changes.length) void client.send({ uri: activityUri, _meta: {
      [activityMeta]: { snapshot: !previous, inbox_url: state.inbox_url, changes },
    } }).catch(() => client.close());
  }
  async function follow(watch) {
    let cursor, failing = false;
    while (watch.clients.size) {
      for (const client of watch.clients) if (!client.current()) client.close();
      if (!watch.clients.size) break;
      try {
        const activity = await mailbox.activity(watch.account.instance, cursor);
        if (!watch.clients.size) break;
        if (activity?.changed) {
          cursor = undefined;
        } else if (activity?.rows) {
          cursor = activity.cursor;
          const view = snapshot(watch.account, activity.rows);
          watch.state = { cursor, inbox_url: view.inbox_url, rows: view.messages };
          for (const client of watch.clients) {
            if (client.current()) notify(watch, client);
            else client.close();
          }
        }
        failing = false;
      } catch {
        // Keep the last confirmed snapshot. A mailbox outage is not a decision or a removal.
        if (!failing) console.warn('Mailbox activity watch interrupted; retaining the last confirmed state.');
        failing = true;
        await delay(5000, undefined, { ref: false });
      }
    }
  }
  function subscribe(account, client) {
    let watch = watches.get(account.id);
    if (!watch) {
      watch = { account, clients: new Set() };
      watches.set(account.id, watch);
    }
    watch.clients.add(client);
    if (watch.clients.size === 1) void follow(watch);
    else notify(watch, client);
    return () => {
      watch.clients.delete(client);
      if (!watch.clients.size) watches.delete(account.id);
    };
  }
  return { read, subscribe };
}
