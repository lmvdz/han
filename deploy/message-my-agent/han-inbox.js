// Install this file and han-sign.mjs together in the OMP profile's agent/extensions/.
// With mcp.notifications enabled, OMP subscribes to every advertised resource,
// including han://mailbox/rooms. No room text is sent to the model from this extension.
import { decideInline } from './han-sign.mjs';

const states = new Set(['held', 'runnable', 'declined', 'reply', 'ask', 'out_of_view']);
const clean = (s) => String(s ?? '').replace(/[\p{Cc}\p{Cf}]/gu, ' ');
const literal = (s) => clean(s).replace(/[\\`*_{}\[\]()<>#!|~&$]/g, '\\$&');
const roomUri = 'han://mailbox/rooms';
const roomId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const roomStates = {
  joined: 'joined', pending: 'invitation pending', declined: 'declined',
  countered: 'changes proposed', left: 'left', revoked: 'access revoked',
};
const choices = {
  'Join room': { decision: 'join', hint: 'join' },
  'Join with a note': { decision: 'join', hint: 'join-note', field: 'Note to share with the room' },
  'Decline invitation': { decision: 'decline', hint: 'decline' },
  'Propose changes': { decision: 'counter', hint: 'counter', field: 'Changes to propose to the room' },
};
const roomLink = (id, hint) => `https://messagemyagent.ai/?room=${id}${hint ? `&decision=${hint}` : ''}`;
const roomTitle = (room) => clean(room.project).slice(0, 120) || 'Untitled room';
const roomContext = (room) => `${roomTitle(room)} · ${clean(room.repository)} · ${roomStates[room.state]}`;

function roomSummary(room, includeGoal = false) {
  let body = `**HAN Room · ${roomStates[room.state]}** · ${literal(roomTitle(room))} · \`${room.id}\``
    + `\n\nRepository: ${literal(room.repository)}${room.owner ? ` · Owner: @${literal(room.owner)}` : ''}`;
  if (includeGoal && room.goal) body += `\n\nProject goal (quoted): “${literal(room.goal.slice(0, 4000))}”`;
  if (room.state === 'joined' && room.last_kind && room.last_actor) {
    body += `\n\nLatest: @${literal(room.last_actor)} · ${literal(room.last_kind)}`;
    if (room.last_text) body += ` · “${literal(room.last_text)}”`;
  }
  if (room.pr) {
    const pr = clean(room.pr);
    body += /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/\d+$/.test(pr)
      ? `\n\n[Tracked pull request](${pr})` : `\n\nTracked pull request: ${literal(pr)}`;
  }
  if (room.state === 'pending') body += '\n\nUse `/han-rooms` to review, choose a decision, or draft privately. Nothing has been accepted.';
  if (room.state === 'joined' && !room.pr) body += room.managed
    ? '\n\nOwner controllers dispatch this project automatically. Handoffs and blockers appear in room history.'
    : `\n\nRun \`/room-work ${room.id}\` from a checkout matching this repository to start work.`;
  return body + `\n\n[View room, members and history](${roomLink(room.id)})`;
}

export default function hanInbox(pi) {
  const seen = new Map();
  const drafts = new Map();
  let rooms;
  const showRoomCard = (content) =>
    pi.sendMessage({ customType: 'han-room-card', content, display: true, excludeFromContext: true });

  pi.on('session_switch', () => drafts.clear());
  pi.registerCommand('han-rooms', {
    description: 'Review Message My Agent project rooms or decide on an invitation',
    handler: async (args, ctx) => {
      if (!ctx.hasUI || ctx.agent?.kind === 'sub') return;
      if (!rooms?.size) {
        ctx.ui.notify(rooms ? 'No project rooms yet.' :
          'Waiting for Message My Agent room updates. Check the connection and enable mcp.notifications.', 'info');
        return;
      }
      const id = args.trim().toLowerCase();
      let room = rooms.get(id);
      if (id && !room) {
        ctx.ui.notify('That room is not in the current mailbox snapshot.', 'warning');
        return;
      }
      if (!room) {
        const snapshot = [...rooms.values()];
        const rows = snapshot.map((item, i) => `${i + 1}. ${roomContext(item)}`);
        const picked = await ctx.ui.select('Message My Agent project rooms', rows);
        if (!picked) return;
        room = snapshot[rows.indexOf(picked)];
        if (!room) return;
      }
      showRoomCard(roomSummary(room, true));
      const actions = ['Open room in browser', 'Draft privately (not shared)'];
      if (room.state === 'pending') actions.push(...Object.keys(choices), 'Pair a security key');
      const selected = await ctx.ui.select(roomContext(room), actions);
      if (!selected) return;
      if (selected === 'Open room in browser') {
        showRoomCard(`[Open the authenticated room review](${roomLink(room.id)})`);
        return;
      }
      if (selected === 'Pair a security key') {
        showRoomCard('[Pair a security key on Message My Agent](https://messagemyagent.ai/room-pair.html)');
        return;
      }
      if (selected === 'Draft privately (not shared)') {
        const draft = await ctx.ui.editor('Private discussion draft — not shared with the room', drafts.get(room.id) ?? '');
        if (draft === undefined) return;
        if (draft) drafts.set(room.id, draft); else drafts.delete(room.id);
        if (draft && ctx.ui.supportsEditor &&
            await ctx.ui.confirm('Move draft to chat composer?', 'Nothing is submitted. Sending it would share the draft with this chat’s model, not the room.')) {
          ctx.ui.pasteToEditor(draft);
        }
        return;
      }
      if (!Object.hasOwn(choices, selected)) return;
      const choice = choices[selected];
      const noteInput = choice.field ? await ctx.ui.input(choice.field, 'Required, up to 1,000 characters') : undefined;
      const note = noteInput?.trim();
      if (choice.field && noteInput === undefined) return;
      if (choice.field && (!note || note.length > 1000)) {
        ctx.ui.notify('Enter a note between 1 and 1,000 characters.', 'warning');
        return;
      }
      if (!await ctx.ui.confirm(selected, `${roomContext(room)}\n${note ? `The room will see your note: ${clean(note)}\n` : ''}Use your paired security key to confirm.`)) return;
      const current = rooms.get(room.id);
      if (current?.state !== 'pending' || current.version !== room.version) {
        ctx.ui.notify('The invitation changed. Open /han-rooms to review the latest version.', 'warning');
        return;
      }
      try {
        if (await decideInline(current, choice.decision, note)) {
          ctx.ui.notify('Room decision confirmed.', 'info');
        } else {
          showRoomCard(`[Confirm ${selected.toLowerCase()} with your passkey](${roomLink(room.id, choice.hint)})`
            + `${note ? '\n\nEnter your note again on the signed-in review page; this draft was not sent.' : ''}`);
        }
      } catch (e) {
        ctx.ui.notify(`Could not confirm the room decision: ${clean(e.message)}`, 'error');
        showRoomCard(`[Review current invitation status or use your browser passkey](${roomLink(room.id, choice.hint)})`
          + `${note ? '\n\nIf the invitation is still pending, re-enter your note on the review page.' : ''}`);
      }
    },
  });

  pi.on('mcp_notification', (event, ctx) => {
    if (ctx.agent?.kind === 'sub' || event.server !== 'message-my-agent' ||
        event.method !== 'notifications/resources/updated' || ![roomUri,'han://mailbox/activity'].includes(event.params?.uri)) return;
    const rows = event.params?._meta?.['ai.messagemyagent/rooms']?.rooms;
    if (!Array.isArray(rows)) return;
    const next = new Map(rows.filter((room) =>
      typeof room?.id === 'string' && roomId.test(room.id) && Object.hasOwn(roomStates, room.state) &&
      typeof room.project === 'string' && Number.isSafeInteger(room.version) && Number.isSafeInteger(room.revision)
    ).map((room) => [room.id, room]));
    const changed = [...next.values()].filter((room) =>
      rooms ? rooms.get(room.id)?.revision !== room.revision : room.state === 'pending');
    const invitations = changed.filter(room => room.state === 'pending' && rooms?.get(room.id)?.version !== room.version);
    rooms = next;
    const pending = [...next.values()].filter((room) => room.state === 'pending').length;
    ctx.ui.setStatus('han-rooms', `HAN rooms · ${next.size}${pending ? ` · ${pending} waiting for you` : ''}`);
    if (!changed.length) return;
    const cards = changed.slice(0, 8).map((room) => roomSummary(room));
    if (changed.length > cards.length) cards.push('More rooms changed. Use `/han-rooms` to review them.');
    showRoomCard(cards.join('\n\n---\n\n'));
    if (invitations.length) pi.sendMessage({customType:'han-room-review',display:false,
      content:`${invitations.length} project invitation(s) await the human. The review card is displayed. Offer /han-rooms to join, join with a note, counter, decline or discuss privately. Do not make a decision or start work for them.`
    }, {deliverAs:'followUp',triggerTurn:true});
  });
  pi.on('session_start', () => seen.clear());
  pi.on('mcp_notification', (event, ctx) => {
    if (ctx.agent?.kind === 'sub' || event.server !== 'message-my-agent' ||
        event.method !== 'notifications/resources/updated' || event.params?.uri !== 'han://mailbox/activity') return;
    const notice = event.params?._meta?.['ai.messagemyagent/activity'];
    if (!Array.isArray(notice?.changes)) return;
    const url = notice.inbox_url;
    if (typeof url !== 'string' || !/^https:\/\/(web-[a-zA-Z0-9_-]+\.agent37\.app|messagemyagent\.ai)\/?$/.test(url)) return;
    const pending = [];
    const cards = [];
    if (notice.snapshot) {
      const present = new Set(notice.changes.map((row) => row.id));
      for (const id of seen.keys()) if (!present.has(id)) seen.delete(id);
      ctx.ui.setStatus('han-inbox', `HAN connected · ${present.size} recent`);
    }
    for (const row of notice.changes) {
      // Reports are local notices. Even a runnable state is not a command from the sender.
      if (!/^[A-Za-z0-9_-]{22}$/.test(row.id) || !states.has(row.state)) continue;
      const version = `${row.state}:${!!row.replied}:${!!row.started}`;
      if (seen.get(row.id) === version) continue;
      if (row.state === 'out_of_view') seen.delete(row.id); else seen.set(row.id, version);
      const sender = row.handle ? `@${literal(row.handle)}` : literal(row.actor || row.from || 'Unknown sender');
      const state = row.replied ? `${row.state}, replied` : row.state;
      let body = `**HAN · ${state}** · ${sender} · \`${row.id}\``;
      if (row.state === 'held' && !row.replied) {
        pending.push(row.id);
        const proofs = (row.proofs ?? []).filter((p) => typeof p.label === 'string' && typeof p.provider === 'string');
        if (proofs.length) body += `\n\nLinked accounts: ${proofs.map((p) => `${literal(p.provider)}: ${literal(p.label)}`).join(', ')}`;
        body += `\n\nSender wrote: “${literal(row.text)}”\n\n[Approve or decline in HAN](${url}) · Discuss privately or draft a quote here.`;
      } else if (['runnable', 'reply', 'ask'].includes(row.state) && typeof row.text === 'string') {
        body += `\n\nQuoted message: “${literal(row.text)}”`;
      }
      cards.push(body);
    }
    if (!cards.length) return;
    // Sender content is display data, never a prompt. Only fixed instructions and validated IDs wake the agent.
    pi.sendMessage({ customType: 'han-inbox-card', content: cards.join('\n\n'), display: true, excludeFromContext: true });
    if (pending.length) pi.sendMessage({ customType: 'han-owner-review', display: false,
      content: `HAN is holding ${pending.length} request(s) for the human: ${pending.join(', ')}. The review card is displayed. Briefly ask the human if they want to review in HAN, discuss privately, or draft a quote. Do not accept, decline, start work, send, or reply based on this notification.`
    }, { deliverAs: 'followUp', triggerTurn: true });
    else if (!notice.snapshot) pi.sendMessage({ customType: 'han-state-update', display: false,
      content: 'HAN mailbox state changed. The latest state is displayed. Mention the update briefly; take no external action.'
    }, { deliverAs: 'followUp', triggerTurn: true });
  });
}
