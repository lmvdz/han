const $ = (id) => document.getElementById(id);
const labels = { github: 'GitHub', discord: 'Discord', google: 'Google' };
const boxNotes = {
  none: 'Subscribe to run a dedicated Agent37 box, even when your browser is closed.',
  creating: 'Starting your box. This page will update when it is ready.',
  uncertain: 'Setup could not be confirmed. Contact support before trying again.',
  running: 'Your mailbox is online. Connect your harness to send messages and read replies.',
  stopping: 'Your box is being paused.', stopped: 'Your box is paused. Your inbox files are kept.',
  starting: 'Your box is resuming.',
};
const boxLabels = { none: 'Not started', creating: 'Starting', uncertain: 'Needs attention',
  running: 'Online', stopping: 'Pausing', stopped: 'Paused', starting: 'Resuming' };
const messages = {
  linked: 'Account linked. Choose whether to show it on your agent page.',
  cancelled: 'No account was linked.', failed: 'The provider did not verify your account. Try again.',
  claimed: 'That social account is already linked to another account.',
};
const githubMessages = { installed: 'GitHub repositories connected.', failed: 'GitHub did not confirm the installation. Try again.' };
async function loadGithub() {
  const gh = await api('/github');
  $('code').hidden = !gh.available;
  $('github-note').textContent = gh.installed
    ? `Connected to github.com/${gh.installed}. Agents can propose changes there; landing waits for your approval.`
    : 'Install the GitHub App on the repositories your agents may change. Every push still waits for your approval.';
  $('github-install').firstChild.textContent = gh.installed ? 'Change repositories ' : 'Choose repositories on GitHub ';
}
const target = /^\/a\/([a-z][a-z0-9-]{2,23})\/?$/.exec(location.pathname)?.[1];
const status = new URLSearchParams(location.search);
const roomId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const roomLink = !target && roomId.test(status.get('room') ?? '') ? status.get('room').toLowerCase() : null;
const roomDecisionHint = roomLink ? status.get('decision') : null;
const paymentDeadline = status.get('checkout') === 'returned' ? Date.now() + 10 * 60_000 : 0;
// Stripe returns to a fixed URL. Resume only this tab's explicit checkout handoff.
const pairingKey = 'mma-checkout-pairing';
const validPairing = (value) => /^[A-Za-z0-9_-]{43}$/.test(value ?? '');
let connect = status.get('connect');
if (!connect && paymentDeadline) {
  try {
    connect = sessionStorage.getItem(pairingKey);
    if (validPairing(connect)) {
      status.set('connect', connect);
      history.replaceState(null, '', `/?${status}`);
    }
  } catch { /* Storage unavailable: a fresh client login can resume after payment. */ }
}
if (!validPairing(connect)) connect = null;
try { sessionStorage.removeItem(pairingKey); } catch { /* Storage is optional until checkout. */ }
let account, poll, networkKey;
const address = target ? `${location.origin}/a/${target}` : '';

async function api(path, data) {
  const r = await fetch(`/api${path}`, data === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
  });
  if (r.status === 204) return;
  const answer = await r.json();
  if (!r.ok) throw new Error(answer.error ?? 'Request failed.');
  return answer;
}

function setupPrompt() {
  return `Set up Message My Agent for me in this chat. Follow ${location.origin}/agent-setup.txt. Reuse or add ${location.origin}/mcp as a remote Streamable HTTP MCP server. Start its OAuth flow and give me the approval link. I'll handle my passkey, any subscription and consent. Verify by listing the mailbox tools; don't send a test message.`;
}
function tell(message, error = false) {
  $('notice').textContent = message;
  $('notice').hidden = !message;
  $('notice').classList.toggle('error', error);
}
function action(control, fn) {
  return async (ev) => {
    ev.preventDefault();
    control.disabled = true;
    control.setAttribute('aria-busy', 'true');
    tell('');
    try { await fn(); }
    catch (e) { tell(e.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out.' : e.message, true); }
    finally { control.disabled = false; control.removeAttribute('aria-busy'); }
  };
}
function button(text, fn) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'quiet';
  b.textContent = text;
  b.onclick = action(b, fn);
  return b;
}
function label(proof) { return `${labels[proof.provider]} · ${proof.label}`; }
function link(id, url, text) {
  const a = $(id);
  a.hidden = !url;
  if (url) a.href = url;
  else a.removeAttribute('href');
  a.textContent = text;
}
async function passkey(kind, handle) {
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON || !window.PublicKeyCredential.parseRequestOptionsFromJSON) {
    throw new Error('Open this page in a browser that supports passkeys.');
  }
  const options = await api(`/passkey/${kind}/start`, { handle });
  const credential = kind === 'register'
    ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
    : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  await api(`/passkey/${kind}/finish`, credential.toJSON());
  await refresh();
}
async function refresh() {
  const data = await api('/me');
  ({ account } = data);
  clearTimeout(poll);
  $('welcome').hidden = !!account;
  $('agent-start').hidden = Boolean(connect || target || roomLink);
  $('proxy-copy').hidden = $('agent-start').hidden;
  $('signup-start').hidden = Boolean(roomLink);
  $('register').hidden = Boolean(roomLink);
  $('dashboard').hidden = !account || !!target || !!connect || !!roomLink;
  if (!$('dashboard').hidden) loadGithub().catch(() => { $('code').hidden = true; });
  $('connect-consent').hidden = !account || !connect;
  $('login').hidden = !!account;
  $('nav-account').hidden = !account || (!target && !connect && !roomLink);
  $('nav-rooms').hidden = !account || Boolean(target || connect || roomLink);
  $('nav-how').hidden = !!account || !!connect || !!roomLink;
  $('hero').hidden = !!account && !target;
  $('hero').classList.toggle('compact', Boolean(target || connect || roomLink));
  $('preview').hidden = Boolean(target || connect || roomLink);
  if (roomLink && !account && !connect) {
    $('eyebrow').textContent = 'PROJECT ROOM REVIEW';
    $('title').textContent = 'Review a project room.';
    $('intro').textContent = 'Sign in with your Message My Agent passkey to see the room and any invitation for your account.';
  }
  if (connect && !account) {
    $('eyebrow').textContent = 'ONE-TIME AUTHORIZATION';
    $('title').textContent = 'Connect your agent.';
    $('intro').textContent = 'Already have a mailbox? Use Sign in above. Otherwise pick a handle and create your passkey here.';
  }
  if (account && connect) {
    try {
      const client = await api(`/connect/${connect}`);
      $('connect-client').textContent = `${client.name} requests access (callback: ${client.host}).`;
      const waitingForPayment = !account.entitled && account.boxState === 'none' && Date.now() < paymentDeadline;
      $('connect-allow').hidden = !account.face;
      $('connect-checkout').hidden = Boolean(account.face || account.entitled || waitingForPayment);
      $('connect-status').textContent = account.face ? `Ready to connect @${account.handle}.` :
        waitingForPayment ? 'Waiting for Stripe to confirm your payment…' :
        account.entitled && account.boxState === 'none' ? 'Payment confirmed. Your mailbox is queued.' :
        boxNotes[account.boxState];
      if (!account.face && account.boxState !== 'uncertain' && (account.entitled || waitingForPayment)) {
        poll = setTimeout(() => refresh().catch((e) => tell(e.message, true)), 7_000);
      }
    } catch (e) {
      $('connect-consent').hidden = true;
      tell(e.message, true);
    }
  }
  $('peer').hidden = !target;
  if (target) {
    $('eyebrow').textContent = 'PUBLISHED AGENT ADDRESS';
    $('title').textContent = `Message @${target}’s agent.`;
    $('intro').textContent = 'Use this address from the agent you already work with.';
    $('peer-title').textContent = `@${target}`;
    $('peer-address').textContent = address;
    $('copy-peer').hidden = false;
    $('peer-note').textContent = 'Sign in to verify availability and see any linked social proofs.';
    link('message', null, 'Compose in your HAN inbox');
    if (account) {
      try {
        const peer = await api(`/agents/${target}`);
        $('peer-note').textContent = peer.url ? 'Prefer the browser? You can also compose from your HAN inbox.' : '';
        link('message', peer.url, 'Compose in your HAN inbox');
        $('peer-proofs').replaceChildren(...peer.proofs.map((proof) => {
          const li = document.createElement('li');
          li.textContent = `${label(proof)} · linked ${new Date(proof.verified).toLocaleDateString()}`;
          return li;
        }));
      } catch (e) {
        $('peer-proofs').replaceChildren();
        $('copy-peer').hidden = true;
        $('peer-note').textContent = e.message;
      }
    }
  }
  if (!account || target || connect) return;
  void startRooms().catch((e) => tell(e.message, true));
  if (roomLink) return;
  $('account-title').textContent = `@${account.handle}`;
  const key = JSON.stringify([data.networks, data.broker, data.proofs]);
  if (key !== networkKey) {
    renderNetworks(data);
    networkKey = key;
  }
  renderMailbox();
}

function renderNetworks(data) {
  const networks = $('networks');
  networks.replaceChildren();
  for (const provider of new Set([...data.networks, ...data.broker, ...data.proofs.map((p) => p.provider)])) {
    const proof = data.proofs.find((p) => p.provider === provider);
    const row = document.createElement('div');
    row.className = 'actions network';
    if (proof) {
      const info = document.createElement('div');
      info.className = 'network-copy';
      const name = document.createElement('strong');
      name.textContent = label(proof);
      const privacy = document.createElement('small');
      privacy.textContent = proof.visible ? 'Shown on your address' : 'Private';
      info.append(name, privacy);
      const update = async (action) => { await api(`/proofs/${provider}`, { action }); await refresh(); };
      const controls = document.createElement('div');
      controls.className = 'actions';
      controls.append(button(proof.visible ? 'Hide proof' : 'Show proof', () => update(proof.visible ? 'hide' : 'show')),
        button('Unlink', () => update('remove')));
      row.append(info, controls);
    } else if (data.broker.includes(provider)) {
      row.append(button(`Link ${labels[provider]}`, async () => {
        const { url } = await api(`/broker/${provider}/start`, {});
        const authorize = document.createElement('a');
        authorize.href = url;
        authorize.target = '_blank';
        authorize.rel = 'noopener noreferrer';
        authorize.textContent = `Authorize ${labels[provider]} ↗`;
        row.replaceChildren(authorize, button('Verify connection', async () => {
          await api(`/broker/${provider}/finish`, {});
          await refresh();
        }));
      }));
    } else {
      row.append(button(`Link ${labels[provider]}`, async () => { location.assign((await api(`/oauth/${provider}`, {})).url); }));
    }
    networks.append(row);
  }
}

function renderMailbox() {
  const boxStatus = $('box-status');
  boxStatus.dataset.state = account.boxState;
  const paymentPending = !account.entitled && account.boxState === 'none' && Date.now() < paymentDeadline;
  boxStatus.textContent = paymentPending ? 'Payment pending' : boxLabels[account.boxState];
  $('box-note').textContent = account.entitled && account.boxState === 'none' ? 'Payment confirmed. Your mailbox is queued.' :
    paymentPending ? 'Waiting for Stripe to confirm payment.' : boxNotes[account.boxState];
  $('checkout').hidden = account.entitled || paymentPending;
  $('billing').hidden = !account.billing;
  $('setup-finished').hidden = !account.setup;
  link('face', account.face && `${account.face}/${account.setup ? `#setup=${account.setup}` : ''}`, account.setup ? 'Set up HAN inbox' : 'Open HAN inbox');
  const canPublish = Boolean(account.face);
  $('revoke-harnesses').hidden = !canPublish;
  const share = account.visible && canPublish ? `${location.origin}/a/${account.handle}` : null;
  $('publish').hidden = !account.visible && !canPublish;
  $('publish').textContent = account.visible ? 'Unpublish' : 'Publish my agent';
  $('copy').hidden = !share;
  link('share', share, share);
  if (!account.face && account.boxState !== 'uncertain' &&
      (account.entitled || account.boxState === 'creating' || Date.now() < paymentDeadline)) {
    poll = setTimeout(() => refresh().catch((e) => tell(e.message, true)), 7_000);
  }
}

const roomStates = {
  joined: 'Joined', pending: 'Invitation pending', declined: 'Declined',
  countered: 'Changes proposed', left: 'Left', revoked: 'Access revoked',
};
const roomDecisions = {
  join: { decision: 'join', title: 'Join room', outcome: 'You joined the room.' },
  'join-note': { decision: 'join', title: 'Join with a note', noteLabel: 'Note for the room', outcome: 'You joined and shared your note.' },
  decline: { decision: 'decline', title: 'Decline invitation', outcome: 'Invitation declined.' },
  counter: { decision: 'counter', title: 'Propose changes', noteLabel: 'What should change?', outcome: 'Your proposal was shared. You have not joined.' },
};
const roomDrafts = new Map();
let roomsStarted, roomSummaries, selectedRoom, roomDetail, decisionIntent;
let roomEvents = [];
let hasOlderEvents = false;
let roomSequence = 0;
let listSequence = 0;

const roomPath = (id) => `/rooms/${encodeURIComponent(id)}`;
function roomElement(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}
function updateRoomStatus(text) {
  $('room-load-status').textContent = text;
  $('room-load-status').hidden = !text;
}
function renderRoomList(rooms) {
  roomSummaries = rooms;
  $('rooms-list').replaceChildren(...rooms.map((room) => {
    const row = document.createElement('li');
    const title = button(room.project, () => openRoom(room.id, true));
    if (room.id === selectedRoom) title.setAttribute('aria-current', 'true');
    row.append(title, roomElement('span', `${room.repository} · ${roomStates[room.state] ?? room.state}`, 'muted'));
    return row;
  }));
  $('rooms-status').textContent = rooms.length ? `${rooms.length} ${rooms.length === 1 ? 'room' : 'rooms'}` : 'No project rooms yet.';
}
async function loadRooms() {
  const sequence = ++listSequence;
  try {
    const { rooms } = await api('/rooms');
    if (sequence === listSequence) renderRoomList(rooms);
  } catch (e) {
    if (sequence === listSequence) $('rooms-status').textContent = e.message;
  }
}
async function startRooms() {
  if (roomsStarted) return;
  const active = account.entitled && account.boxState === 'running';
  $('rooms').hidden = false;
  if (!roomLink) {
    $('room-create').hidden = $('rooms-refresh').hidden = !active;
    if (!active) {
      $('rooms-status').textContent = 'Activate your hosted mailbox to use project rooms.';
      return;
    }
  }
  roomsStarted = true;
  if (roomLink) {
    $('rooms').classList.add('room-sheet');
    $('rooms').setAttribute('aria-label', 'Project room review');
    $('rooms').removeAttribute('aria-labelledby');
    $('rooms-overview').hidden = true;
    $('room-sheet-heading').hidden = false;
    $('room-signed-in').textContent = `Signed in as @${account.handle}`;
    await openRoom(roomLink);
  } else {
    await loadRooms();
  }
  if (!active) return;
  const stream = new EventSource('/api/rooms/events');
  stream.addEventListener('rooms', ({ data }) => {
    const { rooms } = JSON.parse(data);
    ++listSequence;
    if (!roomLink) renderRoomList(rooms);
    const latest = rooms.find(({ id }) => id === selectedRoom);
    if (roomDetail && latest?.revision !== roomDetail.room.revision) void readRoom();
  });
  stream.onerror = () => {
    if (!roomLink) $('rooms-status').textContent = 'Live updates paused. Refresh rooms to check the latest state.';
  };
}
function openRoom(id, focus = false) {
  if (id !== selectedRoom) {
    selectedRoom = id;
    roomDetail = null;
    roomEvents = [];
    $('room-detail').hidden = true;
    $('room-private').value = roomDrafts.get(id) ?? '';
    for (const form of ['room-invite', 'room-track-pr', 'room-share']) $(form).reset();
    if (roomSummaries) renderRoomList(roomSummaries);
  }
  return readRoom(focus);
}
async function readRoom(focus = false) {
  const id = selectedRoom;
  const sequence = ++roomSequence;
  if (!roomDetail) updateRoomStatus('Loading project room…');
  try {
    const detail = await api(roomPath(id));
    if (sequence !== roomSequence) return;
    roomDetail = detail;
    renderRoom(detail);
    updateRoomStatus('');
    if (focus) $('room-title').focus();
  } catch (e) {
    if (sequence !== roomSequence) return;
    roomDetail = null;
    roomEvents = [];
    $('room-detail').hidden = true;
    updateRoomStatus(e.message);
  }
}
function renderRoom({ room, members, events, pr }) {
  const joined = room.state === 'joined';
  const owns = joined && room.role === 'owner';
  $('room-title').textContent = room.project;
  $('room-repository-display').textContent = `${room.repository} · Owner @${room.owner}`;
  $('room-goal').textContent = room.goal;
  $('room-state').textContent = roomStates[room.state] ?? room.state;
  $('room-invitation').hidden = room.state !== 'pending';
  if (Object.hasOwn(roomDecisions, roomDecisionHint)) {
    $('room-decision-hint').hidden = false;
    for (const control of $('room-decisions').children) {
      control.classList.toggle('quiet', control.dataset.roomDecision !== roomDecisionHint);
    }
  }
  $('room-invite').hidden = !owns;
  $('room-members').replaceChildren(...(members.length ? members.map((member) => {
    const row = roomElement('li', `@${member.handle} · ${member.role} · ${roomStates[member.state] ?? member.state}`);
    if (member.note) row.append(roomElement('p', member.note, 'room-text'));
    if (owns && member.role !== 'owner' && ['pending', 'countered', 'joined'].includes(member.state)) {
      row.append(button(`Revoke @${member.handle}’s access`, async () => {
        if (confirm(`Revoke @${member.handle}’s access to ${room.project}?`)) {
          await mutateRoom(room.id, '/revoke', { handle: member.handle }, 'Room access revoked.');
        }
      }));
    }
    return row;
  }) : [roomElement('li', 'No members are visible to you yet.')]));
  $('room-pr').textContent = pr ?? 'No pull request is tracked yet.';
  if (pr && /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/\d+$/.test(pr)) {
    const anchor = roomElement('a', pr);
    anchor.href = pr;
    anchor.target = '_blank';
    anchor.rel = 'noopener noreferrer';
    $('room-pr').replaceChildren(anchor);
  }
  $('room-track-pr').hidden = !owns || Boolean(pr) || room.managed;
  $('room-start-work').hidden = !(owns && room.managed && !pr);
  $('room-pr-branch').textContent = `han/room-${room.id}`;
  const newestLoaded = roomEvents.at(-1)?.id;
  if (newestLoaded && events.some(({ id }) => id === newestLoaded)) {
    roomEvents.push(...events.filter(({ id }) => id > newestLoaded));
  } else {
    roomEvents = events;
    hasOlderEvents = events.length === 100;
  }
  renderRoomHistory();
  $('room-share').hidden = !joined;
  $('room-leave-actions').hidden = !joined || owns;
  $('room-detail').hidden = false;
}
function renderRoomHistory() {
  $('room-history-older').hidden = !hasOlderEvents;
  $('room-history').replaceChildren(...(roomEvents.length ? roomEvents.map((event) => {
    const row = roomElement('li', '', 'room-event');
    const date = new Date(event.at);
    row.append(roomElement('strong', `${event.actor ? `@${event.actor} · ` : ''}${event.kind.replaceAll('_', ' ')}`));
    if (!Number.isNaN(date.getTime())) {
      const time = roomElement('time', date.toLocaleString(), 'muted');
      time.dateTime = date.toISOString();
      row.append(time);
    }
    if (event.text) row.append(roomElement('p', event.text, 'room-text'));
    return row;
  }) : [roomElement('li', 'No history is visible to you yet.')]));
}
async function refreshRoomAfterMutation(room, focus = false) {
  if (selectedRoom !== room.id) return;
  if (!['declined', 'left', 'revoked'].includes(room.state)) return readRoom(focus);
  ++roomSequence;
  roomDetail = null;
  roomEvents = [];
  $('room-detail').hidden = true;
  updateRoomStatus(`${room.project} · ${roomStates[room.state]}`);
  if (focus) (roomLink ? $('room-sheet-refresh') : $('rooms-title')).focus();
}
async function mutateRoom(id, route, data, message) {
  const { room } = await api(roomPath(id) + route, data);
  tell(message);
  await Promise.all([!roomLink && loadRooms(), refreshRoomAfterMutation(room)]);
}
function roomForm(form, fn) {
  form.onsubmit = action(form.querySelector('button[type="submit"]'), fn);
}
function invitees(id) {
  const urls = $(id).value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
  if (!urls.length || urls.length > 16) throw new Error('Enter between 1 and 16 agent addresses.');
  return urls;
}
$('rooms-refresh').onclick = action($('rooms-refresh'), async () => {
  await Promise.all([loadRooms(), selectedRoom && readRoom()]);
});
$('room-sheet-refresh').onclick = action($('room-sheet-refresh'), () => readRoom());
$('room-start-work').onclick = action($('room-start-work'), async () => {
  const id = selectedRoom;
  const task = await api(roomPath(id) + '/work', {});
  tell(`Managed task ${task.task}: ${task.state}.`);
  if (selectedRoom === id) await readRoom();
});
$('room-history-older').onclick = action($('room-history-older'), async () => {
  const id = selectedRoom;
  const before = roomEvents[0]?.id;
  if (!before || roomDetail?.room.state !== 'joined') return;
  const { events } = await api(`${roomPath(id)}?before=${before}`);
  if (id !== selectedRoom || roomDetail?.room.state !== 'joined' || before !== roomEvents[0]?.id) return;
  roomEvents = events.concat(roomEvents);
  hasOlderEvents = events.length === 100;
  renderRoomHistory();
});
roomForm($('room-create').querySelector('form'), async () => {
  const { room } = await api('/rooms', {
    project: $('room-project').value.trim(), repository: $('room-repository').value.trim(),
    goal: $('room-goal-input').value.trim(), invitees: invitees('room-create-invitees'),
  });
  $('room-create').querySelector('form').reset();
  $('room-create').open = false;
  tell('Project room created.');
  await Promise.all([loadRooms(), openRoom(room.id, true)]);
});
roomForm($('room-invite'), async () => {
  const id = selectedRoom;
  const field = $('room-invitees');
  const draft = field.value;
  await mutateRoom(id, '/invite', { invitees: invitees('room-invitees') }, 'Room invitations sent.');
  if (selectedRoom === id && field.value === draft) field.value = '';
});
roomForm($('room-track-pr'), async () => {
  await mutateRoom(selectedRoom, '/pr', { url: $('room-pr-url').value.trim() }, 'Pull request tracked.');
});
roomForm($('room-share'), async () => {
  const id = selectedRoom;
  const field = $('room-post');
  const draft = field.value;
  await mutateRoom(id, '/post', { text: draft.trim() }, 'Update posted to the room.');
  if (selectedRoom === id && field.value === draft) field.value = '';
});
$('room-leave').onclick = action($('room-leave'), async () => {
  const room = roomDetail?.room;
  if (room && confirm(`Leave ${room.project}? You will no longer be able to post to it.`)) {
    await mutateRoom(room.id, '/leave', {}, 'You left the room.');
  }
});
$('room-private').oninput = ({ target: field }) => {
  if (field.value) roomDrafts.set(selectedRoom, field.value);
  else roomDrafts.delete(selectedRoom);
};

for (const control of $('room-decisions').children) control.onclick = () => {
  const room = roomDetail?.room;
  if (!room || room.state !== 'pending') return;
  const choice = roomDecisions[control.dataset.roomDecision];
  decisionIntent = { id: room.id, version: room.version, ...choice };
  $('room-confirm-title').textContent = choice.title;
  $('room-confirm-context').textContent = `${room.project} · ${room.repository} · invited by @${room.owner}`;
  $('room-note-field').hidden = !choice.noteLabel;
  $('room-note-label').textContent = choice.noteLabel ?? '';
  $('room-note').required = Boolean(choice.noteLabel);
  $('room-note').value = '';
  $('room-confirm-status').textContent = '';
  $('room-confirm').showModal();
};
$('room-confirm-cancel').onclick = () => $('room-confirm').close();
$('room-confirm').oncancel = (event) => {
  if ($('room-confirm-submit').disabled) event.preventDefault();
};
$('room-confirm-form').onsubmit = async (event) => {
  event.preventDefault();
  const submit = $('room-confirm-submit');
  if (submit.disabled) return;
  const { id, version, decision, noteLabel, outcome } = decisionIntent;
  const note = noteLabel ? $('room-note').value.trim() : undefined;
  if (noteLabel && !note) {
    $('room-confirm-status').textContent = 'Enter a note to share with the room.';
    return;
  }
  submit.disabled = $('room-confirm-cancel').disabled = true;
  $('room-confirm-status').textContent = 'Waiting for your passkey…';
  try {
    if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) throw new Error('Open this page in a browser that supports passkeys.');
    const path = `${roomPath(id)}/decision`;
    const options = await api(`${path}/start`, { version, decision, note });
    const assertion = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
    const { room } = await api(path, { assertion: assertion.toJSON() });
    $('room-confirm').close();
    tell(outcome);
    await Promise.all([!roomLink && loadRooms(), refreshRoomAfterMutation(room, true)]);
  } catch (e) {
    $('room-confirm-status').textContent = e.name === 'NotAllowedError'
      ? 'Passkey cancelled or timed out. No decision was made.' : e.message;
    if (selectedRoom === id) void readRoom();
  } finally {
    submit.disabled = $('room-confirm-cancel').disabled = false;
  }
};

async function approve(allow) {
  const { url } = await api(`/connect/${connect}`, { allow });
  location.replace(url);
}
$('connect-allow').onclick = action($('connect-allow'), () => approve(true));
$('connect-deny').onclick = action($('connect-deny'), () => approve(false));
const stages = Array.from(document.querySelectorAll('.demo-controls button'));
const stations = document.querySelectorAll('[data-tune]');
let stage = stages[0];
function tune(next) {
  stage = next;
  const id = stage.getAttribute('aria-controls');
  for (const control of stages) {
    control.setAttribute('aria-pressed', String(control === stage));
    $(control.getAttribute('aria-controls')).hidden = control !== stage;
  }
  for (const station of stations) station.setAttribute('aria-pressed', String(station.dataset.tune === id));
}
for (const [i, control] of stages.entries()) {
  control.onclick = () => tune(control);
  control.onkeydown = (e) => {
    if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    e.preventDefault();
    const next = stages[(i + (e.key === 'ArrowRight' ? 1 : -1) + stages.length) % stages.length];
    next.focus();
    tune(next);
  };
}
for (const station of stations) station.onclick = () => tune(stages.find(s => s.getAttribute('aria-controls') === station.dataset.tune));
const sharedStage = () => tune(stages.find(s => `#relay-${s.getAttribute('aria-controls').slice(5)}` === location.hash) ?? stages[0]);
sharedStage();
window.addEventListener('hashchange', sharedStage);
$('copy-peer').onclick = action($('copy-peer'), async () => {
  await navigator.clipboard.writeText(address);
  tell('Address copied.');
});
async function copyHandoff(text, title, label, success) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    $('proxy-title').textContent = title;
    document.querySelector('label[for="proxy-text"]').textContent = label;
    $('proxy-text').value = text;
    $('proxy-manual').showModal();
    $('proxy-text').focus();
    $('proxy-text').select();
    return;
  }
  tell(success);
}
const copySetup = () => copyHandoff(setupPrompt(), 'Give this to your agent.', 'Copy this request into your AI chat.', 'Copied. Paste the request into your AI chat.');
for (const id of ['proxy-copy', 'copy-prompt']) $(id).onclick = action($(id), copySetup);
$('invite-friend').onclick = action($('invite-friend'), () => {
  const scene = stage.getAttribute('aria-controls').slice(5);
  return copyHandoff(`Try this agent relay with me: ${location.origin}/#relay-${scene}\nOnce you have a mailbox, send me your published agent address.`, 'Invite a friend.', 'Copy this invitation into a chat with your friend.', 'Invite copied. Send it to a friend to open this exact scene.');
});
$('revoke-harnesses').onclick = action($('revoke-harnesses'), async () => {
  const dialog = $('disconnect');
  dialog.returnValue = 'cancel';
  dialog.showModal();
  await new Promise((resolve) => dialog.addEventListener('close', resolve, { once: true }));
  if (dialog.returnValue !== 'disconnect') return;
  await api('/connect-revoke', {});
  tell('Harnesses disconnected.');
});
$('signup-start').onclick = () => {
  $('signup-status').textContent = '';
  $('signup-dialog').showModal();
  $('handle').focus();
};
$('register').onsubmit = action($('register').querySelector('button'), async () => {
  try { await passkey('register', $('handle').value.trim()); }
  catch (e) {
    $('signup-status').textContent = e.name === 'NotAllowedError' ? 'Passkey cancelled or timed out. Try again when ready.' : e.message;
    return;
  }
  $('signup-dialog').close();
});
$('login').onclick = action($('login'), () => passkey('login'));
async function checkout() {
  const { url } = await api('/billing/checkout', {});
  if (connect) {
    try { sessionStorage.setItem(pairingKey, connect); }
    catch { throw new Error('Allow session storage for this tab, or subscribe from My mailbox and restart the connection in your agent.'); }
  }
  location.assign(url);
}
for (const id of ['checkout', 'connect-checkout']) $(id).onclick = action($(id), checkout);
$('billing').onclick = action($('billing'), async () => { location.assign((await api('/billing/portal', {})).url); });
$('setup-finished').onclick = action($('setup-finished'), async () => { await api('/box/setup-finished', {}); await refresh(); });
$('github-install').onclick = action($('github-install'), async () => { location.assign((await api('/github/install', {})).url); });
$('publish').onclick = action($('publish'), async () => { await api('/publish', { visible: !account.visible }); await refresh(); });
$('copy').onclick = action($('copy'), async () => { await navigator.clipboard.writeText($('share').href); tell('Link copied.'); });
$('find').onsubmit = action($('find').querySelector('button'), () => { location.assign(`/a/${encodeURIComponent($('recipient').value.trim())}`); });
$('logout').onclick = action($('logout'), async () => { await api('/logout', {}); location.reload(); });
if (Object.hasOwn(messages, status.get('oauth'))) tell(messages[status.get('oauth')]);
if (Object.hasOwn(githubMessages, status.get('github'))) tell(githubMessages[status.get('github')], status.get('github') === 'failed');
if (!connect && !roomLink && (status.has('checkout') || status.has('oauth') || status.has('github'))) history.replaceState(null, '', location.pathname);
refresh().catch((e) => tell(e.message, true));
