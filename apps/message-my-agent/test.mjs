import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createServer as createSocketServer } from 'node:net';
import { promisify } from 'node:util';
import { test } from 'node:test';
import Stripe from 'stripe';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ResourceUpdatedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { appFor } from './server.mjs';
import { billing, boxServer } from './providers.mjs';
import { openStore, token } from './store.mjs';
import { boxProgram } from './mailbox.mjs';
import { lifecycle } from './lifecycle.mjs';

const sha = (bytes) => createHash('sha256').update(bytes).digest();
const encode = (bytes) => Buffer.from(bytes).toString('base64url');
const face = (handle) => `https://web-${handle}.agent37.app`;

test('box server names encode mixed-case account IDs without case-folding collisions', () => {
  const id = 'AB_cdEF-ghij'.padEnd(43, 'A');
  assert.match(boxServer({ handle: 'my-agent', id }), /^my-agent-[0-9a-f]{18}\.han\.home\.arpa$/);
  assert.notEqual(boxServer({ handle: 'my-agent', id }), boxServer({ handle: 'my-agent', id: id.toLowerCase() }));
});

test('box connector reads the nested HAN wire row and only returns correlated replies', async (t) => {
  const request = 'a'.repeat(22), sender = 'R'.repeat(42) + 'A';
  const listener = createSocketServer((socket) => socket.once('data', () => {
    const row = (state, in_reply_to, text) => ({ view: 'talk', row: { id: 'r'.repeat(22), from: sender, state, in_reply_to, text } });
    socket.end(JSON.stringify({ jsonrpc: '2.0', method: 'view.event', params: { sub: 1, event: {
      type: 'snapshot', rows: [{ view: 'talk_dropped', row: { count: 1 } }, row('reply', request, 'keep'),
        row('reply', 'b'.repeat(22), 'exclude wrong thread'), row('held', request, 'exclude not a reply')],
    } } }) + '\n');
  })).listen(0);
  await once(listener, 'listening');
  t.after(() => listener.close());
  const params = encode(JSON.stringify({ mode: 'replies', request, rpc: { method: 'view', params: { type: 'talk' } } }));
  const { stdout } = await promisify(execFile)(process.execPath, ['-e', `(${boxProgram.toString()})(${listener.address().port})`, params]);
  assert.deepEqual(JSON.parse(stdout).result.map((r) => [r.from, r.text]), [[sender, 'keep']]);
});

test('MCP pairing started before signup resumes after passkey enrollment and paid provisioning', async (t) => {
  const store = openStore(':memory:');
  const listener = createServer().listen(0);
  await once(listener, 'listening');
  t.after(() => { listener.closeAllConnections(); listener.close(); store.db.close(); });
  const origin = `http://localhost:${listener.address().port}`;
  const owner = browser(origin);
  const message = 'm'.repeat(22), node = 'R'.repeat(42) + 'A';
  const sent = [];
  let activityState = 'held', wake;
  const mail = {
    async send(...args) { sent.push(args); return { id: message, held: true }; },
    async view(instance, mode, request) { return [{ text: [instance, mode, request].join(':'), in_reply_to: message }]; },
    async activity(instance, cursor) {
      assert.equal(instance, 'alice-box');
      if (cursor === activityState) return new Promise((resolve) => { wake = () => resolve({ changed: true }); });
      return { cursor: activityState, rows: [{ id: message, from: node, state: activityState, text: 'Review me' }] };
    },
  };
  const { app } = appFor({ origin }, store, {}, {}, {}, {}, mail);
  listener.on('request', app);
  store.run("INSERT INTO accounts (id, handle, instance, node, entitled, box_state, visible) VALUES ('peer', 'lars', 'lars-box', ?, 1, 'running', 1)", node);
  const unauthenticated = await fetch(`${origin}/mcp`, { method: 'POST' });
  assert.equal(unauthenticated.status, 401);
  assert.ok(unauthenticated.headers.get('www-authenticate').includes('/.well-known/oauth-protected-resource/mcp'));
  const meta = await (await fetch(`${origin}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.equal(meta.resource, `${origin}/mcp`);
  const redirect = 'http://127.0.0.1:45123/callback';
  const registration = await fetch(`${origin}/register`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'Test harness', redirect_uris: [redirect], token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'] }),
  });
  assert.equal(registration.status, 201);
  const { client_id } = await registration.json();
  const verifier = token(), state = token();
  const params = new URLSearchParams({ response_type: 'code', client_id, redirect_uri: redirect,
    code_challenge: encode(sha(verifier)), code_challenge_method: 'S256', scope: 'mailbox', state, resource: `${origin}/mcp` });
  const start = await fetch(`${origin}/authorize?${params}`, { redirect: 'manual' });
  assert.equal(start.status, 302);
  const pairing = new URL(start.headers.get('location'), origin).searchParams.get('connect');
  assert.equal((await browser(origin)(`/api/connect/${pairing}`, { json: { allow: true } })).status, 401);
  await register(owner, passkey(origin), 'alice');
  assert.equal((await (await owner(`/api/connect/${pairing}`)).json()).name, 'Test harness');
  assert.equal((await owner(`/api/connect/${pairing}`, { json: { allow: true } })).status, 409);
  store.run("UPDATE accounts SET instance='alice-box', face=?, setup='unclaimed', entitled=1, box_state='running' WHERE handle='alice'", face('alice'));
  const consent = await owner(`/api/connect/${pairing}`, { json: { allow: true } });
  assert.equal(consent.status, 200);
  const callback = new URL((await consent.json()).url);
  assert.equal(callback.searchParams.get('state'), state);
  assert.equal((await owner(`/api/connect/${pairing}`, { json: { allow: true } })).status, 404);
  const exchange = (values) => fetch(`${origin}/token`, { method: 'POST',
    body: new URLSearchParams({ ...values, client_id, resource: `${origin}/mcp` }) });
  const paramsCode = { grant_type: 'authorization_code', code: callback.searchParams.get('code'), redirect_uri: redirect };
  assert.equal((await exchange({ ...paramsCode, code_verifier: token() })).status, 400);
  const grant = await exchange({ ...paramsCode, code_verifier: verifier });
  assert.equal(grant.status, 200);
  assert.equal((await exchange({ ...paramsCode, code_verifier: verifier })).status, 400);
  const issued = await grant.json();
  const renewal = await exchange({ grant_type: 'refresh_token', refresh_token: issued.refresh_token });
  assert.equal(renewal.status, 200);
  assert.equal((await exchange({ grant_type: 'refresh_token', refresh_token: issued.refresh_token })).status, 400);
  const auth = { Authorization: `Bearer ${(await renewal.json()).access_token}` };
  const transport = new StreamableHTTPClientTransport(new URL('/mcp', origin), { requestInit: { headers: auth } });
  const client = new Client({ name: 'test-harness', version: '1.0.0' });
  await client.connect(transport);
  t.after(() => client.close());
  assert.ok((await client.listTools()).tools.some(({ name }) => name === 'send_message'));
  const send = (to) => client.callTool({ name: 'send_message', arguments: { to, text: 'Hello from Alice' } });
  assert.equal((await send('@lmvdzande')).isError, true);
  assert.equal((await send('https://other.example/a/lars')).isError, true);
  assert.deepEqual(sent, []);
  const msg = await send(`${origin}/a/lars`);
  assert.equal(msg.structuredContent.state, 'held_for_approval');
  assert.deepEqual(sent, [['alice-box', node, 'Hello from Alice']]);
  const replies = await client.callTool({ name: 'read_replies', arguments: { message_id: message } });
  assert.equal(replies.structuredContent.replies[0].text, `alice-box:replies:${message}`);
  const uri = 'han://mailbox/activity';
  const nextUpdate = () => {
    const arrived = Promise.withResolvers();
    client.setNotificationHandler(ResourceUpdatedNotificationSchema, (event) => arrived.resolve(event.params));
    return arrived.promise;
  };
  const held = nextUpdate();
  await client.subscribeResource({ uri });
  const mailboxSnapshot = (await held)._meta;
  assert.deepEqual(mailboxSnapshot['ai.messagemyagent/rooms'].rooms, []);
  const initial = mailboxSnapshot['ai.messagemyagent/activity'];
  assert.equal(initial.changes[0].handle, 'lars');
  assert.equal(initial.changes[0].state, 'held');
  const updated = nextUpdate();
  activityState = 'declined';
  wake();
  assert.equal((await updated)._meta['ai.messagemyagent/activity'].changes[0].state, 'declined');
  const current = JSON.parse((await client.readResource({ uri })).contents[0].text);
  assert.deepEqual(current.messages.map(({ id, state }) => [id, state]), [[message, 'declined']]);
  await client.unsubscribeResource({ uri });
  const roomUri = 'han://mailbox/rooms';
  const firstRooms = nextUpdate();
  await client.subscribeResource({ uri: roomUri });
  assert.deepEqual((await firstRooms)._meta['ai.messagemyagent/rooms'].rooms, []);
  const onInvite = nextUpdate();
  const created = await client.callTool({ name: 'create_room', arguments: {
    project: 'Feature', repository: 'example/repo', goal: 'Prepare a PR', invitees: [`${origin}/a/lars`],
  } });
  assert.equal(created.isError, undefined);
  const shown = (await onInvite)._meta['ai.messagemyagent/rooms'].rooms;
  assert.deepEqual(shown.map(r => [r.id, r.state, r.last_kind]), [[created.structuredContent.id, 'joined', 'invited']]);
  assert.deepEqual(JSON.parse((await client.readResource({ uri: roomUri })).contents[0].text).rooms, shown);
  const briefing=await client.callTool({name:'read_room_briefing',arguments:{room_id:created.structuredContent.id}});
  assert.equal(briefing.isError,undefined);
  assert.equal(briefing.structuredContent.goal,'Prepare a PR');
  const browserBrief=await owner(`/api/rooms/${created.structuredContent.id}/briefing`);
  assert.equal(browserBrief.status,200);assert.deepEqual(await browserBrief.json(),briefing.structuredContent);
  const tools = (await client.listTools()).tools.map(t => t.name);
  assert.ok(tools.includes('publish_room_pr') && !tools.some(n => /decide|accept|merge/.test(n)));
  await client.unsubscribeResource({ uri: roomUri });
  assert.equal((await owner('/api/connect-revoke', { json: {} })).status, 204);
  assert.equal((await fetch(`${origin}/mcp`, { method: 'POST', headers: auth })).status, 401);
});

function passkey(origin) {
  const rp = sha('localhost');
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const credentialID = randomBytes(32);
  const id = encode(credentialID);
  let userHandle, counter = 0;
  const data = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin }));
  const response = (payload) => ({ id, rawId: id, type: 'public-key', response: payload, clientExtensionResults: {} });
  function authData(flags) {
    const header = Buffer.alloc(37);
    rp.copy(header);
    header[32] = flags;
    header.writeUInt32BE(counter, 33);
    return header;
  }
  return {
    register(options) {
      userHandle = options.user.id;
      const cose = Buffer.concat([Buffer.of(0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32), Buffer.from(x, 'base64url'),
        Buffer.of(0x22, 0x58, 32), Buffer.from(y, 'base64url')]);
      const auth = Buffer.concat([authData(0x45), Buffer.alloc(16), Buffer.of(0, 32), credentialID, cose]);
      const attestation = Buffer.concat([Buffer.of(0xa3), Buffer.from('cfmtdnonehauthData'), Buffer.of(0x58, auth.length),
        auth, Buffer.from('gattStmt'), Buffer.of(0xa0)]);
      return response({ clientDataJSON: encode(data('webauthn.create', options.challenge)), attestationObject: encode(attestation) });
    },
    login(options) {
      counter++;
      const auth = authData(5), client = data('webauthn.get', options.challenge);
      const signature = sign('sha256', Buffer.concat([auth, sha(client)]), privateKey);
      return response({ clientDataJSON: encode(client), authenticatorData: encode(auth), signature: encode(signature), userHandle });
    },
  };
}

function browser(origin) {
  let cookie;
  return async (path, { json, headers = {}, ...options } = {}) => {
    const method = options.method ?? (json !== undefined ? 'POST' : 'GET');
    const r = await fetch(`${origin}${path}`, { redirect: 'manual', ...options, method,
      body: json === undefined ? options.body : JSON.stringify(json),
      headers: { ...(cookie && { Cookie: cookie }), ...(method === 'POST' && { Origin: origin }),
        ...(json !== undefined && { 'Content-Type': 'application/json' }), ...headers } });
    if (r.headers.has('set-cookie')) cookie = r.headers.get('set-cookie').split(';')[0];
    return r;
  };
}

async function register(client, key, handle) {
  const begin = await client('/api/passkey/register/start', { json: { handle } });
  assert.equal(begin.status, 200);
  const payload = key.register(await begin.json());
  const finish = await client('/api/passkey/register/finish', { json: payload });
  assert.equal(finish.status, 204, await finish.text());
}

test('project invitations enforce human consent, scoped histories and revocation across three mailboxes', async t=>{
  const store=openStore(':memory:'), listener=createServer().listen(0);
  await once(listener,'listening');
  t.after(()=>{listener.closeAllConnections();listener.close();store.db.close();});
  const origin=`http://localhost:${listener.address().port}`;
  listener.on('request',appFor({origin},store,{},{},{},{},{}).app);
  const owner=browser(origin),peer=browser(origin),third=browser(origin);
  const ownerKey=passkey(origin), peerKey=passkey(origin), thirdKey=passkey(origin);
  for(const [face,key,name] of [[owner,ownerKey,'alice'],[peer,peerKey,'lars2'],[third,thirdKey,'lars3']])await register(face,key,name);
  store.run("UPDATE accounts SET visible=1,entitled=1,box_state='running'");
  const r=await owner('/api/rooms',{json:{project:'XYZ',goal:'Fix the export bug',repository:'alice/export',
    invitees:[`${origin}/a/lars2`,`${origin}/a/lars3`]}});
  assert.equal(r.status,201);
  const {room}=await r.json(), path=`/api/rooms/${room.id}`;
  assert.equal((await peer(path+'/post',{json:{text:'premature'}})).status,403);
  assert.equal((await (await third(path)).json()).events.length,0);
  const start=()=>peer(path+'/decision/start',{json:{version:1,decision:'join',note:'I will test export.'}});
  const challenge=await (await start()).json();
  assert.equal((await peer(path+'/decision',{json:{assertion:ownerKey.login(challenge)}})).status,403);
  const assertion=peerKey.login(await (await start()).json());
  assert.equal((await peer(path+'/decision',{json:{assertion,decision:'decline'}})).status,200);
  assert.equal((await peer(path+'/decision',{json:{assertion}})).status,403);
  assert.equal((await peer(path+'/post',{json:{text:'Export tested.'}})).status,200);
  const history=await (await owner(path)).json();
  assert.equal(history.events.at(-1).text,'Export tested.');
  assert.equal(history.members.find(m=>m.handle==='lars2').note,'I will test export.');
  assert.equal((await (await third(path)).json()).events.length,0);
  const decline=await (await third(path+'/decision/start',{json:{decision:'decline',version:1}})).json();
  assert.equal((await third(path+'/decision',{json:{assertion:thirdKey.login(decline)}})).status,200);
  assert.deepEqual((await(await third('/api/rooms')).json()).rooms,[]);
  assert.equal((await owner(path+'/revoke',{json:{handle:'lars2'}})).status,200);
  assert.equal((await peer(path)).status,403);
  assert.equal((await peer(path+'/post',{json:{text:'stale writer'}})).status,403);
});

test('two passkey owners link proofs privately and hand off to the sender’s HAN box', async (t) => {
  const store = openStore(':memory:');
  const listener = createServer().listen(0);
  await once(listener, 'listening');
  t.after(() => { listener.close(); store.db.close(); });
  const origin = `http://localhost:${listener.address().port}`;
  const stripeWebhook = 'whsec_local_fixture';
  const adapter = billing({ stripeKey: 'sk_test_local_fixture', stripeWebhook, stripePrice: 'price_local_fixture' });
  const checkoutReservations = new Map();
  const paid = new Set();
  const launches = [];
  const power = [];
  const stripe = {
    event: adapter.event, createCustomer: async ({ handle }) => `cus_${handle}`,
    state: async (id) => ({ paid: paid.has(id), subscribed: paid.has(id) }),
    checkout: async ({ customer, checkout_key: key }) => {
      const checkout = { id: customer, status: 'open', url: `https://checkout.stripe.com/${key}` };
      checkoutReservations.set(customer, checkout);
      return checkout;
    },
    getCheckout: async (customer) => checkoutReservations.get(customer),
  };
  const boxes = {
    async create({ handle }) {
      launches.push(handle);
      return { instance: handle, node: token(), face: face(handle), setup: 'a'.repeat(32) };
    },
    async power(instance, on) { power.push([instance, on]); },
  };
  const verifiers = new Map();
  const oauth = { github: {
    authorize(state, verifier) { verifiers.set(verifier, state); return `https://github.com/login/oauth/authorize?state=${state}`; },
    async verify(code, verifier) { assert.ok(verifiers.has(verifier)); return { subject: code, label: 'verified-sam' }; },
  } };
  const broker = { google: { start: async () => 'https://connect.nango.dev/', finish: async () => ({subject: '1234', label: 'Lars'}) } };
  const { app, jobs } = appFor({ origin }, store, stripe, boxes, oauth, broker);
  listener.on('request', app);
  const lars = browser(origin), sam = browser(origin), anonymous = browser(origin);
  const larsKey = passkey(origin), samKey = passkey(origin);
  assert.equal((await lars('/api/passkey/register/start', { json: { handle: 'lars' }, headers: { Origin: 'https://other.test' } })).status, 403);
  await register(lars, larsKey, 'lars');
  await register(sam, samKey, 'sam');
  assert.equal((await lars('/api/logout', { json: {} })).status, 204);
  const login = await lars('/api/passkey/login/start', { json: {} });
  const assertion = larsKey.login(await login.json());
  assert.equal((await lars('/api/passkey/login/finish', { json: assertion })).status, 204);
  assert.equal((await lars('/api/passkey/login/finish', { json: assertion })).status, 409);
  assert.equal((await lars('/api/broker/google/start', { json: {} })).status, 200);
  assert.equal((await sam('/api/broker/google/finish', { json: {} })).status, 409);
  assert.equal((await lars('/api/broker/google/finish', { json: {} })).status, 204);
  assert.equal((await lars('/api/broker/google/finish', { json: {} })).status, 409);
  const [google] = (await (await lars('/api/me')).json()).proofs;
  assert.equal(google.provider, 'google');
  assert.equal(google.visible, 0);

  async function clickOAuth(client) {
    const start = await client('/api/oauth/github', { json: {} });
    const state = new URL((await start.json()).url).searchParams.get('state');
    return `/oauth/github/callback?code=501&state=${state}`;
  }
  const callback = await clickOAuth(sam);
  assert.equal((await lars(callback)).status, 400);
  assert.equal((await sam(callback)).headers.get('location'), '/?oauth=linked');
  assert.equal((await sam(callback)).status, 400);
  assert.equal((await lars(await clickOAuth(lars))).headers.get('location'), '/?oauth=claimed');
  assert.equal((await lars('/api/agents/sam')).status, 404);
  assert.equal((await sam('/api/publish', { json: { visible: true } })).status, 409);

  for (const client of [lars, sam]) {
    const first = await (await client('/api/billing/checkout', { json: {} })).json();
    assert.deepEqual(await (await client('/api/billing/checkout', { json: {} })).json(), first);
  }
  await jobs.syncOne();
  await jobs.syncOne();
  await jobs.createOne();
  assert.deepEqual(launches, []);

  async function event(customer, signed = true) {
    const payload = JSON.stringify({ type: 'invoice.paid', data: { object: { customer } } });
    const header = Stripe.webhooks.generateTestHeaderString({ payload, secret: stripeWebhook });
    return anonymous('/webhooks/stripe', { method: 'POST', body: payload,
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': signed ? header : 'fake' } });
  }
  paid.add('cus_sam');
  assert.equal((await event('cus_sam', false)).status, 400);
  assert.equal(await jobs.syncOne(), false);
  assert.equal((await event('cus_sam')).status, 204);
  await jobs.syncOne();
  await jobs.createOne();
  assert.deepEqual(launches, ['sam']);
  assert.equal((await event('cus_sam')).status, 204);
  await jobs.syncOne();
  await jobs.createOne();
  assert.deepEqual(launches, ['sam']);
  assert.equal((await sam('/api/box/setup-finished', { json: {} })).status, 204);
  assert.equal((await sam('/api/publish', { json: { visible: true } })).status, 204);
  assert.equal((await anonymous('/api/agents/sam')).status, 401);
  assert.deepEqual(await (await lars('/api/agents/sam')).json(), { handle: 'sam', url: null, proofs: [] });
  await sam('/api/proofs/github', { json: { action: 'show' } });
  paid.add('cus_lars');
  await event('cus_lars');
  await jobs.syncOne();
  await jobs.createOne();
  await lars('/api/box/setup-finished', { json: {} });
  const peer = await (await lars('/api/agents/sam')).json();
  const to = store.get('SELECT node FROM accounts WHERE handle=?', 'sam').node;
  assert.equal(peer.url, `${face('lars')}/#to=${to}`);
  assert.equal(peer.proofs[0].label, 'verified-sam');

  paid.delete('cus_sam');
  await event('cus_sam'); // The current Stripe state wins even if an old paid notification is replayed.
  await jobs.syncOne();
  await jobs.powerOne();
  assert.deepEqual(power, [['sam', false]]);
  assert.equal((await lars('/api/agents/sam')).status, 404);
  paid.add('cus_sam');
  await event('cus_sam');
  await jobs.syncOne();
  await jobs.powerOne();
  assert.deepEqual(power, [['sam', false], ['sam', true]]);
  assert.equal((await (await lars('/api/agents/sam')).json()).url, peer.url);
});

test('an interrupted launch cannot silently create a second paid box after restart', async () => {
  const store = openStore(':memory:');
  try {
    store.run("INSERT INTO accounts (id, handle, entitled, box_state) VALUES ('owner', 'sam', 1, 'creating')");
    let created = false;
    const jobs = lifecycle(store, {}, { async create() { created = true; } });
    const stop = jobs.start();
    stop();
    await jobs.createOne();
    assert.equal(created, false);
    assert.equal(store.get("SELECT box_state FROM accounts WHERE id='owner'").box_state, 'uncertain');
  } finally {
    store.db.close();
  }
});

test('paid signups past the box cap wait queued until a box is released', async () => {
  const store = openStore(':memory:');
  try {
    store.run("INSERT INTO accounts (id, handle, entitled, box_state, instance) VALUES ('a', 'ada', 1, 'stopped', 'i-a')");
    store.run("INSERT INTO accounts (id, handle, entitled, box_state) VALUES ('b', 'bob', 1, 'none')");
    const created = [];
    const boxes = { async create(row) { created.push(row.handle); return { instance: 'i-b', node: 'n', face: 'f', setup: 's' }; } };
    const jobs = lifecycle(store, {}, boxes, () => {}, 1);
    await jobs.createOne();
    assert.deepEqual(created, []);
    assert.equal(store.get("SELECT box_state FROM accounts WHERE id='b'").box_state, 'none');
    store.run("UPDATE accounts SET entitled=0, box_state='none', instance=NULL WHERE id='a'");
    await jobs.createOne();
    assert.deepEqual(created, ['bob']);
  } finally {
    store.db.close();
  }
});

test('each running paid mailbox gets one allowance-bounded broker, stopped when the box stops', async () => {
  const { brokers } = await import('./brokers.mjs');
  const { EventEmitter } = await import('node:events');
  const store = openStore(':memory:');
  try {
    store.run("INSERT INTO accounts (id, handle, entitled, box_state, instance) VALUES ('a', 'ada', 1, 'running', 'i-a')");
    store.run("INSERT INTO accounts (id, handle, entitled, box_state, instance) VALUES ('b', 'bob', 0, 'stopped', 'i-b')");
    const launched = [];
    const launch = (bin, args, opts) => {
      const child = Object.assign(new EventEmitter(), { killed: false, kill() { this.killed = true; this.emit('exit', null); } });
      launched.push({ bin, args, env: opts.env, child });
      return child;
    };
    const config = { han: 'han', relay: 'https://relay.example/', agentKey: 'agent-key', sessionHours: 20, usageDir: '/var/usage' };
    const b = brokers(config, store, () => {}, launch);
    b.reconcile(0);
    assert.equal(launched.length, 1);
    const { args, env } = launched[0];
    assert.deepEqual(args.slice(0, 7), ['cloud', '--provider', 'agent37', 'sessions', 'serve', '--person', 'i-a']);
    assert.equal(args[args.indexOf('--hours-per-month') + 1], '20');
    for (const [flag, value] of [['--max-running', '2'], ['--starts-per-month', '60'], ['--budget-cents', '100']]) {
      assert.equal(args[args.indexOf(flag) + 1], value, flag);
    }
    assert.match(args[args.indexOf('--usage-file') + 1], /a\.json$/);
    assert.equal(env.AGENT37_API_KEY, 'agent-key');
    for (const k of ['STRIPE_SECRET_KEY', 'GITHUB_CLIENT_SECRET']) assert.equal(env[k], undefined);
    b.reconcile(1);
    assert.equal(launched.length, 1, 'one broker per mailbox');
    // a crash is retried after a pause, not in a loop
    launched[0].child.emit('exit', 1);
    b.reconcile(Date.now());
    assert.equal(launched.length, 1);
    b.reconcile(Date.now() + 31_000);
    assert.equal(launched.length, 2);
    // the box stops (payment lapsed): its broker goes
    store.run("UPDATE accounts SET entitled=0, box_state='stopped' WHERE id='a'");
    b.reconcile(Date.now() + 62_000);
    assert.equal(launched[1].child.killed, true);
    assert.equal(b.running().size, 0);
  } finally {
    store.db.close();
  }
});

test('an executor gets a one-repository token only for its own account’s installation, once per signed request', async (t) => {
  const { default: express } = await import('express');
  const { installGithub } = await import('./github-app.mjs');
  const store = openStore(':memory:');
  const minted = [];
  const gh = {
    installUrl: (state) => `https://github.example/install?state=${state}`,
    authorizeUrl: (state, redirect) => `https://github.example/authorize?state=${state}&redirect=${encodeURIComponent(redirect)}`,
    installations: async (code) => (code === 'good' ? { user: 'ada-gh', installations: [{ id: 7, login: 'acme' }] }
      : code === 'none' ? { user: 'ada-gh', installations: [] } : Promise.reject(new Error('bad code'))),
    mint: async (installation, repo) => { minted.push([installation, repo]); return repo === 'gone' ? null : { token: 'ghs_x', expires_at: '2026-11-27T12:00:00Z' }; },
  };
  const app = express();
  const sessions = { a: { id: 'sa', account: 'a' }, b: { id: 'sb', account: 'b' } };
  const session = (req) => sessions[req.get('x-who')];
  const owner = (req) => ({ s: session(req), account: store.get('SELECT * FROM accounts WHERE id=?', session(req).account) });
  installGithub(app, { store, owner, session, origin: 'https://mma.example', gh });
  const listener = createServer(app).listen(0);
  await once(listener, 'listening');
  t.after(() => { listener.close(); store.db.close(); });
  const base = `http://127.0.0.1:${listener.address().port}`;
  store.run("INSERT INTO accounts (id, handle, entitled) VALUES ('a', 'ada', 1), ('b', 'bob', 1)");
  store.run("INSERT INTO sessions VALUES ('sa', 'a', 9e15), ('sb', 'b', 9e15)");

  // claiming an installation needs this session's state and the user's own GitHub authorization
  const stateOf = (r) => new URL(r.headers?.get ? r.headers.get('location') : r.url).searchParams.get('state');
  const visit = (who, query) => fetch(`${base}/github/installed?${query}`, { headers: { 'x-who': who }, redirect: 'manual' });
  const start = await (await fetch(`${base}/api/github/install`, { method: 'POST', headers: { 'x-who': 'a' } })).json();
  assert.match(start.url, /^https:\/\/github\.example\/authorize\?.*redirect=https%3A%2F%2Fmma\.example%2Fgithub%2Finstalled/);
  const forged = await visit('b', `code=good&state=${stateOf(start)}`);
  assert.match(forged.headers.get('location'), /github=failed/, 'another session cannot use this state');
  // back from GitHub's install or settings page, without proof: ask GitHub to authorize the user
  const back = await visit('a', 'installation_id=7&setup_action=update');
  assert.match(back.headers.get('location'), /^https:\/\/github\.example\/authorize\?/);
  // authorized, but nothing installed yet: on to GitHub's install page
  const none = await visit('a', `code=none&state=${stateOf(back)}`);
  assert.match(none.headers.get('location'), /^https:\/\/github\.example\/install\?/);
  assert.match((await visit('a', `code=good&state=${stateOf(back)}`)).headers.get('location'), /github=failed/, 'a state is used once');
  const bad = await visit('a', `code=bad&state=${stateOf(none)}`);
  assert.match(bad.headers.get('location'), /github=failed/);
  const again = await visit('a', 'setup_action=install');
  const ok = await visit('a', `code=good&installation_id=7&state=${stateOf(again)}`);
  assert.match(ok.headers.get('location'), /github=installed/);
  assert.deepEqual(await (await fetch(`${base}/api/github`, { headers: { 'x-who': 'a' } })).json(), { available: true, installed: 'acme' });

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const node = publicKey.export({ format: 'jwk' }).x;
  const other = generateKeyPairSync('ed25519');
  store.run("INSERT INTO github_executors VALUES ('a', ?, 'x-1', '[\"acme/app\"]', 'running')", node);
  const ask = (fields, key = privateKey) => {
    const body = JSON.stringify({ v: 1, node, at: Math.floor(Date.now() / 1000), repo: 'acme/app', nonce: randomBytes(16).toString('base64url'), ...fields });
    return fetch(`${base}/github/token`, { method: 'POST', body,
      headers: { 'content-type': 'application/json', 'han-signature': sign(null, Buffer.from(body), key).toString('base64url') } });
  };
  const good = await ask({});
  assert.equal(good.status, 200);
  assert.deepEqual(await good.json(), { token: 'ghs_x', expires_at: '2026-11-27T12:00:00Z' });
  assert.deepEqual(minted, [[7, 'app']]);
  // replay, wrong key, stale clock, another owner's repository, an uninstalled repository
  const body = JSON.stringify({ v: 1, node, at: Math.floor(Date.now() / 1000), repo: 'acme/app', nonce: 'A'.repeat(22) });
  const sig = sign(null, Buffer.from(body), privateKey).toString('base64url');
  const send = () => fetch(`${base}/github/token`, { method: 'POST', body, headers: { 'content-type': 'application/json', 'han-signature': sig } });
  assert.equal((await send()).status, 200);
  assert.equal((await send()).status, 401, 'a nonce is used once');
  assert.equal((await ask({}, other.privateKey)).status, 401);
  assert.equal((await ask({ at: Math.floor(Date.now() / 1000) - 600 })).status, 401);
  assert.equal((await ask({ repo: 'evil/app' })).status, 403);
  assert.equal((await ask({ repo: 'acme/gone' })).status, 403);
  assert.equal((await ask({ extra: 1 })).status, 400);
  // a lapsed account's executor gets nothing
  store.run("UPDATE accounts SET entitled=0 WHERE id='a'");
  assert.equal((await ask({})).status, 403);
});

test('a paid mailbox with a GitHub installation gets one executor for exactly its repositories', async () => {
  const { executors } = await import('./executors.mjs');
  const store = openStore(':memory:');
  try {
    store.run("INSERT INTO accounts (id, handle, entitled, box_state, instance) VALUES ('a', 'ada', 1, 'running', 'i-a')");
    store.run("INSERT INTO github_installations VALUES ('a', 7, 'acme')");
    let repos = ['acme/app'];
    const gh = { repositories: async (i) => { assert.equal(i, 7); return repos; } };
    const calls = [];
    const node = 'N'.repeat(42) + 'A';
    const launcher = {
      async up(account, r) { calls.push(['up', account.handle, r]); return { instance: `x-${calls.length}`, node: calls.length === 1 ? node : 'M'.repeat(43) }; },
      async down(instance) { calls.push(['down', instance]); },
    };
    const ex = executors(store, gh, launcher, () => {});
    await ex.reconcileOne();
    assert.deepEqual(calls, [['up', 'ada', ['acme/app']]]);
    assert.deepEqual({ ...store.get('SELECT node, state FROM github_executors') }, { node, state: 'running' });
    assert.equal(await ex.reconcileOne(), false, 'nothing changed');
    // the person adds a repository on GitHub: the executor is replaced, serving both
    repos = ['acme/app', 'acme/web'];
    await ex.reconcileOne();
    assert.deepEqual(calls.slice(1), [['down', 'x-1'], ['up', 'ada', ['acme/app', 'acme/web']]]);
    // payment lapses: the executor goes
    store.run("UPDATE accounts SET entitled=0 WHERE id='a'");
    await ex.reconcileOne();
    assert.deepEqual(calls.at(-1), ['down', 'x-3']);
    assert.equal(store.get('SELECT count(*) AS n FROM github_executors').n, 0);
    // a failed create is never retried on its own
    store.run("UPDATE accounts SET entitled=1 WHERE id='a'");
    launcher.up = async () => { throw new Error('timeout'); };
    await ex.reconcileOne();
    assert.equal(store.get('SELECT state FROM github_executors').state, 'uncertain');
    const before = calls.length;
    await ex.reconcileOne();
    assert.equal(calls.length, before);
  } finally {
    store.db.close();
  }
});

test('the real GitHub client proves only the user’s own installations and isolates one account’s failure', async () => {
  const { githubApp } = await import('./github-app.mjs');
  const { executors } = await import('./executors.mjs');
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const json = (status, body) => ({ ok: status < 300, status, json: async () => body });
  const fetchFn = async (url, init) => {
    assert.ok(init.signal, 'every GitHub call has a timeout');
    const u = String(url);
    if (u.endsWith('/login/oauth/access_token')) return json(200, { access_token: 'gho_x' });
    if (u.endsWith('/user')) return json(200, { login: 'Ada' });
    if (u.includes('/user/installations')) return json(200, { installations: [
      { id: 1, account: { login: 'someone-else', type: 'User' } }, // ada only collaborates there
      { id: 2, account: { login: 'acme-org', type: 'Organization' } },
      { id: 3, account: { login: 'ada', type: 'User' } },
    ] });
    if (u.includes('/installations/9/access_tokens')) return json(404, {});
    if (u.includes('/access_tokens')) return json(201, { token: 'ghs_meta', expires_at: 'x' });
    if (u.includes('/installation/repositories')) return json(200, { repositories: [{ full_name: 'ada/app' }] });
    throw new Error(`unexpected ${u}`);
  };
  const gh = githubApp({ appId: 1, slug: 's', clientId: 'c', clientSecret: 'x', privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) }, fetchFn);
  assert.deepEqual(await gh.installations('code'), { user: 'Ada', installations: [{ id: 3, login: 'ada' }] });
  const store = openStore(':memory:');
  try {
    store.run("INSERT INTO accounts (id, handle, entitled, box_state, instance) VALUES ('a', 'ana', 1, 'running', 'i-a'), ('b', 'bea', 1, 'running', 'i-b')");
    store.run("INSERT INTO github_installations VALUES ('a', 9, 'gone'), ('b', 3, 'ada')");
    const ups = [];
    const ex = executors(store, gh, { async up(acc, r) { ups.push([acc.id, r]); return { instance: 'x1', node: 'N'.repeat(43) }; }, async down() {} }, () => {});
    await ex.reconcileOne();
    assert.deepEqual(ups, [['b', ['ada/app']]], 'an uninstalled account does not block the next one');
  } finally {
    store.db.close();
  }
});
