import express from 'express';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { mkdirSync, readFileSync } from 'node:fs';
import { brokers } from './brokers.mjs';
import { githubApp, installGithub } from './github-app.mjs';
import { executorLauncher, executors } from './executors.mjs';
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import { digest, handlePattern, openStore, token } from './store.mjs';
import { billing, compute, networks } from './providers.mjs';
import { nangoFor } from './nango.mjs';
import { Conflict, lifecycle } from './lifecycle.mjs';
import { installMailbox } from './mcp.mjs';
import { mailbox } from './mailbox.mjs';
import { RoomError, roomsFor } from './rooms.mjs';
import { roomHttp } from './room-http.mjs';
import { installWorkflow, managedRoom } from './room-workflow.mjs';
import { memberWorldBriefing } from './room-world.mjs';
import { installWorkerMcp } from './room-worker-mcp.mjs';

// The GitHub App, when it is configured: its id and slug, the OAuth client that proves who installed it, and
// its private key (a systemd credential, readable by this service alone).
function githubConfig(env) {
  const names = ['GITHUB_APP_ID', 'GITHUB_APP_SLUG', 'GITHUB_APP_CLIENT_ID', 'GITHUB_APP_CLIENT_SECRET'];
  const keyFile = env.MMA_GITHUB_APP_KEY ?? (env.CREDENTIALS_DIRECTORY && join(env.CREDENTIALS_DIRECTORY, 'github-app.pem'));
  if (!names.every((n) => env[n]) || !keyFile) return null;
  if (!/^\d+$/.test(env.GITHUB_APP_ID)) throw new Error('GITHUB_APP_ID must be the numeric App ID');
  return { appId: Number(env.GITHUB_APP_ID), slug: env.GITHUB_APP_SLUG, clientId: env.GITHUB_APP_CLIENT_ID,
    clientSecret: env.GITHUB_APP_CLIENT_SECRET, privateKey: readFileSync(keyFile, 'utf8') };
}

const publicDir = fileURLToPath(new URL('./public/', import.meta.url));
const sessionLifetime = 7 * 24 * 60 * 60_000;
const requestKey = /^[A-Za-z0-9_-]{43}$/;
const directProviders = ['github', 'discord'];
const proofProviders = [...directProviders, 'google'];
class RequestError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export function appFor(config, store, stripe, boxes, oauth, broker = {}, mail = mailbox(config.agentKey), github = null) {
  const app = express();
  const { get, run, all, setChallenge, takeChallenge } = store;
  const jobs = lifecycle(store, stripe, boxes, console.error, config.maxBoxes ?? Infinity);
  const { hostname, protocol } = new URL(config.origin);
  const secure = protocol === 'https:';
  const local = protocol === 'http:' && hostname === 'localhost';
  if (!secure && !local) throw new Error('Passkeys require an HTTPS origin outside localhost');
  const cookie = secure ? '__Host-mma' : 'mma-local';
  const cookieOptions = { secure, httpOnly: true, sameSite: 'lax', path: '/' };
  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback'); // The production listener is behind its local tunnel connector.
  app.use((_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" });
    if (secure) res.set('Strict-Transport-Security', 'max-age=31536000');
    next();
  });
  app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), (req, res) => {
    let event;
    try { event = stripe.event(req.body, req.get('stripe-signature')); }
    catch { return res.sendStatus(400); }
    jobs.webhook(event);
    res.sendStatus(204);
  });
  app.use('/api', (req, _res, next) => {
    if (req.method !== 'GET' && req.get('origin') !== config.origin) return next(new RequestError(403, 'Wrong request origin.'));
    next();
  }, express.json({ limit: '24kb' }));

  function session(req) {
    const pair = req.get('cookie')?.split(';').find((v) => v.trimStart().startsWith(`${cookie}=`));
    const value = pair?.slice(pair.indexOf('=') + 1);
    if (requestKey.test(value ?? '')) return get('SELECT id, account FROM sessions WHERE id=? AND expires>?', digest(value), Date.now());
  }
  function newSession(res, account = null, old = null) {
    const value = token();
    const id = digest(value);
    const duration = account ? sessionLifetime : 10 * 60_000;
    store.transaction(() => {
      if (old) run('DELETE FROM sessions WHERE id=?', old);
      run('INSERT INTO sessions VALUES (?, ?, ?)', id, account, Date.now() + duration);
    });
    res.cookie(cookie, value, { ...cookieOptions, maxAge: duration });
    return { id, account };
  }
  function owner(req) {
    const s = session(req);
    const account = s?.account && get('SELECT * FROM accounts WHERE id=?', s.account);
    if (!account) throw new RequestError(401, 'Sign in with your passkey.');
    return { s, account };
  }
  const challenged = (s, type) => {
    const challenge = s && takeChallenge(s.id, type);
    if (!challenge) throw new RequestError(400, 'That passkey request expired. Try again.');
    return challenge;
  };
  const expected = (challenge) => ({ expectedChallenge: challenge, expectedOrigin: config.origin, expectedRPID: hostname, requireUserVerification: true });
  const credentialError = () => new RequestError(400, 'Passkey verification failed.');
  const asHandle = (value) => {
    if (typeof value !== 'string' || !handlePattern.test(value)) throw new RequestError(400, 'Use 3–24 lowercase letters, digits or hyphens, starting with a letter.');
    return value;
  };
  const ready = (account) => Boolean(account.entitled && account.box_state === 'running');
  const rooms = roomsFor(store, config.origin, id => managedRoom(store,id));
  const workflow = installWorkflow(app,{store,rooms,origin:config.origin,keysFile:config.workerKeysFile});
  if(config.workerKeysFile)installWorkerMcp(app,{rooms,workflow});
  roomHttp(app, { rooms, store, origin: config.origin, owner, ready });
  app.get('/api/rooms/:id/briefing',(req,res)=>res.set('Cache-Control','no-store').json(memberWorldBriefing(store,rooms,owner(req).account.id,req.params.id)));
  app.post('/api/rooms/:id/work', (req,res)=>res.json(workflow.start(owner(req).account.id,req.params.id)));
  installMailbox(app, { origin: config.origin, store, owner, ready, mailbox: mail, rooms, workflow });
  installGithub(app, { store, owner, session, origin: config.origin, gh: github });

  app.post('/api/passkey/register/start', async (req, res) => {
    const handle = asHandle(req.body?.handle);
    if (get('SELECT 1 FROM accounts WHERE handle=?', handle)) throw new RequestError(409, 'That handle is taken.');
    let s = session(req);
    if (s?.account) throw new RequestError(409, 'You are already signed in.');
    s ??= newSession(res);
    const account = token();
    const options = await generateRegistrationOptions({ rpName: 'Message My Agent', rpID: hostname, userName: handle,
      userID: Buffer.from(account, 'base64url'), authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      attestationType: 'none' });
    setChallenge(s.id, 'register', options.challenge, { account, handle });
    res.json(options);
  });
  app.post('/api/passkey/register/finish', async (req, res) => {
    const s = session(req);
    if (s?.account) throw new RequestError(409, 'You are already signed in.');
    const { challenge, account, handle } = challenged(s, 'register');
    let result;
    try { result = await verifyRegistrationResponse({ response: req.body, ...expected(challenge) }); }
    catch { throw credentialError(); }
    if (!result.verified) throw credentialError();
    const { id, publicKey, counter } = result.registrationInfo.credential;
    try {
      store.transaction(() => {
        run('INSERT INTO accounts (id, handle) VALUES (?, ?)', account, handle);
        run('INSERT INTO credentials VALUES (?, ?, ?, ?)', id, account, publicKey, counter);
      });
    } catch (e) {
      if (e.errcode === 1555 || e.errcode === 2067) throw new RequestError(409, 'That handle or passkey is already registered.');
      throw e;
    }
    newSession(res, account, s.id);
    res.sendStatus(204);
  });
  app.post('/api/passkey/login/start', async (req, res) => {
    let s = session(req);
    if (s?.account) throw new RequestError(409, 'You are already signed in.');
    s ??= newSession(res);
    const options = await generateAuthenticationOptions({ rpID: hostname, userVerification: 'required' });
    setChallenge(s.id, 'login', options.challenge);
    res.json(options);
  });
  app.post('/api/passkey/login/finish', async (req, res) => {
    const s = session(req);
    if (s?.account) throw new RequestError(409, 'You are already signed in.');
    const { challenge } = challenged(s, 'login');
    const id = req.body?.id;
    const key = typeof id === 'string' && get('SELECT * FROM credentials WHERE id=?', id);
    if (!key || req.body?.response?.userHandle !== key.account) throw credentialError();
    let result;
    try {
      result = await verifyAuthenticationResponse({ response: req.body, ...expected(challenge),
        credential: { id, publicKey: key.public_key, counter: key.counter } });
    } catch { throw credentialError(); }
    if (!result.verified || !run('UPDATE credentials SET counter=? WHERE id=? AND counter=?',
      result.authenticationInfo.newCounter, id, key.counter).changes) throw credentialError();
    newSession(res, key.account, s.id);
    res.sendStatus(204);
  });
  app.post('/api/logout', (req, res) => {
    const s = session(req);
    if (s) run('DELETE FROM sessions WHERE id=?', s.id);
    res.clearCookie(cookie, cookieOptions).sendStatus(204);
  });

  function saveProof(account, name, proof) {
    run(`INSERT INTO proofs (account, provider, subject, label, verified) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(account, provider) DO UPDATE SET visible=(proofs.visible AND proofs.subject=excluded.subject),
         subject=excluded.subject, label=excluded.label, verified=excluded.verified`,
    account.id, name, proof.subject, proof.label, Date.now());
  }

  app.get('/api/me', (req, res) => {
    const s = session(req);
    if (!s?.account) return res.json({ account: null });
    const a = get('SELECT * FROM accounts WHERE id=?', s.account);
    res.json({ account: { handle: a.handle, visible: Boolean(a.visible), entitled: Boolean(a.entitled),
      billing: Boolean(a.customer), boxState: a.box_state, face: ready(a) ? a.face : null,
      setup: ready(a) ? a.setup : null }, networks: Object.keys(oauth),
      broker: Object.keys(broker),
      proofs: all('SELECT provider, label, verified, visible FROM proofs WHERE account=? ORDER BY provider', a.id) });
  });
  app.post('/api/broker/:provider/start', async (req, res) => {
    const { s } = owner(req);
    const name = req.params.provider;
    if (!Object.hasOwn(broker, name)) throw new RequestError(404, 'Provider unavailable.');
    const attempt = token();
    const url = await broker[name].start(attempt);
    setChallenge(s.id, `broker:${name}`, attempt);
    res.json({ url });
  });
  app.post('/api/broker/:provider/finish', async (req, res) => {
    const { s, account } = owner(req);
    const name = req.params.provider, kind = `broker:${name}`;
    if (!Object.hasOwn(broker, name)) throw new RequestError(404, 'Provider unavailable.');
    const pending = get('SELECT challenge FROM challenges WHERE session=? AND kind=? AND expires>?', s.id, kind, Date.now());
    if (!pending) throw new RequestError(409, 'Start a new social connection.');
    const proof = await broker[name].finish(pending.challenge);
    if (!proof) throw new RequestError(409, 'Complete authorization in the other tab, then try again.');
    if (!takeChallenge(s.id, kind, pending.challenge)) throw new RequestError(409, 'Start a new social connection.');
    try { saveProof(account, name, proof); }
    catch (e) {
      if (e.errcode === 2067) throw new RequestError(409, 'That social account is already linked to another account.');
      throw e;
    }
    res.sendStatus(204);
  });
  app.post('/api/oauth/:provider', (req, res) => {
    const { s } = owner(req);
    const name = req.params.provider;
    if (!Object.hasOwn(oauth, name)) throw new RequestError(404, 'Provider unavailable.');
    const state = token(), verifier = token();
    setChallenge(s.id, `oauth:${name}`, state, { verifier });
    res.json({ url: oauth[name].authorize(state, verifier) });
  });
  app.get('/oauth/:provider/callback', async (req, res) => {
    const { s, account } = owner(req);
    const name = req.params.provider;
    const { state, code, iss } = req.query;
    if (!Object.hasOwn(oauth, name) || typeof state !== 'string' || !requestKey.test(state)) {
      throw new RequestError(400, 'Invalid OAuth callback.');
    }
    const pending = takeChallenge(s.id, `oauth:${name}`, state);
    if (!pending) throw new RequestError(400, 'OAuth request expired. Start again from your dashboard.');
    if (typeof code !== 'string' || !code) return res.redirect('/?oauth=cancelled');
    let proof;
    try { proof = await oauth[name].verify(code, pending.verifier, iss); }
    catch { return res.redirect('/?oauth=failed'); }
    try {
      saveProof(account, name, proof);
    } catch (e) {
      if (e.errcode === 2067) return res.redirect('/?oauth=claimed');
      throw e;
    }
    res.redirect('/?oauth=linked');
  });
  app.post('/api/proofs/:provider', (req, res) => {
    const { account } = owner(req);
    const name = req.params.provider;
    const action = req.body?.action;
    if (!proofProviders.includes(name) || !['remove', 'show', 'hide'].includes(action)) throw new RequestError(400, 'Invalid proof action.');
    if (action === 'remove') run('DELETE FROM proofs WHERE account=? AND provider=?', account.id, name);
    else run('UPDATE proofs SET visible=? WHERE account=? AND provider=?', Number(action === 'show'), account.id, name);
    res.sendStatus(204);
  });
  app.post('/api/publish', (req, res) => {
    const { account } = owner(req);
    const visible = req.body?.visible;
    if (typeof visible !== 'boolean') throw new RequestError(400, 'Set a visibility preference.');
    if (visible && !ready(account)) throw new RequestError(409, 'Your hosted mailbox needs to be running before publishing.');
    run('UPDATE accounts SET visible=? WHERE id=?', Number(visible), account.id);
    res.sendStatus(204);
  });
  app.post('/api/billing/checkout', async (req, res) => {
    const { account } = owner(req);
    res.json({ url: await jobs.checkout(account) });
  });
  app.post('/api/billing/portal', async (req, res) => {
    const { account } = owner(req);
    if (!account.customer) throw new RequestError(409, 'Start Checkout first.');
    res.json({ url: await stripe.portal(account.customer) });
  });
  app.post('/api/box/setup-finished', (req, res) => {
    const { account } = owner(req);
    if (!ready(account) || !account.setup) throw new RequestError(409, 'No inbox enrollment in progress.');
    run('UPDATE accounts SET setup=NULL WHERE id=?', account.id);
    res.sendStatus(204);
  });
  app.get('/api/agents/:handle', (req, res) => {
    const { account } = owner(req);
    const handle = asHandle(req.params.handle);
    const peer = get(`SELECT id, node FROM accounts WHERE handle=? AND entitled=1 AND box_state='running' AND visible=1`, handle);
    if (!peer || peer.id === account.id) throw new RequestError(404, 'No published agent with that handle.');
    const send = ready(account) && !account.setup ? `${account.face}/#to=${peer.node}` : null;
    res.json({ handle, url: send, proofs: all('SELECT provider, label, verified FROM proofs WHERE account=? AND visible=1 ORDER BY provider', peer.id) });
  });
  app.get('/a/:handle', (_req, res) => res.sendFile(`${publicDir}index.html`));
  app.use(express.static(publicDir, { dotfiles: 'deny', cacheControl: false }));
  app.use((err, _req, res, _next) => {
    const status = err.status >= 400 && err.status < 500 ? err.status : 502;
    const message = err instanceof RequestError || err instanceof Conflict || err instanceof RoomError
      ? err.message : status === 502 ? 'Service temporarily unavailable. Try again later.' : 'Invalid request.';
    if (status === 502) console.error('Request failed:', err.constructor.name);
    res.status(status).json({ error: message });
  });
  return { app, jobs };
}

function configuration(env) {
  function need(name) {
    if (!env[name]) throw new Error(`${name} is required`);
    return env[name];
  }
  const origin = new URL(need('MMA_ORIGIN'));
  if (origin.origin !== env.MMA_ORIGIN) throw new Error('MMA_ORIGIN must be an origin without a trailing slash');
  const relay = new URL(need('MMA_HAN_RELAY'));
  if (relay.protocol !== 'https:' || relay.username || relay.password) throw new Error('MMA_HAN_RELAY must be an HTTPS URL');
  const budgetCents = Number(need('MMA_MODEL_BUDGET_CENTS'));
  if (!Number.isSafeInteger(budgetCents) || budgetCents < 1 || budgetCents > 100_000) throw new Error('Set a positive capped model budget in cents');
  const maxBoxes = Number(env.MMA_MAX_BOXES ?? 25);
  if (!Number.isSafeInteger(maxBoxes) || maxBoxes < 1) throw new Error('MMA_MAX_BOXES must be a positive integer');
  const sessionHours = Number(env.MMA_SESSION_HOURS ?? 20);
  if (!Number.isSafeInteger(sessionHours) || sessionHours < 0) throw new Error('MMA_SESSION_HOURS must be a whole number of hours');
  const social = {};
  for (const provider of directProviders) {
    const name = provider.toUpperCase();
    if (env[`${name}_CLIENT_ID`] || env[`${name}_CLIENT_SECRET`]) {
      social[provider] = { id: need(`${name}_CLIENT_ID`), secret: need(`${name}_CLIENT_SECRET`) };
    }
  }
  const broker = nangoFor(env);
  if (!Object.keys(social).length && !Object.keys(broker).length) throw new Error('Configure a social OAuth provider');
  return { origin: origin.origin, relay: relay.href, budgetCents, maxBoxes, sessionHours, social, broker, workerKeysFile:env.HAN_ROOM_WORKER_KEYS,
    usageDir: env.MMA_USAGE_DIR ?? join(dirname(need('MMA_DATABASE')), 'usage'), github: githubConfig(env),
    han: need('MMA_HAN_BIN'), database: need('MMA_DATABASE'), agentKey: need('AGENT37_API_KEY'),
    stripeKey: need('STRIPE_SECRET_KEY'), stripeWebhook: need('STRIPE_WEBHOOK_SECRET'), stripePrice: need('STRIPE_PRICE_ID') };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const config = configuration(process.env);
  const store = openStore(config.database);
  const github = config.github && githubApp(config.github);
  const { app, jobs } = appFor(config, store, billing(config), compute(config), networks(config), config.broker, undefined, github);
  jobs.start();
  mkdirSync(config.usageDir, { recursive: true, mode: 0o700 });
  brokers(config, store).start();
  if (github) executors(store, github, executorLauncher(config)).start();
  app.listen(Number(process.env.PORT ?? 8787), process.env.HOST ?? '127.0.0.1', () => console.log('Message My Agent is listening'));
}
