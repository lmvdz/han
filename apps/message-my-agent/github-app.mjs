import express from 'express';
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { token } from './store.mjs';

const api = 'https://api.github.com';
const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'MessageMyAgent', 'X-GitHub-Api-Version': '2022-11-28' };
// What an executor may do with a token: push and open pull requests, read the CI results of what it lands
// (Actions runs and commit statuses). Exactly the App's repository permissions, or GitHub refuses the token.
const permissions = { contents: 'write', pull_requests: 'write', actions: 'read', statuses: 'read', metadata: 'read' };
const requestTimeout = 15_000;
const b64u = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

// The GitHub App. Its private key stays in this process: executors get one-repository tokens from `mint`.
export function githubApp(cfg, fetchFn = fetch) {
  const key = createPrivateKey(cfg.privateKey);
  function jwt() {
    const now = Math.floor(Date.now() / 1000);
    const unsigned = `${b64u({ alg: 'RS256', typ: 'JWT' })}.${b64u({ iat: now - 60, exp: now + 540, iss: String(cfg.appId) })}`;
    return `${unsigned}.${sign('RSA-SHA256', Buffer.from(unsigned), key).toString('base64url')}`;
  }
  const call = (url, init = {}) => fetchFn(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(requestTimeout) });
  return {
    installUrl: (state) => `https://github.com/apps/${encodeURIComponent(cfg.slug)}/installations/new?state=${encodeURIComponent(state)}`,
    authorizeUrl: (state, redirect) => `https://github.com/login/oauth/authorize?${new URLSearchParams({ client_id: cfg.clientId, state, redirect_uri: redirect })}`,
    // What the signed-in GitHub user can prove: their login and the installations of this App on their own
    // account. GitHub also lists installations a user merely collaborates on (read access is enough), so those
    // are not proof of control; organization installations would need an org-admin check the App cannot make.
    async installations(code) {
      const res = await call('https://github.com/login/oauth/access_token', { method: 'POST',
        headers: { Accept: 'application/json', 'User-Agent': headers['User-Agent'] },
        body: new URLSearchParams({ client_id: cfg.clientId, client_secret: cfg.clientSecret, code }) });
      const access = res.ok && (await res.json()).access_token;
      if (typeof access !== 'string' || !access) throw new Error('GitHub authorization failed');
      const auth = { headers: { ...headers, Authorization: `Bearer ${access}` } };
      const me = await call(`${api}/user`, auth);
      if (!me.ok) throw new Error('GitHub user unavailable');
      const user = String((await me.json()).login ?? '');
      const found = [];
      for (let page = 1; page <= 10; page++) {
        const list = await call(`${api}/user/installations?per_page=100&page=${page}`, auth);
        if (!list.ok) throw new Error('GitHub installations unavailable');
        const { installations = [] } = await list.json();
        for (const i of installations) {
          if (Number.isSafeInteger(i.id) && i.account?.type === 'User' && typeof i.account.login === 'string'
            && i.account.login.toLowerCase() === user.toLowerCase()) found.push({ id: i.id, login: i.account.login });
        }
        if (installations.length < 100) break;
      }
      return { user, installations: found };
    },
    // The installation's repositories (`owner/name`), read with a metadata-only token.
    async repositories(installation) {
      const res = await call(`${api}/app/installations/${installation}/access_tokens`, { method: 'POST',
        headers: { ...headers, Authorization: `Bearer ${jwt()}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ permissions: { metadata: 'read' } }) });
      if (res.status !== 201) throw new Error(`GitHub token request failed (${res.status})`);
      const { token: t } = await res.json();
      const names = [];
      for (let page = 1; page <= 10; page++) {
        const list = await call(`${api}/installation/repositories?per_page=100&page=${page}`, { headers: { ...headers, Authorization: `Bearer ${t}` } });
        if (!list.ok) throw new Error('GitHub repositories unavailable');
        const { repositories = [] } = await list.json();
        names.push(...repositories.map((r) => r.full_name).filter((n) => typeof n === 'string'));
        if (repositories.length < 100) break;
      }
      return names.sort();
    },
    // A token for one repository of the installation, or null when GitHub refuses it (not installed there).
    async mint(installation, repo) {
      const res = await call(`${api}/app/installations/${installation}/access_tokens`, { method: 'POST',
        headers: { ...headers, Authorization: `Bearer ${jwt()}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ repositories: [repo], permissions }) });
      if (res.status === 404 || res.status === 422) return null;
      if (res.status !== 201) throw new Error(`GitHub token request failed (${res.status})`);
      const { token: t, expires_at: expiresAt } = await res.json();
      if (typeof t !== 'string' || typeof expiresAt !== 'string') throw new Error('Unexpected GitHub token response');
      return { token: t, expires_at: expiresAt };
    },
  };
}

const nodePattern = /^[A-Za-z0-9_-]{43}$/;
const repoPattern = /^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100})$/;
const noncePattern = /^[A-Za-z0-9_-]{22}$/;

// Whether `signature` (base64url) is the Ed25519 signature of `body` by the node `node` (its public key).
export function signedBy(node, body, signature) {
  try {
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: node }, format: 'jwk' });
    return verify(null, body, key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}

export function installGithub(app, { store, owner, session, origin, gh, now = () => Date.now() }) {
  const { get, run, setChallenge, takeChallenge } = store;

  app.get('/api/github', (req, res) => {
    const { account } = owner(req);
    const row = get('SELECT login FROM github_installations WHERE account=?', account.id);
    res.json({ available: Boolean(gh), installed: row?.login ?? null });
  });
  app.post('/api/github/install', (req, res) => {
    if (!gh) return res.status(503).json({ error: 'GitHub access is not configured yet.' });
    const { s } = owner(req);
    const state = token();
    setChallenge(s.id, 'github-install', state);
    res.json({ url: gh.authorizeUrl(state, `${origin}/github/installed`) });
  });
  // GitHub comes back here after an install, a change of repositories, or our own authorization request. Only
  // the last carries proof: a code for the signed-in GitHub user, whose visible installations are then read. So
  // any other arrival is turned into an authorization request (instant once the user has approved the App).
  app.get('/github/installed', async (req, res) => {
    const done = (outcome) => res.redirect(303, `${origin}/?github=${outcome}`);
    const s = session(req);
    if (!gh || !s?.account) return done('failed');
    const { code, state } = req.query;
    const restart = () => {
      const next = token();
      setChallenge(s.id, 'github-install', next);
      res.redirect(303, gh.authorizeUrl(next, `${origin}/github/installed`));
    };
    if (typeof code !== 'string') return restart();
    if (typeof state !== 'string' || !takeChallenge(s.id, 'github-install', state)) return done('failed');
    let proof;
    try { proof = await gh.installations(code); } catch { return done('failed'); }
    if (!proof.installations.length) {
      const next = token();
      setChallenge(s.id, 'github-install', next);
      return res.redirect(303, gh.installUrl(next));
    }
    // Only the user's own account can be in the list (see `installations`).
    const pick = proof.installations[0];
    store.transaction(() => {
      // Whoever proves access to the installation now holds it; nobody else keeps a claim on it.
      run('DELETE FROM github_installations WHERE installation=? OR account=?', pick.id, s.account);
      run('INSERT INTO github_installations VALUES (?, ?, ?)', s.account, pick.id, pick.login);
    });
    done('installed');
  });

  // An executor's request for a one-repository token, signed with its HAN node key (see docs/cloud.md).
  app.post('/github/token', express.raw({ type: 'application/json', limit: '1kb' }), async (req, res) => {
    const refuse = (status, error) => res.status(status).json({ error });
    if (!gh) return refuse(503, 'GitHub access is not configured');
    let m;
    try { m = JSON.parse(req.body.toString('utf8')); } catch { return refuse(400, 'malformed request'); }
    const keys = m && typeof m === 'object' ? Object.keys(m).sort().join() : '';
    const repo = typeof m?.repo === 'string' && repoPattern.exec(m.repo);
    if (keys !== 'at,node,nonce,repo,v' || m.v !== 1 || !nodePattern.test(m.node ?? '') || !Number.isSafeInteger(m.at)
      || !noncePattern.test(m.nonce ?? '') || !repo) return refuse(400, 'malformed request');
    const signature = req.get('han-signature') ?? '';
    const t = now();
    if (!signedBy(m.node, req.body, signature) || Math.abs(t / 1000 - m.at) > 60) return refuse(401, 'bad signature or clock');
    // Only a known executor's request may leave a nonce behind, so unknown keys cannot fill the table.
    const row = get(`SELECT i.installation, i.login FROM github_executors e JOIN github_installations i ON i.account=e.account
      JOIN accounts a ON a.id=e.account WHERE e.node=? AND e.state='running' AND a.entitled=1`, m.node);
    if (!row || row.login.toLowerCase() !== repo[1].toLowerCase()) return refuse(403, 'repository not allowed');
    run('DELETE FROM mint_nonces WHERE expires<=?', t);
    try { run('INSERT INTO mint_nonces VALUES (?, ?)', m.nonce, t + 120_000); }
    catch { return refuse(401, 'nonce already used'); }
    let minted;
    try { minted = await gh.mint(row.installation, repo[2]); } catch { return refuse(503, 'GitHub unavailable'); }
    if (!minted) return refuse(403, 'repository not allowed');
    res.json(minted);
  });
}
