import { mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { InvalidClientMetadataError, InvalidGrantError, InvalidScopeError, InvalidTokenError, InvalidTargetError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { digest, token } from './store.mjs';

const scope = 'mailbox';
const minute = 60_000;
const grantLifetime = 30 * 24 * 60 * minute;
const accessLifetime = 60 * minute;
const keyPattern = /^[A-Za-z0-9_-]{43}$/;

export function mailboxAuthorization(app, { origin, store, owner, ready }) {
  const { get, run, transaction } = store;
  const resource = new URL('/mcp', origin);
  const checkResource = (r) => {
    if (r && r.href !== resource.href) throw new InvalidTargetError('Use the Message My Agent MCP resource.');
  };
  const checkScope = (scopes) => {
    if (scopes?.some((s) => s !== scope)) throw new InvalidScopeError('Only mailbox access is supported.');
  };
  const code = (client, value) => {
    const row = keyPattern.test(value) && get('SELECT * FROM mcp_codes WHERE id=? AND client=? AND expires>?', digest(value), client.client_id, Date.now());
    if (!row) throw new InvalidGrantError('Invalid or expired authorization code.');
    return row;
  };
  const findGrant = (column, client, value) => keyPattern.test(value) && get(
    `SELECT * FROM mcp_grants WHERE ${column}=? AND client=? AND expires>?`, digest(value), client, Date.now());
  function issue(client, account) {
    const access = token(), refresh = token(), now = Date.now();
    run('INSERT INTO mcp_grants VALUES (?, ?, ?, ?, ?, ?)', digest(access), digest(refresh), client, account, now + accessLifetime, now + grantLifetime);
    return { access_token: access, refresh_token: refresh, token_type: 'Bearer', expires_in: accessLifetime / 1000, scope };
  }
  const provider = {
    clientsStore: {
      getClient(id) { const row = get('SELECT metadata FROM mcp_clients WHERE id=?', id); return row && JSON.parse(row.metadata); },
      registerClient(input) {
        if (input.redirect_uris.length > 8 || !input.redirect_uris.every((raw) => {
          try {
            const u = new URL(raw);
            return !u.hash && !u.username && !u.password && u.href.length < 1024 &&
              (u.protocol === 'https:' || u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname));
          } catch { return false; }
        })) throw new InvalidClientMetadataError('Use HTTPS or a local loopback callback.');
        const client = { ...input, client_id: input.client_id ?? token(), client_name: (input.client_name ?? 'Your agent harness').slice(0, 80) };
        run('INSERT INTO mcp_clients VALUES (?, ?)', client.client_id, JSON.stringify(client));
        return client;
      },
    },
    async authorize(client, params, res) {
      checkResource(params.resource);
      checkScope(params.scopes);
      if (!keyPattern.test(params.codeChallenge)) throw new InvalidGrantError('An S256 PKCE challenge is required.');
      const now = Date.now(), pending = token();
      run('DELETE FROM mcp_pending WHERE expires<=?', now);
      run('DELETE FROM mcp_codes WHERE expires<=?', now);
      run('DELETE FROM mcp_grants WHERE expires<=?', now);
      run('INSERT INTO mcp_pending VALUES (?, ?, ?, ?, ?, ?)', digest(pending), client.client_id,
        params.redirectUri, params.state ?? null, params.codeChallenge, now + 15 * minute);
      res.redirect(`/?connect=${pending}`);
    },
    async challengeForAuthorizationCode(client, value) { return code(client, value).challenge; },
    async exchangeAuthorizationCode(client, value, _verifier, redirect, target) {
      checkResource(target);
      return transaction(() => {
        const row = code(client, value);
        if (row.redirect !== redirect) throw new InvalidGrantError('Redirect URI does not match.');
        run('DELETE FROM mcp_codes WHERE id=?', row.id);
        return issue(row.client, row.account);
      });
    },
    async exchangeRefreshToken(client, value, scopes, target) {
      checkResource(target);
      checkScope(scopes);
      return transaction(() => {
        const row = findGrant('refresh', client.client_id, value);
        if (!row) throw new InvalidGrantError('Invalid or expired refresh token.');
        run('DELETE FROM mcp_grants WHERE access=?', row.access);
        return issue(row.client, row.account);
      });
    },
    async verifyAccessToken(value) {
      const row = keyPattern.test(value) && get('SELECT * FROM mcp_grants WHERE access=? AND access_expires>?', digest(value), Date.now());
      if (!row) throw new InvalidTokenError('Mailbox connection expired or was revoked.');
      return { token: value, clientId: row.client, scopes: [scope], expiresAt: row.access_expires / 1000, resource, extra: { account: row.account } };
    },
    async revokeToken(client, { token: value }) {
      const row = findGrant('access', client.client_id, value) || findGrant('refresh', client.client_id, value);
      if (row) run('DELETE FROM mcp_grants WHERE access=?', row.access);
    },
  };
  app.use(mcpAuthRouter({ provider, issuerUrl: new URL(origin), resourceServerUrl: resource, scopesSupported: [scope], resourceName: 'Message My Agent' }));
  const pending = (value) => typeof value === 'string' && keyPattern.test(value) &&
    get('SELECT * FROM mcp_pending WHERE id=? AND expires>?', digest(value), Date.now());
  app.get('/api/connect/:id', (req, res) => {
    owner(req);
    const row = pending(req.params.id);
    if (!row) return res.status(404).json({ error: 'Pairing expired. Ask your harness to reconnect.' });
    res.json({ name: provider.clientsStore.getClient(row.client).client_name, host: new URL(row.redirect).host });
  });
  app.post('/api/connect/:id', (req, res) => {
    const { account } = owner(req);
    if (typeof req.body?.allow !== 'boolean') return res.status(400).json({ error: 'Choose whether to connect.' });
    if (req.body.allow && !ready(account)) return res.status(409).json({ error: 'Wait for your paid mailbox to start before connecting.' });
    const row = pending(req.params.id);
    if (!row) return res.status(404).json({ error: 'Pairing expired. Ask your harness to reconnect.' });
    const redirect = new URL(row.redirect);
    if (row.state !== null) redirect.searchParams.set('state', row.state);
    transaction(() => {
      run('DELETE FROM mcp_pending WHERE id=?', row.id);
      if (!req.body.allow) return redirect.searchParams.set('error', 'access_denied');
      const value = token();
      run('INSERT INTO mcp_codes VALUES (?, ?, ?, ?, ?, ?)', digest(value), row.client, account.id, row.redirect, row.challenge, Date.now() + minute);
      redirect.searchParams.set('code', value);
    });
    res.json({ url: redirect.href });
  });
  app.post('/api/connect-revoke', (req, res) => {
    const { account } = owner(req);
    transaction(() => {
      run('DELETE FROM mcp_grants WHERE account=?', account.id);
      run('DELETE FROM mcp_codes WHERE account=?', account.id);
    });
    res.sendStatus(204);
  });
  return requireBearerAuth({ verifier: provider, requiredScopes: [scope], expectedResource: resource,
    resourceMetadataUrl: new URL('/.well-known/oauth-protected-resource/mcp', origin).href });
}
