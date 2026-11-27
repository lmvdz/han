const profiles = {
  github: ['https://api.github.com', '/user', 'id', 'login'],
  discord: ['https://discord.com', '/api/v10/users/@me', 'id', 'username'],
  google: ['https://openidconnect.googleapis.com', '/v1/userinfo', 'sub', 'name'],
};

export function nangoFor(env, send = fetch) {
  const enabled = Object.keys(profiles).filter((p) => env[`NANGO_${p.toUpperCase()}_INTEGRATION`]);
  if (!enabled.length) return {};
  if (!env.NANGO_SECRET_KEY) throw new Error('NANGO_SECRET_KEY is required for Nango integrations');
  async function request(path, { method = 'GET', body, headers } = {}) {
    const res = await send(`https://api.nango.dev${path}`, { method, redirect: 'error', signal: AbortSignal.timeout(10000),
      headers: { Authorization: `Bearer ${env.NANGO_SECRET_KEY}`, ...(body && { 'Content-Type': 'application/json' }), ...headers },
      body: body && JSON.stringify(body) });
    if (!res.ok) throw new Error(`Nango request failed (${res.status})`);
    return res.status === 204 ? null : res.json();
  }
  return Object.fromEntries(enabled.map((provider) => {
    const integration = env[`NANGO_${provider.toUpperCase()}_INTEGRATION`];
    const [base, path, id, label] = profiles[provider];
    return [provider, {
      async start(attempt) {
        const { data } = await request('/connect/sessions', { method: 'POST', body: {
          tags: { end_user_id: attempt }, allowed_integrations: [integration],
        } });
        const url = new URL(data.connect_link);
        if (url.origin !== 'https://connect.nango.dev') throw new Error('Unexpected Nango Connect URL');
        return url.href;
      },
      async finish(attempt) {
        const { connections } = await request(`/connections?${new URLSearchParams({ 'tags[end_user_id]': attempt })}`);
        const match = connections.filter((c) => c.tags?.end_user_id === attempt && c.provider_config_key === integration &&
          typeof c.connection_id === 'string' && c.connection_id);
        if (match.length !== 1) return null;
        const connection = match[0].connection_id;
        const identity = await request(`/proxy${path}`, { headers: { 'Provider-Config-Key': integration,
          'Connection-Id': connection, 'Base-Url-Override': base, 'User-Agent': 'MessageMyAgent' } });
        // Nango holds the token only to verify identity; this product doesn't use it for subsequent API calls.
        await request(`/connections/${encodeURIComponent(connection)}?${new URLSearchParams({ provider_config_key: integration })}`, { method: 'DELETE' });
        const subject = String(identity[id]), name = identity[label];
        if (!/^\d{1,24}$/.test(subject) || (typeof identity[id] === 'number' && !Number.isSafeInteger(identity[id])) ||
            typeof name !== 'string' || !name || name.length > 100) throw new Error('OAuth identity unavailable');
        return { subject, label: name };
      },
    }];
  }));
}
