import Stripe from 'stripe';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { digest, nodePattern } from './store.mjs';

const exec = promisify(execFile);
const requestTimeout = 15_000;

export function billing(config) {
  const stripe = new Stripe(config.stripeKey, { timeout: requestTimeout, maxNetworkRetries: 0 });
  const price = config.stripePrice;
  function isProduct(subscription) {
    return subscription.items.data.some(({ price: p }) => p.id === price) && subscription.collection_method === 'charge_automatically';
  }
  return {
    async state(customer) {
      let paid = false, subscribed = false;
      for await (const sub of stripe.subscriptions.list({ customer, status: 'all', expand: ['data.latest_invoice'], limit: 20 })) {
        if (!isProduct(sub)) continue;
        subscribed ||= !['canceled', 'incomplete_expired'].includes(sub.status);
        paid ||= sub.status === 'active' && !sub.pause_collection && sub.latest_invoice?.status === 'paid';
        if (paid) break;
      }
      return { paid, subscribed };
    },
    async createCustomer(account) {
      return (await stripe.customers.create({ metadata: { account: account.id } }, { idempotencyKey: `mma-customer-${account.id}` })).id;
    },
    async checkout(account) {
      return stripe.checkout.sessions.create({
        customer: account.customer, mode: 'subscription', line_items: [{ price, quantity: 1 }],
        client_reference_id: account.id, success_url: `${config.origin}/?checkout=returned`, cancel_url: config.origin,
      }, { idempotencyKey: `mma-checkout-${account.checkout_key}` });
    },
    getCheckout: (id) => stripe.checkout.sessions.retrieve(id),
    async portal(customer) {
      return (await stripe.billingPortal.sessions.create({ customer, return_url: config.origin })).url;
    },
    event(raw, signature) { return stripe.webhooks.constructEvent(raw, signature, config.stripeWebhook); },
  };
}

// Account IDs are base64url, but HAN server names only accept lowercase ASCII.
export const boxServer = (account) => `${account.handle}-${Buffer.from(account.id, 'base64url').subarray(0, 9).toString('hex')}.han.home.arpa`;

export function compute(config) {
  async function call(instance, action) {
    if (!/^[a-zA-Z0-9_-]+$/.test(instance)) throw new Error('Invalid stored Agent37 instance ID');
    const response = await fetch(`https://api.agent37.com/v1/instances/${instance}${action ? `/${action}` : ''}`, {
      method: action ? 'POST' : 'GET', headers: { Authorization: `Bearer ${config.agentKey}` },
      signal: AbortSignal.timeout(requestTimeout),
    });
    if (!response.ok) throw new Error(`Agent37 ${action || 'get'} failed (${response.status})`);
    return (await response.json()).status;
  }
  return {
    async create(account) {
      // Do not forward Stripe, OAuth, or session secrets to the launcher. Never log its output: it contains setup.
      const env = Object.fromEntries(['PATH', 'Path', 'SystemRoot', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'SSL_CERT_FILE']
        .filter((k) => process.env[k]).map((k) => [k, process.env[k]]));
      env.AGENT37_API_KEY = config.agentKey;
      const { stdout } = await exec(config.han, [
        'cloud', '--provider', 'agent37', 'person', 'up', '--name', account.handle, '--server', boxServer(account),
        '--relay', config.relay, '--budget-cents', String(config.budgetCents),
      ], { env, timeout: 20 * 60_000, maxBuffer: 64 * 1024, windowsHide: true });
      const value = (k) => stdout.match(new RegExp(`^${k} (\\S+)\\r?$`, 'm'))?.[1];
      const instance = value('instance'), node = value('node'), face = new URL(value('face'));
      const setup = new URLSearchParams(face.hash.slice(1)).get('setup');
      if (!/^[a-zA-Z0-9_-]+$/.test(instance ?? '') || !nodePattern.test(node ?? '') ||
          face.origin !== `https://web-${instance}.agent37.app` || face.pathname !== '/' || face.search ||
          face.username || face.password || !/^[0-9a-f]{32}$/.test(setup ?? '')) throw new Error('Unexpected HAN launcher output');
      return { instance, node, face: face.origin, setup };
    },
    async power(instance, running) {
      const target = running ? 'running' : 'stopped';
      if (await call(instance) !== target && await call(instance, running ? 'start' : 'stop') !== target) {
        throw new Error('Agent37 did not confirm target state');
      }
    },
  };
}

const social = {
  github: {
    authorize: 'https://github.com/login/oauth/authorize', token: 'https://github.com/login/oauth/access_token',
    profile: 'https://api.github.com/user', scope: '', identity: (p) => [p.id, p.login],
  },
  discord: {
    authorize: 'https://discord.com/oauth2/authorize', token: 'https://discord.com/api/v10/oauth2/token',
    profile: 'https://discord.com/api/v10/users/@me', scope: 'identify', issuer: 'https://discord.com',
    identity: (p) => [p.id, p.username],
  },
};

export function networks(config) {
  return Object.fromEntries(Object.entries(social).filter(([name]) => config.social[name]).map(([name, spec]) => {
    const { id, secret } = config.social[name];
    const redirect = `${config.origin}/oauth/${name}/callback`;
    const publicParams = { client_id: id, redirect_uri: redirect };
    return [name, {
      authorize(state, verifier) {
        const params = new URLSearchParams({ ...publicParams, response_type: 'code', scope: spec.scope,
          state, code_challenge: digest(verifier), code_challenge_method: 'S256' });
        return `${spec.authorize}?${params}`;
      },
      async verify(code, verifier, issuer) {
        if (spec.issuer && issuer !== spec.issuer) throw new Error('Unexpected OAuth issuer');
        const headers = { Accept: 'application/json', 'User-Agent': 'MessageMyAgent' };
        const signal = AbortSignal.timeout(requestTimeout);
        const res = await fetch(spec.token, { method: 'POST', headers, signal, redirect: 'error',
          body: new URLSearchParams({ ...publicParams, client_secret: secret, code, code_verifier: verifier, grant_type: 'authorization_code' }) });
        if (!res.ok) throw new Error('OAuth token exchange failed');
        const { access_token: access } = await res.json();
        if (typeof access !== 'string' || !access) throw new Error('OAuth token missing');
        const profile = await fetch(spec.profile, { headers: { ...headers, Authorization: `Bearer ${access}` }, signal, redirect: 'error' });
        if (!profile.ok) throw new Error('OAuth profile request failed');
        const [subject, label] = spec.identity(await profile.json());
        if (!/^\d{1,24}$/.test(String(subject)) || typeof label !== 'string' || !label || label.length > 100) throw new Error('OAuth identity missing');
        return { subject: String(subject), label };
      },
    }];
  }));
}
