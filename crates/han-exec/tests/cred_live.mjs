// Starts a real Cred server (@credninja/server) on loopback for `the_cred_source_conforms_against_a_live_cred_server`
// (crates/han-exec/tests/creds.rs): a GitHub connection for the user `han` (a test token, never sent to GitHub)
// and a Permission for the agent whose did:key is the test key's.
//
//   cd <scratch dir> && npm install @credninja/server@2.2.0 @credninja/vault@2.2.0
//   node <repo>/crates/han-exec/tests/cred_live.mjs            # from <scratch dir>; data in ./cred-data
//
// It prints the HAN_CRED_LIVE_* variables for the test, then serves until interrupted. Every token and key it makes
// is random and local to this run.

import { createRequire } from 'node:module';
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(path.join(process.cwd(), 'package.json'));
const serverCli = require.resolve('@credninja/server/dist/cli.js');
const { CredVault } = await import(pathToFileURL(require.resolve('@credninja/vault')).href);

const dir = path.resolve(process.env.CRED_LIVE_DIR ?? 'cred-data');
fs.mkdirSync(dir, { recursive: true });
const port = Number(process.env.CRED_LIVE_PORT ?? 3456);
const base = `http://127.0.0.1:${port}`;
const hex = (n) => randomBytes(n).toString('hex');

// the agent: the did:key of an Ed25519 key, as HAN derives it from the actor's key
const seed = Buffer.from(process.env.HAN_CRED_LIVE_SEED ?? hex(32), 'hex');
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const pub = createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(-32);
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const base58 = (bytes) => {
  let n = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let out = '';
  while (n > 0n) { out = ALPHABET[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = '1' + out; }
  return out;
};
const did = 'did:key:z' + base58(Buffer.concat([Buffer.from([0xed, 0x01]), pub]));

const env = {
  ...process.env,
  HOST: '127.0.0.1',
  PORT: String(port),
  REDIRECT_BASE_URI: base,
  VAULT_PASSPHRASE: hex(32),
  VAULT_STORAGE: 'sqlite',
  VAULT_PATH: path.join(dir, 'vault.sqlite'),
  TOFU_PATH: path.join(dir, 'tofu.sqlite'),
  CUMULATIVE_LEDGER_PATH: path.join(dir, 'ledger.sqlite'),
  AGENT_TOKEN: 'cred_at_' + hex(32),
  ADMIN_TOKEN: 'cred_admin_' + hex(32),
  GITHUB_CLIENT_ID: 'han-test-client',
  GITHUB_CLIENT_SECRET: 'han-test-secret',
  CRED_ALLOW_RAW_TOKENS: 'true',
};

// the connection, as the OAuth callback would store it
const vault = new CredVault({ passphrase: env.VAULT_PASSPHRASE, storage: 'sqlite', path: env.VAULT_PATH });
await vault.store({
  provider: 'github',
  userId: 'han',
  accessToken: 'gho_hantest_' + hex(16),
  expiresAt: new Date(Date.now() + 30 * 86400 * 1000),
  scopes: ['repo'],
});

const server = spawn(process.execPath, [serverCli], { cwd: dir, env, stdio: ['ignore', 'inherit', 'inherit'] });
const stop = () => { server.kill(); process.exit(0); };
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
server.on('exit', (code) => { console.error(`cred server exited (${code})`); process.exit(code ?? 1); });

for (let i = 0; ; i++) {
  try { if ((await fetch(`${base}/health`)).ok) break; } catch { /* not up yet */ }
  if (i > 100) throw new Error('the Cred server did not start');
  await new Promise((r) => setTimeout(r, 200));
}

const perm = await fetch(`${base}/admin/permissions`, {
  method: 'POST',
  headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, 'content-type': 'application/json' },
  body: JSON.stringify({ agentId: did, connectionId: 'github', allowedScopes: ['repo'] }),
});
if (perm.status !== 201) throw new Error(`creating the Permission: HTTP ${perm.status} ${await perm.text()}`);

console.log(`agent ${did}`);
console.log(`HAN_CRED_LIVE_URL=${base}`);
console.log(`HAN_CRED_LIVE_AGENT_TOKEN=${env.AGENT_TOKEN}`);
console.log(`HAN_CRED_LIVE_USER=han`);
console.log(`HAN_CRED_LIVE_SEED=${seed.toString('hex')}`);
console.log('ready');
