import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';

export const token = () => randomBytes(32).toString('base64url');
export const digest = (value) => createHash('sha256').update(value).digest('base64url');
export const handlePattern = /^[a-z][a-z0-9-]{2,23}$/;
export const nodePattern = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

export function openStore(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE, visible INTEGER NOT NULL DEFAULT 0,
      customer TEXT UNIQUE, checkout_key TEXT, checkout_session TEXT, checkout_since INTEGER,
      entitled INTEGER NOT NULL DEFAULT 0, billing_due INTEGER NOT NULL DEFAULT 0,
      box_state TEXT NOT NULL DEFAULT 'none', box_due INTEGER NOT NULL DEFAULT 0,
      instance TEXT UNIQUE, node TEXT UNIQUE, face TEXT, setup TEXT
    ) STRICT;
    CREATE TABLE IF NOT EXISTS credentials (
      id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id), public_key BLOB NOT NULL,
      counter INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY, account TEXT REFERENCES accounts(id), expires INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS challenges (
      session TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, kind TEXT NOT NULL,
      challenge TEXT NOT NULL, extra TEXT NOT NULL, expires INTEGER NOT NULL,
      PRIMARY KEY(session, kind)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS proofs (
      account TEXT NOT NULL REFERENCES accounts(id), provider TEXT NOT NULL, subject TEXT NOT NULL,
      label TEXT NOT NULL, verified INTEGER NOT NULL, visible INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(account, provider), UNIQUE(provider, subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS mcp_clients (id TEXT PRIMARY KEY, metadata TEXT NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS mcp_pending (
      id TEXT PRIMARY KEY, client TEXT NOT NULL REFERENCES mcp_clients(id), redirect TEXT NOT NULL,
      state TEXT, challenge TEXT NOT NULL, expires INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS mcp_codes (
      id TEXT PRIMARY KEY, client TEXT NOT NULL REFERENCES mcp_clients(id), account TEXT NOT NULL REFERENCES accounts(id),
      redirect TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS mcp_grants (
      access TEXT PRIMARY KEY, refresh TEXT NOT NULL UNIQUE, client TEXT NOT NULL REFERENCES mcp_clients(id),
      account TEXT NOT NULL REFERENCES accounts(id), access_expires INTEGER NOT NULL, expires INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS mcp_limits (
      account TEXT PRIMARY KEY REFERENCES accounts(id), count INTEGER NOT NULL, expires INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS github_installations (
      account TEXT PRIMARY KEY REFERENCES accounts(id), installation INTEGER NOT NULL UNIQUE, login TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS github_executors (
      account TEXT PRIMARY KEY REFERENCES accounts(id), node TEXT UNIQUE, instance TEXT UNIQUE,
      repos TEXT NOT NULL, state TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS mint_nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL) STRICT;
    CREATE INDEX IF NOT EXISTS mcp_grants_by_account ON mcp_grants(account);
    CREATE INDEX IF NOT EXISTS mcp_codes_by_account ON mcp_codes(account);
    CREATE INDEX IF NOT EXISTS accounts_billing_due ON accounts(billing_due) WHERE customer IS NOT NULL;
    CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires);
  `);
  const get = (sql, ...params) => db.prepare(sql).get(...params);
  const all = (sql, ...params) => db.prepare(sql).all(...params);
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  }
  function setChallenge(session, kind, challenge, extra = {}) {
    run(`INSERT INTO challenges VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(session, kind) DO UPDATE SET challenge=excluded.challenge, extra=excluded.extra, expires=excluded.expires`,
    session, kind, challenge, JSON.stringify(extra), Date.now() + 5 * 60_000);
  }
  function takeChallenge(session, kind, expected = null) {
    const row = get(`DELETE FROM challenges WHERE session=? AND kind=? AND expires>?
                     AND (? IS NULL OR challenge=?) RETURNING challenge, extra`, session, kind, Date.now(), expected, expected);
    return row && { challenge: row.challenge, ...JSON.parse(row.extra) };
  }
  return { db, get, all, run, transaction, setChallenge, takeChallenge };
}
