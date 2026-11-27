import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { boxServer } from './providers.mjs';

const exec = promisify(execFile);
const instancePattern = /^[a-zA-Z0-9_-]+$/;
const nodePattern = /^[A-Za-z0-9_-]{43}$/;

function launcherEnv(config) {
  const env = Object.fromEntries(['PATH', 'Path', 'SystemRoot', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'SSL_CERT_FILE']
    .filter((k) => process.env[k]).map((k) => [k, process.env[k]]));
  env.AGENT37_API_KEY = config.agentKey;
  return env;
}

// `han cloud executor up/down`: the executor box holds no GitHub credential; it mints one-repository tokens
// from this service's /github/token, signed with its node key, which `up` prints and this service records.
export function executorLauncher(config, run = exec) {
  const opts = { env: launcherEnv(config), timeout: 20 * 60_000, maxBuffer: 64 * 1024, windowsHide: true };
  return {
    async up(account, repos) {
      const server = boxServer(account);
      const args = ['cloud', '--provider', 'agent37', 'executor', 'up', '--person', account.instance,
        '--actor', `@exec:${server}`, '--operator', `@${account.handle}:${server}`, '--relay', config.relay,
        '--mint-url', `${config.origin}/github/token`, ...repos.flatMap((r) => ['--repo', `github:${r}`])];
      const { stdout } = await run(config.han, args, opts);
      const value = (k) => stdout.match(new RegExp(`^${k} (\\S+)\\r?$`, 'm'))?.[1];
      const instance = value('instance'), node = value('node');
      if (!instancePattern.test(instance ?? '') || !nodePattern.test(node ?? '')) throw new Error('Unexpected executor launcher output');
      return { instance, node };
    },
    async down(instance) {
      if (!instancePattern.test(instance)) throw new Error('Invalid stored executor instance');
      await run(config.han, ['cloud', '--provider', 'agent37', 'executor', 'down', '--instance', instance], opts);
    },
  };
}

// One executor per paid, running mailbox with a GitHub installation, serving exactly the installation's
// repositories. A changed repository list replaces it; a lapsed account loses it. A create that may have half
// happened is left `uncertain` for the operator, never retried (it would be a second paid box).
export function executors(store, gh, launcher, report = console.error) {
  const { get, all, run } = store;
  let busy = false;

  async function reconcileOne() {
    if (busy || !gh) return false;
    busy = true;
    try {
      // lapsed or box gone: remove its executor first
      const gone = get(`SELECT e.account, e.instance FROM github_executors e JOIN accounts a ON a.id=e.account
        WHERE e.state='running' AND (a.entitled=0 OR a.box_state<>'running'
          OR NOT EXISTS (SELECT 1 FROM github_installations i WHERE i.account=e.account)) LIMIT 1`);
      if (gone) {
        await launcher.down(gone.instance);
        run('DELETE FROM github_executors WHERE account=?', gone.account);
        return true;
      }
      for (const a of all(`SELECT a.id, a.handle, a.instance, i.installation FROM accounts a
          JOIN github_installations i ON i.account=a.id
          WHERE a.entitled=1 AND a.box_state='running' AND a.instance IS NOT NULL ORDER BY a.id`)) {
        const row = get('SELECT * FROM github_executors WHERE account=?', a.id);
        if (row && row.state !== 'running') continue;
        let repos;
        try { repos = await gh.repositories(a.installation); } catch {
          // uninstalled, suspended or GitHub down for this one account: the others go on
          report(`GitHub repositories unavailable for account ${a.id}`);
          continue;
        }
        const key = JSON.stringify(repos);
        if (row?.repos === key || !repos.length) continue;
        if (row) {
          await launcher.down(row.instance);
          run('DELETE FROM github_executors WHERE account=?', a.id);
        }
        run("INSERT INTO github_executors (account, repos, state) VALUES (?, ?, 'creating')", a.id, key);
        try {
          const { instance, node } = await launcher.up(a, repos);
          run("UPDATE github_executors SET instance=?, node=?, state='running' WHERE account=?", instance, node, a.id);
        } catch {
          run("UPDATE github_executors SET state='uncertain' WHERE account=?", a.id);
          report(`Inspect Agent37 before retrying the executor for account ${a.id}`);
        }
        return true;
      }
      return false;
    } finally {
      busy = false;
    }
  }

  function start(every = 60_000) {
    run("UPDATE github_executors SET state='uncertain' WHERE state='creating'");
    const tick = setInterval(() => reconcileOne().catch(() => report('Executor reconciliation failed')), every);
    return () => clearInterval(tick);
  }

  return { reconcileOne, start };
}
