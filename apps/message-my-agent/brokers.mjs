import { spawn } from 'node:child_process';
import { join } from 'node:path';

const restartAfter = 30_000;
const instancePattern = /^[a-zA-Z0-9_-]+$/;

// One `han cloud sessions serve` per running, paid mailbox: it starts each job the person's agents accept on
// a fresh credential-free instance, within the account's monthly compute allowance. The broker alone holds
// the provider key; it never reaches the mailbox box. Its output names sessions and instances, nothing secret.
export function brokers(config, store, report = console.error, launch = spawn) {
  const children = new Map(); // account id -> { child, instance }
  const exited = new Map(); // account id -> time of the last exit
  let stopping = false;

  function env() {
    const out = Object.fromEntries(['PATH', 'Path', 'SystemRoot', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'SSL_CERT_FILE']
      .filter((k) => process.env[k]).map((k) => [k, process.env[k]]));
    out.AGENT37_API_KEY = config.agentKey;
    return out;
  }

  function startOne(id, instance) {
    const args = ['cloud', '--provider', 'agent37', 'sessions', 'serve', '--person', instance, '--relay', config.relay,
      '--hours-per-month', String(config.sessionHours), '--starts-per-month', String(config.sessionStarts ?? 60),
      '--max-running', String(config.sessionsAtOnce ?? 2), '--budget-cents', String(config.sessionBudgetCents ?? 100),
      '--usage-file', join(config.usageDir, `${id}.json`)];
    const child = launch(config.han, args, { env: env(), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    children.set(id, { child, instance });
    const relay = (stream) => stream?.on('data', (b) => {
      for (const line of String(b).split('\n')) if (line.trim()) report(`broker ${id}: ${line.trim().slice(0, 300)}`);
    });
    relay(child.stdout);
    relay(child.stderr);
    child.on('exit', (code) => {
      if (children.get(id)?.child === child) children.delete(id);
      exited.set(id, Date.now());
      if (!stopping) report(`broker ${id} exited (${code}); restarting after ${restartAfter / 1000} s`);
    });
  }

  // Brokers for exactly the running, entitled boxes; a crashing broker is retried, not spun.
  function reconcile(now = Date.now()) {
    const want = new Map(store.all(
      "SELECT id, instance FROM accounts WHERE entitled=1 AND box_state='running' AND instance IS NOT NULL",
    ).filter((r) => instancePattern.test(r.instance)).map((r) => [r.id, r.instance]));
    for (const [id, { child, instance }] of children) {
      if (want.get(id) !== instance) {
        children.delete(id);
        child.kill();
      }
    }
    for (const [id, instance] of want) {
      if (children.has(id) || now - (exited.get(id) ?? -Infinity) < restartAfter) continue;
      startOne(id, instance);
    }
  }

  function start() {
    const tick = setInterval(() => {
      try { reconcile(); } catch { report('Broker reconciliation failed'); }
    }, 5000);
    return () => {
      stopping = true;
      clearInterval(tick);
      for (const { child } of children.values()) child.kill();
      children.clear();
    };
  }

  return { reconcile, start, running: () => new Map([...children].map(([id, c]) => [id, c.instance])) };
}
