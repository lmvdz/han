#!/usr/bin/env node
// The bridge process the node starts (`han bridge add coven -- han-bridge-coven --project <dir>`): it gets
// HAN_ENDPOINT (the host pipe), HAN_BRIDGE (its card name) and HAN_DATA (the node's data dir) from the node, and
// exits non-zero when the node goes away so the node's supervisor restarts it.

import path from 'node:path';
import { parseArgs } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';

import { connect } from '../../node-client-ts/src/index.js';
import { CovenBridge } from '../src/bridge.js';
import { CovenClient, covenHome } from '../src/coven.js';
import { Journal } from '../src/journal.js';

const USAGE = `han-bridge-coven: runs HAN requests for this card as sessions in the local Coven daemon.

Usage: han-bridge-coven --project <dir> [--harness <id>] [--model <id>] [--coven-home <dir>]
                        [--coven-endpoint <pipe|socket>] [--journal <file>] [--max-concurrent <n>]
                        [--poll-ms <ms>] [--progress-ms <ms>]

Environment (set by the node): HAN_ENDPOINT, HAN_BRIDGE (default "coven"), HAN_DATA.
Also: COVEN_PROJECT_ROOT, COVEN_HARNESS, COVEN_HOME, COVEN_DAEMON_ENDPOINT.`;

const log = (msg) => process.stderr.write(`han-bridge-coven: ${msg}\n`);

async function main() {
  const { values: a } = parseArgs({
    options: {
      project: { type: 'string' },
      harness: { type: 'string' },
      model: { type: 'string' },
      'coven-home': { type: 'string' },
      'coven-endpoint': { type: 'string' },
      journal: { type: 'string' },
      'max-concurrent': { type: 'string' },
      'poll-ms': { type: 'string' },
      'progress-ms': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (a.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  const env = process.env;
  const endpoint = env.HAN_ENDPOINT;
  const name = env.HAN_BRIDGE || 'coven';
  const projectRoot = a.project ?? env.COVEN_PROJECT_ROOT;
  const journalFile = a.journal ?? (env.HAN_DATA ? path.join(env.HAN_DATA, 'bridges', `${name}.journal.json`) : undefined);
  if (!endpoint || !projectRoot || !journalFile) {
    log(`needs HAN_ENDPOINT, a project (--project or COVEN_PROJECT_ROOT) and HAN_DATA or --journal\n\n${USAGE}`);
    return 2;
  }
  const num = (v, d) => (v === undefined ? d : Number(v));
  const journal = path.resolve(journalFile);
  // one bridge per journal: a restart waits for the previous process to be gone
  const release = await Journal.lock(journal);
  process.on('exit', release);

  let node;
  for (let i = 0; ; i++) {
    try {
      node = await connect(endpoint);
      break;
    } catch (e) {
      if (i >= 20) {
        log(e.message);
        return 1;
      }
      await sleep(500);
    }
  }
  const bridge = new CovenBridge({
    node,
    coven: new CovenClient({ endpoint: a['coven-endpoint'] ?? env.COVEN_DAEMON_ENDPOINT, home: a['coven-home'] ?? covenHome(env) }),
    journal: new Journal(journal),
    name,
    projectRoot: path.resolve(projectRoot),
    harness: a.harness ?? env.COVEN_HARNESS ?? 'codex',
    model: a.model,
    maxConcurrent: num(a['max-concurrent'], 2),
    pollMs: num(a['poll-ms'], 2000),
    progressMs: num(a['progress-ms'], 30000),
    log,
  });
  const quit = () => {
    bridge.stop();
    node.close();
    process.exit(0);
  };
  process.on('SIGINT', quit);
  process.on('SIGTERM', quit);
  log(`answering card "${name}" with Coven sessions in ${path.resolve(projectRoot)}`);
  try {
    await bridge.run();
    log('the node ended the talk view');
  } catch (e) {
    log(e.message);
  }
  bridge.stop();
  node.close();
  return 1; // the node went away or ended the view: let the supervisor start a fresh bridge
}

main().then(
  (code) => process.exit(code),
  (e) => {
    log(e.stack ?? e.message);
    process.exit(1);
  },
);
