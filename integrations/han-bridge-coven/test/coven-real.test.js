// The bridge against a real local Coven daemon (and a fake node). Skipped unless HAN_COVEN_TEST_HOME names the
// COVEN_HOME of a running daemon, HAN_COVEN_TEST_HARNESS a harness it can launch and HAN_COVEN_TEST_PROJECT a
// project directory. Use a scratch COVEN_HOME and a harmless harness: every request here launches a real session.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';

import { connect } from '../../node-client-ts/src/index.js';
import { startFakeTalkNode } from '../../node-client-ts/src/testing.js';
import { CovenBridge } from '../src/bridge.js';
import { CovenClient } from '../src/coven.js';
import { Journal } from '../src/journal.js';

const home = process.env.HAN_COVEN_TEST_HOME;
const harness = process.env.HAN_COVEN_TEST_HARNESS;
const project = process.env.HAN_COVEN_TEST_PROJECT;
const skip = !(home && harness && project) && 'set HAN_COVEN_TEST_HOME, HAN_COVEN_TEST_HARNESS and HAN_COVEN_TEST_PROJECT';

test('requests run as sessions of a real Coven daemon', { skip, timeout: 120000 }, async (t) => {
  const node = await startFakeTalkNode({ rows: [{ text: 'hello from a HAN peer\nsecond line' }, { text: 'FAIL-PLEASE' }] });
  const client = await connect(node.endpoint);
  const coven = new CovenClient({ home });
  const health = await coven.health();
  const bridge = new CovenBridge({ node: client, coven, journal: new Journal(null), projectRoot: project, harness, pollMs: 250, progressMs: 60000 });
  bridge.run().catch(() => {});
  t.after(async () => {
    bridge.stop();
    client.close();
    await node.close();
  });
  const [ok, failing] = node.rows;
  const end = Date.now() + 100000;
  while (!(ok.replied && failing.replied) && Date.now() < end) await sleep(100);
  const answer = (id) => node.replies.find((r) => r.id === id)?.text ?? '';
  t.diagnostic(`daemon ${health.covenVersion}; answers:\n${answer(ok.id)}\n---\n${answer(failing.id)}`);
  assert.match(answer(ok.id), /^Done in Coven \(completed, exit 0\)/);
  assert.match(answer(ok.id), /Work coven:session:[0-9a-f-]{36} \(completed\)/);
  assert.match(answer(failing.id), /^Coven could not finish this \(failed, exit \d+\)/);
  assert.deepEqual(node.claims.sort(), [ok.id, failing.id].sort());
});
