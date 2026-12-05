import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import { connect, pipePath } from '../../node-client-ts/src/index.js';
import { startFakeTalkNode, uniqueEndpoint } from '../../node-client-ts/src/testing.js';
import { CovenBridge } from '../src/bridge.js';
import { CovenClient } from '../src/coven.js';
import { Journal } from '../src/journal.js';
import { startFakeCoven } from '../testing/fake-coven.js';

const PROJECT = path.resolve('fixture-project');

const until = async (what, cond, ms = 5000) => {
  const end = Date.now() + ms;
  while (!(await cond())) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(10);
  }
};

/** A fake node, a fake (or absent) Coven, and a bridge between them; torn down after the test. */
async function stage(t, { rows = [], coven: withCoven = true, bridge: opts = {} } = {}) {
  const node = await startFakeTalkNode({ rows });
  const coven = withCoven ? await startFakeCoven() : null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'han-bridge-coven-'));
  const s = { node, coven, dir, journalFile: path.join(dir, 'journal.json'), bridges: [] };
  s.start = async (more = {}) => {
    const client = await connect(node.endpoint);
    const bridge = new CovenBridge({
      node: client,
      coven: new CovenClient({ endpoint: coven?.endpoint ?? pipePath(uniqueEndpoint('no-coven')), timeoutMs: 2000 }),
      journal: new Journal(s.journalFile),
      projectRoot: PROJECT,
      harness: 'hanecho',
      pollMs: 20,
      progressMs: 60000,
      unreachableGraceMs: 300,
      retryMs: 50,
      ...opts,
      ...more,
    });
    const running = bridge.run().catch((e) => e);
    const b = {
      bridge,
      client,
      running,
      stop: () => {
        bridge.stop();
        client.close();
      },
    };
    s.bridges.push(b);
    return b;
  };
  s.replies = (id) => node.replies.filter((r) => r.id === id);
  s.answered = (id) =>
    until(`an answer to ${id}`, () => node.row(id)?.replied && node.replies.some((r) => r.id === id && !r.text.startsWith('Still working')));
  t.after(async () => {
    for (const b of s.bridges) b.stop();
    await node.close();
    await coven?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return s;
}

test('a runnable request is claimed once, run as a Coven session and answered with provenance', async (t) => {
  const s = await stage(t, { rows: [{ text: 'please summarise the README', actor: '@tess:t.example', level: 'trusted', effects: 'deny' }] });
  const [row] = s.node.rows;
  await s.start();
  await s.answered(row.id);
  assert.deepEqual(s.node.claims, [row.id]);
  const [reply] = s.replies(row.id);
  assert.match(reply.text, /^Done in Coven \(completed, exit 0\)\./);
  assert.match(reply.text, /RESULT: did \d+ chars/);
  assert.match(reply.text, /Work coven:session:sess-1 \(completed\) · Actor coven:harness:hanecho · Workspace coven:project:/);
  // the Coven API calls, in order
  const calls = s.coven.calls();
  assert.equal(calls[0], 'GET /api/v1/health');
  assert.equal(calls[1], 'POST /api/v1/sessions');
  assert.ok(calls.includes('GET /api/v1/events'));
  assert.ok(calls.includes('GET /api/v1/sessions/sess-1'));
  const launch = s.coven.requests[1].body;
  assert.equal(launch.projectRoot, PROJECT);
  assert.equal(launch.harness, 'hanecho');
  assert.equal(launch.launchMode, 'nonInteractive');
  assert.equal(launch.title, `[han:${row.id}] please summarise the README`);
  assert.match(launch.prompt, /<<<HAN REQUEST\nplease summarise the README\nHAN REQUEST>>>/);
  assert.match(launch.prompt, /From: @tess:t\.example \(node node-peer\), trust level "trusted"/);
  assert.match(launch.prompt, /Outside effects HAN allows for this sender's requests: none/);
  // the host pipe only ever saw Agent-class talk commands
  assert.deepEqual([...new Set(s.node.calls.map((c) => c.type))].sort(), ['talk_claim', 'talk_reply']);
});

test('held, declined, replies, asks, other cards and the front door are never claimed; an accepted one is', async (t) => {
  const s = await stage(t, {
    rows: [
      { state: 'held', text: 'held' },
      { state: 'declined', text: 'declined' },
      { state: 'reply', text: 'a reply' },
      { state: 'ask', to: '', text: 'an ask' },
      { to: 'other', text: 'another card' },
      { to: '', text: 'the front door' },
    ],
  });
  const b = await s.start();
  const held = s.node.rows[0];
  await sleep(150);
  assert.deepEqual(s.node.claims, []);
  s.node.update(held.id, { state: 'runnable' }); // the person accepted it
  await s.answered(held.id);
  await b.bridge.settled();
  assert.deepEqual(s.node.claims, [held.id]);
  assert.equal(s.node.replies.length, 1);
  assert.equal(s.coven.sessions.size, 1);
});

test('a request claimed elsewhere (not in this journal) is left alone', async (t) => {
  const s = await stage(t, { rows: [{ claimed: true, text: 'claimed by another bridge' }] });
  await s.start();
  await sleep(150);
  assert.deepEqual(s.node.claims, []);
  assert.equal(s.node.replies.length, 0);
  assert.equal(s.coven.requests.length, 0);
});

test('an unreachable Coven daemon gets the sender a refusal and the person an ask, without hanging', async (t) => {
  const s = await stage(t, { coven: false, rows: [{ text: 'do it' }, { text: 'and this' }] });
  const [one, two] = s.node.rows;
  const started = Date.now();
  await s.start();
  await s.answered(one.id);
  await s.answered(two.id);
  assert.ok(Date.now() - started < 4000);
  for (const r of [one, two]) {
    const [reply] = s.replies(r.id);
    assert.match(reply.text, /^Could not run this: the Coven daemon on the owner's machine is not reachable/);
    assert.match(reply.text, /Nothing was started\./);
  }
  // one ask about the same problem, not one per request
  assert.equal(s.node.asks.length, 1);
  assert.ok([one.id, two.id].includes(s.node.asks[0].about));
  assert.match(s.node.asks[0].text, /could not run a request from @peer:example/);
});

test('a launch Coven refuses is answered with its reason', async (t) => {
  const s = await stage(t, { rows: [{ text: 'x' }] });
  s.coven.launchError = { status: 400, code: 'invalid_request', message: 'unsupported harness `hanecho`' };
  await s.start();
  const [row] = s.node.rows;
  await s.answered(row.id);
  assert.match(s.replies(row.id)[0].text, /Coven refused to start it \(invalid_request: unsupported harness `hanecho`\)/);
});

test('a failed session is answered as failed, with its output', async (t) => {
  const s = await stage(t, { rows: [{ text: 'FAIL please' }] });
  await s.start();
  const [row] = s.node.rows;
  await s.answered(row.id);
  const text = s.replies(row.id)[0].text;
  assert.match(text, /^Coven could not finish this \(failed, exit 2\)\./);
  assert.match(text, /error: it broke/);
});

test("the agent's last assistant message is the answer", async (t) => {
  const s = await stage(t, { rows: [{ text: 'ASSIST me' }] });
  await s.start();
  const [row] = s.node.rows;
  await s.answered(row.id);
  const text = s.replies(row.id)[0].text;
  assert.match(text, /final answer: 42/);
  assert.doesNotMatch(text, /first thought/);
});

test('a long session sends progress at most every progressMs, then the result', async (t) => {
  const s = await stage(t, { rows: [{ text: 'SLOW job' }], bridge: { progressMs: 150 } });
  await s.start();
  const [row] = s.node.rows;
  await until('two progress replies', () => s.replies(row.id).length >= 2);
  s.coven.finish('sess-1');
  await s.answered(row.id);
  const replies = s.replies(row.id);
  const progress = replies.slice(0, -1);
  assert.ok(progress.length >= 2);
  for (let i = 1; i < progress.length; i++) assert.ok(progress[i].at - progress[i - 1].at >= 140, 'progress is spaced by progressMs');
  for (const p of progress) {
    assert.match(p.text, /^Still working in Coven \(running, \d+s\):/);
    assert.match(p.text, /tick \d+/);
    assert.doesNotMatch(p.text, /\x1b/, 'terminal escapes are taken out');
  }
  assert.match(replies.at(-1).text, /^Done in Coven \(completed, exit 0\)/);
});

test('a claim whose answer is lost is found again by id and run once', async (t) => {
  const s = await stage(t, { rows: [] });
  s.node.loseNextClaimAck = true;
  const b = await s.start();
  const row = s.node.addRow({ text: 'its claim answer is lost' });
  await s.answered(row.id);
  await b.bridge.settled();
  await sleep(150);
  assert.deepEqual(s.node.claims, [row.id]);
  assert.equal(s.replies(row.id).length, 1);
  assert.equal(s.coven.sessions.size, 1);
});

test('a restarted bridge follows the session it started instead of starting another', async (t) => {
  const s = await stage(t, { rows: [{ text: 'SLOW and steady' }] });
  const first = await s.start();
  const [row] = s.node.rows;
  await until('the session', () => s.coven.sessions.size === 1);
  first.stop();
  const second = await s.start();
  await sleep(100);
  s.coven.finish('sess-1');
  await s.answered(row.id);
  await second.bridge.settled();
  assert.deepEqual(s.node.claims, [row.id]);
  assert.equal(s.coven.sessions.size, 1, 'no second launch');
  assert.equal(s.replies(row.id).length, 1);
  // and a third start does nothing more
  second.stop();
  const third = await s.start();
  await sleep(150);
  await third.bridge.settled();
  assert.equal(s.replies(row.id).length, 1);
  assert.equal(s.coven.sessions.size, 1);
});

test('a launch whose answer was lost is found by its title, not launched again', async (t) => {
  const s = await stage(t, { rows: [{ claimed: true, text: 'launched before a crash' }] });
  const [row] = s.node.rows;
  // a bridge claimed it and sent the launch, then died before journaling the session
  new Journal(s.journalFile).set(row.id, { phase: 'launching', attempts: 1 });
  const before = await new CovenClient({ endpoint: s.coven.endpoint }).launch({
    projectRoot: PROJECT,
    harness: 'hanecho',
    prompt: 'x',
    title: `[han:${row.id}] launched before a crash`,
  });
  await s.start();
  await s.answered(row.id);
  assert.equal(s.coven.sessions.size, 1);
  assert.match(s.replies(row.id)[0].text, new RegExp(`coven:session:${before.id}`));
  assert.deepEqual(s.node.claims, [], 'already claimed: not claimed again');
});

test("the sender's deadline stops the session", async (t) => {
  const s = await stage(t, { rows: [{ text: 'SLOW forever', deadline: Math.floor(Date.now() / 1000) + 1 }] });
  await s.start();
  const [row] = s.node.rows;
  await s.answered(row.id);
  const text = s.replies(row.id)[0].text;
  assert.match(text, /deadline passed/);
  assert.match(text, /Stopped in Coven \(killed\)/);
  assert.ok(s.coven.calls().includes('POST /api/v1/sessions/sess-1/kill'));
});

test('losing Coven mid-run ends with a last answer after the grace period', async (t) => {
  const s = await stage(t, { rows: [{ text: 'SLOW then gone' }] });
  await s.start();
  const [row] = s.node.rows;
  await until('the session', () => s.coven.sessions.size === 1);
  await s.coven.close();
  await s.answered(row.id);
  assert.match(s.replies(row.id)[0].text, /^Lost contact with Coven while it worked on this/);
  assert.match(s.replies(row.id)[0].text, /coven:session:sess-1/);
});

test('at most maxConcurrent requests are claimed at a time; the rest wait unclaimed', async (t) => {
  const s = await stage(t, { rows: [{ text: 'SLOW a' }, { text: 'SLOW b' }, { text: 'SLOW c' }], bridge: { maxConcurrent: 2 } });
  await s.start();
  await until('two sessions', () => s.coven.sessions.size === 2);
  await sleep(100);
  assert.equal(s.node.claims.length, 2);
  assert.equal(s.node.rows[2].claimed, false);
  s.coven.finish('sess-1');
  await until('the third claimed', () => s.node.claims.length === 3);
  s.coven.finish('sess-2');
  await until('the third session', () => s.coven.sessions.size === 3);
  s.coven.finish('sess-3');
  for (const r of s.node.rows) await s.answered(r.id);
});
