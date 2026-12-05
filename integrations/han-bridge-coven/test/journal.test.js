import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { Journal } from '../src/journal.js';

test('the journal survives a restart and admits one bridge at a time', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'han-bridge-journal-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'bridges', 'coven.journal.json');

  const release = await Journal.lock(file);
  await assert.rejects(Journal.lock(file, { waitMs: 100 }), /another bridge/);
  new Journal(file).set('m1', { phase: 'started', session: 's1' });
  assert.deepEqual(
    (({ phase, session }) => ({ phase, session }))(new Journal(file).get('m1')),
    { phase: 'started', session: 's1' },
  );
  release();

  // a lock left by a process that is gone is taken over
  fs.writeFileSync(`${file}.lock`, '2147483646');
  const again = await Journal.lock(file, { waitMs: 100 });
  again();
  assert.equal(fs.existsSync(`${file}.lock`), false);
});
