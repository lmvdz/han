// What this bridge has taken in hand, kept across restarts: a request is journaled before it is claimed, so a claim
// whose answer was lost (or a bridge that died mid-run) is found again by id instead of being run twice.
//
// Entry per HAN message id: { phase, attempts, session?, at, progressAt?, note? } where phase is
//   claiming  journaled, the claim sent (its answer may not have arrived)
//   claimed   the node took the claim; no Coven session yet
//   launching a session launch was sent (its answer may not have arrived)
//   started   a Coven session runs it (`session`)
//   done      answered (or found to be another's); never acted on again

import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const KEEP_DONE_MS = 30 * 24 * 3600 * 1000;

export class Journal {
  #file;
  #entries;

  /**
   * Takes `<file>.lock` for this process: one bridge per journal, or two would each take the other's claims for
   * their own. Waits up to `waitMs` for an earlier holder to exit (a restart), then throws. Returns the release.
   */
  static async lock(file, { waitMs = 10000 } = {}) {
    const lockFile = `${file}.lock`;
    fs.mkdirSync(path.dirname(lockFile), { recursive: true });
    const end = Date.now() + waitMs;
    for (;;) {
      try {
        fs.writeFileSync(lockFile, String(process.pid), { flag: 'wx' });
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        const holder = Number(fs.readFileSync(lockFile, 'utf8').trim());
        if (holder > 0 && !alive(holder)) {
          fs.rmSync(lockFile, { force: true });
          continue;
        }
        if (Date.now() > end) throw new Error(`another bridge (pid ${holder || '?'}) holds ${lockFile}`);
        await sleep(200);
      }
    }
    return () => {
      try {
        if (fs.readFileSync(lockFile, 'utf8').trim() === String(process.pid)) fs.rmSync(lockFile);
      } catch {
        // gone already
      }
    };
  }

  /** `file` null keeps the journal in memory only (tests). */
  constructor(file) {
    this.#file = file;
    this.#entries = {};
    if (file) {
      try {
        this.#entries = JSON.parse(fs.readFileSync(file, 'utf8')).entries ?? {};
      } catch (e) {
        if (e.code !== 'ENOENT') throw new Error(`the bridge journal ${file} is unreadable: ${e.message}`);
      }
    }
  }

  get(id) {
    return this.#entries[id];
  }

  /** Merges `patch` into the entry and writes the journal before returning. */
  set(id, patch, now = Date.now()) {
    this.#entries[id] = { ...this.#entries[id], ...patch, at: now };
    this.#prune(now);
    this.#save();
    return this.#entries[id];
  }

  entries() {
    return { ...this.#entries };
  }

  #prune(now) {
    for (const [id, e] of Object.entries(this.#entries)) {
      if (e.phase === 'done' && now - e.at > KEEP_DONE_MS) delete this.#entries[id];
    }
  }

  #save() {
    if (!this.#file) return;
    fs.mkdirSync(path.dirname(this.#file), { recursive: true });
    const tmp = `${this.#file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, entries: this.#entries }, null, 1));
    fs.renameSync(tmp, this.#file);
  }
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}
