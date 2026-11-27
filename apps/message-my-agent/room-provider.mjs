import { createHash } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';
import process from 'node:process';

// For dedicated repositories with exclusively broker-managed han/* refs. A's
// working ref is mutable only by fast-forward. B has no update-ref operation:
// its one CREATE at han/room-<room> permanently pins that room's approved SHA,
// including across retries/reassignments. Only that create-only ref can be a PR
// head. Never open a reviewable PR on a ref still writable by a builder.
const origin = 'https://api.github.com';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const oid = /^[0-9a-f]{40}$/;
const digest = /^[0-9a-f]{64}$/;
const maxFile = 128 * 1024, maxBytes = 1024 * 1024, maxFiles = 128, maxEntries = 512;
const positive = n => Number.isSafeInteger(n) && n > 0;
const matches = (value, regex) => typeof value === 'string' && regex.test(value);
const check = (condition, message) => { if (!condition) throw new Error(`Provider denied: ${message}`); };
const unavailable = () => Object.assign(new Error('Provider unavailable: retry the same guarded assignment'), {retryable:true});
const hash = (alg, value) => createHash(alg).update(value).digest('hex');
const blobHash = bytes => createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
const stageRef = job => `han/build-${job.room}`;
const plain = s => typeof s === 'string' && s.length > 0 && s.length <= 256 && !/[\x00-\x1f\x7f]/.test(s);
const fields = ['room', 'role', 'owner', 'repository', 'repoId', 'baseRef', 'base', 'policyVersion', 'providerPrincipalId'];

function pathOK(path) {
  if (typeof path !== 'string' || !path.length || path.length > 240) return false;
  const parts = path.split('/');
  return parts.length <= 16 && parts.every(p => /^[A-Za-z0-9._-]{1,100}$/.test(p) && p !== '.' && p !== '..' &&
    !p.endsWith('.') && !/^(?:\.git|con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p));
}
function baseOK(ref) {
  return pathOK(ref) && !/^han\//i.test(ref) && !ref.includes('..') && ref.split('/').every(p => !p.startsWith('.') && !p.endsWith('.lock') && !p.startsWith('-'));
}
function writable(path) {
  return pathOK(path) && path.split('/').every(p => !/^\.(?:github|git.*|lfsconfig)$/i.test(p));
}
function textOK(content) {
  return typeof content === 'string' && content.isWellFormed() && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(content) &&
    !content.startsWith('version https://git-lfs.github.com/spec/');
}
function approved(job) {
  for (const [role, evidence, decision] of [['tester', job.test, 'passed'], ['reviewer', job.review, 'approved']]) {
    check(evidence?.role === role && evidence[decision] === true && plain(evidence.owner) && matches(evidence.evidenceDigest, digest) &&
      ['room', 'repository', 'repoId', 'task', 'attempt', 'base', 'head', 'requirementDigest'].every(k => evidence[k] === job[k]), 'missing current test/review');
  }
  check(job.review.owner === job.owner && job.test.owner !== job.owner, 'cross-owner review required');
}
async function tokenFrom(path) {
  check(typeof path === 'string' && isAbsolute(path) && resolve(path) === path, 'invalid local vault path');
  let file;
  try {
    // Live vaults require a POSIX filesystem enforcing Unix mode bits and
    // trusted root/broker UIDs. Walk root-first: each previously checked parent
    // prevents another UID from exchanging its child. A sticky system temp
    // directory is allowed only *above* a verified, non-replaceable directory.
    const uid = process.geteuid?.();
    check(Number.isSafeInteger(uid) && uid >= 0 && constants.O_NOFOLLOW && constants.O_NONBLOCK, 'unsupported vault filesystem');
    const dirs = [];
    for (let d = dirname(path); ; d = dirname(d)) {
      dirs.push(d);
      if (d === dirname(d)) break;
    }
    for (const d of dirs.reverse()) {
      const st = await lstat(d);
      check(st.isDirectory() && (st.uid === 0 || st.uid === uid) && ((st.mode & 0o022) === 0 ||
        (d !== dirname(path) && st.uid === 0 && (st.mode & 0o1000) !== 0)), 'replaceable vault directory');
    }
    const safe = st => st.isFile() && st.uid === uid && (st.mode & 0o7777) === 0o600 &&
      st.nlink === 1 && st.size > 0 && st.size <= 4096;
    const entry = await lstat(path);
    check(safe(entry), 'invalid vault file');
    file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = await file.stat();
    check(safe(stat) && stat.dev === entry.dev && stat.ino === entry.ino, 'invalid vault descriptor');
    const bytes = Buffer.alloc(4097);
    const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
    const token = bytes.toString('utf8', 0, bytesRead).trim();
    check(bytesRead === stat.size && /^[A-Za-z0-9_.-]+$/.test(token), 'invalid token');
    return token;
  } catch { throw new Error('Provider denied: broker credential unavailable'); }
  finally { await file?.close(); }
}
async function boundedJson(response, limit) {
  const parts = []; let n = 0;
  check(response.body, 'missing GitHub response body');
  try {
    for await (const part of response.body) {
      n += part.length;
      if (n > limit) break;
      parts.push(part);
    }
  } catch { throw unavailable(); }
  check(n <= limit, 'oversized GitHub response');
  try { return JSON.parse(Buffer.concat(parts, n).toString('utf8')); }
  catch { throw new Error('Provider denied: invalid GitHub response'); }
}
function changesFor(changes) {
  check(Array.isArray(changes) && changes.length > 0 && changes.length <= maxFiles, 'invalid change count');
  const seen = new Set(); let size = 0;
  return changes.map(({path, content}) => {
    check(writable(path) && !seen.has(path.toLowerCase()), 'unsafe or repeated change path');
    seen.add(path.toLowerCase());
    if (content !== null) {
      check(typeof content === 'string' && content.length <= maxFile && textOK(content), 'invalid change text');
      const bytes = Buffer.byteLength(content); size += bytes;
      check(bytes <= maxFile && size <= maxBytes, 'oversized changes');
    }
    return {path, content};
  }).sort((a,b) => a.path < b.path ? -1 : 1);
}

// guard is supplied by the authenticated host controller for exactly this job.
// No provider API, credential, callback or receipt is included in worker input.
export function providerFor(policy, guard) {
  check(typeof guard === 'function', 'live assignment guard required');
  async function session(job, roles) {
    check(job && policy && roles.includes(job.role) && fields.every(k => policy[k] === job[k]), 'role or grant mismatch');
    check(matches(job.room, uuid) && matches(job.task, uuid) && positive(job.attempt) && positive(job.revision) && plain(job.owner) && plain(job.policyVersion) &&
      positive(job.repoId) && positive(job.providerPrincipalId) && matches(job.repository, /^[a-z0-9][a-z0-9-]*\/[a-z0-9_.-]+$/) &&
      !['.','..'].includes(job.repository.split('/')[1]) && baseOK(job.baseRef) && job.branch === `han/room-${job.room}` && matches(job.base, oid) &&
      (job.head === null ? job.role === 'builder' : matches(job.head, oid) && job.head !== job.base) && matches(job.requirementDigest, digest) &&
      typeof job.requirement === 'string' && hash('sha256', job.requirement) === job.requirementDigest, 'invalid handoff');
    if (job.role === 'publisher') approved(job);
    async function authorize() {
      await guard();
      check(positive(policy.expiresAt) && Date.now() < policy.expiresAt, 'expired grant');
    }
    await authorize();
    const token = await tokenFrom(policy.providerTokenFile);
    async function api(path, {method = 'GET', body, missing = false, limit = 1024 * 1024} = {}) {
      await authorize();
      let r;
      try {
        r = await fetch(origin + path, {method, redirect:'error', signal:AbortSignal.timeout(15000),
          headers:{'Accept':'application/vnd.github+json','User-Agent':'HAN-room-broker','X-GitHub-Api-Version':'2022-11-28',
            Authorization:`Bearer ${token}`, ...(body && {'Content-Type':'application/json'})}, ...(body && {body:JSON.stringify(body)})});
      } catch { throw unavailable(); }
      if (!r.ok) {
        await r.body?.cancel().catch(() => {});
        if (missing && r.status === 404) return null;
        if (r.status >= 500 || r.status === 408 || r.status === 429 ||
            (r.status === 403 && (r.headers.get('x-ratelimit-remaining') === '0' || r.headers.has('retry-after')))) throw unavailable();
        throw new Error(`Provider denied: GitHub HTTP ${r.status}`);
      }
      return boundedJson(r, limit);
    }
    const principal = await api('/user');
    check(principal.id === job.providerPrincipalId, 'unexpected broker principal');
    const info = await api(`/repos/${job.repository}`);
    check(info.id === job.repoId && info.full_name?.toLowerCase() === job.repository && info.archived === false && info.disabled === false, 'repository identity mismatch or disabled');
    // Address every subsequent object/ref/write by immutable repository ID. No
    // following a rename redirect, or resolving owner/name again for mutations.
    const repo = (path, opts) => api(`/repositories/${job.repoId}${path}`, opts);
    async function automationOff() {
      check((await repo('/actions/permissions')).enabled === false, 'GitHub Actions must be disabled');
    }
    function noCredential(content) {
      // Exact local vault marker also must not be carried by a path or a change.
      check(!content.includes(token), 'credential-bearing text');
    }
    const ref = async name => {
      const r = await repo('/git/ref/heads/' + name.split('/').map(encodeURIComponent).join('/'), {missing:true});
      if (r === null) return null;
      check(r.ref === `refs/heads/${name}` && r.object?.type === 'commit' && matches(r.object.sha, oid), 'inexact ref');
      return r.object.sha;
    };
    async function base() { check(await ref(job.baseRef) === job.base, 'base moved'); }
    async function pulls(name) {
      // All states, no base filter: a closed/draft/wrong-base predecessor is a
      // conflict, not permission to create another PR. Two results suffice to deny.
      const rows = await repo(`/pulls?state=all&per_page=2&head=${encodeURIComponent(job.repository.split('/')[0] + ':' + name)}`);
      check(Array.isArray(rows) && rows.length <= 1, 'ambiguous PR history');
      return rows[0];
    }
    async function commit(sha) {
      const c = await repo(`/git/commits/${sha}`);
      check(c.sha === sha && matches(c.tree?.sha, oid), 'wrong commit');
      return c;
    }
    async function manifest(sha) {
      const c = await commit(sha);
      const tree = await repo(`/git/trees/${c.tree.sha}?recursive=1`);
      check(tree.sha === c.tree.sha && tree.truncated === false && Array.isArray(tree.tree) && tree.tree.length <= maxEntries, 'unsafe or incomplete tree');
      const names = new Set(), dirs = new Set(), files = new Map(); let total = 0;
      for (const e of tree.tree) {
        if (typeof e?.path === 'string') noCredential(e.path);
        check(pathOK(e.path) && !names.has(e.path.toLowerCase()) && matches(e.sha, oid), 'unsafe tree path');
        check(!/^\.github\/workflows(?:\/|$)/i.test(e.path), 'workflow-enabled repository');
        names.add(e.path.toLowerCase());
        if (e.type === 'tree' && e.mode === '040000') dirs.add(e.path);
        else {
          check(e.type === 'blob' && e.mode === '100644' && Number.isSafeInteger(e.size) && e.size >= 0 && e.size <= maxFile, 'unsupported blob');
          total += e.size; files.set(e.path, e);
        }
      }
      check(files.size <= maxFiles && total <= maxBytes, 'oversized tree');
      for (const path of [...dirs, ...files.keys()]) {
        const slash = path.lastIndexOf('/');
        check(slash === -1 || dirs.has(path.slice(0,slash)), 'incomplete tree hierarchy');
      }
      return {tree:c.tree.sha, files};
    }
    async function snapshot(tree) {
      const files = [];
      for (const [path, {sha, size}] of tree.files) {
        const b = await repo(`/git/blobs/${sha}`, {limit:2 * maxFile + 4096});
        check(b.sha === sha && b.size === size && b.encoding === 'base64' && typeof b.content === 'string', 'invalid blob response');
        const data = Buffer.from(b.content, 'base64');
        check(data.length === size && blobHash(data) === sha && isUtf8(data), 'invalid blob identity or encoding');
        const content = data.toString('utf8');
        check(textOK(content), 'binary text'); noCredential(content);
        files.push({path, content});
      }
      return files;
    }
    const message = () => 'HAN candidate ' + hash('sha256', JSON.stringify([job.owner, job.room, job.repository, job.repoId, job.branch, job.baseRef,
      job.base, job.head, job.task, job.attempt, job.requirementDigest, job.policyVersion, job.providerPrincipalId]));
    async function ours(sha) {
      const c = await commit(sha);
      return c.message === message() && c.parents?.length === 1 && c.parents[0].sha === (job.head ?? job.base);
    }
    // Reread after success, conflicts and ambiguous transport failures alike.
    // Never reissue a mutation in this invocation, and never recover on a stale grant.
    async function reconcile(mutate, observe) {
      let error;
      try { await mutate(); } catch (e) { error = e; }
      await authorize();
      const value = await observe();
      if (value) return value;
      // A successful write may not be visible to a subsequent read yet. Retry
      // only via the whole operation (new guard, current refs, all-state history).
      throw error ?? unavailable();
    }
    function receipt(operation, targetRef, head, more) {
      return {...Object.fromEntries([...fields, 'task','attempt','branch','requirementDigest','revision'].map(k=>[k,job[k]])),
        operation, targetRef, head, at:Date.now(), ...more};
    }
    return {authorize, repo, ref, base, pulls, manifest, snapshot, message, ours, reconcile, receipt, automationOff, noCredential};
  }
  return Object.freeze({
    async snapshot(job, select) {
      check(select === undefined || (select === 'base' && job.role === 'reviewer'), 'invalid snapshot selector');
      const s = await session(job, ['builder','tester','reviewer']);
      await s.base();
      const current = await s.ref(stageRef(job));
      check(current === job.head || (job.role === 'builder' && current && await s.ours(current)), 'candidate ref moved');
      const files = await s.snapshot(await s.manifest(select === 'base' ? job.base : job.head ?? job.base));
      await s.base();
      check(await s.ref(stageRef(job)) === current, 'working ref changed during snapshot'); await s.authorize();
      return files;
    },
    async push(job, input) {
      const changes = changesFor(input);
      const s = await session(job, ['builder']);
      const target = stageRef(job);
      async function writableRef() {
        await s.automationOff(); await s.base();
        check(!await s.ref(job.branch) && !await s.pulls(job.branch) && !await s.pulls(target), 'room already published');
        return s.ref(target);
      }
      const before = await writableRef();
      check(before === job.head || (before && await s.ours(before)), 'unexpected working head');
      const parent = job.head ?? job.base;
      const manifest = await s.manifest(parent);
      // Validate the actual parent contents even if push is called without a prior snapshot.
      const files = new Map((await s.snapshot(manifest)).map(f => [f.path, f.content]));
      if (parent !== job.base) await s.manifest(job.base);
      const entries = [];
      for (const {path, content} of changes) {
        s.noCredential(path);
        if (content === null) {
          check(files.delete(path), 'nonexistent deletion');
          entries.push({path,mode:'100644',type:'blob',sha:null});
        } else if (files.get(path) !== content) {
          s.noCredential(content);
          files.set(path,content); entries.push({path,mode:'100644',type:'blob',content});
        }
      }
      check(entries.length && files.size <= maxFiles, 'empty or oversized candidate');
      let total = 0; const names = new Map();
      for (const [path, content] of files) {
        total += Buffer.byteLength(content);
        for (let i = 0; i < path.length; i++) {
          if (path[i] !== '/' && i !== path.length-1) continue;
          const part = path.slice(0,path[i] === '/' ? i : i+1), lower = part.toLowerCase();
          check(!names.has(lower) || names.get(lower) === part, 'case alias in candidate');
          check(part === path || !files.has(part), 'file/directory collision');
          names.set(lower,part);
        }
      }
      check(total <= maxBytes && names.size <= maxEntries, 'oversized candidate');
      const tree = await s.repo('/git/trees', {method:'POST',body:{base_tree:manifest.tree,tree:entries}});
      check(matches(tree.sha,oid) && tree.sha !== manifest.tree, 'invalid candidate tree');
      // Stable bytes, including metadata, so concurrent and restarted identical
      // operations create the same Git object, not sibling commits with new clocks.
      const actor = {name:'HAN broker',email:'han-broker@users.noreply.github.com',date:'2000-01-01T00:00:00Z'};
      const c = await s.repo('/git/commits', {method:'POST',body:{message:s.message(),parents:[parent],tree:tree.sha,author:actor,committer:actor}});
      check(matches(c.sha,oid) && c.tree?.sha === tree.sha && c.message === s.message() && c.parents?.length === 1 && c.parents[0].sha === parent, 'unexpected candidate commit');
      const head = c.sha, result = await s.manifest(head);
      check(result.tree === tree.sha && result.files.size === files.size && [...files].every(([path, content]) =>
        result.files.get(path)?.sha === blobHash(Buffer.from(content))), 'candidate tree differs from requested changes');
      const current = await writableRef();
      if (current !== head) {
        check(current === job.head, 'working head conflict');
        await s.reconcile(() => current === null
          ? s.repo('/git/refs',{method:'POST',body:{ref:`refs/heads/${target}`,sha:head}})
          : s.repo(`/git/refs/heads/${target}`,{method:'PATCH',body:{sha:head,force:false}}), async () => await s.ref(target) === head);
      }
      await s.base(); await s.authorize();
      return {head,receipt:s.receipt('push',target,head,{tree:tree.sha,parent})};
    },
    async publish(job) {
      const s = await session(job, ['publisher']), target = job.branch, staging = stageRef(job);
      async function ready() {
        await s.automationOff(); await s.base();
        check(await s.ref(staging) === job.head && !await s.pulls(staging), 'working ref moved or exposed as PR');
      }
      function valid(pr) {
        check(pr.state === 'open' && pr.draft === false && pr.merged_at === null && positive(pr.number) &&
          pr.head?.repo?.id === job.repoId && pr.base?.repo?.id === job.repoId && pr.head.repo.full_name?.toLowerCase() === job.repository &&
          pr.base.repo.full_name?.toLowerCase() === job.repository && pr.head.ref === target && pr.base.ref === job.baseRef &&
          pr.head.sha === job.head && pr.base.sha === job.base && pr.html_url === `https://github.com/${job.repository}/pull/${pr.number}`, 'nonmatching PR history');
        return pr;
      }
      await ready();
      await s.manifest(job.base); await s.manifest(job.head);
      const existing = await s.pulls(target);
      if (existing) valid(existing);
      const pinned = await s.ref(target);
      if (pinned === null) {
        check(!existing, 'publication ref missing for existing PR'); await ready();
        await s.reconcile(() => s.repo('/git/refs',{method:'POST',body:{ref:`refs/heads/${target}`,sha:job.head}}), async () => await s.ref(target) === job.head);
      } else check(pinned === job.head, 'publication ref conflict');
      await ready();
      check(await s.ref(target) === job.head, 'publication head moved');
      let pr = await s.pulls(target);
      if (!pr) {
        check(!existing, 'PR disappeared');
        pr = await s.reconcile(() => s.repo('/pulls',{method:'POST',body:{head:target,base:job.baseRef,title:`HAN reviewed task ${job.task}`,
          body:`Room ${job.room}; approved commit ${job.head}; requirement ${job.requirementDigest}.`,draft:false,maintainer_can_modify:false}}), () => s.pulls(target));
      }
      valid(pr); await ready();
      check(await s.ref(target) === job.head, 'publication head moved'); await s.authorize();
      const url = pr.html_url;
      return {head:job.head,url,receipt:s.receipt('publish',target,job.head,{url,prNumber:pr.number})};
    }
  });
}
