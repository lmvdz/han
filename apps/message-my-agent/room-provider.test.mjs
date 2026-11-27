import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { providerFor as liveProvider } from './room-provider.mjs';

// Windows cannot verify a Unix owner/mode. Test the real adapter's denial
// separately; simulate only POSIX vault metadata for the remaining protocol
// tests, which still exercise auth, Git operations, races and failure recovery.
// Hooks apply only to the test module URL; no injectable live vault override.
let providerFor = liveProvider;
if (process.platform === 'win32') {
  const url = new URL('./room-provider.mjs?synthetic-posix-vault',import.meta.url).href;
  const substitutes = {
    'node:process':'export default {geteuid:()=>101}',
    'node:fs':'export const constants={O_RDONLY:0,O_NOFOLLOW:1,O_NONBLOCK:2}',
    'node:fs/promises':`
      import * as fs from 'node:fs/promises';
      function metadata(s) {
        return {uid:101,mode:s.isDirectory()?0o700:0o600,size:s.size,nlink:1,ino:s.ino,dev:s.dev,
          isDirectory:()=>s.isDirectory(),isFile:()=>s.isFile()};
      }
      export async function lstat(path){return metadata(await fs.lstat(path));}
      export async function open(path){
        const f=await fs.open(path,'r');
        return {stat:async()=>metadata(await f.stat()),close:()=>f.close(),read:(...args)=>f.read(...args)};
      }`,
  };
  const hooks = registerHooks({resolve(specifier,context,next) {
    if (context.parentURL === url && Object.hasOwn(substitutes,specifier)) return {
      url:'data:text/javascript,' + encodeURIComponent(substitutes[specifier]),shortCircuit:true
    };
    return next(specifier,context);
  }});
  try { ({providerFor} = await import(url)); } finally { hooks.deregister(); }
}

// Only in-process GitHub fixtures and two disposable local credential files.
// Unrecognised requests fail; nothing falls through to the network.
const hash = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const room = 'fa578540-1503-4da7-86e3-5594af3b360b', task = 'afb27869-b301-4786-b817-18726ead6499';
const base = 'b'.repeat(40), stage = `han/build-${room}`, branch = `han/room-${room}`;
const marker = {a:'synthetic-vault-fixture-only-a', b:'synthetic-vault-fixture-only-b'};
const repository = 'unit/sandbox', repoId = 31, requirement = 'Return the exact required text.';
const common = {room, task, attempt:1, revision:1, policyVersion:'v1', repository, repoId, branch, baseRef:'main', base,
  requirement,requirementDigest:hash('sha256',requirement)};
const edit = [{path:'feature.txt',content:'updated\n'}];

async function fixture(t) {
  const dir = await mkdtemp(join(await realpath(tmpdir()),'han-broker-')); t.after(()=>rm(dir,{force:true,recursive:true}));
  for (const who of ['a','b']) await writeFile(join(dir,who), marker[who], {mode:0o600,flag:'wx'});
  const r = {refs:new Map([['main',base]]), pulls:[], calls:[], trees:new Map(), blobs:new Map(), commits:new Map(), enabled:false,
    repoInfo:{id:repoId,full_name:repository,archived:false,disabled:false}, live:true};
  function blob(path, bytes) {
    bytes = Buffer.from(bytes);
    const sha = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
    r.blobs.set(sha, {sha,size:bytes.length,encoding:'base64',content:bytes.toString('base64')});
    return {path,mode:'100644',type:'blob',sha,size:bytes.length};
  }
  function tree(entries) {
    const sha = hash('sha1', JSON.stringify(entries));
    r.trees.set(sha,{sha,truncated:false,tree:entries}); return {sha};
  }
  const initial = tree([blob('feature.txt','before\n')]);
  r.commits.set(base, {sha:base,tree:initial,parents:[],message:'Base'});
  let errors = [];
  t.after(()=>assert.deepEqual(errors,[]));
  t.mock.method(globalThis,'fetch',async (url, options) => {
    const {origin,pathname,searchParams:q} = new URL(url);
    const {method, headers} = options;
    const body = options.body && JSON.parse(options.body);
    const path = pathname.replace(`/repositories/${repoId}`, '');
    const token = headers.Authorization.slice('Bearer '.length);
    const principal = token === marker.a ? 11 : token === marker.b ? 12 : null;
    const call = {path,method,body,principal}; r.calls.push(call);
    let response;
    try {
      assert.equal(origin,'https://api.github.com'); assert.equal(options.redirect,'error'); assert.ok(principal);
      if (path !== '/user' && path !== `/repos/${repository}`) assert.ok(pathname.startsWith(`/repositories/${repoId}/`));
      if (method === 'GET' && path === '/user') response = {id:r.principal ?? principal};
      else if (method === 'GET' && path === `/repos/${repository}`) response = r.repoInfo;
      else if (method === 'GET' && path === '/actions/permissions') response = {enabled:r.enabled};
      else if (method === 'GET' && path.startsWith('/git/ref/heads/')) {
        const name = path.slice('/git/ref/heads/'.length), sha = r.refs.get(name);
        response = sha ? {ref:'refs/heads/' + name, object:{type:'commit',sha}} : null;
      } else if (method === 'GET' && path.startsWith('/git/commits/')) response = r.commits.get(path.split('/').pop());
      else if (method === 'GET' && path.startsWith('/git/trees/')) {
        assert.equal(q.get('recursive'),'1'); response = r.trees.get(path.split('/').pop());
      } else if (method === 'GET' && path.startsWith('/git/blobs/')) response = r.blobs.get(path.split('/').pop());
      else if (method === 'GET' && path === '/pulls') {
        assert.equal(q.get('state'),'all'); assert.equal(q.get('per_page'),'2'); assert.equal(q.has('base'),false);
        const name = q.get('head').split(':'); assert.equal(name[0],'unit');
        response = r.pulls.filter(p => p.head.ref === name[1]).slice(0,2);
      } else if (method === 'POST' && path === '/git/trees') {
        assert.equal(principal,11);
        const files = new Map(r.trees.get(body.base_tree).tree.map(e=>[e.path,e]));
        for (const e of body.tree) {
          if (e.sha === null) files.delete(e.path); else files.set(e.path,blob(e.path,e.content));
        }
        response = tree([...files.values()]);
      } else if (method === 'POST' && path === '/git/commits') {
        assert.equal(principal,11);
        const sha = hash('sha1',JSON.stringify(body));
        response = {sha,message:body.message,tree:{sha:body.tree},parents:body.parents.map(sha=>({sha}))}; r.commits.set(sha,response);
      } else if (method === 'POST' && path === '/git/refs') {
        const name = principal === 11 ? stage : branch;
        assert.equal(body.ref,`refs/heads/${name}`);
        if (r.refs.has(name)) return Response.json({}, {status:422});
        r.refs.set(name,body.sha); response = {};
      } else if (method === 'PATCH' && path === `/git/refs/heads/${stage}`) {
        assert.equal(principal,11); assert.equal(body.force,false);
        if (r.commits.get(body.sha).parents[0].sha !== r.refs.get(stage)) return Response.json({}, {status:422});
        r.refs.set(stage,body.sha); response = {};
      } else if (method === 'POST' && path === '/pulls') {
        assert.equal(principal,12); assert.equal(body.head,branch); assert.equal(body.base,'main');
        assert.equal(body.draft,false); assert.equal(body.maintainer_can_modify,false);
        if (r.pulls.length) return Response.json({}, {status:422});
        const endpoint = name => ({ref:name,sha:r.refs.get(name),repo:{id:repoId,full_name:repository}});
        response = {number:21,state:'open',draft:false,merged_at:null,head:endpoint(branch),base:endpoint('main'),html_url:`https://github.com/${repository}/pull/21`};
        r.pulls.push(response);
      } else throw new Error(`Unexpected ${method} ${path}`);
    } catch (error) { errors.push(error.message); throw error; }
    if (r.after) await r.after(call);
    if (r.respond) {
      const replacement = r.respond(call);
      if (replacement) return replacement;
    }
    return response == null ? Response.json({message:'not found'},{status:404}) : Response.json(response,{headers:{'X-Private-Fixture':marker.b}});
  });
  function role(role, head=null) {
    const owner = ['builder','tester'].includes(role) ? 'a' : 'b', providerPrincipalId = owner === 'a' ? 11 : 12;
    const job = {...common, owner, providerPrincipalId, role, head};
    if (role === 'publisher') {
      const evidence = {room,task,attempt:1,base,head,repository,repoId,requirementDigest:job.requirementDigest,evidenceDigest:'a'.repeat(64)};
      job.test = {...evidence,role:'tester',owner:'a',passed:true};
      job.review = {...evidence,role:'reviewer',owner:'b',approved:true};
    }
    const policy = {...job,providerTokenFile:join(dir,owner),expiresAt:Date.now()+60000};
    const broker = providerFor(policy, async()=>{ if (!r.live) throw new Error('grant revoked'); });
    return {job,policy,broker};
  }
  return {r,role,blob,initial:r.trees.get(initial.sha)};
}
const writes = r => r.calls.filter(c=>c.method !== 'GET');
async function build(f, input=edit) {
  const builder = f.role('builder'); return builder.broker.push(builder.job,input);
}

test('live vault rejects unsupported host or exposed, linked and replaceable credentials before provider access', async t => {
  const f = await fixture(t), {policy,job} = f.role('builder'), broker = liveProvider(policy,async()=>{});
  const token = policy.providerTokenFile, dir = dirname(token);
  const denied = async path => {
    policy.providerTokenFile = path;
    await assert.rejects(broker.snapshot(job),/broker credential unavailable/);
    assert.equal(f.r.calls.length,0);
  };
  if (process.platform === 'win32') { await denied(token); return; }
  await chmod(token,0o644); await denied(token); await chmod(token,0o600);
  await symlink(token,join(dir,'sym')); await denied(join(dir,'sym'));
  await link(token,join(dir,'link')); await denied(token); await rm(join(dir,'link'));
  const nested = join(dir,'nested');
  await mkdir(nested,{mode:0o700}); await writeFile(join(nested,'token'),marker.a,{mode:0o600});
  await symlink(nested,join(dir,'alias')); await denied(join(dir,'alias','token'));
  await chmod(nested,0o777); await denied(join(nested,'token'));
});

test('exact SHA snapshots and evidence, idempotent fast-forward/recovery and single immutable PR', async t => {
  const f = await fixture(t), {r} = f;
  const builder = f.role('builder');
  assert.deepEqual(await builder.broker.snapshot(builder.job),[{path:'feature.txt',content:'before\n'}]);
  // Effect persisted; client sees an ambiguous response (including the final PR POST).
  r.after = ({method,path}) => {if(method === 'POST' && ['/git/refs','/pulls'].includes(path)) throw new Error(marker.a);};
  const first = await build(f);
  assert.equal(first.receipt.targetRef,stage); assert.equal(first.receipt.providerPrincipalId,11);
  assert.equal(first.receipt.head,first.head); assert.equal(first.receipt.parent,base);
  assert.equal(first.receipt.room,room); assert.equal(first.receipt.requirementDigest,common.requirementDigest);
  assert.equal((await build(f)).head,first.head);
  assert.equal(writes(r).filter(c=>c.path==='/git/refs').length,1);
  await assert.rejects(build(f,[{path:'feature.txt',content:'different replay'}]),/working head conflict/);
  assert.equal(r.refs.get(stage),first.head);
  const next = f.role('builder',first.head); next.job.attempt++;
  const updated = await next.broker.push(next.job,[{path:'feature.txt',content:null},{path:'new.txt',content:'fixed'}]);
  assert.notEqual(updated.head,first.head); assert.equal(updated.receipt.parent,first.head);
  const tester = f.role('tester',updated.head), reviewer = f.role('reviewer',updated.head);
  assert.deepEqual(await tester.broker.snapshot(tester.job),[{path:'new.txt',content:'fixed'}]);
  assert.deepEqual(await reviewer.broker.snapshot(reviewer.job,'base'),[{path:'feature.txt',content:'before\n'}]);
  assert.deepEqual(await reviewer.broker.snapshot(reviewer.job),[{path:'new.txt',content:'fixed'}]);
  const publisher = f.role('publisher',updated.head);
  const [a,b] = await Promise.all([publisher.broker.publish(publisher.job),publisher.broker.publish(publisher.job)]);
  assert.equal(a.url,`https://github.com/${repository}/pull/21`); assert.equal(a.url,b.url); assert.equal(r.pulls.length,1);
  assert.equal(a.receipt.targetRef,branch); assert.equal(a.receipt.prNumber,21); assert.equal(a.receipt.providerPrincipalId,12);
  assert.equal(a.receipt.head,updated.head); assert.equal(r.refs.get(branch),updated.head); assert.equal(r.refs.get('main'),base);
  const before = writes(r).length;
  assert.equal((await publisher.broker.publish(publisher.job)).head,updated.head);
  await assert.rejects(build(f),/already published/); assert.equal(writes(r).length,before);
  for (const secret of Object.values(marker)) assert.ok(!JSON.stringify([a,b,first,updated]).includes(secret));
});

test('role/ref/principal/grant checks are broker-side, before provider effects', async t => {
  const {role,r} = await fixture(t), builder = role('builder');
  for (const patch of [{role:'publisher'}, {owner:'b'}, {room:task}, {branch:'main'}, {repoId:44}, {repository:'unit/other'},
    {baseRef:'other'}, {base:'e'.repeat(40)}, {providerPrincipalId:12}, {policyVersion:'another'}, {requirement:'different'}]) {
    await assert.rejects(builder.broker.push({...builder.job,...patch},edit));
  }
  const head = 'a'.repeat(40);
  for (const name of ['tester','reviewer','publisher']) {
    const x = role(name,head); await assert.rejects(x.broker.push(x.job,edit)); assert.equal(x.broker.merge,undefined);
  }
  await assert.rejects(builder.broker.publish(builder.job));
  await assert.rejects(builder.broker.snapshot(builder.job,head));
  builder.policy.expiresAt = Date.now()-1; await assert.rejects(builder.broker.snapshot(builder.job),/expired/);
  assert.equal(r.calls.length,0);
  const fresh = role('builder'); r.live = false; await assert.rejects(fresh.broker.snapshot(fresh.job),/revoked/);
  assert.equal(r.calls.length,0); r.live = true;
  r.principal = 12; await assert.rejects(fresh.broker.push(fresh.job,edit),/principal/); r.principal = 11;
  r.repoInfo.id = 55; await assert.rejects(fresh.broker.push(fresh.job,edit),/identity/); r.repoInfo.id = repoId;
  r.enabled = true; await assert.rejects(fresh.broker.push(fresh.job,edit),/Actions/); r.enabled = false;
  r.refs.set('main',head); await assert.rejects(fresh.broker.push(fresh.job,edit),/base moved/);
  assert.equal(writes(r).length,0);
});

test('traversal, modes, aliases, workflows, malformed/binary/oversized trees fail closed', async t => {
  const {role,r,initial,blob} = await fixture(t), {broker,job} = role('builder');
  const valid = initial.tree[0];
  const fixtures = [
    [{...valid,path:'../../escape'}], [{...valid,path:'dir\\file'}], [{...valid,path:'.Git/config'}],
    [{...valid,path:'con.txt'}], [{...valid,path:'file:stream'}], [{...valid,path:'bad.'}],
    [{...valid,mode:'120000'}], [{...valid,type:'commit',mode:'160000'}], [{...valid,mode:'100755'}],
    [valid,{...valid,path:'FEATURE.txt'}], [{...valid,path:'missing/dir/file'}],
    [{...valid,path:'.GiTHub/Workflows/build.yml'}], [{...valid,size:131073}],
    [blob('binary',Buffer.from([0xff]))], [blob('nul','a\0b')], [blob('leak',marker.a)],
    [blob(marker.a,'not secret')],
    [blob('lfs','version https://git-lfs.github.com/spec/v1\noid sha256:fake')]
  ];
  for (const tree of fixtures) { initial.tree = tree; await assert.rejects(broker.snapshot(job), /Provider denied/); }
  initial.tree = [valid]; initial.truncated = true; await assert.rejects(broker.snapshot(job),/incomplete/); initial.truncated = false;
  r.blobs.get(valid.sha).content = Buffer.from('forged\n').toString('base64'); await assert.rejects(broker.snapshot(job),/identity/);
  for (const path of ['.github/workflows/x.yml','src/../x','/.env','.git/config','.gitattributes','.gitmodules','.lfsconfig','bad\\file']) {
    await assert.rejects(broker.push(job,[{path,content:'x'}]),/unsafe/);
  }
  await assert.rejects(broker.push(job,[{path:'same',content:''},{path:'SAME',content:''}]),/repeated/);
  await assert.rejects(broker.push(job,[{path:'huge',content:'x'.repeat(131073)}]),/invalid/);
  assert.equal(writes(r).length,0);
});

test('a publisher needs both current actor-bound handoffs; malformed PR history never permits create or reuse', async t => {
  const f = await fixture(t), {head} = await build(f), {r} = f;
  const {job,broker} = f.role('publisher',head);
  const before = writes(r).length;
  for (const patch of [{review:null}, {test:null}, {review:{...job.review,approved:false}}, {test:{...job.test,owner:job.owner}},
    {test:{...job.test,base:'f'.repeat(40)}}, {test:{...job.test,room:task}}, {test:{...job.test,task:room}},
    {review:{...job.review,head:'c'.repeat(40)}}, {review:{...job.review,attempt:2}}, {review:{...job.review,role:'tester'}}]) {
    await assert.rejects(broker.publish({...job,...patch}));
  }
  r.refs.set(stage,'f'.repeat(40)); await assert.rejects(broker.publish(job),/moved/); r.refs.set(stage,head);
  r.refs.set(branch,'f'.repeat(40)); await assert.rejects(broker.publish(job),/conflict/); r.refs.delete(branch);
  assert.equal(writes(r).length,before);
  await broker.publish(job); const [original] = r.pulls;
  const mutations = [{draft:true}, {state:'closed'}, {merged_at:'yesterday'}, {base:{...original.base,ref:'other'}},
    {base:{...original.base,repo:{id:72,full_name:repository}}}, {head:{...original.head,sha:'a'.repeat(40)}},
    {head:{...original.head,repo:{id:72,full_name:repository}}}, {html_url:'https://wrong.invalid/pull/21'}];
  const published = writes(r).length;
  for (const patch of mutations) { r.pulls = [{...original,...patch}]; await assert.rejects(broker.publish(job),/nonmatching/); }
  r.pulls = [original,{...original,number:22,state:'closed'}]; await assert.rejects(broker.publish(job),/ambiguous/);
  r.pulls = [{...original,head:{...original.head,ref:stage}}]; await assert.rejects(broker.publish(job),/exposed/);
  assert.equal(writes(r).length,published);
});

test('interrupted provider reads can replay without leaking transport details or mutating refs', async t => {
  const f = await fixture(t), {r} = f;
  r.after = ({path}) => { if (path === '/user') throw new Error(marker.a); };
  await assert.rejects(build(f), error => error.retryable === true && !error.message.includes(marker.a));
  delete r.after;
  for (const response of [
    Response.json({secret:marker.a},{status:429}), Response.json({secret:marker.a},{status:503}),
    new Response(new ReadableStream({start(controller) {controller.error(new Error(marker.a));}})),
  ]) {
    r.respond = c => c.path === '/user' ? response : null;
    await assert.rejects(build(f), error => error.retryable === true && !error.message.includes(marker.a));
  }
  assert.deepEqual([...r.refs],[['main',base]]);
  delete r.respond; assert.equal((await build(f)).head,r.refs.get(stage));
});

test('revocation blocks a pending ref mutation, and blocks recovery even if ambiguous mutation took effect', async t => {
  const f = await fixture(t), {r} = f;
  r.after = c => { if(c.path === '/git/commits' && c.method === 'POST') r.live = false; };
  await assert.rejects(build(f),/revoked/); assert.ok(!r.refs.has(stage));
  r.live = true; r.after = c => { if(c.path === '/git/refs' && c.method === 'POST') { r.live = false; throw new Error(marker.a); } };
  await assert.rejects(build(f),/revoked/); const head = r.refs.get(stage); assert.ok(head);
  assert.equal(r.calls.at(-1).method,'POST');
  r.live = true; delete r.after; assert.equal((await build(f)).head,head);
});

test('staging racing publication cannot substitute a later SHA as reviewable', async t => {
  const f = await fixture(t), {r} = f, {head} = await build(f);
  const publisher = f.role('publisher',head);
  r.after = c => { if(c.path === '/git/refs' && c.body?.ref === `refs/heads/${branch}`) r.refs.set(stage,'e'.repeat(40)); };
  await assert.rejects(publisher.broker.publish(publisher.job),/moved/);
  assert.equal(r.refs.get(branch),head); assert.equal(r.pulls.length,0);
  delete r.after; r.refs.set(stage,head);
  await publisher.broker.publish(publisher.job);
  assert.equal(r.pulls[0].head.sha,head);
  r.refs.set(stage,'d'.repeat(40)); assert.equal(r.refs.get(branch),head);
  await assert.rejects(publisher.broker.publish(publisher.job),/moved/);
});
