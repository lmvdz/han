// Trusted host only. The signed/local policy is loaded by the owner controller, never from stdin.
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, lstatSync, mkdirSync, openSync, realpathSync, readdirSync, readFileSync, statfsSync } from 'node:fs';
import { userInfo } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isWorkerMemory } from './room-world.mjs';

const MiB = 1024 * 1024, OUTPUT = 2 * MiB, USER = '65532:65532';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA = /^[0-9a-f]{40}$/;
// A registry/repository and a platform manifest digest. No transport prefixes, tags or short names.
const IMAGE = /^(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::[0-9]{1,5})?\/[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$/;
const BINDING = ['owner','role','room','task','attempt','repository','repoId','providerPrincipalId','baseRef','base','head','branch','requirementDigest','revision','policyVersion'];
const ENV = ['PATH=/usr/local/bin:/usr/bin:/bin', 'HOME=/work', 'TMPDIR=/work', 'LANG=C'];
const GRANT = ['owner','role','policyVersion','room','repository','repoId','providerPrincipalId','baseRef','base','image','expiresAt','maxSeconds','totalSeconds','memoryMiB','cpus'];
const pick = (o, keys) => Object.fromEntries(keys.map(k => [k,o[k]]));
const digest = value => createHash('sha256').update(value).digest('hex');
const hash = value => digest(JSON.stringify(value));
const integer = (v,min,max = Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(v) && v >= min && v <= max;
const text = (v,max) => typeof v === 'string' && !!v.trim() && v.length <= max;
const ensure = (ok,msg) => { if (!ok) throw new Error(`Sandbox denied: ${msg}`); };
const object = o => o !== null && typeof o === 'object' && !Array.isArray(o);
const exact = (o,keys) => object(o) && Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o,k));
const keyOf = j => hash([j.owner,j.role,j.room,j.task,j.attempt,...(j.seatEpoch===undefined?[]:[j.seatEpoch])]);

export function assertSandboxLimits(p) {
  ensure(object(p) && typeof p.image === 'string' && IMAGE.test(p.image), 'sandbox requires an immutable fully qualified image');
  ensure(integer(p.expiresAt,1) && integer(p.maxSeconds,1,3600) && integer(p.totalSeconds,p.maxSeconds), `policy ${p.policyVersion}: invalid seconds budget`);
  ensure(integer(p.memoryMiB,16,8192) && Number.isFinite(p.cpus) && p.cpus >= 0.01 && p.cpus <= 8 && Math.round(p.cpus*100000)/100000 === p.cpus, 'invalid CPU/memory grant');
}
export function assertSandboxPolicy(p,j) {
  ensure(object(p) && object(j), 'missing local grant or assignment');
  for (const k of ['owner','role','room','repository','repoId','providerPrincipalId','baseRef','policyVersion']) ensure(j[k] === p[k], `assignment differs from policy: ${k}`);
  ensure(['builder','tester','reviewer'].includes(p.role), 'role cannot launch a worker');
  ensure(/^[a-z][a-z0-9-]{2,23}$/.test(p.owner) && typeof p.owner === 'string' && UUID.test(p.room) && UUID.test(j.task), 'invalid owner, room or task');
  ensure(j.parentTask === undefined || (['tester','reviewer'].includes(j.role) && typeof j.parentTask === 'string' && UUID.test(j.parentTask) && j.parentTask !== j.task), 'invalid delegated parent task');
  ensure(/^[a-z0-9-]+\/[a-z0-9_.-]+$/.test(j.repository) && !['.','..'].includes(j.repository.split('/')[1]) && integer(j.repoId,1), 'invalid immutable repository');
  ensure(integer(j.providerPrincipalId,1), 'missing broker principal');
  ensure(text(j.baseRef,255) && j.branch === `han/room-${j.room}` && SHA.test(j.base) && (!Object.hasOwn(p,'base') || p.base === j.base) && (j.head === null ? j.role === 'builder' : SHA.test(j.head)), 'invalid handoff refs');
  ensure(text(j.requirement,64*1024) && digest(j.requirement) === j.requirementDigest && integer(j.attempt,1) && integer(j.revision,1), 'invalid requirement or attempt');
  assertSandboxLimits(p);
  ensure(text(p.policyVersion,256) && j.image === p.image, 'policy version or image digest');
  ensure(p.expiresAt > Date.now(),`policy ${p.policyVersion} expired`);
  ensure(typeof p.stateDir === 'string' && isAbsolute(p.stateDir), 'owner stateDir must be absolute');
}

function files(list,changes=false) {
  ensure(Array.isArray(list) && list.length <= 4096, 'file count limit');
  const seen = new Set(); let size = 0;
  for (const f of list) {
    ensure(exact(f,['path','content']) && text(f.path,1024) && !/[\x00-\x1f\x7f\\:]/.test(f.path) && f.path.split('/').every(s => s && s !== '.' && s !== '..' && s.toLowerCase() !== '.git') && !seen.has(f.path), 'unsafe or duplicate repository path');
    seen.add(f.path);
    ensure((changes && f.content === null) || (typeof f.content === 'string' && !f.content.includes('\0') && Buffer.byteLength(f.content) <= MiB), 'expected bounded text file');
    size += Buffer.byteLength(f.path) + (f.content === null ? 0 : Buffer.byteLength(f.content)); ensure(size <= 8*MiB, 'snapshot limit');
  }
  return list.map(f => ({path:f.path,content:f.content})).sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}
function payload(j,input) {
  const review = j.role === 'reviewer';
  ensure(exact(input,review ? ['job','files','baseFiles'] : ['job','files']) && object(input.job) && [...BINDING,'requirement','image','parentTask'].every(k=>input.job[k] === j[k]), 'worker input handoff mismatch');
  const job = pick(j,[...BINDING,'requirement']); // Never serialize policy, tokens or controller-only fields.
  if (j.image !== undefined) job.image = j.image;
  if (j.parentTask !== undefined) job.parentTask = j.parentTask;
  if (j.seatEpoch !== undefined) {
    ensure(Number.isSafeInteger(j.seatEpoch)&&j.seatEpoch>=2,'invalid seat epoch');
    job.seatEpoch=j.seatEpoch;
  }
  if (j.memory !== undefined) {
    ensure(isWorkerMemory(j.memory), 'invalid room evidence memory');
    job.memory=j.memory;
  }
  if (j.feedback !== undefined || (j.role === 'builder' && j.attempt > 1)) {
    const f=j.feedback;
    ensure(j.role === 'builder' && j.attempt > 1 && exact(f,['role','result','evidenceDigest']) && ['tester','reviewer'].includes(f.role) && /^[a-f0-9]{64}$/.test(f.evidenceDigest), 'invalid repair feedback');
    const result=parseResult(f.role,Buffer.from(JSON.stringify(f.result)));
    ensure(result.passed === false || result.approved === false,'expected a rejected candidate');
    job.feedback={role:f.role,result,evidenceDigest:f.evidenceDigest};
  }
  if (j.test !== undefined) {
    const t=j.test, keys=['owner','task','attempt','room','base','head','requirementDigest','repository','repoId','role','passed','evidenceDigest'];
    ensure(j.role === 'reviewer' && exact(t,keys) && t.role === 'tester' && t.passed === true && /^[0-9a-f]{64}$/.test(t.evidenceDigest) && /^[a-z][a-z0-9-]{2,23}$/.test(t.owner) && t.task === (j.parentTask ?? j.task) && ['attempt','room','base','head','requirementDigest','repository','repoId'].every(k=>t[k] === j[k]), 'invalid tester handoff');
    job.test=pick(t,keys);
  }
  const bytes = Buffer.from(JSON.stringify({job,files:files(input.files),...(review ? {baseFiles:files(input.baseFiles)} : {})}));
  ensure(bytes.length <= 24*MiB,'encoded input limit'); return {job,bytes};
}
function parseResult(role,stdout) {
  let r; try { r = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(stdout)); } catch { throw new Error('Sandbox denied: worker did not return one UTF-8 JSON result'); }
  if (role === 'builder') {
    ensure(exact(r,['changes','summary']) && text(r.summary,16384), 'invalid builder result');
    return {changes:files(r.changes,true), summary:r.summary};
  }
  if (role === 'tester') {
    ensure(exact(r,['passed','command','evidence']) && typeof r.passed === 'boolean' && text(r.command,4096) && text(r.evidence,65536), 'invalid tester result');
    return {passed:r.passed,command:r.command,evidence:r.evidence};
  }
  ensure(exact(r,['approved','findings','evidence']) && typeof r.approved === 'boolean' && Array.isArray(r.findings) && r.findings.length <= 128 && (r.approved || r.findings.length) && r.findings.every(s=>text(s,4096)) && text(r.evidence,65536), 'invalid reviewer result');
  return {approved:r.approved,findings:r.findings,evidence:r.evidence};
}

function privateDir(path) {
  const target=resolve(path), chain=[target];
  while(resolve(chain.at(-1),'..') !== chain.at(-1)) chain.push(resolve(chain.at(-1),'..'));
  for(const current of chain.reverse()) {
    let stat;
    try {stat=lstatSync(current);} catch(e) {
      if(e.code !== 'ENOENT') throw e;
      try {mkdirSync(current,{mode:0o700});} catch(race) {if(race.code !== 'EEXIST') throw race;}
      stat=lstatSync(current);
    }
    ensure(stat.isDirectory(),'state path must be directories, not symlinks');
    if(process.getuid) {
      const own=stat.uid === process.getuid();
      ensure(current === target ? own && !(stat.mode & 0o077) : (own || stat.uid === 0) && (!(stat.mode & 0o022) || (stat.mode & 0o1000)), 'state requires private owner directory and protected ancestors');
    }
  }
  return target;
}
function transaction(db,fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const value=fn(); db.exec('COMMIT'); return value; } catch (e) { db.exec('ROLLBACK'); throw e; }
}
function openLedger(p) {
  const dir=privateDir(join(privateDir(p.stateDir),'sandbox-v1')), db=new DatabaseSync(join(dir,'budget.sqlite'));
  try {
    db.exec(`PRAGMA busy_timeout=2000; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY CHECK(id=1),name TEXT NOT NULL,cap INTEGER NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS work(k TEXT PRIMARY KEY,room TEXT NOT NULL,role TEXT NOT NULL,job TEXT NOT NULL,grantHash TEXT NOT NULL,inputHash TEXT NOT NULL,
        name TEXT NOT NULL UNIQUE,phase TEXT NOT NULL CHECK(phase IN ('reserved','launched','captured','complete','aborting','blocked')),
        reserved INTEGER NOT NULL,charged INTEGER NOT NULL DEFAULT 0,cid TEXT,output TEXT) STRICT;`);
    transaction(db,()=>{
      db.prepare('INSERT OR IGNORE INTO owner VALUES(1,?,?)').run(p.owner,p.totalSeconds);
      ensure(db.prepare('SELECT name FROM owner').get().name === p.owner,'stateDir belongs to another owner');
      // A higher stale per-role grant can never reopen a reduced lifetime cap in this ledger.
      db.prepare('UPDATE owner SET cap=MIN(cap,?)').run(p.totalSeconds);
    });
    return {db,dir};
  } catch(e) {db.close(); throw e;}
}
const readRow=(db,k)=>db.prepare('SELECT * FROM work WHERE k=?').get(k);
function capacity(db,policyVersion,additional=0) {
  const {cap,used}=db.prepare(`SELECT cap,(SELECT COALESCE(SUM(CASE WHEN phase IN ('complete','blocked') THEN charged ELSE reserved END),0) FROM work) AS used FROM owner`).get();
  ensure(used+additional <= cap,`policy ${policyVersion}: owner totalSeconds limit ${cap} (committed ${used}, requested ${additional})`);
}
// A per-work SQLite writer lock survives neither process exit nor OS restart. No PID/TTL lock stealing.
function acquire(dir,k) {
  const lock=new DatabaseSync(join(dir,`lock-${k}.sqlite`));
  try { lock.exec('BEGIN IMMEDIATE'); return lock; } catch(e) {
    lock.close();
    if (e.errcode !== 5 && e.errcode !== 6) throw e;
    throw Object.assign(new Error('Sandbox busy: another controller holds this attempt'),{code:'SANDBOX_BUSY',retryable:true});
  }
}
function reserve(db,k,p,j,inputHash) {
  return transaction(db,()=>{
    const old=readRow(db,k), grantHash=hash(pick(p,GRANT));
    if (old) {
      ensure(old.job === JSON.stringify(j) && old.inputHash === inputHash && old.grantHash === grantHash, 'attempt identity, input or grant changed; no result reuse');
      capacity(db,p.policyVersion); return old;
    }
    capacity(db,p.policyVersion,p.maxSeconds);
    db.prepare(`INSERT INTO work(k,room,role,job,grantHash,inputHash,name,phase,reserved) VALUES(?,?,?,?,?,?,?,'reserved',?)`).run(k,j.room,j.role,JSON.stringify(j),grantHash,inputHash,`han-${randomBytes(24).toString('hex')}`,p.maxSeconds);
    return readRow(db,k);
  });
}

// No shell, inherited environment, user-selected executable or stderr reflected into errors/room history.
function execute(binary,argv,{env,stdin,signal,limit=MiB,timeout=10000,allow=[]}) {
  return new Promise((resolve,reject)=>{
    const child=spawn(binary,argv,{env,cwd:'/',stdio:['pipe','pipe','pipe'],signal,killSignal:'SIGKILL'});
    const chunks=[]; let size=0, failure;
    const stop=reason=>{failure=reason; child.kill('SIGKILL');};
    const timer=setTimeout(()=>stop('runtime command timed out'),timeout);
    function consume(b,keep) {size+=b.length; if (size>limit) stop('runtime output limit'); else if (keep) chunks.push(b);}
    child.stdout.on('data',b=>consume(b,true)); child.stderr.on('data',b=>consume(b,false));
    child.stdin.on('error',e=>{if(stdin?.length || e.code !== 'EPIPE') stop('runtime input failed');});
    child.on('error',()=>{failure='runtime command unavailable or cancelled';});
    child.on('close',code=>{
      clearTimeout(timer);
      if (failure || (code !== 0 && !allow.includes(code))) reject(new Error(`Sandbox denied: ${failure || `runtime command failed (exit ${code})`}`));
      else resolve({code,stdout:Buffer.concat(chunks)});
    });
    child.stdin.end(stdin);
  });
}
function systemTool(name) {
  for (const dir of ['/usr/local/bin','/usr/bin']) {
    const path=`${dir}/${name}`;
    try {
      const actual=realpathSync(path), parts=actual.split('/').filter(Boolean); let current='';
      for(const part of parts) {
        current+=`/${part}`; const stat=lstatSync(current);
        ensure(stat.uid === 0 && !(stat.mode & 0o022),'runtime path is not root-controlled');
      }
      return actual;
    } catch(e) {if(e.code !== 'ENOENT') throw e;}
  }
  throw new Error(`Sandbox denied: missing system ${name}`);
}
// runsc cannot apply SELinux process labels. Skip that label only if the kernel's own
// selinuxfs says enforcement is already off. Never write enforcement or consult a config,
// environment variable, worker argument, or getenforce on PATH. Unknown means no exemption.
function permissiveKernel() {
  const file='/sys/fs/selinux/enforce';
  try {
    const st=lstatSync(file);
    return st.isFile() && st.uid === 0 && realpathSync(file) === file && (statfsSync(file).type >>> 0) === 0xf97cff8c && readFileSync(file,'utf8') === '0';
  } catch {return false;}
}
const unlabelled=c=>c.HostConfig.SecurityOpt?.includes('label=disable') || c.Config.CreateCommand?.includes('--security-opt=label=disable');
function localRuntime(dir) {
  ensure(process.platform === 'linux' && process.getuid() !== 0,'local rootless Linux Podman + runsc required');
  const hooks=privateDir(join(dir,'empty-hooks')); ensure(!readdirSync(hooks).length,'OCI hooks not permitted');
  try {ensure(readFileSync('/proc/sys/crypto/fips_enabled','utf8').trim() === '0','implicit FIPS mounts not supported');} catch(e) {if(e.code !== 'ENOENT') throw e;}
  const {uid,homedir}=userInfo(), env={PATH:'/usr/sbin:/usr/bin:/sbin:/bin',HOME:homedir,XDG_RUNTIME_DIR:`/run/user/${uid}`,CONTAINERS_CONF:'/dev/null',LANG:'C'};
  const podman=systemTool('podman'), runsc=systemTool('runsc');
  const global=['--remote=false',`--runtime=${runsc}`,`--hooks-dir=${hooks}`,`--cdi-spec-dir=${hooks}`,'--default-mounts-file=/dev/null','--log-level=error'];
  return (argv,opts={})=>{
    const args=argv[0] === 'create' && permissiveKernel() ? ['create','--security-opt=label=disable',...argv.slice(1)] : argv;
    return execute(podman,[...global,...args],{...opts,env});
  };
}
const json=async (run,args)=>JSON.parse((await run(args)).stdout.toString('utf8'));
function requireDelegatedCgroupRoot() {
  const mount='/sys/fs/cgroup', message='runsc needs a writable delegated cgroup v2 root';
  try {
    if(realpathSync(mount) !== mount || statfsSync(mount).type !== 0x63677270) throw new Error();
    // runsc opens subtree_control at its visible mount root before walking to the leaf.
    // Probe that exact access without changing permissions, enabling controllers or writing.
    closeSync(openSync(`${mount}/cgroup.subtree_control`,constants.O_WRONLY | constants.O_NOFOLLOW));
  } catch {throw Object.assign(new Error(`Sandbox denied: ${message}`),{code:'SANDBOX_CGROUP_DELEGATION'});}
}
async function preflight(run,p,native) {
  const info=await json(run,['info','--format=json']);
  ensure(info.host?.security?.rootless === true && info.host.cgroupVersion === 'v2' && ['cpu','memory','pids'].every(k=>info.host.cgroupControllers?.includes(k)), 'rootless delegated cgroups v2 required');
  if(native && info.host.cgroupManager === 'cgroupfs') requireDelegatedCgroupRoot();
  const [image]=await json(run,['image','inspect',p.image]);
  ensure(image?.Digest === p.image.split('@')[1] && image.RepoDigests?.includes(p.image),'approved local platform image unavailable');
}
function createArgs(p,row) {
  return ['create','--pull=never','--platform=linux/'+({x64:'amd64',arm64:'arm64'}[process.arch] ?? process.arch),'--interactive',`--name=${row.name}`,`--label=io.han.attempt=${row.k}`,
    '--network=none','--pid=private','--ipc=private','--uts=private','--cgroupns=private','--userns=auto:size=65536','--cap-drop=all','--security-opt=no-new-privileges',
    `--user=${USER}`,'--read-only','--read-only-tmpfs=false','--image-volume=ignore','--tmpfs=/work:rw,nosuid,nodev,noexec,notmpcopyup,size=64m,mode=1777','--workdir=/work',
    '--shm-size=4m','--pids-limit=128',`--memory=${p.memoryMiB}m`,`--memory-swap=${p.memoryMiB}m`,`--cpus=${p.cpus}`,`--timeout=${p.maxSeconds}`,
    '--ulimit=nofile=256:256','--ulimit=core=0:0','--ulimit=fsize=33554432:33554432','--restart=no','--no-healthcheck','--systemd=false','--sdnotify=ignore',
    '--unsetenv-all','--http-proxy=false',...ENV.map(e=>`--env=${e}`),'--no-hosts','--no-hostname','--passwd=false',
    '--log-driver=k8s-file',`--log-opt=max-size=${4*MiB}`,'--entrypoint=/han/worker',p.image,'--stdio-v1'];
}
async function lookup(run,row) {
  const id=row.cid || row.name;
  if ((await run(['container','exists',id],{allow:[1]})).code === 1) return null;
  const [c]=await json(run,['container','inspect',id]);
  ensure(c?.Name === row.name && /^[a-f0-9]{64}$/.test(c.Id) && (!row.cid || c.Id === row.cid) && c.Config?.Labels?.['io.han.attempt'] === row.k, 'foreign runtime identity; refusing to touch it');
  return c;
}
function manifest(c,p) {
  const h=c.HostConfig,g=c.Config;
  ensure(!unlabelled(c) || permissiveKernel(),'unlabelled runsc requires a permissive SELinux kernel');
  ensure(c.ImageDigest === p.image.split('@')[1] && ['runsc','/usr/bin/runsc','/usr/local/bin/runsc'].includes(c.OCIRuntime) && c.Path === '/han/worker' && c.Args?.length === 1 && c.Args[0] === '--stdio-v1' && g.User === USER && g.WorkingDir === '/work','runtime/image/entrypoint mismatch');
  ensure(h.NetworkMode === 'none' && h.Privileged === false && h.ReadonlyRootfs === true && h.SecurityOpt?.includes('no-new-privileges') && !h.SecurityOpt.includes('seccomp=unconfined') && !c.EffectiveCaps?.length && !c.BoundingCaps?.length && !h.Devices?.length && !g.Secrets?.length && g.Timeout === p.maxSeconds,'isolation mismatch');
  ensure(!c.Mounts?.length && !h.Binds?.length && !h.VolumesFrom?.length && exact(h.Tmpfs,['/work']),'unexpected mount');
  const opts=new Set(h.Tmpfs['/work'].toLowerCase().split(','));
  ensure(['nodev','nosuid','noexec'].every(flag=>opts.has(flag)) && !['ro','dev','suid','exec'].some(flag=>opts.has(flag)) && ['mode=1777','mode=01777'].some(mode=>opts.has(mode)) && ['size=64m','size=65536k','size=67108864'].some(size=>opts.has(size)), 'workspace tmpfs does not match isolation and size limits');
  const allowedEnv=new Set([...ENV,'container=podman',`HOSTNAME=${c.Id.slice(0,12)}`]);
  ensure(Array.isArray(g.Env) && ENV.every(v=>g.Env.includes(v)) && g.Env.every(v=>allowedEnv.has(v)), 'unexpected worker environment');
  ensure(h.Memory === p.memoryMiB*MiB && h.MemorySwap === h.Memory && h.PidsLimit === 128 && h.CpuQuota > 0 && h.CpuPeriod > 0 && h.CpuQuota === Math.round(h.CpuPeriod*p.cpus),'runtime did not apply resource limits');
  ensure(typeof c.Image === 'string' && /^(?:sha256:)?[0-9a-f]{64}$/.test(c.Image),'invalid runtime image ID');
  return `sha256:${c.Image.slice(-64)}`;
}
async function authority(guard) {
  ensure(typeof guard === 'function','missing authority guard');
  let timer;
  try {
    return await Promise.race([Promise.resolve().then(guard),new Promise((_,reject)=>{timer=setTimeout(()=>reject(new DOMException('guard timeout','TimeoutError')),4000);})]);
  } catch(e) {
    if([403,409].includes(e?.status ?? e?.statusCode)) throw new Error('Sandbox denied: authorization no longer current');
    if(e?.retryable || e instanceof TypeError || ['AbortError','TimeoutError'].includes(e?.name)) throw Object.assign(new Error('Sandbox authority temporarily unavailable'),{retryable:true});
    throw e;
  }
  finally { clearTimeout(timer); }
}
async function guarded(p,j,guard) {
  assertSandboxPolicy(p,j);
  await authority(guard);
  assertSandboxPolicy(p,j);
}
async function watched(fn,check,ms) {
  const ctl=new AbortController(); let timer,ended=false,reason;
  const deadline=setTimeout(()=>{reason=new Error('Sandbox denied: worker deadline');ctl.abort();},ms);
  async function heartbeat() {
    try { await check(); } catch(e) {reason=e; ctl.abort();}
    if (!ended && !ctl.signal.aborted) timer=setTimeout(heartbeat,500);
  }
  timer=setTimeout(heartbeat,500);
  try {const result=await fn(ctl.signal); if(reason) throw reason; return result;}
  catch(e) {throw reason || e;} finally {ended=true;clearTimeout(timer);clearTimeout(deadline);}
}
async function remove(run,row) {
  const c=await lookup(run,row); if (!c) return;
  await run(['rm','--force','--volumes','--time=0',c.Id]);
  ensure(!await lookup(run,row),'container cleanup incomplete');
}
async function abort(db,run,row) {
  db.prepare("UPDATE work SET phase='aborting',output=NULL WHERE k=?").run(row.k);
  await remove(run,row);
  db.prepare("UPDATE work SET phase='blocked' WHERE k=?").run(row.k);
}
// Loss of connectivity is not affirmative permission to keep executing, nor evidence that an
// exited worker's result is bad. Keep its original ID/logs; never restart a fenced attempt.
async function quiesce(db,run,row) {
  if(row.phase === 'captured') {await remove(run,row); return;}
  if(row.phase === 'aborting') {await abort(db,run,row); return;}
  if(row.phase !== 'launched') return;
  let c=await lookup(run,row);
  if(c?.State.Running) {
    try {await run(['kill','--signal=KILL',c.Id]);} catch { /* May have exited before kill. Inspect first. */ }
    c=await lookup(run,row);
  }
  if(!c || c.State.Running || !['exited','stopped'].includes(c.State.Status)) await abort(db,run,row);
}

// Injection is a host/test construction seam, not a field of any policy, job, message or worker request.
export function sandboxController(runtime=localRuntime) {
  async function runSandbox(p,j,input,guard) {
    assertSandboxPolicy(p,j); const {job,bytes}=payload(j,input); await guarded(p,j,guard);
    const k=keyOf(j), inputHash=digest(bytes), {db,dir}=openLedger(p); let lock;
    try {
      lock=acquire(dir,k);
      const old=readRow(db,k);
      let row=old && reserve(db,k,p,job,inputHash); // check complete identity and the current lifetime cap
      if(row?.phase === 'complete') return JSON.parse(row.output);
      const run=runtime(dir);
      if(!row || row.phase === 'reserved') {
        await preflight(run,p,runtime === localRuntime); await guarded(p,j,guard);
        row ??= reserve(db,k,p,job,inputHash);
      }
      ensure(!['blocked','aborting'].includes(row.phase),'attempt previously blocked; no relaunch');
      let needsPermissive=false;
      const check=async()=>{await guarded(p,j,guard);ensure(!needsPermissive || permissiveKernel(),'SELinux enforcement changed');capacity(db,p.policyVersion);};
      try {
        if(row.phase !== 'captured') {
          let c=await lookup(run,row);
          if (!c && !row.cid && row.phase === 'reserved') {
            await check(); await run(createArgs(p,row)); c=await lookup(run,row);
          }
          ensure(c,'lost runtime record after launch; cannot replay execution');
          const imageId=manifest(c,p);
          needsPermissive=unlabelled(c);
          db.prepare('UPDATE work SET cid=? WHERE k=?').run(c.Id,k); row=readRow(db,k);
          let stdout;
          if(row.phase === 'reserved') {
            ensure(['configured','created'].includes(c.State.Status),'unexpected pre-launch container state');
            await check(); ensure(p.expiresAt-Date.now() >= 1000*p.maxSeconds,'grant expires before reserved slot ends');
            // Persist the irreversible launch fence BEFORE starting. No recovery path starts a fenced container.
            transaction(db,()=>{
              capacity(db,p.policyVersion);
              db.prepare("UPDATE work SET phase='launched',charged=reserved WHERE k=?").run(k);
            });
            stdout=(await watched(signal=>run(['start','--attach','--interactive','--sig-proxy=false',c.Id],{stdin:bytes,signal,limit:OUTPUT,timeout:(p.maxSeconds+3)*1000}),check,Math.min((p.maxSeconds+2)*1000,p.expiresAt-Date.now()))).stdout;
          } else {
            ensure(row.phase === 'launched' && ['running','stopped','exited'].includes(c.State.Status),'uncertain prior launch; refusing duplicate');
            if(c.State.Running) {
              const left=Math.min(Date.parse(c.State.StartedAt)+(p.maxSeconds+2)*1000,p.expiresAt)-Date.now(); ensure(left>0,'orphan exceeded deadline');
              await watched(signal=>run(['wait',c.Id],{signal,timeout:left}),check,left);
            }
            await check(); stdout=(await run(['logs',c.Id],{limit:OUTPUT})).stdout;
          }
          c=await lookup(run,row); ensure(c && !c.State.Running && ['stopped','exited'].includes(c.State.Status) && c.State.ExitCode === 0 && !c.State.OOMKilled,'worker did not exit successfully');
          const startedAt=Date.parse(c.State.StartedAt),finishedAt=Date.parse(c.State.FinishedAt);
          ensure(Number.isFinite(startedAt) && finishedAt>=startedAt && finishedAt-startedAt<=p.maxSeconds*1000 && finishedAt<=p.expiresAt,'runtime exceeded authorized interval');
          const result=parseResult(j.role,stdout);
          const receipt={...pick(job,BINDING),sandboxId:c.Id,image:p.image,imageId,runtime:'runsc',user:USER,workspace:'/work',network:'none',memoryMiB:p.memoryMiB,cpus:p.cpus,pidsLimit:128,startedAt,finishedAt,maxSeconds:p.maxSeconds,reservedSeconds:row.reserved,chargedSeconds:row.reserved,exitCode:c.State.ExitCode,inputDigest:inputHash,resultDigest:hash(result)};
          // Owner-local capture only. Even a successful result is never released without the final guard.
          db.prepare("UPDATE work SET phase='captured',output=? WHERE k=?").run(JSON.stringify({result,receipt}),k);
          row=readRow(db,k);
        }
      } catch(e) {
        const failed=readRow(db,k);
        if(e?.retryable) await quiesce(db,run,failed); else await abort(db,run,failed);
        throw e;
      }
      // A crash after capture or cleanup resumes here, never dropping evidence or committing a second charge.
      try {await remove(run,row);} catch(e) {throw Object.assign(e,{retryable:true});}
      try {await check();} catch(e) {if(!e?.retryable) await abort(db,run,row); throw e;}
      db.prepare("UPDATE work SET phase='complete' WHERE k=?").run(k); return JSON.parse(row.output);
    } finally {lock?.close();db.close();}
  }
  async function reconcileSandboxes(p,guardForJob) {
    ensure(object(p) && text(p.owner,24) && integer(p.totalSeconds,1) && typeof guardForJob === 'function','invalid reconciliation grant');
    const {db,dir}=openLedger(p); let offline;
    try {
      for(const pending of db.prepare("SELECT k FROM work WHERE role=? AND room=? AND phase NOT IN ('complete','blocked')").all(p.role,p.room)) {
        let lock; try {lock=acquire(dir,pending.k);} catch(e) {if(e.code === 'SANDBOX_BUSY') continue; throw e;}
        try {
          const row=readRow(db,pending.k); if(['complete','blocked'].includes(row.phase)) continue;
          const run=runtime(dir), job=JSON.parse(row.job);
          let grant;
          try {
            ensure(p.expiresAt > Date.now() && row.phase !== 'aborting','local grant expired or attempt already blocked');
            grant=(await authority(()=>guardForJob(job))) ?? p;
            ensure(['owner','role','room','stateDir','totalSeconds'].every(k=>grant[k] === p[k]) && row.phase !== 'aborting' && row.grantHash === hash(pick(grant,GRANT)),'reserved policy changed');
            assertSandboxPolicy(grant,job);capacity(db,grant.policyVersion);
          }
          catch(e) {
            if(e?.retryable) {await quiesce(db,run,row);offline=e;} else await abort(db,run,row);
            continue;
          }
          const c=await lookup(run,row);
          if (row.phase === 'captured') {await remove(run,row);db.prepare("UPDATE work SET phase='complete' WHERE k=?").run(row.k);}
          else if(row.phase === 'launched' && (!c || !['running','stopped','exited'].includes(c.State.Status))) await abort(db,run,row);
          else if(c) {try {manifest(c,grant);} catch {await abort(db,run,row);}}
        } catch(e) {offline ??= e;} finally {lock.close();}
      }
      if(offline) throw offline;
    } finally {db.close();}
  }
  return {runSandbox,reconcileSandboxes};
}
export const {runSandbox,reconcileSandboxes}=sandboxController();
