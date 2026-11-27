#!/usr/bin/node
// Owner image ABI v1: install this file executable as /han/worker with Node at /usr/bin/node.
// Bake one owner-approved, offline executable at /han/tool. It receives only the job object on
// stdin; its cwd is /work/repo (candidate), and /work/base is the independent base for review.
// stdout: exactly one JSON response of the assigned role; diagnostics go to stderr. The image
// may instead implement /han/worker --stdio-v1 directly. No host checkout, RPC or network API.
import { spawn } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

async function materialize(root,files) {
  // root must not exist: in particular never reuse a populated checkout or follow a tool's links.
  await mkdir(root,{mode:0o700});
  if(!Array.isArray(files) || files.length>4096) throw new Error();
  for(const {path,content} of files) {
    if(typeof path!=='string' || path.length>1024 || /[\\:\x00-\x1f\x7f]/.test(path) || !path.split('/').every(s=>s && s!=='.' && s!=='..' && s.toLowerCase()!=='.git') || typeof content!=='string' || Buffer.byteLength(content)>1024*1024 || content.includes('\0')) throw new Error();
    const target=join(root,path); await mkdir(dirname(target),{recursive:true,mode:0o700});
    await writeFile(target,content,{flag:'wx',mode:0o600});
  }
}
async function main() {
  if(process.argv.length!==3 || process.argv[2]!=='--stdio-v1' || process.cwd()!=='/work' || process.getuid()!==65532 || process.getgid()!==65532) throw new Error();
  const chunks=[];let size=0;
  for await(const chunk of process.stdin) {size+=chunk.length;if(size>24*1024*1024) throw new Error();chunks.push(chunk);}
  const {job,files,baseFiles}=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
  if(!['builder','tester','reviewer'].includes(job.role)) throw new Error();
  await materialize('/work/repo',files);
  if(job.role==='reviewer') await materialize('/work/base',baseFiles);
  const tool=spawn('/han/tool',[],{cwd:'/work/repo',env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:'/work',TMPDIR:'/work',LANG:'C'},stdio:['pipe','inherit','inherit']});
  tool.stdin.on('error',e=>{if(e.code!=='EPIPE') tool.kill('SIGKILL');});
  tool.stdin.end(JSON.stringify(job));
  await new Promise((resolve,reject)=>{tool.once('error',reject);tool.once('exit',code=>code===0 ? resolve() : reject(new Error()));});
}
try {await main();} catch {process.stderr.write('Worker protocol or approved tool failed.\n');process.exitCode=1;}
