import {spawn} from 'node:child_process';
import {createPrivateKey,createPublicKey,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {readFileSync,writeFileSync,lstatSync,realpathSync} from 'node:fs';
import {resolve,isAbsolute,dirname} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';
import {charterDigest,signCharter} from './peer-room-store.mjs';
import {openMilestoneLinks} from './peer-room-milestone-link.mjs';
import {milestoneExportBytes,milestoneAcceptanceBytes} from './peer-room-disclosure.mjs';
import {loadPolicy} from './room-worker-policy.mjs';
import {reconcileSandboxes} from './room-sandbox.mjs';

const readJson=p=>JSON.parse(readFileSync(p,'utf8'));
const emit=v=>process.stdout.write(JSON.stringify(v)+'\n');
function privateKey(file){const st=lstatSync(file);if(!st.isFile()||(process.getuid&&(st.uid!==process.getuid()||(st.mode&0o077))))throw Error('Expected an owner-only private key file');return createPrivateKey(readFileSync(file));}
function privateDatabase(file){
  const parent=dirname(file),dir=lstatSync(parent);
  if(!dir.isDirectory()||(process.getuid&&(realpathSync(parent)!==parent||dir.uid!==process.getuid()||(dir.mode&0o077))))throw Error('Database needs a private owner directory');
  for(const p of [file,file+'-shm',file+'-wal',file+'-journal']){const s=lstatSync(p,{throwIfNoEntry:false});if(s&&(!s.isFile()||s.nlink!==1||(process.getuid&&(s.uid!==process.getuid()||(s.mode&0o077)))))throw Error('Unsafe peer database file');}
}
const usage='peer-room.mjs device-keygen NEW_PRIVATE_SEED | digest CHARTER | endorse CHARTER EXPECTED_DIGEST OWNER KEY | serve CONFIG';
export async function serve(config){
  process.umask(0o077);
  const c=readJson(config),{charter,signatures}=readJson(c.bundle),key=privateKey(c.signerFile),me=charter.founders.find(f=>f.id===c.owner),peer=charter.founders.find(f=>f.id!==c.owner);
  if(!me||!peer||!isAbsolute(c.carrier)||!isAbsolute(c.database)||createPublicKey(key).export({type:'spki',format:'pem'})!==me.key)throw Error('Local founder or path mismatch');
  const args=['--key-file',c.deviceFile,'--peer',peer.node];for(const [flag,k] of [['--bind','bind'],['--peer-direct','peerDirect'],['--relay','relay'],['--peer-relay','peerRelay']])if(c[k])args.push(flag,c[k]);
  privateDatabase(c.database);
  const {roomNode}=await import('./peer-room-node.mjs');
  const dispatchOne=c.workers?.length?(await import('./room-controller.mjs')).dispatchOne:null;
  const db=new DatabaseSync(c.database);db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000');
  let carrier,session=null,busy=false,timer,stopped=false,localReady=false,identityReady=false;
  const transport={sentMessages:0,sentBytes:0,receivedMessages:0,receivedBytes:0,peakQueuedBytes:0};let workerDispatches=0;
  let workflowWakes=0;
  const workers=(c.workers??[]).map(w=>{
    const anchor=createPublicKey(readFileSync(w.anchor)),policy=loadPolicy(w.policy,anchor,{cleanupOnly:true});
    const grant=charter.grants.find(g=>g.owner===me.id&&g.role===policy.role);
    if(policy.room!==charter.room||policy.owner!==me.id||grant?.policyVersion!==policy.policyVersion)throw Error('Local policy does not match charter');
    return {policy,check(){if(stopped||loadPolicy(w.policy,anchor).policyVersion!==policy.policyVersion)throw Error('Local grant changed');}};
  });
  if(new Set(workers.map(w=>w.policy.role)).size!==workers.length)throw Error('Duplicate local worker role');
  function send(message){
    if(!session||!identityReady||carrier.stdin.destroyed||carrier.stdin.writableLength>8*1024*1024)throw Object.assign(Error('Carrier unavailable'),{retryable:true});
    const bytes=Buffer.from(JSON.stringify(message));if(bytes.length>4*1024*1024)throw Error('Room frame too large');
    carrier.stdin.write(JSON.stringify({type:'send',session,payload:bytes.toString('base64url')})+'\n');
    transport.sentMessages++;transport.sentBytes+=bytes.length;transport.peakQueuedBytes=Math.max(transport.peakQueuedBytes,carrier.stdin.writableLength);
  }
  let harness;
  const room=roomNode({db,charter,signatures,expectedDigest:c.expectedDigest,owner:me.id,key,send,wake:()=>{workflowWakes++;harness?.change();schedule();},onNotes:()=>{if(process.stdout.writableLength<256*1024)emit({type:'notes-updated'});}});
  if(c.socket){const {harnessSocket}=await import('./peer-room-harness.mjs');harness=await harnessSocket(c.socket,room,emit,{approvalPublicKey:c.harnessApprovalPublicKeyFile?readFileSync(c.harnessApprovalPublicKeyFile,'utf8'):undefined});}
  const links=openMilestoneLinks({routes:c.routes??[],room:charter.room,charter,owner:me.id,disclosure:room.disclosure,carrier:c.carrier,deviceFile:c.deviceFile,notify:v=>{if(process.stdout.writableLength>256*1024)throw Error('Local operator busy');emit(v);}});
  let dirty=false;
  const idleRoles=new Set();
  function schedule(){dirty=true;if(!busy&&!timer&&!stopped&&workers.length)timer=setTimeout(run,0);}
  async function run(){timer=undefined;if(stopped||busy||!room.sync.ready())return;dirty=false;busy=true;let again=false,retry=false;
    try{
      for(const w of workers){
        const role=w.policy.role;
        if(role===room.state().job?.role&&w.policy.expiresAt>Date.now()){idleRoles.delete(role);continue;}
        if(role==='publisher'||idleRoles.has(role))continue;
        await reconcileSandboxes(w.policy,async()=>{
          if(!room.sync.ready()||room.state().job?.role===role&&w.policy.expiresAt>Date.now())throw Object.assign(Error('Assignment changed during recovery'),{retryable:true});
          throw Error('No active assignment for this role');
        });
        idleRoles.add(role);
      }
      const role=room.state().job?.role,w=workers.find(w=>w.policy.role===role&&w.policy.expiresAt>Date.now());
      if(w){w.check();const key=privateKey(w.policy.signingKeyFile);workerDispatches++;again=await dispatchOne(w.policy,room.worker(w.policy,key,w.check),w.check);}
    }
    catch(e){retry=!!e.retryable;emit({type:'worker-interrupted',retry});}finally{busy=false;if(!stopped&&(dirty||again||retry))timer=setTimeout(run,retry?1000:0);}
  }
  const common=()=>({room:charter.room,member:me});
  async function control(cmd){
    switch(cmd.op){
      case 'status':return {...room.replica.status(),synchronized:room.sync.ready()};
      case 'metrics':{
        const cpu=process.cpuUsage(),databaseBytes=['','-shm','-wal'].reduce((n,x)=>n+(lstatSync(c.database+x,{throwIfNoEntry:false})?.size??0),0);
        return {transport:{...transport},workflowWakes,workerDispatches,memoryBytes:process.memoryUsage.rss(),cpuMicros:cpu.user+cpu.system,resources:process.getActiveResourcesInfo(),databaseBytes};
      }
      case 'conflicts':return room.replica.rotationConflicts();
      case 'sign-selection':return room.replica.voteFrozenRotation(cmd.event,me.id,key);
      case 'ratify-selection':return room.sync.ratifySelection(cmd.packet);
      case 'resolution-proposal':return room.replica.proposeResolution();
      case 'export-resolution':return room.replica.exportResolution(cmd.forks);
      case 'sign-resolution':return room.replica.voteResolution(cmd.resolution,me.id,key);
      case 'resolve':return room.sync.resolve(cmd.packet);
      case 'send-milestone':return links.send(cmd.destinationDigest,cmd.packet);
      case 'briefing':return room.briefing();
      case 'draft':return room.notes.draft(cmd.payload);
      case 'drafts':return room.notes.listDrafts();
      case 'share-draft':return room.notes.shareDraft(cmd.draft);
      case 'discard-draft':return room.notes.discardDraft(cmd.draft);
      case 'notes':return room.notes.listNotes(cmd.page??{});
      case 'owner-decision':if(!harness||typeof cmd.allow!=='boolean')throw Error('Invalid owner decision');return harness.decide(cmd.request,cmd.allow);
      case 'membership':case 'rotate':return room.command(cmd.op,cmd.payload);
      case 'start':return room.command('start',{task:cmd.task??randomUUID()});
      case 'put':return room.disclosure.putArtifact({...common(),bytes:Buffer.from(cmd.bytes,'base64url'),digest:cmd.digest});
      case 'get':{const data=room.disclosure.getArtifact({...common(),digest:cmd.digest});return data?{bytes:data.toString('base64url')}:null;}
      case 'fetch':return room.artifactRequest(cmd.digest);
      case 'pin-source':return room.disclosure.pinSourceCharter({...common(),charter:cmd.charter,digest:cmd.digest});
      case 'sign-export':case 'sign-accept':{
        room.briefing();const exporting=cmd.op==='sign-export',b=cmd.body;
        if((exporting?b.sourceRoom:b.room)!==charter.room||(exporting?b.sourceCharter:b.charter)!==c.expectedDigest)throw Error('Signature outside local room');
        return {id:me.id,signature:sign(null,(exporting?milestoneExportBytes:milestoneAcceptanceBytes)(b),key).toString('base64url')};}
      case 'export':return room.disclosure.exportMilestone({...common(),destination:cmd.destination,milestone:cmd.milestone,votes:cmd.votes});
      case 'import':return room.disclosure.importMilestone({...common(),packet:cmd.packet,acceptance:cmd.acceptance});
      case 'milestones':return room.disclosure.listMilestones(common());
      default:throw Error('Unknown local command');
    }
  }
  carrier=spawn(c.carrier,args,{stdio:['pipe','pipe','inherit'],windowsHide:true});
  const stop=()=>{if(!stopped){stopped=true;clearTimeout(timer);session=null;room.disconnected();carrier.stdin.end();}};
  carrier.stdin.on('error',stop);
  const stdout=createInterface({input:carrier.stdout,crlfDelay:Infinity});
  stdout.on('line',line=>{try{
    if(line.length>6*1024*1024)throw Error('Oversized native frame');const m=JSON.parse(line);
    if(m.type==='ready'){if(m.node!==me.node||m.peer!==peer.node)throw Error('Unexpected native identity');identityReady=true;emit(m);}
    else if(m.type==='connected'&&identityReady){session=m.session;room.sync.connected();emit({type:'connected'});}
    else if(m.type==='disconnected'&&m.session===session){session=null;localReady=false;room.disconnected();emit({type:'disconnected'});}
    else if(m.type==='message'&&session!==null&&m.session===session){
      const bytes=Buffer.from(m.payload,'base64url');transport.receivedMessages++;transport.receivedBytes+=bytes.length;
      try{room.receive(JSON.parse(bytes.toString('utf8')));}catch{if(process.stdout.writableLength<256*1024)emit({type:'peer-message-refused'});}
      const ready=room.sync.ready();if(ready&&!localReady){emit({type:'synchronized',seq:room.replica.status().seq});schedule();}localReady=ready;
    }
  }catch{emit({type:'carrier-protocol-error'});stop();}});
  // Deliberately local operator stdin, not an unauthenticated network administration port.
  const input=createInterface({input:process.stdin,crlfDelay:Infinity});let commands=0;
  input.on('line',line=>{if(!line||stopped)return;if(process.stdout.writableLength>4*1024*1024){stop();return;}let cmd;try{if(line.length>4*1024*1024)throw Error();cmd=JSON.parse(line);if(typeof cmd.id!=='string'||cmd.id.length>128)throw Error();}catch{emit({error:'Invalid operator command'});return;}
    if(commands>=8){emit({id:cmd.id,error:'Operator queue full'});return;}commands++;control(cmd).then(value=>emit({id:cmd.id,value}),e=>emit({id:cmd.id,error:e.message})).finally(()=>{commands--;});});
  input.once('close',stop);process.once('SIGTERM',stop);process.once('SIGINT',stop);
  try{await new Promise((ok,bad)=>{carrier.once('error',bad);carrier.once('close',code=>code===0||stopped?ok():bad(Error('Room carrier exited '+code)));});}
  finally{stop();links.close();harness?.close();input.close();stdout.close();process.removeListener('SIGTERM',stop);process.removeListener('SIGINT',stop);if(!busy)db.close();}
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  const [op,...args]=process.argv.slice(2);try{
    if(op==='serve'&&args.length===1)await serve(args[0]);
    else if(op==='device-keygen'&&args.length===1){const {publicKey,privateKey:k}=generateKeyPairSync('ed25519');writeFileSync(args[0],Buffer.from(k.export({format:'jwk'}).d,'base64url').toString('hex'),{flag:'wx',mode:0o600});emit({node:publicKey.export({format:'jwk'}).x});}
    else if(op==='digest'&&args.length===1)emit({digest:charterDigest(readJson(args[0]))});
    else if(op==='endorse'&&args.length===4){const c=readJson(args[0]);if(charterDigest(c)!==args[1])throw Error('Charter pin mismatch');emit(signCharter(c,args[2],privateKey(args[3])));}
    else if(op==='--help')console.log(usage);else throw Error(usage);
  }catch(e){console.error(e.message);process.exitCode=1;}}
