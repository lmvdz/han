import express from 'express';
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { RoomError } from './rooms.mjs';
import { roomDevices } from './room-device.mjs';
import { roomPublisher } from './room-pr.mjs';

export function roomHttp(app,{rooms,store,origin,owner,ready}) {
  const rpID=new URL(origin).hostname;
  const accountFor=req=>{const {account}=owner(req);if(!ready(account))throw new RoomError(403,'An active mailbox is required.');return account.id;};
  const attest=(path,prepare,commit)=>{
    const scope=req=>path+'#'+(req.params.id??'');
    app.post(path+'/start',async(req,res)=>{
      const account=accountFor(req), intent=prepare(account,req.body,req.params);
      const options=await generateAuthenticationOptions({rpID,userVerification:'required',allowCredentials:store.all('SELECT id FROM credentials WHERE account=?',account).map(({id})=>({id}))});
      store.setChallenge(owner(req).s.id,scope(req),options.challenge,{intent});res.json(options);
    });
    app.post(path,async(req,res)=>{
      const a=accountFor(req);const c=store.takeChallenge(owner(req).s.id,scope(req));const response=req.body?.assertion;
      const key=typeof response?.id==='string'&&store.get('SELECT * FROM credentials WHERE account=? AND id=?',a,response.id);
      if(!c||!key)throw new RoomError(403,'Confirmation expired or credential not recognized.');
      let verified;try {verified=await verifyAuthenticationResponse({response,expectedOrigin:origin,expectedRPID:rpID,expectedChallenge:c.challenge,requireUserVerification:true,credential:{id:key.id,publicKey:key.public_key,counter:key.counter}});}catch{}
      if(!verified?.verified||accountFor(req)!==a||!store.run('UPDATE credentials SET counter=? WHERE id=? AND counter=?',verified.authenticationInfo.newCounter,key.id,key.counter).changes)throw new RoomError(403,'Passkey verification failed.');
      res.json(commit(a,c.intent));
    });
  };
  app.get('/api/rooms',(req,res)=>res.json(rooms.list(accountFor(req))));
  app.get('/api/rooms/events',(req,res)=>{
    const a=accountFor(req);res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-store','X-Accel-Buffering':'no'});
    const push=()=>{try{if(accountFor(req)!==a||res.writableLength>262144)return res.end();res.write(`event: rooms\ndata: ${JSON.stringify(rooms.list(a))}\n\n`);}catch{res.end();}};
    const stop=rooms.subscribe(a,push);const timer=setInterval(()=>{try{accountFor(req);res.write(': heartbeat\n\n');}catch{res.end();}},30000);timer.unref();res.once('close',()=>{stop();clearInterval(timer);});push();
  });
  app.post('/api/rooms',(req,res)=>res.status(201).json({room:rooms.create(accountFor(req),req.body)}));
  app.get('/api/rooms/:id',(req,res)=>{
    const before=req.query.before===undefined?undefined:Number(req.query.before);
    if(before!==undefined&&(!Number.isSafeInteger(before)||before<1))throw new RoomError(400,'Invalid history cursor.');
    res.json(rooms.get(accountFor(req),{room_id:req.params.id,before}));
  });
  const verifyPr=roomPublisher(process.env.HAN_ROOM_PUBLISHERS);
  app.post('/api/rooms/:id/pr',async(req,res)=>{
    const a=accountFor(req);
    if(typeof req.body?.url!=='string')throw new RoomError(400,'Provide the room pull request URL.');
    res.json(await verifyPr(rooms,a,{room_id:req.params.id,url:req.body.url}));
  });
  for(const [suffix,method] of Object.entries({invite:'invite',post:'post',leave:'leave',revoke:'revoke'})) {
    app.post(`/api/rooms/:id/${suffix}`,(req,res)=>res.json({room:rooms[method](accountFor(req),{...req.body,room_id:req.params.id})}));
  }
  attest('/api/rooms/:id/decision',(a,b,{id})=>{
    const {room}=rooms.get(a,{room_id:id});if(room.state!=='pending'||b?.version!==room.version)throw new RoomError(409,'Invitation changed.');
    const {decision,note='',version}=b;if(!['join','decline','counter'].includes(decision)||typeof note!=='string'||note.length>1000)throw new RoomError(400,'Invalid decision.');
    return {room_id:id,decision,note,version};
  },(a,intent)=>({room:rooms.decide(a,intent)}));
  app.use('/room-device',express.json({limit:'12kb'}));roomDevices(app,store,rooms,accountFor,attest);
}
