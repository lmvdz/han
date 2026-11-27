import express from 'express';
import { createHash, randomUUID } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest, SubscribeRequestSchema, UnsubscribeRequestSchema, McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';

export const workerUri = room => `han://rooms/${room}/assignment`;
export const bodyHash = bytes => createHash('sha256').update(bytes).digest('hex');

// Transport carries only a wakeup. No task data, tool execution or grants on this endpoint.
export function installWorkerMcp(app,{rooms,workflow}) {
  const sessions=new Map(), counts=new Map();
  app.all('/worker-mcp',express.raw({type:'application/json',limit:'24kb'}),async(req,res)=>{
    if(req.headers.origin || !['GET','POST','DELETE'].includes(req.method))return res.sendStatus(403);
    const raw=req.body ?? Buffer.alloc(0), session=req.get('mcp-session-id') ?? '';
    let auth, message;
    try {
      auth=JSON.parse(Buffer.from(req.get('x-han-proof') ?? '', 'base64url').toString('utf8'));
      if(auth.data?.method!==req.method || auth.data.session!==session || auth.data.bodyHash!==bodyHash(raw))return res.sendStatus(403);
      if(raw.length)message=JSON.parse(raw);
    } catch {return res.sendStatus(400);}
    const {account,seatPin,guard}=workflow.authenticateWatch(auth);
    const identity=JSON.stringify([account,auth.room,auth.role,auth.policyVersion,seatPin]);
    let entry=sessions.get(session);
    if(session){
      if(!entry || entry.identity!==identity)return res.sendStatus(404);
    }else{
      if(req.method!=='POST'||!isInitializeRequest(message))return res.sendStatus(400);
      // The same signed principal may replace a disconnected stream immediately.
      for(const item of sessions.values())if(item.identity===identity && item.detached())await item.close();
      if((counts.get(identity)??0)>=4){
        const unused=[...sessions.values()].find(item=>item.identity===identity&&item.neverAttached());
        if(unused)await unused.close();
      }
      if((counts.get(identity)??0)>=4 || sessions.size>=1024)return res.sendStatus(429);
      const uri=workerUri(auth.room), server=new McpServer({name:'han-room-dispatch',version:'1.0.0'});
      const transport=new StreamableHTTPServerTransport({sessionIdGenerator:randomUUID,enableJsonResponse:true});
      let unsubscribe,subscribed=false,stream,timer,closed=false,hadStream=false,lastRevision=null,expires=Date.now()+120000;
      const wake=(force=false)=>{
        if(!stream||!subscribed)return;
        let revision;try{guard();revision=rooms.revision(account,auth.room);}catch{void server.close();return;}
        if(!force&&lastRevision===revision)return;lastRevision=revision;
        void server.server.sendResourceUpdated({uri,_meta:{'ai.messagemyagent/revision':revision}}).catch(()=>server.close()).catch(()=>{});
      };
      server.registerResource('assignment',uri,{mimeType:'application/json',description:'Wakeup only; reconcile signed work with the assignment authority.'},async()=>({contents:[{uri,mimeType:'application/json',text:'{}'}]}));
      server.server.registerCapabilities({resources:{subscribe:true}});
      const checkUri=u=>{if(u!==uri)throw new McpError(ErrorCode.InvalidParams,'Not this assignment.');};
      server.server.setRequestHandler(SubscribeRequestSchema,async({params})=>{checkUri(params.uri);subscribed=true;wake(true);return {};});
      server.server.setRequestHandler(UnsubscribeRequestSchema,async({params})=>{checkUri(params.uri);subscribed=false;return {};});
      entry={identity,transport,detached:()=>hadStream&&!stream,neverAttached:()=>!hadStream,close:()=>server.close(),request(req,res){
        expires=Date.now()+120000;
        if(req.method==='GET'){
          if(stream)return res.sendStatus(409);
          hadStream=true;stream=res;res.once('close',()=>{if(stream===res){stream=null;expires=Date.now()+120000;}});
          setImmediate(()=>{if(stream===res){void server.server.sendResourceListChanged().catch(()=>{});wake(true);}});
        }
      }};
      await server.connect(transport);
      const sdkClose=transport.onclose;
      transport.onclose=()=>{
        if(closed)return; closed=true;clearInterval(timer);unsubscribe?.();
        sessions.delete(transport.sessionId);const n=counts.get(identity)-1;if(n)counts.set(identity,n);else counts.delete(identity);sdkClose?.();
      };
      counts.set(identity,(counts.get(identity)??0)+1);
      try {await transport.handleRequest(req,res,message);}catch(e){await server.close();throw e;}
      if(!transport.sessionId||closed){await server.close();return;}
      sessions.set(transport.sessionId,entry);
      unsubscribe=rooms.subscribe(account,id=>{if(id===auth.room)wake();});
      // Other processes sharing SQLite cannot signal this process's EventEmitter.
      timer=setInterval(()=>{try{guard();if(!stream&&Date.now()>expires)void server.close();else wake();}catch{void server.close();}},5000);timer.unref();
      return;
    }
    entry.request(req,res);if(!res.headersSent)await entry.transport.handleRequest(req,res,message);
  });
}
