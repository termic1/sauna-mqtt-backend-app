// V1.5.1: WT32-ETH01 actuator schema 1 monitor and command audit.
import {randomUUID} from 'node:crypto';
export const ACTUATOR_PROJECT='likkactu';
const ID=/^[A-F0-9]{12}$/, BOOT=/^[A-F0-9]{16}$/, TOKEN=/^[A-F0-9]{16}-[A-F0-9]{8}$/, CID=/^[A-Za-z0-9_-]{1,48}$/;
const MAX_SEQ=0xffffffff, STALE_MS=20000, DAY_MS=86400000;
const counters=['openMs','closedMs','unknownMs','openEntries','closedEntries','acceptedCommands','targetChanges'];
const fields=['schema','deviceType','deviceId','fw','bootId','seq','event','timestamp','uptimeMs',
 'legacyClientId','legacyDeviceId','legacyPosition','position','target','state','relay','limitOpen','limitClosed',
 'feedbackValid','feedbackStable','moving','fault','faultCode','storageOK','tamperOpen','lastCommandSource',
 'travelMs',...counters,'network','ethInitialized','ethLink','ip','ethMac','linkMbps','telemetryDropped','timeValid',
 'legacyMqttConnected','legacyEchoOK','legacyDropped','hiveMqttConnected','hiveSession','hiveCommandId','hiveDropped',
 'setupAP','apCredentialTag','identityActivating','maintenanceBusy','restartAllowed','movementSource','movementCommandId','configRevision','provisionPaired','legacyExplicit','identityPending','stagedClientId','stagedDeviceId','wifiConfigured','ethIp','wifiIp','wifiReady','hiveLastCommandSeq','hiveAllowMovement','hiveAllowOpen','hiveLikkCloseLatched'];
const isObject=v=>v&&typeof v==='object'&&!Array.isArray(v);
const nat=v=>Number.isSafeInteger(v)&&v>=0;
const tokenOK=(token,boot)=>typeof token==='string'&&TOKEN.test(token)&&(!boot||token.startsWith(boot+'-'));
const inSet=(v,a)=>a.includes(v);
const sanitize=(v,keys)=>Object.fromEntries(keys.filter(k=>Object.hasOwn(v,k)&&(v[k]===null||typeof v[k]==='boolean'||typeof v[k]==='string'||(typeof v[k]==='number'&&Number.isFinite(v[k])))).map(k=>[k,typeof v[k]==='string'?v[k].slice(0,256):v[k]]));
export function snapshot(v,id){
 if(!isObject(v)||v.schema!==1||v.deviceType!=='actuator'||v.deviceId!==id||!ID.test(id)||!BOOT.test(v.bootId||'')||
    !nat(v.seq)||v.seq===0||!nat(v.uptimeMs)||!counters.every(k=>nat(v[k]))||
    !inSet(v.position,['open','closed','undefined','invalid'])||!inSet(v.target,['open','closed'])||
    !inSet(v.state,['open','closed','opening','closing','undefined','fault'])||
    typeof v.event!=='string'||!v.event.length||v.event.length>64||
    typeof v.fault!=='boolean'||typeof v.feedbackValid!=='boolean'||
    (v.hiveSession!==''&&!tokenOK(v.hiveSession,v.bootId)))return null;
 const safe=sanitize(v,fields);
 if(typeof safe.apCredentialTag!=='string'||! /^(?:[0-9a-f]{32})?$/.test(safe.apCredentialTag))delete safe.apCredentialTag;
 return safe;
}
export function availability(v,id){
 if(!isObject(v)||v.deviceId!==id||!BOOT.test(v.bootId||'')||!tokenOK(v.session,v.bootId)||typeof v.online!=='boolean')return null;
 return sanitize(v,['deviceId','bootId','session','online']);
}
const outcomes=['accepted','completed','failed','superseded','rejected'];
export function acknowledgment(v,id){
 if(!isObject(v)||v.deviceId!==id||!BOOT.test(v.bootId||'')||!tokenOK(v.session,v.bootId)||!CID.test(v.commandId||'')||
    !nat(v.commandSeq)||v.commandSeq>MAX_SEQ||!inSet(v.result,outcomes)||typeof v.reason!=='string')return null;
 return sanitize(v,['deviceId','bootId','session','commandId','commandSeq','result','reason','position','target','storageOK','faultCode','uptimeMs']);
}
function emptyDay(day){return {day,open_ms:0,closed_ms:0,unknown_ms:0,unobserved_ms:0,open_entries:0,closed_entries:0,commands:0,target_changes:0};}
const dayString=ms=>new Date(ms).toISOString().slice(0,10);
// Bucket counter deltas by server receipt UTC day. Only continuous live pairs
// in the same boot/session count as observed; never infer position over gaps.
export function usageBuckets(prev,cur,prevTime,curTime){
 if(!prev||!Number.isFinite(prevTime)||!Number.isFinite(curTime)||curTime<prevTime)return [];
 const wall=curTime-prevTime,up=cur.uptimeMs-prev.uptimeMs;
 const diff=counters.map(k=>cur[k]-prev[k]);
 const contiguous=prev.bootId===cur.bootId&&prev.hiveSession===cur.hiveSession&&cur.seq>prev.seq&&
  wall<=STALE_MS&&up>=0&&up<=STALE_MS&&Math.abs(wall-up)<=7000&&diff.every(n=>nat(n))&&
  Math.abs(diff[0]+diff[1]+diff[2]-up)<=1500;
 if(wall===0&&!contiguous)return [];
 const start=Math.max(prevTime,curTime-366*DAY_MS),span=curTime-start;
 const data=new Map(),get=t=>{const d=dayString(t);if(!data.has(d))data.set(d,emptyDay(d));return data.get(d);};
 if(!span){if(contiguous){const d=get(curTime);[d.open_ms,d.closed_ms,d.unknown_ms,d.open_entries,d.closed_entries,d.commands,d.target_changes]=diff;}return [...data.values()];}
 let t=start,allocated=[0,0,0];
 while(t<curTime){
  const next=Math.min(curTime,Math.floor(t/DAY_MS)*DAY_MS+DAY_MS),r=get(t);
  if(contiguous){
   // cumulative rounding prevents losing milliseconds across midnight
   const amounts=diff.slice(0,3).map((n,i)=>Math.round(n*(next-start)/span)-allocated[i]);
   [r.open_ms,r.closed_ms,r.unknown_ms]=amounts;allocated=allocated.map((n,i)=>n+amounts[i]);
  }else r.unobserved_ms=next-t;
  t=next;
 }
 if(contiguous){const r=get(curTime);[r.open_entries,r.closed_entries,r.commands,r.target_changes]=diff.slice(3);}
 return [...data.values()];
}
export async function initializeActuators(pool){
 await pool.query(`ALTER TABLE equipment_devices ADD COLUMN IF NOT EXISTS device_type text;
 CREATE TABLE IF NOT EXISTS equipment_actuator_latest(
   project text NOT NULL,device_id text NOT NULL,status jsonb NOT NULL,
   received_at timestamptz NOT NULL,live_at timestamptz,
   PRIMARY KEY(project,device_id)
 );
 CREATE TABLE IF NOT EXISTS equipment_actuator_events(
   project text NOT NULL,device_id text NOT NULL,boot_id text NOT NULL,seq bigint NOT NULL,
   received_at timestamptz NOT NULL,status jsonb NOT NULL,PRIMARY KEY(project,device_id,boot_id,seq)
 );
 CREATE INDEX IF NOT EXISTS equipment_actuator_events_received ON equipment_actuator_events(project,device_id,received_at DESC);
 CREATE TABLE IF NOT EXISTS equipment_actuator_daily(
   project text NOT NULL,device_id text NOT NULL,day date NOT NULL,
   open_ms bigint NOT NULL DEFAULT 0,closed_ms bigint NOT NULL DEFAULT 0,unknown_ms bigint NOT NULL DEFAULT 0,
   unobserved_ms bigint NOT NULL DEFAULT 0,open_entries bigint NOT NULL DEFAULT 0,closed_entries bigint NOT NULL DEFAULT 0,
   commands bigint NOT NULL DEFAULT 0,target_changes bigint NOT NULL DEFAULT 0,PRIMARY KEY(project,device_id,day)
 );
 CREATE TABLE IF NOT EXISTS equipment_actuator_connections(
   project text NOT NULL,device_id text NOT NULL,session text NOT NULL,online boolean NOT NULL,
   received_at timestamptz NOT NULL,PRIMARY KEY(project,device_id,session,online)
 );
 CREATE INDEX IF NOT EXISTS equipment_actuator_connections_received ON equipment_actuator_connections(project,device_id,received_at DESC);
 CREATE TABLE IF NOT EXISTS equipment_actuator_commands(
   project text NOT NULL,device_id text NOT NULL,command_id text NOT NULL,session text NOT NULL,command_seq bigint NOT NULL,
   command text NOT NULL,actor text NOT NULL,issued_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,
   dispatch text NOT NULL DEFAULT 'reserved',PRIMARY KEY(project,device_id,command_id),
   UNIQUE(project,device_id,session,command_seq)
 );
 CREATE INDEX IF NOT EXISTS equipment_actuator_commands_received ON equipment_actuator_commands(project,device_id,issued_at DESC);
 CREATE TABLE IF NOT EXISTS equipment_actuator_acks(
   project text NOT NULL,device_id text NOT NULL,session text NOT NULL,command_id text NOT NULL,
   command_seq bigint NOT NULL,result text NOT NULL,received_at timestamptz NOT NULL,ack jsonb NOT NULL,
   PRIMARY KEY(project,device_id,session,command_id,result)
 );
 ALTER TABLE equipment_actuator_commands ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'unknown';
 CREATE INDEX IF NOT EXISTS equipment_actuator_acks_received ON equipment_actuator_acks(project,device_id,received_at DESC);`);
 await pool.query("INSERT INTO equipment_projects(prefix,name,config) VALUES($1,$2,$3) ON CONFLICT(prefix) DO NOTHING",[ACTUATOR_PROJECT,'LIKK Water Actuators',JSON.stringify({description:'LIKK water valve monitoring and administration',color:'#35b9a5',geolocation:false,frontend:''})]);
 return new Set((await pool.query("SELECT project,device_id FROM equipment_devices WHERE device_type='actuator'")).rows.map(r=>r.project+'/'+r.device_id));
}
async function eventInsert(c,p,id,s,at){
 if(s.event==='heartbeat')return;
 await c.query(`INSERT INTO equipment_actuator_events(project,device_id,boot_id,seq,received_at,status)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,[p,id,s.bootId,s.seq,new Date(at),JSON.stringify(s)]);
}
async function dailyInsert(c,p,id,rows){
 if(!rows.length)return;
 const cols=['open_ms','closed_ms','unknown_ms','unobserved_ms','open_entries','closed_entries','commands','target_changes'];
 await c.query(`INSERT INTO equipment_actuator_daily(project,device_id,day,${cols.join(',')})
 SELECT $1,$2,d.day,${cols.map(k=>'d.'+k).join(',')} FROM jsonb_to_recordset($3::jsonb) AS d(day date,${cols.map(k=>k+' bigint').join(',')})
 ON CONFLICT(project,device_id,day) DO UPDATE SET ${cols.map(k=>k+'=equipment_actuator_daily.'+k+'+excluded.'+k).join(',')}`,[p,id,JSON.stringify(rows)]);
}
export function createActuatorStore({getPool,live,mqtt,blocked,observeFirmware}){
 const known=new Set(),avail=new Map(),jobs=new Map();let queued=0,epoch=0;
 const keyFor=(p,id)=>p+'/'+id;
 function remember(ids){for(const k of ids)known.add(k)}
 function isKnown(p,id){return known.has(keyFor(p,id))}
 function reset(){epoch++;avail.clear();for(const k of known){const l=live.get(k);if(l){l.observed=false;l.seen=null;}}}
 function forget(p,id){avail.delete(keyFor(p,id))}
 function enqueue(p,id,fn){
  const key=keyFor(p,id);
  if(queued>=3000){console.error('Actuator ingestion backlog full; records may be missing');return;}
  queued++;
  const job=(jobs.get(key)||Promise.resolve()).then(async()=>{if(!blocked(key))await fn();}).catch(e=>console.error('Actuator persistence delayed:',e.code||e.name)).finally(()=>{queued--;if(jobs.get(key)===job)jobs.delete(key)});
  jobs.set(key,job);
 }
 async function persistStatus(p,id,s,retained,at,receivedEpoch){
  const key=keyFor(p,id);if(blocked(key))return;
  const c=await getPool().connect();let updated=false;
  try{
   await c.query('BEGIN');
   await c.query('SELECT pg_advisory_xact_lock(hashtext($1))',['actuator-ingest/'+key]);
   const old=(await c.query('SELECT status,live_at FROM equipment_actuator_latest WHERE project=$1 AND device_id=$2 FOR UPDATE',[p,id])).rows[0];
   // A retained snapshot can classify a device and seed offline display,
   // but never replace stored live data or establish presence/history.
   await c.query(`INSERT INTO equipment_devices(project,device_id,device_type,firmware,last_seen,registration_blocked,lifecycle)
   SELECT $1,$2,'actuator',$3,NULL,COALESCE(old.registration_blocked,false),
    CASE WHEN old.lifecycle='retired' THEN 'retired' ELSE 'installed' END
   FROM (SELECT 1) AS seed LEFT JOIN equipment_devices old
     ON old.project='geysersteam' AND old.device_id=$2 AND old.device_type='actuator'
   ON CONFLICT(project,device_id) DO UPDATE SET device_type='actuator'`,[p,id,s.fw||null]);
   if((retained&&old)||(!retained&&old?.status?.bootId===s.bootId&&s.seq<=old.status.seq&&old.live_at)){
    await c.query('COMMIT');known.add(key);return;
   }
   if(!retained&&old?.live_at){
    const priorAt=new Date(old.live_at).getTime();
    if(at>=priorAt)await dailyInsert(c,p,id,usageBuckets(old.status,s,priorAt,at));
   }
   await c.query(`INSERT INTO equipment_actuator_latest(project,device_id,status,received_at,live_at)
    VALUES($1,$2,$3,$4,$5) ON CONFLICT(project,device_id) DO UPDATE SET
    status=excluded.status,received_at=excluded.received_at,live_at=excluded.live_at`,[p,id,JSON.stringify(s),new Date(at),retained?null:new Date(at)]);
   if(!retained){
    // Only a validated live sample in the new namespace archives an old
    // classified actuator. Never delete its customer or historical data.
    await c.query("UPDATE equipment_devices SET archived=true WHERE project='geysersteam' AND device_id=$1 AND device_type='actuator' AND NOT archived",[id]);
    await eventInsert(c,p,id,s,at);
    await c.query(`UPDATE equipment_devices SET last_seen=GREATEST(last_seen,$3),firmware=COALESCE($4,firmware)
    WHERE project=$1 AND device_id=$2`,[p,id,new Date(at),s.fw||null]);
   }
   await c.query('COMMIT');updated=true;known.add(key);
  }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}
  if(updated&&!blocked(key)){
   if(!retained&&receivedEpoch===epoch&&mqtt.connected)live.set(key,{p,id,seen:at,status:s,observed:true});
   else if(!live.has(key))live.set(key,{p,id,seen:null,status:s,observed:false});
   if(!retained)await observeFirmware?.(p,id,s.fw,at);
  }
 }
 function receive(p,id,kind,v,retained,at=Date.now()){
  const key=keyFor(p,id);
  if(p!==ACTUATOR_PROJECT||blocked(key)||(!known.has(key)&&known.size>=10000))return false;
  if(kind==='status'||kind==='event'){
   const s=snapshot(v,id);if(!s)return false;
   if(kind==='status'){
    if(!s.hiveMqttConnected||!tokenOK(s.hiveSession,s.bootId))return false;
    const receivedEpoch=epoch;enqueue(p,id,()=>persistStatus(p,id,s,retained,at,receivedEpoch));
   }else if(!retained)enqueue(p,id,()=>eventInsert(getPool(),p,id,s,at));
   return true;
  }
  if(kind==='availability'){
   const a=availability(v,id);if(!a)return false;
   if(avail.size<10000||avail.has(key)){
    const sessions=avail.get(key)||new Map(),old=sessions.get(a.session);
    // Availability is scoped to its specific session; an old LWT must not
    // invalidate a newer connection. Offline is terminal for a session.
    if(!old||old.online!==false||a.online===false)sessions.set(a.session,{...a,at});
    while(sessions.size>4)sessions.delete(sessions.keys().next().value);
    avail.set(key,sessions);
   }
   if(!retained)enqueue(p,id,()=>getPool().query(`INSERT INTO equipment_actuator_connections(project,device_id,session,online,received_at)
    VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,[p,id,a.session,a.online,new Date(at)]));
   return true;
  }
  if(kind==='ack'){
   const a=acknowledgment(v,id);if(!a)return false;
   if(!retained)enqueue(p,id,()=>getPool().query(`INSERT INTO equipment_actuator_acks(project,device_id,session,command_id,command_seq,result,received_at,ack)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,[p,id,a.session,a.commandId,a.commandSeq,a.result,new Date(at),JSON.stringify(a)]));
   return true;
  }
  return false;
 }
 function online(p,id,now=Date.now()){
  const key=keyFor(p,id),l=live.get(key),a=avail.get(key)?.get(l?.status?.hiveSession);
  return !!(mqtt.connected&&l?.observed&&l.seen&&now-l.seen<STALE_MS&&l.status.hiveMqttConnected===true&&
   !(a?.session===l.status.hiveSession&&a.online===false));
 }
 function context(p,id,now=Date.now()){
  const key=keyFor(p,id),l=live.get(key),a=avail.get(key)?.get(l?.status?.hiveSession);
  if(!online(p,id,now)||!a?.online||a.session!==l.status.hiveSession||!tokenOK(a.session,l.status.bootId))return null;
  return l.status;
 }
 return {remember,isKnown,reset,forget,receive,online,context,drain:()=>Promise.all([...jobs.values()])};
}
export function movementPermission(command,actor,status,opts){
 if(!status)return 'Device offline, stale, or MQTT session not verified';
 if(status.timeValid!==true)return 'Controller clock is unavailable';
 if(command==='status')return null;
 if(!opts.enabled||!opts.ids.has(status.deviceId))return 'Remote movement disabled by backend; enable only for an authorized bench device';
 if(status.hiveAllowMovement!==true)return 'Remote movement disabled in controller firmware';
 if(command==='open'){
  if(actor.role!=='master')return 'Opening requires master authorization';
  if(!opts.open||status.hiveAllowOpen!==true)return 'Remote opening disabled';
  if(status.hiveLikkCloseLatched!==false)return 'LIKK close latch active or unknown';
  if(status.fault!==false||status.feedbackValid!==true)return 'Position feedback fault or uninitialized feedback';
 }
 return null;
}
export function commandResult(row,acks,now=Date.now()){
 const matching=acks.filter(a=>a.session===row.session&&a.command_id===row.command_id&&Number(a.command_seq)===Number(row.command_seq));
 const terminal=matching.find(a=>['completed','failed','rejected','superseded'].includes(a.result));
 const selected=terminal||matching.find(a=>a.result==='accepted');
 if(selected)return {...row,phase:!terminal&&now-new Date(row.issued_at).getTime()>60000?'accepted_no_confirmation':selected.result,reason:selected.ack?.reason||'',position:selected.ack?.position,ackAt:selected.received_at};
 return {...row,phase:row.dispatch==='not_sent'?'not_sent':now-new Date(row.issued_at).getTime()>60000?'no_confirmation':row.dispatch};
}
export const permissionOptions=()=>({enabled:process.env.ACTUATOR_COMMANDS_ENABLED==='true',open:process.env.ACTUATOR_OPEN_ENABLED==='true',ids:new Set((process.env.ACTUATOR_COMMAND_DEVICE_IDS||'').split(',').map(x=>x.trim().toUpperCase()).filter(ID.test.bind(ID)))});
function publish(mqtt,topic,body){
 return new Promise(resolve=>{
  if(!mqtt.connected)return resolve('not_sent');
  let done=false;const finish=v=>{if(done)return;done=true;clearTimeout(timer);resolve(v);};
  const timer=setTimeout(()=>finish('delivery_uncertain'),4000);
  try{mqtt.publish(topic,JSON.stringify(body),{qos:0,retain:false},e=>finish(e?'delivery_uncertain':'dispatched'));}
  catch{finish('delivery_uncertain');}
 });
}
export function installActuatorRoutes(app,{route,auth,elevated,getPool,store,mqtt,allowed}){
 const path='/api/admin/projects/:project/devices/:id/actuator';
 async function device(q,r,u){
  const p=q.params.project,id=q.params.id;
  if(u.project!==p||!ID.test(id)||!allowed(id)){r.status(403).json({error:'Forbidden'});return null;}
  const d=(await getPool().query("SELECT device_id,device_type,archived,registration_blocked,lifecycle FROM equipment_devices WHERE project=$1 AND device_id=$2",[p,id])).rows[0];
  if(!d||d.device_type!=='actuator'){r.status(404).json({error:'Actuator not registered'});return null;}
  return d;
 }
 app.get(path,route(async(q,r)=>{
  const u=await auth(q,r);if(!u)return;const d=await device(q,r,u);if(!d)return;
  const p=q.params.project,id=q.params.id,days=Number(q.query.days||30);
  if(![7,30,90,365].includes(days))return r.status(400).json({error:'Invalid period'});
  const pool=getPool(),controlOnly=q.query.view==='control',empty=Promise.resolve({rows:[]});
  const [latest,daily,events,connections,commands,acks]=await Promise.all([
   pool.query('SELECT status,received_at,live_at FROM equipment_actuator_latest WHERE project=$1 AND device_id=$2',[p,id]),
   controlOnly?empty:pool.query("SELECT day::text,open_ms,closed_ms,unknown_ms,unobserved_ms,open_entries,closed_entries,commands,target_changes FROM equipment_actuator_daily WHERE project=$1 AND device_id=$2 AND day>=(now() AT TIME ZONE 'UTC')::date-($3::int-1) ORDER BY day",[p,id,days]),
   controlOnly?empty:pool.query("SELECT e.received_at,e.status,c.origin AS command_origin,c.actor AS command_actor,m.origin AS movement_origin,m.actor AS movement_actor FROM equipment_actuator_events e LEFT JOIN equipment_actuator_commands c ON c.project=e.project AND c.device_id=e.device_id AND c.command_id=e.status->>'hiveCommandId' LEFT JOIN equipment_actuator_commands m ON m.project=e.project AND m.device_id=e.device_id AND m.command_id=e.status->>'movementCommandId' WHERE e.project=$1 AND e.device_id=$2 AND e.received_at>=now()-$3::int*interval '1 day' ORDER BY e.received_at DESC LIMIT 150",[p,id,days]),
   controlOnly?empty:pool.query("SELECT received_at,session,online FROM equipment_actuator_connections WHERE project=$1 AND device_id=$2 AND received_at>=now()-$3::int*interval '1 day' ORDER BY received_at DESC LIMIT 100",[p,id,days]),
   pool.query("SELECT * FROM equipment_actuator_commands WHERE project=$1 AND device_id=$2 AND issued_at>=now()-$3::int*interval '1 day' ORDER BY issued_at DESC LIMIT $4",[p,id,days,controlOnly?20:100]),
   pool.query("SELECT session,command_id,command_seq,result,received_at,ack FROM equipment_actuator_acks WHERE project=$1 AND device_id=$2 AND received_at>=now()-$3::int*interval '1 day' ORDER BY received_at DESC LIMIT $4",[p,id,days,controlOnly?100:400])
  ]);
  const s=store.context(p,id),opts=permissionOptions(),blocked=d.archived||d.registration_blocked||d.lifecycle==='retired'||u.role==='viewer';
  const can=cmd=>p!==ACTUATOR_PROJECT?'Previous MQTT project — historical records only':blocked?'Device or account is read-only':movementPermission(cmd,u,s,opts);
  r.json({online:store.online(p,id),latest:latest.rows[0]||null,days,daily:daily.rows,events:events.rows,connections:connections.rows,
   commands:commands.rows.map(c=>commandResult(c,acks.rows)),acks:acks.rows.slice(0,150),
   control:{status:can('status'),close:can('close'),open:can('open')}});
 }));
 app.post(path+'/command',route(async(q,r)=>{
  const command=q.body?.command;
  if(!inSet(command,['status','open','close']))return r.status(400).json({error:'Invalid command'});
  const u=command==='open'?await elevated(q,r):await auth(q,r);if(!u)return;
  if(u.role==='viewer')return r.status(403).json({error:'Read-only account'});
  const d=await device(q,r,u);if(!d)return;
  const p=q.params.project,id=q.params.id;
  if(p!==ACTUATOR_PROJECT)return r.status(409).json({error:'Previous MQTT project is historical only; use likkactu'});
  if(d.archived||d.registration_blocked||d.lifecycle==='retired')return r.status(409).json({error:'Device is not eligible for commands'});
  if(command!=='status'&&q.body?.confirm!==command)return r.status(400).json({error:'Explicit operation confirmation required'});
  return dispatchActuatorCommand(q,r,{u,p,id,command,getPool,store,mqtt});
 }));
}

// Shared dispatcher: one audit/sequence/lock/permission path for both portals.
export async function dispatchActuatorCommand(q,r,{u,p,id,command,getPool,store,mqtt,authorize,origin='admin_dashboard'}){
  const pool=getPool(),c=await pool.connect();const lock='actuator-command/'+p+'/'+id;let locked=false,scopeLocked=false;
  try{
   locked=(await c.query('SELECT pg_try_advisory_lock(hashtext($1)) AS locked',[lock])).rows[0]?.locked===true;
   if(!locked)return r.status(409).json({error:'Another command is being prepared; refresh and try again'});
   if(authorize){
    await c.query("SELECT pg_advisory_lock_shared(hashtext('likk-authorization'))");scopeLocked=true;
    const denied=await authorize(c);if(denied)return r.status(403).json({error:denied});
   }
   // Recheck registration and freshness while holding publisher lock.
   const fresh=(await c.query("SELECT device_type,archived,registration_blocked,lifecycle FROM equipment_devices WHERE project=$1 AND device_id=$2",[p,id])).rows[0];
   if(!fresh||fresh.device_type!=='actuator'||fresh.archived||fresh.registration_blocked||fresh.lifecycle==='retired')return r.status(409).json({error:'Device not eligible'});
   const state=store.context(p,id),reason=movementPermission(command,u,state,permissionOptions());
   if(reason)return r.status(409).json({error:reason});
   if(!nat(state.hiveLastCommandSeq)||state.hiveLastCommandSeq>MAX_SEQ)return r.status(409).json({error:'Controller sequence not available'});
   const session=state.hiveSession;
   const last=(await c.query('SELECT COALESCE(MAX(command_seq),0) AS n FROM equipment_actuator_commands WHERE project=$1 AND device_id=$2 AND session=$3',[p,id,session])).rows[0];
   const seq=Math.max(Number(last?.n||0),state.hiveLastCommandSeq)+1;
   if(!nat(seq)||seq>MAX_SEQ)return r.status(409).json({error:'Session sequence exhausted; reconnect controller'});
   // Reserve sequence and persist audit BEFORE publishing. Never reuse it.
   const now=Date.now(),commandId=randomUUID(),expiresAt=Math.floor(now/1000)+25;
   await c.query(`INSERT INTO equipment_actuator_commands(project,device_id,command_id,session,command_seq,command,actor,issued_at,expires_at,origin)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,[p,id,commandId,session,seq,command,u.username,new Date(now),new Date(expiresAt*1000),origin]);
   const next=store.context(p,id);
   const dispatch=next?.hiveSession===session&&!movementPermission(command,u,next,permissionOptions())&&
    next.hiveLastCommandSeq<seq?await publish(mqtt,`${p}/${id}/cmd/actuator`,{commandId,session,commandSeq:seq,command,expiresAt}):'not_sent';
   await c.query('UPDATE equipment_actuator_commands SET dispatch=$4 WHERE project=$1 AND device_id=$2 AND command_id=$3',[p,id,commandId,dispatch]);
   r.status(202).json({commandId,commandSeq:seq,session,dispatch,expiresAt,command});
  }finally{
   let broken=false;
   if(scopeLocked)try{await c.query("SELECT pg_advisory_unlock_shared(hashtext('likk-authorization'))");}catch{broken=true;}
   if(locked)try{await c.query('SELECT pg_advisory_unlock(hashtext($1))',[lock]);}catch{broken=true;}
   c.release(broken);
  }
}
