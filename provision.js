// Master-only provisioning for likkactu. No movement or raw MQTT endpoints.
import {randomUUID,randomBytes,createCipheriv} from 'node:crypto';
import {initializeApVault,installApVault} from './ap_credential.js';
const P='likkactu',ID=/^[A-F0-9]{12}$/,CLIENT=/^[0-9]{1,4}$/,DEVICE=/^[0-9]{1,16}$/,KEY=/^[0-9a-fA-F]{64}$/;
const REQUEST=/^[0-9a-f-]{36}$/,SESSION=/^[A-F0-9]{16}-[A-F0-9]{8}$/;
export function validIds(c,d){return typeof c==='string'&&typeof d==='string'&&CLIENT.test(c)&&DEVICE.test(d);}
export function validWifi(s,p){return typeof s==='string'&&typeof p==='string'&&Buffer.byteLength(s)>=1&&Buffer.byteLength(s)<=32&&Buffer.byteLength(p)>=8&&Buffer.byteLength(p)<=63&&!/[\x00-\x1f\x7f]/.test(s+p);}
export function envelope({id,requestId,session,revision,expiresAt,key,payload},nonce=randomBytes(12)){
 if(!KEY.test(key)||!ID.test(id)||!SESSION.test(session)||!REQUEST.test(requestId)||!Number.isInteger(revision)||revision<0||revision>=0xfffffffe)throw Error('Invalid provisioning context');
 const aad=Buffer.from([id,session,requestId,expiresAt,revision].join('|')),keyBytes=Buffer.from(key,'hex'),plain=Buffer.from(JSON.stringify(payload));
 try{if(plain.length>256)throw Error('Configuration too large');const c=createCipheriv('aes-256-gcm',keyBytes,nonce);c.setAAD(aad);const ct=Buffer.concat([c.update(plain),c.final()]);return {requestId,session,expiresAt,revision,nonce:nonce.toString('hex'),ct:ct.toString('hex'),tag:c.getAuthTag().toString('hex')};}finally{keyBytes.fill(0);plain.fill(0);}
}
export async function initializeProvision(pool){
 await initializeApVault(pool);
 await pool.query(`CREATE TABLE IF NOT EXISTS likk_install_reservations(
 client_id text NOT NULL,legacy_device_id text NOT NULL,hardware_id text NOT NULL,request_id text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(client_id,legacy_device_id));
 CREATE TABLE IF NOT EXISTS likk_install_requests(
 request_id text PRIMARY KEY,hardware_id text NOT NULL,kind text NOT NULL,client_id text,legacy_device_id text,
 revision bigint NOT NULL,session text NOT NULL,actor text NOT NULL,state text NOT NULL,reason text,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
 CREATE INDEX IF NOT EXISTS likk_install_requests_device ON likk_install_requests(hardware_id,created_at DESC);`);
}
// One short-lived independent LIKK connection. Never publish any other
// command, no retained publish, no LWT on a candidate identity.
// Diagnostics report only fixed classification labels, never credentials,
// URLs, MQTT topics, device IDs, raw error messages or message payloads.
function probeLog(phase,code){console.info('[LIKK probe] '+phase+': '+code);}
function probeErrorCode(e){
 const code=e?.code;
 const allowed=['ENOTFOUND','EAI_AGAIN','ECONNREFUSED','ECONNRESET','ETIMEDOUT','EHOSTUNREACH','ENETUNREACH','EPIPE','CERT_HAS_EXPIRED','DEPTH_ZERO_SELF_SIGNED_CERT','UNABLE_TO_VERIFY_LEAF_SIGNATURE','ERR_TLS_CERT_ALTNAME_INVALID'];
 if(allowed.includes(code))return code;
 if([1,2,3,4,5,128,132,133,134,135,136,137,138,140,144,149,151,153,154,155,156,157,159].includes(code))return 'MQTT_'+code;
 return 'unspecified_error';
}
export async function probeLegacy(clientId,deviceId,{connect,env=process.env,interval=5000,limit=26000,reference=false}={}){
 const phase=reference?'reference':'candidate';
 const log=code=>probeLog(phase,code);
 if(!validIds(clientId,deviceId)){log('invalid_numeric_ids');return 'unavailable';}
 const url=env.LIKK_PROBE_URL||'',user=env.LIKK_PROBE_USER||'',pass=env.LIKK_PROBE_PASS||'',master=env.LIKK_PROBE_COMMAND_PASSWORD||'';
 const missing=['LIKK_PROBE_URL','LIKK_PROBE_USER','LIKK_PROBE_PASS','LIKK_PROBE_COMMAND_PASSWORD'].filter(k=>!env[k]);
 if(missing.length){log('missing_environment '+missing.join(','));return 'unavailable';}
 if(!/^mqtts?:\/\/[^\s/@]+(?::\d+)?$/.test(url)){log('invalid_broker_url_format');return 'unavailable';}
 if(!/^[\x21-\x7e]{1,63}$/.test(master)||master.includes('*')){log('invalid_command_password_format');return 'unavailable';}
 if(!connect){try{connect=(await import('mqtt')).connect}catch{log('mqtt_dependency_unavailable');return 'unavailable'}}
 log('connecting');
 return new Promise(resolve=>{
  let c,done=false,timer,step,sent=0,stage='connect',observed='no_status_reply';const stat='stat/'+clientId+'/'+deviceId,push='push/'+clientId+'/'+deviceId;
  const finish=(v,reason)=>{if(done)return;done=true;clearTimeout(timer);clearTimeout(step);log(reason);try{c?.end(true)}catch{}resolve(v)};
  timer=setTimeout(()=>finish('unavailable','timeout_'+stage),limit);
  try{
   c=connect(url,{username:user,password:pass,clientId:'likk-probe-'+randomBytes(8).toString('hex'),clean:true,reconnectPeriod:0,connectTimeout:7000,keepalive:20});
   c.on('error',e=>finish('unavailable','error_'+stage+'_'+probeErrorCode(e)));
   c.on('close',()=>finish('unavailable','connection_closed_'+stage));
   c.on('offline',()=>finish('unavailable','connection_offline_'+stage));
   c.on('message',(topic,buf,packet)=>{if(topic!==stat||done)return;
    if(!reference)return finish('occupied','candidate_status_traffic_detected');
    if(packet?.retain){observed='retained_status_only';return;}
    if(!sent)return;
    const v=buf.toString();
    if(/^\$[ocu]: /.test(v)||/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} Status: (Open Valve|Close Valve|Undefined)\s*$/.test(v))return finish('occupied','verified_status_reply');
    // Classify known legacy error messages without exposing payload or key.
    if(/Wrong Password\s*$/i.test(v)){observed='command_password_rejected';log(observed);}
    else if(/Wrong format\s*$/i.test(v)){observed='command_format_rejected';log(observed);}
    else if(observed!=='command_password_rejected'&&observed!=='command_format_rejected'){observed='unrecognized_status_traffic';}
   });
   c.once('connect',()=>{
    if(done)return;stage='subscribe';log('connected');
    c.subscribe(stat,{qos:1},(e,granted)=>{
     if(done)return;if(e)return finish('unavailable','subscribe_error_'+probeErrorCode(e));
     if(!granted?.some(g=>g.topic===stat&&g.qos<128))return finish('unavailable','subscribe_denied');
     log('subscribed');stage='status';
     const attempt=()=>{
      if(done)return;if(!c.connected)return finish('unavailable','connection_lost_before_status');
      if(sent===3)return finish('no_response',reference?observed:'no_candidate_response');
      sent++;log('status_request_'+sent);c.publish(push,'*'+master+'*status',{qos:1,retain:false},err=>{
       if(done)return;if(err)return finish('unavailable','publish_error_'+probeErrorCode(err));
       step=setTimeout(attempt,interval);
      });
     };
     attempt();
    });
   });
  }catch{finish('unavailable','connection_setup_failed')}
 });
}
function response(r,code,error){return r.status(code).json({error});}
export function installProvision(app,{route,auth,elevated,getPool,ready,store,mqtt,allowed,probe=probeLegacy,referenceCheck=async()=>{const c=process.env.LIKK_PROBE_REFERENCE_CLIENT_ID,d=process.env.LIKK_PROBE_REFERENCE_DEVICE_ID;if(!validIds(c,d)){probeLog('reference','missing_or_invalid_reference_ids');return false;}return await probeLegacy(c,d,{reference:true})==='occupied';}}){
 const path='/api/admin/projects/:project/devices/:id/provision';
 async function permitted(q,r,write=false){
  if(!ready()){response(r,503,'Provisioning is disabled or initialization incomplete');return null;}
  const u=write?await elevated(q,r):await auth(q,r);if(!u)return null;
  const id=q.params.id;
  if(u.role!=='master'||u.project!==P||q.params.project!==P||!ID.test(id)||!allowed(id)){response(r,403,'Master LIKK administration only');return null;}
  const d=(await getPool().query("SELECT device_id FROM equipment_devices WHERE project=$1 AND device_id=$2 AND device_type='actuator' AND NOT archived AND NOT registration_blocked AND lifecycle<>'retired'",[P,id])).rows[0];
  if(!d){response(r,404,'Actuator is not eligible');return null;}return u;
 }
 const configAck=async(topic,buf,packet)=>{
  if(!ready()||packet?.retain||buf.length>2048)return;
  const [p,id,kind,...rest]=topic.split('/');if(p!==P||kind!=='configAck'||rest.length||!ID.test(id)||!allowed(id))return;
  try{
   const a=JSON.parse(buf);if(a.deviceId!==id||!REQUEST.test(a.requestId||'')||!SESSION.test(a.session||'')||!['testing','completed','rejected'].includes(a.result)||!Number.isInteger(a.revision)||typeof a.reason!=='string'||!/^[a-z0-9_]{1,80}$/.test(a.reason))return;
   const c=await getPool().connect();try{await c.query('BEGIN');
    const row=(await c.query('SELECT * FROM likk_install_requests WHERE request_id=$1 AND hardware_id=$2 AND session=$3 FOR UPDATE',[a.requestId,id,a.session])).rows[0];
    if(row&&!['completed','rejected','not_sent'].includes(row.state)&&row.state!=='probing'&&(a.result!=='completed'||a.revision===Number(row.revision)+1)){
     await c.query('UPDATE likk_install_requests SET state=$2,reason=$3,updated_at=now() WHERE request_id=$1',[a.requestId,a.result,a.reason]);
     if(a.result==='rejected'&&row.kind==='identity')await c.query('DELETE FROM likk_install_reservations WHERE request_id=$1',[a.requestId]);
    }
    await c.query('COMMIT');
   }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}
  }catch{console.error('LIKK configuration acknowledgement could not be persisted');}
 };
 installApVault(app,{path,route,permitted,getPool,store});
 mqtt.on('message',configAck);
 app.get(path,route(async(q,r)=>{
  if(!await permitted(q,r))return;const id=q.params.id;
  const s=store.context(P,id);
  const requests=(await getPool().query('SELECT request_id,kind,client_id,legacy_device_id,state,reason,created_at,updated_at FROM likk_install_requests WHERE hardware_id=$1 ORDER BY created_at DESC LIMIT 25',[id])).rows;
  r.json({ready:!!s?.provisionPaired&&s.timeValid===true,revision:s?.configRevision??null,requests});
 }));
 app.post(path,route(async(q,r)=>{
  const u=await permitted(q,r,true);if(!u)return;const id=q.params.id,body=q.body||{},kind=body.kind;
  if(!['identity','wifi','activate','restart'].includes(kind)||typeof body.key!=='string'||!KEY.test(body.key))return response(r,400,'Valid device pairing key and configuration type required');
  const payload=kind==='identity'?{kind,clientId:body.clientId,deviceId:body.deviceId}:kind==='wifi'?{kind,ssid:body.ssid,password:body.password}:{kind};
  if(kind==='identity'&&(!validIds(payload.clientId,payload.deviceId)||body.confirmFree!==true))return response(r,400,'Numeric IDs and installation confirmation required');
  if(kind==='wifi'&&!validWifi(payload.ssid,payload.password))return response(r,400,'SSID 1–32 bytes, secured WPA password 8–63 bytes required');
  const pool=getPool(),s=store.context(P,id);
  if(!s||s.timeValid!==true||s.provisionPaired!==true||!Number.isInteger(s.configRevision)||s.configRevision>=0xfffffffe)return response(r,409,'Device must be V0.4.0+, online, paired and time synchronized');
  if(['activate','restart'].includes(kind)){
   if(body.confirm!==kind)return response(r,400,'Explicit maintenance confirmation required');
   if(typeof s.identityActivating!=='boolean'||s.maintenanceBusy!==false)return response(r,409,'Firmware 0.4.1 or later, idle maintenance state required');
   if(kind==='activate'&&(s.identityPending!==true||s.identityActivating===true||!validIds(s.stagedClientId,s.stagedDeviceId)))return response(r,409,'No valid staged identity available');
   if(kind==='restart'&&(s.restartAllowed!==true||s.identityPending===true))return response(r,409,'Restart requires confirmed open, stationary valve and no pending identity');
  }
  const probeClient=kind==='activate'?s.stagedClientId:payload.clientId,probeDevice=kind==='activate'?s.stagedDeviceId:payload.deviceId;
  if(kind==='identity'&&(s.identityPending===true||(s.legacyClientId===payload.clientId&&s.legacyDeviceId===payload.deviceId)))return response(r,409,'Identity already assigned or awaiting supervised restart');
  if(kind==='wifi'&&(s.network!=='ethernet'||s.ethLink!==true))return response(r,409,'Connect and verify Ethernet before testing a Wi-Fi change');
  const requestId=randomUUID(),c=await pool.connect();let registered=false;
  try{
   await c.query('BEGIN');await c.query("SELECT pg_advisory_xact_lock(hashtext('likk-install'))");
   const busy=(await c.query("SELECT 1 FROM likk_install_requests WHERE hardware_id=$1 AND state IN ('probing','queued','dispatched','testing') AND created_at>now()-interval '3 minutes' LIMIT 1",[id])).rows.length;
   if(busy){await c.query('ROLLBACK');return response(r,409,'A configuration operation is already in progress; check its history')}
   if(kind==='identity'){
    const occupied=(await c.query(`SELECT 1 FROM equipment_actuator_latest WHERE project='likkactu' AND device_id<>$1 AND
      ((status->>'legacyClientId'=$2 AND status->>'legacyDeviceId'=$3) OR (status->>'stagedClientId'=$2 AND status->>'stagedDeviceId'=$3)) LIMIT 1`,[id,payload.clientId,payload.deviceId])).rows.length;
    if(occupied){await c.query('ROLLBACK');return response(r,409,'ID already registered on another actuator')}
    const reserved=await c.query('INSERT INTO likk_install_reservations(client_id,legacy_device_id,hardware_id,request_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING request_id',[payload.clientId,payload.deviceId,id,requestId]);
    if(!reserved.rows.length){await c.query('ROLLBACK');return response(r,409,'ID reserved; verify previous assignment before reuse')}
    // Preserve the prior active ID, even if it was configured before this
    // module existed. No checkout/reuse based only on a silent topic.
    if(s.legacyExplicit!==false&&validIds(s.legacyClientId,s.legacyDeviceId)){
     await c.query('INSERT INTO likk_install_reservations(client_id,legacy_device_id,hardware_id,request_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',[s.legacyClientId,s.legacyDeviceId,id,'prior-'+id+'-'+requestId]);
    }
   }
   if(kind==='activate'){
    const owner=(await c.query('SELECT hardware_id FROM likk_install_reservations WHERE client_id=$1 AND legacy_device_id=$2',[probeClient,probeDevice])).rows[0];
    if(owner?.hardware_id!==id){await c.query('ROLLBACK');return response(r,409,'Staged identity reservation unavailable; verify inventory before activation')}
   }
   await c.query('INSERT INTO likk_install_requests(request_id,hardware_id,kind,client_id,legacy_device_id,revision,session,actor,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[requestId,id,kind,['identity','activate'].includes(kind)?probeClient:null,['identity','activate'].includes(kind)?probeDevice:null,s.configRevision,s.hiveSession,u.username,['identity','activate'].includes(kind)?'probing':'queued']);
   await c.query('COMMIT');registered=true;
  }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}
  if(!registered)return;
  // No password, key, SSID, or encrypted credential payload in the DB/audit.
  const noSend=async(reason)=>{const cx=await pool.connect();try{await cx.query('BEGIN');await cx.query("UPDATE likk_install_requests SET state='not_sent',reason=$2,updated_at=now() WHERE request_id=$1",[requestId,reason]);await cx.query('DELETE FROM likk_install_reservations WHERE request_id=$1',[requestId]);await cx.query('COMMIT')}catch(e){await cx.query('ROLLBACK').catch(()=>{});throw e}finally{cx.release()}};
  if(['identity','activate'].includes(kind)){
   let result;try{
    if(!await referenceCheck())result='unavailable';
    else result=await probe(probeClient,probeDevice);
   }catch{result='unavailable'}
   if(result!=='no_response'){await noSend(result==='occupied'?'legacy_topic_occupied':'legacy_probe_unavailable');return response(r,409,result==='occupied'?'LIKK status traffic detected; identity not assigned':'Cannot verify LIKK broker/probe; identity not assigned')}
  }
  const current=store.context(P,id);
  if(!current||current.hiveSession!==s.hiveSession||current.configRevision!==s.configRevision||!mqtt.connected||(kind==='wifi'&&current.network!=='ethernet')||(kind==='restart'&&current.restartAllowed!==true)||(kind==='activate'&&(current.stagedClientId!==probeClient||current.stagedDeviceId!==probeDevice||current.identityPending!==true))){
   await noSend('controller_context_changed');return response(r,409,'Controller connection or configuration changed; try again');
  }
  const eligible=(await pool.query("SELECT 1 FROM equipment_devices WHERE project=$1 AND device_id=$2 AND NOT archived AND NOT registration_blocked AND lifecycle<>'retired'",[P,id])).rows.length;
  if(!eligible){await noSend('device_ineligible');return response(r,409,'Device no longer eligible')}
  let message;try{message=envelope({id,requestId,session:s.hiveSession,revision:s.configRevision,expiresAt:Math.floor(Date.now()/1000)+45,key:body.key,payload})}catch{await noSend('encryption_failed');return response(r,400,'Configuration encryption failed')}
  await pool.query("UPDATE likk_install_requests SET state='queued',reason=$2,updated_at=now() WHERE request_id=$1",[requestId,['identity','activate'].includes(kind)?'probe_no_response_confirmed_by_operator':kind==='restart'?'restart_requested':'wifi_trial_requested']);
  const dispatch=await new Promise(resolve=>{let finished=false;const finish=v=>{if(finished)return;finished=true;clearTimeout(timer);resolve(v)};const timer=setTimeout(()=>finish('delivery_uncertain'),5000);try{mqtt.publish(P+'/'+id+'/cmd/provision',JSON.stringify(message),{qos:1,retain:false},e=>finish(e?'delivery_uncertain':'dispatched'))}catch{finish('delivery_uncertain')}});
  await pool.query("UPDATE likk_install_requests SET state=$2,updated_at=now() WHERE request_id=$1 AND state='queued'",[requestId,dispatch]);
  r.status(202).json({requestId,dispatch});
 }));
 return configAck;
}
