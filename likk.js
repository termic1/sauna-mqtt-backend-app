// LIKK customer portal V1.0.0 — separate account/session domain, shared actuator telemetry.
import {randomBytes,randomUUID,createHmac} from 'node:crypto';
import {ACTUATOR_PROJECT,commandResult,dispatchActuatorCommand,movementPermission,permissionOptions} from './actuators.js';
const P=ACTUATOR_PROJECT, ID=/^[A-F0-9]{12}$/, USER=/^[a-z0-9_.-]{3,80}$/, UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const roles=['administrator','manager','resident'];
const validPassword=p=>typeof p==='string'&&p.length>=12&&p.length<=128;
const safeText=(v,max)=>typeof v==='string'&&v.trim().length<=max?v.trim():null;
const unique=(a,pattern)=>Array.isArray(a)&&a.length<=1000&&a.every(v=>typeof v==='string'&&pattern.test(v))?[...new Set(a)]:null;
const audit=(c,u,action)=>c.query('INSERT INTO likk_audit(actor,action) VALUES($1,$2)',[u,action]);
async function write(pool,fn){const c=await pool.connect();try{await c.query('BEGIN');await c.query("SELECT pg_advisory_xact_lock(hashtext('likk-authorization'))");const result=await fn(c);await c.query('COMMIT');return result;}catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}}
export async function initializeLikk(pool,hash,env=process.env){
 await pool.query(`
 CREATE TABLE IF NOT EXISTS likk_properties(id uuid PRIMARY KEY,name text NOT NULL,address text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
 CREATE TABLE IF NOT EXISTS likk_valves(device_id text PRIMARY KEY,property_id uuid NOT NULL REFERENCES likk_properties(id),name text NOT NULL,location text NOT NULL DEFAULT '',assigned_at timestamptz NOT NULL DEFAULT now());
 CREATE INDEX IF NOT EXISTS likk_valves_property ON likk_valves(property_id);
 CREATE TABLE IF NOT EXISTS likk_users(username text PRIMARY KEY,password_hash text NOT NULL,role text NOT NULL CHECK(role IN ('administrator','manager','resident')),can_close boolean NOT NULL DEFAULT false,disabled boolean NOT NULL DEFAULT false,created_at timestamptz NOT NULL DEFAULT now());
 CREATE TABLE IF NOT EXISTS likk_property_grants(username text NOT NULL REFERENCES likk_users(username),property_id uuid NOT NULL REFERENCES likk_properties(id),granted_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(username,property_id));
 CREATE TABLE IF NOT EXISTS likk_valve_grants(username text NOT NULL REFERENCES likk_users(username),device_id text NOT NULL REFERENCES likk_valves(device_id) ON DELETE CASCADE,granted_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(username,device_id));
 CREATE TABLE IF NOT EXISTS likk_sessions(token_hash text PRIMARY KEY,username text NOT NULL REFERENCES likk_users(username),expires timestamptz NOT NULL);
 CREATE INDEX IF NOT EXISTS likk_sessions_user ON likk_sessions(username);
 CREATE TABLE IF NOT EXISTS likk_audit(id bigserial PRIMARY KEY,actor text NOT NULL,action text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
 `);
 const name=String(env.LIKK_BOOTSTRAP_USERNAME||'').trim().toLowerCase(),password=env.LIKK_BOOTSTRAP_PASSWORD;
 if(USER.test(name)&&validPassword(password))await write(pool,async c=>{
  if((await c.query('SELECT 1 FROM likk_users LIMIT 1')).rows.length)return;
  await c.query("INSERT INTO likk_users(username,password_hash,role) VALUES($1,$2,'administrator')",[name,await hash(password)]);
  await audit(c,name,'initial administrator created');
 });
}
// Project and equipment lifecycle filtering precede grants. Old sessions
// cannot retain access because role, assignments and grants are read from DB.
export const scopeSQL=`
 SELECT d.device_id,d.firmware,d.last_seen,d.lifecycle,v.name,v.location,v.property_id,v.assigned_at,
 p.name AS property_name,p.address AS property_address,a.status,
 CASE WHEN $2='administrator' THEN NULL ELSE GREATEST(v.assigned_at,COALESCE(pg.granted_at,vg.granted_at)) END AS history_from
 FROM equipment_devices d
 LEFT JOIN likk_valves v ON v.device_id=d.device_id
 LEFT JOIN likk_properties p ON p.id=v.property_id
 LEFT JOIN likk_property_grants pg ON pg.property_id=v.property_id AND pg.username=$1
 LEFT JOIN likk_valve_grants vg ON vg.device_id=v.device_id AND vg.username=$1
 LEFT JOIN equipment_actuator_latest a ON a.project=d.project AND a.device_id=d.device_id
 WHERE d.project='likkactu' AND d.device_type='actuator' AND NOT d.archived AND NOT d.registration_blocked AND d.lifecycle<>'retired'
 AND ($2='administrator' OR ($2='manager' AND pg.username IS NOT NULL) OR ($2='resident' AND vg.username IS NOT NULL))
 AND ($3::text IS NULL OR d.device_id=$3)`;
export async function scopedValves(c,u,id=null){return (await c.query(scopeSQL,[u.username,u.role,id])).rows;}
const stateFields=['position','target','state','feedbackValid','moving','fault','faultCode','tamperOpen','legacyMqttConnected','legacyEchoOK','hiveMqttConnected','network','lastCommandSource','travelMs'];
const publicState=s=>s?Object.fromEntries(stateFields.filter(k=>Object.hasOwn(s,k)).map(k=>[k,s[k]])):null;
function valve(row,store,allowed){const {status,history_from,assigned_at,...data}=row;return {...data,assigned_at,historyFrom:history_from,status:publicState(status),online:allowed(data.device_id)&&store.online(P,data.device_id)};}
function closeAllowed(u){return u.can_close&&process.env.LIKK_CUSTOMER_CLOSE_ENABLED==='true';}
function control(u,row,store,allowed){if(!allowed(row.device_id))return {status:'Device unavailable',close:'Device unavailable',open:'Opening is restricted to the existing master administration platform'};
 const s=store.context(P,row.device_id),actor={role:'admin'};
 return {status:movementPermission('status',actor,s,permissionOptions()),close:closeAllowed(u)?movementPermission('close',actor,s,permissionOptions()):'Customer remote closing not authorized',open:'Opening is restricted to the existing master administration platform'};
}
async function editUser(c,actor,username,body,hash,creating){
 const role=body.role,propertyIds=unique(body.properties,UUID),deviceIds=unique(body.valves,ID);
 if(!USER.test(username)||!roles.includes(role)||!propertyIds||!deviceIds||typeof body.disabled!=='boolean'||typeof body.canClose!=='boolean'||
 (role!=='manager'&&propertyIds.length)||(role!=='resident'&&deviceIds.length)|| (creating&&!validPassword(body.password))||(!creating&&body.password!==''&&body.password!==undefined&&!validPassword(body.password)))return {error:'Invalid account, password or permissions',code:400};
 if(!creating&&actor.username===username)return {error:'Use another administrator to edit this account',code:403};
 if(role==='manager'&&propertyIds.length&&(await c.query('SELECT id FROM likk_properties WHERE id=ANY($1::uuid[])',[propertyIds])).rows.length!==propertyIds.length)return {error:'Unknown property',code:400};
 if(role==='resident'&&deviceIds.length&&(await c.query("SELECT v.device_id FROM likk_valves v JOIN equipment_devices d ON d.device_id=v.device_id AND d.project='likkactu' WHERE v.device_id=ANY($1::text[]) AND d.device_type='actuator' AND NOT d.archived AND NOT d.registration_blocked AND d.lifecycle<>'retired'",[deviceIds])).rows.length!==deviceIds.length)return {error:'Unknown or unassigned valve',code:400};
 if(creating){
  if((await c.query('SELECT username FROM likk_users WHERE username=$1',[username])).rows.length)return {error:'Username already exists',code:409};
  await c.query('INSERT INTO likk_users(username,password_hash,role,can_close,disabled) VALUES($1,$2,$3,$4,$5)',[username,await hash(body.password),role,body.canClose,body.disabled]);
 }else{
  const h=body.password?await hash(body.password):null;
  const result=await c.query('UPDATE likk_users SET role=$2,can_close=$3,disabled=$4,password_hash=COALESCE($5,password_hash) WHERE username=$1',[username,role,body.canClose,body.disabled,h]);
  if(!result.rowCount)return {error:'Account not found',code:404};
 }
 // Preserve date of unchanged grants; remove any permissions outside role.
 await c.query('DELETE FROM likk_property_grants WHERE username=$1 AND NOT(property_id=ANY($2::uuid[]))',[username,propertyIds]);
 await c.query('DELETE FROM likk_valve_grants WHERE username=$1 AND NOT(device_id=ANY($2::text[]))',[username,deviceIds]);
 for(const id of propertyIds)await c.query('INSERT INTO likk_property_grants(username,property_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[username,id]);
 for(const id of deviceIds)await c.query('INSERT INTO likk_valve_grants(username,device_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[username,id]);
 await c.query('DELETE FROM likk_sessions WHERE username=$1',[username]);
 await audit(c,actor.username,(creating?'Created ':'Updated ')+username+' as '+role+'; close='+body.canClose+'; disabled='+body.disabled);
 return {ok:true};
}
export function installLikkRoutes(app,{route,getPool,ready,secret,hash,verify,store,mqtt,allowed}){
 const base='/api/likk',attempts=new Map(),digest=t=>createHmac('sha256',secret).update('likk-portal:'+t).digest('hex');
 const wrap=fn=>route(async(q,r)=>{if(!ready())return r.status(503).json({error:'LIKK customer portal is not enabled or ready'});return fn(q,r);});
 const token=q=>String(q.headers?.authorization||'').match(/^Bearer ([a-f0-9]{64})$/)?.[1];
 async function lookup(c,q){const t=token(q);return t&&(await c.query('SELECT u.username,u.role,u.can_close FROM likk_sessions s JOIN likk_users u USING(username) WHERE s.token_hash=$1 AND s.expires>now() AND NOT u.disabled',[digest(t)])).rows[0];}
 async function auth(q,r,admin=false){const u=await lookup(getPool(),q);if(!u){r.status(401).json({error:'Sign in required'});return null;}if(admin&&u.role!=='administrator'){r.status(403).json({error:'Administrator required'});return null;}return u;}
 // Guard changes with actual DB session lookup inside an authorization lock.
 async function adminWrite(q,r,fn){const u=await auth(q,r,true);if(!u)return;const result=await write(getPool(),async c=>{const current=await lookup(c,q);if(current?.role!=='administrator')return {error:'Authorization changed',code:403};return fn(c,current);});if(result.error)return r.status(result.code||400).json({error:result.error});r.json(result);}
 function throttle(name){const now=Date.now();for(const [k,v] of attempts)if(now>=v.until)attempts.delete(k);if(attempts.size>1000)return false;
  for(const [key,max] of [['global',30],['user:'+name,8]])if((attempts.get(key)?.count||0)>=max)return false;
  for(const key of ['global','user:'+name]){const a=attempts.get(key)||{count:0,until:now+60000};a.count++;attempts.set(key,a);}return true;}
 app.post(base+'/login',wrap(async(q,r)=>{
  const username=String(q.body?.username||'').trim().toLowerCase().slice(0,80),password=q.body?.password;
  if(!throttle(username))return r.status(429).json({error:'Too many attempts. Try again in one minute.'});
  if(!USER.test(username)||!validPassword(password))return r.status(401).json({error:'Invalid login'});
  const result=await write(getPool(),async c=>{
   const u=(await c.query('SELECT * FROM likk_users WHERE username=$1',[username])).rows[0];
   if(!u||u.disabled||!await verify(password,u.password_hash))return null;
   const t=randomBytes(32).toString('hex');await c.query('DELETE FROM likk_sessions WHERE expires<=now()');
   await c.query("INSERT INTO likk_sessions(token_hash,username,expires) VALUES($1,$2,now()+interval '30 minutes')",[digest(t),username]);
   return {token:t,username,role:u.role,canClose:u.can_close};
  });
  if(!result)return r.status(401).json({error:'Invalid login'});r.json(result);
 }));
 app.post(base+'/logout',wrap(async(q,r)=>{const t=token(q);if(t)await getPool().query('DELETE FROM likk_sessions WHERE token_hash=$1',[digest(t)]);r.json({ok:true});}));
 app.put(base+'/password',wrap(async(q,r)=>{
  const u=await auth(q,r);if(!u)return;if(!validPassword(q.body?.password)||!validPassword(q.body?.newPassword))return r.status(400).json({error:'Passwords must be 12–128 characters'});
  if(!throttle(u.username))return r.status(429).json({error:'Try again in one minute'});
  const result=await write(getPool(),async c=>{const current=await lookup(c,q);if(!current)return false;const h=(await c.query('SELECT password_hash FROM likk_users WHERE username=$1',[u.username])).rows[0]?.password_hash;if(!await verify(q.body.password,h))return false;
   await c.query('UPDATE likk_users SET password_hash=$2 WHERE username=$1',[u.username,await hash(q.body.newPassword)]);await c.query('DELETE FROM likk_sessions WHERE username=$1',[u.username]);await audit(c,u.username,'Changed password');return true;});
  if(!result)return r.status(403).json({error:'Password or session not valid'});r.json({ok:true});
 }));
 app.get(base+'/overview',wrap(async(q,r)=>{const u=await auth(q,r);if(!u)return;
  const rows=await scopedValves(getPool(),u);
  const properties=(await getPool().query(`SELECT p.id,p.name,p.address FROM likk_properties p
   WHERE $2='administrator' OR ($2='manager' AND EXISTS(SELECT 1 FROM likk_property_grants g WHERE g.username=$1 AND g.property_id=p.id)) OR ($2='resident' AND p.id=ANY($3::uuid[])) ORDER BY p.name,p.id`,[u.username,u.role,rows.map(v=>v.property_id).filter(Boolean)])).rows;
  r.json({user:{username:u.username,role:u.role,canClose:closeAllowed(u)},properties,valves:rows.filter(v=>allowed(v.device_id)).map(v=>valve(v,store,allowed))});
 }));
 app.get(base+'/valves/:id',wrap(async(q,r)=>{const u=await auth(q,r);if(!u)return;const id=q.params.id;
  if(!ID.test(id)||!allowed(id))return r.status(404).json({error:'Valve not found'});
  const v=(await scopedValves(getPool(),u,id))[0];if(!v)return r.status(404).json({error:'Valve not found'});
  const days=Number(q.query.days||30);if(![7,30,90,365].includes(days))return r.status(400).json({error:'Invalid period'});
  const args=[P,id,days,v.history_from||null],pool=getPool();
  const [daily,events,connections,commands,acks]=await Promise.all([
   pool.query("SELECT day::text,open_ms,closed_ms,unknown_ms,unobserved_ms,open_entries,closed_entries,commands,target_changes FROM equipment_actuator_daily WHERE project=$1 AND device_id=$2 AND day>=(now() AT TIME ZONE 'UTC')::date-($3::int-1) AND ($4::timestamptz IS NULL OR day>($4 AT TIME ZONE 'UTC')::date) ORDER BY day",args),
   pool.query("SELECT received_at,status FROM equipment_actuator_events WHERE project=$1 AND device_id=$2 AND received_at>=now()-$3::int*interval '1 day' AND ($4::timestamptz IS NULL OR received_at>=$4) ORDER BY received_at DESC LIMIT 150",args),
   pool.query("SELECT received_at,online FROM equipment_actuator_connections WHERE project=$1 AND device_id=$2 AND received_at>=now()-$3::int*interval '1 day' AND ($4::timestamptz IS NULL OR received_at>=$4) ORDER BY received_at DESC LIMIT 100",args),
   pool.query("SELECT * FROM equipment_actuator_commands WHERE project=$1 AND device_id=$2 AND issued_at>=now()-$3::int*interval '1 day' AND ($4::timestamptz IS NULL OR issued_at>=$4) ORDER BY issued_at DESC LIMIT 100",args),
   pool.query("SELECT session,command_id,command_seq,result,received_at,ack FROM equipment_actuator_acks WHERE project=$1 AND device_id=$2 AND received_at>=now()-$3::int*interval '1 day' AND ($4::timestamptz IS NULL OR received_at>=$4) ORDER BY received_at DESC LIMIT 400",args)
  ]);
  r.json({valve:valve(v,store,allowed),control:control(u,v,store,allowed),daily:daily.rows,events:events.rows.map(e=>({received_at:e.received_at,event:e.status.event,status:publicState(e.status)})),connections:connections.rows,
   commands:commands.rows.map(c=>{const m=commandResult(c,acks.rows);return {commandId:m.command_id,command:m.command,issuedAt:m.issued_at,phase:m.phase,position:m.position,reason:m.reason,actor:u.role==='administrator'?m.actor:m.actor==='likk:'+u.username?'You':'Authorized operator'};})});
 }));
 app.post(base+'/valves/:id/command',wrap(async(q,r)=>{const u=await auth(q,r);if(!u)return;const id=q.params.id,command=q.body?.command;
  if(!ID.test(id)||!allowed(id)||!(await scopedValves(getPool(),u,id)).length)return r.status(404).json({error:'Valve not found'});
  if(!['status','close'].includes(command))return r.status(403).json({error:'Only status and authorized closing are available in the customer portal'});
  if(command==='close'&&(!closeAllowed(u)||q.body?.confirm!==id))return r.status(403).json({error:'Closing not authorized or specific valve confirmation missing'});
  return dispatchActuatorCommand(q,r,{u:{username:'likk:'+u.username,role:'admin'},p:P,id,command,getPool,store,mqtt,origin:'customer_portal',authorize:async c=>{
   const user=await lookup(c,q);if(!user||!(await scopedValves(c,user,id)).length||!allowed(id))return 'Access revoked';
   if(command==='close'&&!closeAllowed(user))return 'Closing permission revoked';return null;
  }});
 }));
 app.post(base+'/properties',wrap((q,r)=>adminWrite(q,r,async(c,u)=>{const name=safeText(q.body?.name,150),address=safeText(q.body?.address,500);if(!name||!address)return {error:'Property name and address required'};const id=randomUUID();await c.query('INSERT INTO likk_properties(id,name,address) VALUES($1,$2,$3)',[id,name,address]);await audit(c,u.username,'Created property '+id);return {ok:true,id};})));
 app.put(base+'/properties/:id',wrap((q,r)=>adminWrite(q,r,async(c,u)=>{const id=q.params.id,name=safeText(q.body?.name,150),address=safeText(q.body?.address,500);if(!UUID.test(id)||!name||!address)return {error:'Invalid property'};const result=await c.query('UPDATE likk_properties SET name=$2,address=$3 WHERE id=$1',[id,name,address]);if(!result.rowCount)return {error:'Unknown property',code:404};await audit(c,u.username,'Updated property '+id);return {ok:true};})));
 app.put(base+'/valves/:id/assignment',wrap((q,r)=>adminWrite(q,r,async(c,u)=>{const id=q.params.id,property=q.body?.propertyId,name=safeText(q.body?.name,120),location=safeText(q.body?.location,200);
  if(!ID.test(id)||!allowed(id)||!(await scopedValves(c,u,id)).length)return {error:'Valve not found',code:404};
  if(property===null){await c.query('DELETE FROM likk_valves WHERE device_id=$1',[id]);await audit(c,u.username,'Unassigned valve '+id);return {ok:true};}
  if(!UUID.test(property||'')||!name||location===null||!(await c.query('SELECT id FROM likk_properties WHERE id=$1',[property])).rows.length)return {error:'Invalid property or valve name'};
  const old=(await c.query('SELECT property_id FROM likk_valves WHERE device_id=$1',[id])).rows[0];
  if(old&&old.property_id!==property)await c.query('DELETE FROM likk_valve_grants WHERE device_id=$1',[id]);
  await c.query(`INSERT INTO likk_valves(device_id,property_id,name,location) VALUES($1,$2,$3,$4)
  ON CONFLICT(device_id) DO UPDATE SET property_id=excluded.property_id,name=excluded.name,location=excluded.location,assigned_at=CASE WHEN likk_valves.property_id=excluded.property_id THEN likk_valves.assigned_at ELSE now() END`,[id,property,name,location]);
  await audit(c,u.username,'Assigned valve '+id+' to '+property);return {ok:true};
 })));
 app.get(base+'/accounts',wrap(async(q,r)=>{if(!await auth(q,r,true))return;const pool=getPool(),[users,properties,valves]=await Promise.all([pool.query('SELECT username,role,can_close,disabled FROM likk_users ORDER BY username'),pool.query('SELECT username,property_id FROM likk_property_grants'),pool.query('SELECT username,device_id FROM likk_valve_grants')]);r.json(users.rows.map(u=>({...u,properties:properties.rows.filter(g=>g.username===u.username).map(g=>g.property_id),valves:valves.rows.filter(g=>g.username===u.username).map(g=>g.device_id)})));}));
 app.post(base+'/accounts',wrap((q,r)=>adminWrite(q,r,(c,u)=>editUser(c,u,String(q.body?.username||'').trim().toLowerCase(),q.body||{},hash,true))));
 app.put(base+'/accounts/:username',wrap((q,r)=>adminWrite(q,r,(c,u)=>editUser(c,u,q.params.username,q.body||{},hash,false))));
}
