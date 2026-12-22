// Factory AP credential derivation and encrypted storage. The pairing key
// is transient; only the derived PSK is encrypted into the per-unit vault.
import {hkdfSync,randomBytes,createCipheriv,createDecipheriv,timingSafeEqual} from 'node:crypto';
const ID=/^[A-F0-9]{12}$/,KEY=/^[0-9a-fA-F]{64}$/,TAG=/^[0-9a-f]{32}$/,PSK=/^[0-9a-f]{24}$/;
const SALT=Buffer.from('LIKK AP credential v1');
export const validApTag=t=>typeof t==='string'&&TAG.test(t);
export function deriveApCredentials(id,key){
 if(!ID.test(id)||typeof key!=='string'||!KEY.test(key))throw Error('Invalid AP credential context');
 const input=Buffer.from(key,'hex');
 try{
  const expand=(label,n)=>Buffer.from(hkdfSync('sha256',input,SALT,Buffer.from(label+id),n));
  const p=expand('password:',12),t=expand('verification:',16);
  try{return {password:p.toString('hex'),tag:t.toString('hex')};}finally{p.fill(0);t.fill(0);}
 }finally{input.fill(0)}
}
export function tagsMatch(a,b){return validApTag(a)&&validApTag(b)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));}
const aad=(id,tag)=>Buffer.from('likkactu|'+id+'|'+tag+'|ap-v1');
export function vaultKey(env=process.env){return typeof env.LIKK_AP_VAULT_KEY==='string'&&KEY.test(env.LIKK_AP_VAULT_KEY)?Buffer.from(env.LIKK_AP_VAULT_KEY,'hex'):null;}
export function sealPassword(id,tag,password,key){
 if(!ID.test(id)||!validApTag(tag)||!PSK.test(password)||!Buffer.isBuffer(key)||key.length!==32)throw Error('Invalid AP vault context');
 const nonce=randomBytes(12),plain=Buffer.from(password);
 try{const c=createCipheriv('aes-256-gcm',key,nonce);c.setAAD(aad(id,tag));const ct=Buffer.concat([c.update(plain),c.final()]);return [nonce,ct,c.getAuthTag()].map(b=>b.toString('hex')).join('.');}finally{plain.fill(0)}
}
export function openPassword(id,tag,sealed,key){
 if(!ID.test(id)||!validApTag(tag)||typeof sealed!=='string'||! /^[0-9a-f]{24}\.[0-9a-f]{48}\.[0-9a-f]{32}$/.test(sealed)||!Buffer.isBuffer(key)||key.length!==32)throw Error('Invalid AP vault context');
 const [nonce,ct,auth]=sealed.split('.').map(s=>Buffer.from(s,'hex'));
 const d=createDecipheriv('aes-256-gcm',key,nonce);d.setAAD(aad(id,tag));d.setAuthTag(auth);
 const plain=Buffer.concat([d.update(ct),d.final()]);try{const p=plain.toString('ascii');if(!PSK.test(p))throw Error('Invalid AP credential');return p;}finally{plain.fill(0)}
}
export async function initializeApVault(pool){
 await pool.query(`CREATE TABLE IF NOT EXISTS likk_ap_credentials(
 hardware_id text PRIMARY KEY, credential_tag text NOT NULL, sealed_password text NOT NULL,
 verified_at timestamptz NOT NULL DEFAULT now(), verified_by text NOT NULL)`);
}
// Auth and eligibility are shared with provisioning. Registration uses a
// fresh authenticated broker session; retrieval may use the last observation.
// Tag is an independent HKDF output, not the password or a password hash.
export function installApVault(app,{path,route,permitted,getPool,store,env=process.env}){
 const vaultPath=path+'/ap-password';
 const fail=(r,code,error)=>r.status(code).json({error});
 async function state(pool,id){
  const row=(await pool.query('SELECT credential_tag,sealed_password,verified_at FROM likk_ap_credentials WHERE hardware_id=$1',[id])).rows[0];
  const live=store.context('likkactu',id);
  const latest=live||((await pool.query("SELECT status FROM equipment_actuator_latest WHERE project='likkactu' AND device_id=$1",[id])).rows[0]?.status);
  return {row,live,latest};
 }
 const info=(id,{row,live,latest},enabled)=>({
  ssid:'LIKK_'+id, stored:!!row, verifiedAt:row?.verified_at??null, vaultConfigured:enabled,
  matches:!!row&&latest?.provisionPaired===true&&tagsMatch(row.credential_tag,latest.apCredentialTag),
  canRegister:enabled&&live?.provisionPaired===true&&validApTag(live.apCredentialTag),
  live:!!live
 });
 app.get(vaultPath,route(async(q,r)=>{
  if(!await permitted(q,r))return;
  const key=vaultKey(env);if(key)key.fill(0);
  r.set?.('Cache-Control','no-store');
  r.json(info(q.params.id,await state(getPool(),q.params.id),!!key));
 }));
 app.post(vaultPath,route(async(q,r)=>{
  const u=await permitted(q,r,true);if(!u)return;
  const id=q.params.id,body=q.body||{},pool=getPool(),key=vaultKey(env);
  if(!key)return fail(r,503,'AP vault not configured; set LIKK_AP_VAULT_KEY on the backend');
  r.set?.('Cache-Control','no-store');
  try{
   if(body.action==='register'){
    if(typeof body.key!=='string'||!KEY.test(body.key))return fail(r,400,'Valid 64-character unit pairing key required');
    const s=store.context('likkactu',id);
    if(!s||s.provisionPaired!==true||!validApTag(s.apCredentialTag))return fail(r,409,'Connect paired V0.4.2+ controller to HiveMQ first');
    const derived=deriveApCredentials(id,body.key);
    if(!tagsMatch(derived.tag,s.apCredentialTag))return fail(r,409,'Pairing key does not match controller; no password saved');
    const sealed=sealPassword(id,derived.tag,derived.password,key);
    const c=await pool.connect();try{
      await c.query('BEGIN');
      // Serialize registration/retrieval for this device in the transaction.
      await c.query("SELECT pg_advisory_xact_lock(hashtext($1))",['likk-ap:'+id]);
      const current=store.context('likkactu',id);
      if(!current||current.hiveSession!==s.hiveSession||current.provisionPaired!==true||!tagsMatch(current.apCredentialTag,derived.tag)){await c.query('ROLLBACK');return fail(r,409,'Controller session or pairing changed; reconnect and retry');}
      await c.query(`INSERT INTO likk_ap_credentials(hardware_id,credential_tag,sealed_password,verified_at,verified_by)
       VALUES($1,$2,$3,now(),$4) ON CONFLICT(hardware_id) DO UPDATE SET credential_tag=EXCLUDED.credential_tag,
       sealed_password=EXCLUDED.sealed_password,verified_at=EXCLUDED.verified_at,verified_by=EXCLUDED.verified_by`,[id,derived.tag,sealed,u.username]);
      await c.query('INSERT INTO equipment_audit(actor,action) VALUES($1,$2)',[u.username,'register AP credential '+id]);
      await c.query('COMMIT');
    }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release()}
    return r.json({registered:true,ssid:'LIKK_'+id});
   }
   if(body.action==='reveal'){
    const c=await pool.connect();try{
      await c.query('BEGIN');
      await c.query("SELECT pg_advisory_xact_lock(hashtext($1))",['likk-ap:'+id]);
      const check=await state(c,id);
      if(!check.row||check.latest?.provisionPaired!==true||!tagsMatch(check.row.credential_tag,check.latest.apCredentialTag)){await c.query('ROLLBACK');return fail(r,409,'No verified current AP password; register again while the controller is online');}
      let password;try{password=openPassword(id,check.row.credential_tag,check.row.sealed_password,key);}catch{await c.query('ROLLBACK');return fail(r,503,'Stored AP password could not be decrypted; verify vault key or re-register');}
      await c.query('INSERT INTO equipment_audit(actor,action) VALUES($1,$2)',[u.username,'reveal AP credential '+id]);
      await c.query('COMMIT');
      return r.json({ssid:'LIKK_'+id,password,verifiedAt:check.row.verified_at,live:!!check.live});
    }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release()}
   }
   return fail(r,400,'Invalid AP credential operation');
  }finally{key.fill(0)}
 }));
}
