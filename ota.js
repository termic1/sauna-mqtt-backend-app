// V1.4.0: monitor published GitHub offers and prepare explicit manifest plans.
// No remote install commands are sent by this module.
import { createHash } from 'node:crypto';

const REPO='termic1/geysersteam-firmware';
const FOLDERS=Object.freeze({geysersteam:'firmware-round',geysericemaker:'firmware-icemaker'});
const MANIFEST_LIMIT=64*1024;
const LEGACY_PLAN_LIMIT=1024;
const ID=/^[A-F0-9]{12}$/;
const VERSION=/^\d{1,5}\.\d{1,5}\.\d{1,5}$/;
const validVersion=v=>typeof v==='string'&&VERSION.test(v);
export function compareVersions(a,b){
  if(!validVersion(a)||!validVersion(b))return null;
  const av=a.split('.').map(Number),bv=b.split('.').map(Number);
  for(let i=0;i<3;i++){if(av[i]!==bv[i])return Math.sign(av[i]-bv[i]);}
  return 0;
}
export function manifestSource(project){
  const folder=Object.hasOwn(FOLDERS,project)?FOLDERS[project]:null;
  return folder?{folder,raw:'https://raw.githubusercontent.com/'+REPO+'/main/'+folder+'/manifest.json',github:'https://github.com/'+REPO+'/blob/main/'+folder+'/manifest.json'}:null;
}
export function acceptedBinary(project,value){
  const source=manifestSource(project);
  if(!source||typeof value!=='string'||value.length>500)return false;
  try{
    const u=new URL(value);
    const root='/'+REPO+'/main/'+source.folder+'/';
    const name=u.pathname.slice(root.length);
    // Deliberately restrict new offers to application binaries in the matching project folder.
    return u.protocol==='https:'&&u.host==='raw.githubusercontent.com'&&!u.username&&!u.password&&!u.search&&!u.hash&&u.pathname.startsWith(root)&&/^[a-zA-Z0-9_.-]+\.bin$/.test(name)&&!/(bootloader|boot_app0|partition|merged|factory)/i.test(name);
  }catch{return false;}
}
function parseManifest(text){
  const value=JSON.parse(text);
  if(!value||typeof value!=='object'||Array.isArray(value)||!value.devices||typeof value.devices!=='object'||Array.isArray(value.devices))throw Error('Manifest is missing its devices object.');
  const seen=new Set();
  for(const [key,entry] of Object.entries(value.devices)){
    const canonical=key.toUpperCase();
    if(key!=='default'&&!ID.test(canonical))throw Error('Manifest contains an unrecognized device identifier.');
    if(seen.has(canonical))throw Error('Manifest contains duplicate device identifiers.');
    seen.add(canonical);
    if(!entry||typeof entry!=='object'||Array.isArray(entry))throw Error('Invalid manifest entry.');
  }
  return value;
}
function specificEntry(manifest,id){return Object.entries(manifest.devices).find(([key])=>key.toUpperCase()===id);}
export function offerFor(manifest,id){
  if(!manifest)return null;
  const specific=specificEntry(manifest,id);
  const entry=specific?specific[1]:manifest.devices.default;
  return entry?{version:validVersion(entry.version)?entry.version:null,source:specific?'device':'default',hasBinary:typeof entry.url==='string'&&entry.url.length>=5}:null;
}
export function buildManifest(project,original,ids,version,url,disableDefault){
  if(!validVersion(version)||!acceptedBinary(project,url))throw Error('Use a three-part version and an application .bin URL in this project\'s GitHub firmware folder.');
  if(!Array.isArray(ids)||!ids.length||ids.length>20||ids.some(id=>typeof id!=='string'||!ID.test(id))||new Set(ids).size!==ids.length)throw Error('Select between 1 and 20 distinct registered devices.');
  const value=structuredClone(original);
  const fallback=value.devices.default;
  if(fallback&&fallback.version&&compareVersions(fallback.version,'0.0.0')!==0){
    if(!disableDefault)throw Error('A nonzero default offer exists. Explicitly disable it to restrict new offers to selected devices.');
    value.devices.default={...fallback,version:'0.0.0'};
  }
  for(const id of ids){
    const previous=specificEntry(value,id);
    if(previous&&previous[0]!==id)delete value.devices[previous[0]];
    value.devices[id]={version,url};
  }
  const text=JSON.stringify(value)+'\n';
  if(Buffer.byteLength(text)>LEGACY_PLAN_LIMIT)throw Error('The generated manifest exceeds the conservative 1024-byte limit for the existing firmware. Use fewer entries or update the firmware manifest parser first.');
  return text;
}
export function createManifestReader(fetcher=fetch){
  const cache=new Map();
  return async(project,{fresh=false}={})=>{
    const source=manifestSource(project);
    if(!source)throw Error('No manifest source configured for this project.');
    const previous=cache.get(project);
    if(!fresh&&previous&&Date.now()-previous.checkedAt<20000)return previous;
    const response=await fetcher(source.raw,{redirect:'error',cache:'no-store',signal:AbortSignal.timeout(8000),headers:{Accept:'application/json, text/plain'}});
    if(!response.ok)throw Error('GitHub manifest unavailable (HTTP '+response.status+').');
    const reader=response.body.getReader();
    const chunks=[];let size=0;
    try{
      for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>MANIFEST_LIMIT)throw Error('Manifest exceeds size limit.');chunks.push(Buffer.from(value));}
    }finally{await reader.cancel().catch(()=>{});}
    const bytes=Buffer.concat(chunks),manifest=parseManifest(bytes.toString('utf8'));
    const data={manifest,revision:createHash('sha256').update(bytes).digest('hex'),checkedAt:Date.now()};
    cache.set(project,data);
    return data;
  };
}

export async function initializeFirmwareHistory(pool){
  await pool.query(`CREATE TABLE IF NOT EXISTS equipment_firmware_observations(
    project text NOT NULL, device_id text NOT NULL, version text NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now()
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS equipment_firmware_observations_lookup ON equipment_firmware_observations(project,device_id,observed_at DESC)');
}
export function firmwareObserver(pool){
  const last=new Map();
  return async(p,id,version,seen)=>{
    if(!validVersion(version)||!seen)return;
    const key=p+'/'+id;
    if(last.get(key)===version)return;
    // One entry on first live observation, and whenever the version changes.
    await pool.query(`INSERT INTO equipment_firmware_observations(project,device_id,version,observed_at)
      SELECT $1,$2,$3,$4 WHERE $3 IS DISTINCT FROM
      (SELECT version FROM equipment_firmware_observations WHERE project=$1 AND device_id=$2 ORDER BY observed_at DESC LIMIT 1)`,[p,id,version,new Date(seen)]);
    if(last.size>=10000&&!last.has(key))last.clear();
    last.set(key,version);
  };
}
const isOnline=(mqtt,l)=>Boolean(mqtt.connected&&l?.observed===true&&l?.seen&&Date.now()-l.seen<30000&&l.status.online!==false);
export function installOtaRoutes(app,{route,auth,elevated,getPool,live,mqtt,allowed,readManifest=createManifestReader()}){
  app.get('/api/admin/projects/:project/ota',route(async(q,r)=>{
    const u=await auth(q,r);if(!u)return;
    const p=q.params.project;if(u.project!==p)return r.status(403).json({error:'Forbidden'});
    const source=manifestSource(p);
    const pool=getPool();
    const rows=(await pool.query('SELECT device_id,firmware,customer,lifecycle,archived,registration_blocked FROM equipment_devices WHERE project=$1 AND NOT archived AND NOT registration_blocked AND device_type IS DISTINCT FROM \'actuator\' AND lifecycle<>\'retired\' ORDER BY device_id LIMIT 1000',[p])).rows.filter(d=>allowed(d.device_id));
    let fetched=null,manifestError='';
    if(source){try{fetched=await readManifest(p);}catch(e){manifestError=e.message||'GitHub manifest unavailable.';}}
    const devices=rows.map(d=>{
      const l=live.get(p+'/'+d.device_id),online=isOnline(mqtt,l);
      const liveVersion=online&&validVersion(l.status.fw);
      const current=liveVersion?l.status.fw:d.firmware||null;
      const offer=offerFor(fetched?.manifest,d.device_id);
      const cmp=compareVersions(offer?.version,current);
      const available=online&&typeof l.status.ota==='boolean'?l.status.ota:null;
      const state=!fetched?'manifest unavailable':!offer?.hasBinary||!offer.version||compareVersions(offer.version,'0.0.0')===0?'no offer':cmp===0?(liveVersion?'target reported':'last recorded matches'):cmp===-1?'newer firmware recorded':cmp===1?(online?(available===true?'offer detected — version unverified':'awaiting detection'):'offline — offer pending'):'version unknown';
      return {deviceId:d.device_id,customer:d.customer?.company||d.customer?.contact||'',current,online,available,offer,state};
    });
    r.json({source,manifestError,revision:fetched?.revision||null,checkedAt:fetched?.checkedAt||null,defaultVersion:fetched?.manifest.devices.default?.version||null,devices});
  }));
  app.get('/api/admin/projects/:project/devices/:id/firmware-history',route(async(q,r)=>{
    const u=await auth(q,r);if(!u)return;
    const p=q.params.project,id=q.params.id;if(u.project!==p)return r.status(403).json({error:'Forbidden'});
    if(!ID.test(id))return r.status(400).json({error:'Invalid device'});
    const pool=getPool();
    const device=(await pool.query('SELECT 1 FROM equipment_devices WHERE project=$1 AND device_id=$2',[p,id])).rows[0];
    if(!device)return r.status(404).json({error:'Device not found'});
    r.json((await pool.query('SELECT version,observed_at FROM equipment_firmware_observations WHERE project=$1 AND device_id=$2 ORDER BY observed_at DESC LIMIT 100',[p,id])).rows);
  }));
  app.post('/api/admin/projects/:project/ota/plan',route(async(q,r)=>{
    const u=await elevated(q,r);if(!u)return;
    const p=q.params.project;
    if(u.project!==p)return r.status(403).json({error:'Forbidden'});
    if(!manifestSource(p))return r.status(400).json({error:'No manifest source configured for this project'});
    const {deviceIds,version,url,revision,disableDefault}=q.body||{};
    if(!Array.isArray(deviceIds)||!deviceIds.length||deviceIds.length>20||deviceIds.some(id=>typeof id!=='string'||!ID.test(id))||new Set(deviceIds).size!==deviceIds.length||!validVersion(version)||!acceptedBinary(p,url)||typeof revision!=='string')return r.status(400).json({error:'Invalid release plan'});
    const pool=getPool();
    const rows=(await pool.query("SELECT device_id,firmware FROM equipment_devices WHERE project=$1 AND device_id=ANY($2::text[]) AND NOT archived AND NOT registration_blocked AND device_type IS DISTINCT FROM 'actuator' AND lifecycle<>'retired'",[p,deviceIds])).rows;
    if(rows.length!==deviceIds.length||deviceIds.some(id=>!allowed(id)))return r.status(409).json({error:'One or more selected devices are not eligible.'});
    for(const d of rows){
      const l=live.get(p+'/'+d.device_id);
      const fw=isOnline(mqtt,l)&&validVersion(l.status.fw)?l.status.fw:d.firmware;
      if(compareVersions(version,fw)!==1)return r.status(409).json({error:'Release must be newer than known installed firmware for '+d.device_id+'.'});
    }
    let fetched,text;
    try{
      fetched=await readManifest(p,{fresh:true});
      if(fetched.revision!==revision)return r.status(409).json({error:'Published manifest changed. Refresh before preparing another plan.'});
      text=buildManifest(p,fetched.manifest,deviceIds,version,url,disableDefault===true);
    }catch(e){return r.status(400).json({error:e.message||'Could not prepare manifest'});}
    await pool.query('INSERT INTO equipment_audit(actor,action) VALUES($1,$2)',[u.username,'prepare OTA manifest '+p+' '+version+' '+deviceIds.join(',')]);
    r.json({filename:'manifest.json',text,deviceIds,version,source:manifestSource(p),baseRevision:fetched.revision,published:false});
  }));
}
