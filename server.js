import { installAdmin } from "./admin.js";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import mqtt from "mqtt";
import { WebSocketServer } from "ws";
import http from "http";
import { randomInt, randomBytes } from "node:crypto";

dotenv.config();
const PORT = Number(process.env.PORT || 3001);
const MQTT_URL = process.env.MQTT_URL;
const MQTT_USER = process.env.MQTT_USER;
const MQTT_PASS = process.env.MQTT_PASS;
const MQTT_PREFIX = process.env.MQTT_PREFIX || "geysersteam";
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";
const ICEMAKER_PREFIX = "geysericemaker";
const iceStatuses = new Map();
const iceWsClients = new Map();
// Ice Maker passwords and equipment profile are owned by ESP32 NVS (firmware 1.1.4+).
// Sessions are ephemeral; the backend never writes passwords to retained MQTT topics.
const iceProfiles = new Map();
const iceSessions = new Map();
const iceLoginAttempts = new Map();
const iceVerifyPending = new Map();
const iceProfilePending = new Map();
const ICE_SESSION_MS = 30 * 60 * 1000;
function getIceProfile(id) { return iceProfiles.get(id) || {model:"",location:"",manufactured:"",capacity:0}; }
function publicIceProfile(p) { return {model:p.model||"",location:p.location||"",manufactured:p.manufactured||"",capacity:Number(p.capacity)||0}; }
function iceSession(req,id) {
  const token=String(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
  const session=iceSessions.get(token);
  if (!session || session.id!==id || session.expires<Date.now()) {iceSessions.delete(token);return null;}
  session.expires=Date.now()+ICE_SESSION_MS;
  return session;
}
function iceRequireAuth(req,res,id) {
  const session=iceSession(req,id);
  if (!session) res.status(401).json({error:"Settings session expired. Sign in again."});
  return session;
}
function verifyIcePassword(id,password) {
  if (!mqttClient.connected) return Promise.reject(new Error("MQTT broker disconnected"));
  if (!iceStatuses.has(id)) return Promise.reject(new Error("Ice Maker is offline or has not reported status"));
  const nonce=randomInt(1,0xffffffff);
  const key=`${id}:${nonce}`;
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{iceVerifyPending.delete(key);reject(new Error("ESP32 did not answer password verification"));},8000);
    iceVerifyPending.set(key,{resolve,reject,timer});
    mqttClient.publish(`${ICEMAKER_PREFIX}/${id}/cmd/settings/verify`,JSON.stringify({password,nonce}),{qos:1,retain:false},err=>{
      if(err){clearTimeout(timer);iceVerifyPending.delete(key);reject(err);}
    });
  });
}
function awaitIceProfile(id,predicate,timeoutMs=8000) {
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{iceProfilePending.delete(id);reject(new Error("ESP32 did not confirm the settings update"));},timeoutMs);
    iceProfilePending.set(id,{predicate,resolve,reject,timer});
  });
}
function publishIceUpdate(id,payload) {
  return new Promise((resolve,reject)=>{
    if (!mqttClient.connected) return reject(new Error("MQTT broker disconnected"));
    mqttClient.publish(`${ICEMAKER_PREFIX}/${id}/cmd/settings/update`,JSON.stringify(payload),{qos:1,retain:false},err=>err?reject(err):resolve());
  });
}
const ICE_COMMANDS = Object.freeze({stopaftercycle:null, power: null, mode:[0,12], leds:null, bright:[10,255], drytime:[5,300], icingtime:[10,900], deliverytime:[5,300], flush:null, displaybright:[10,255], overheatthresh:[30,120]});
function cleanDeviceId(id = "") { return String(id).replace(/[^a-fA-F0-9]/g, "").toUpperCase(); }
const ALLOWED_DEVICE_IDS = (process.env.ALLOWED_DEVICE_IDS || "").split(",").map(cleanDeviceId).filter(Boolean);
function deviceAllowed(id) { return id.length === 12 && (ALLOWED_DEVICE_IDS.length === 0 || ALLOWED_DEVICE_IDS.includes(id)); }
function booleanValue(value) { return value === true || value === 1 || ["on","true","1"].includes(String(value).toLowerCase()); }
function isBooleanCommandValue(value) { return ["on","off","true","false","1","0"].includes(String(value).toLowerCase()); }
function intRange(v, min, max) { return typeof v !== "boolean" && v !== null && v !== "" && Number.isInteger(Number(v)) && Number(v) >= min && Number(v) <= max; }
function validRange(total, start, end) { return intRange(total,1,5000) && intRange(start,0,4999) && intRange(end,0,4999) && Number(start)<=Number(end) && Number(end)<Number(total); }
if (!MQTT_URL || !MQTT_USER || !MQTT_PASS) { console.error("Missing MQTT_URL, MQTT_USER, or MQTT_PASS"); process.exit(1); }

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws" });
const allowedOrigins = ALLOWED_ORIGIN === "*" ? "*" : ALLOWED_ORIGIN.split(",").map(x => x.trim()).filter(Boolean);
app.use(cors({ origin: allowedOrigins, methods:["GET","POST","PUT","OPTIONS"], allowedHeaders:["Content-Type","Authorization"] }));
app.use(express.json({ limit: "16kb" }));
const lastStatus = new Map();
const wsClients = new Map();
const pendingSettingsVerifications = new Map();
// Geolocation: eligible devices except blocked IDs; enable only on authorized installations.
// Never log or persist raw scans or coordinates.
const GOOGLE_GEOLOCATION_API_KEY = (process.env.GOOGLE_GEOLOCATION_API_KEY || "").trim();
const GEO_BLOCKED_DEVICE_IDS = new Set((process.env.GEO_BLOCKED_DEVICE_IDS || "").split(",").map(x=>x.trim().toUpperCase()).filter(x=>/^[0-9A-F]{12}$/.test(x)));
const geoInFlight = new Set();
const geoLastAttempt = new Map();
let geoGlobalAttempts = [];
function publishGeoResult(id, result) {
  if (!mqttClient.connected) { console.warn(`Geo ${id}: MQTT disconnected before result`); return; }
  mqttClient.publish(`${MQTT_PREFIX}/${id}/geolocation/location`, JSON.stringify({deviceId:id,...result}), {qos:1,retain:false}, err=>{
    if(err) console.error(`Geo ${id}: result publish failed`);
    else console.log(`Geo ${id}: ${result.result} ${result.reason || "location_published"}`);
  });
}
async function handleGeoRequest(id, data) {
  if (GEO_BLOCKED_DEVICE_IDS.has(id)) return;
  const fail = reason => publishGeoResult(id,{result:"error",reason});
  if (!GOOGLE_GEOLOCATION_API_KEY) return fail("api_key_missing");
  if (data.deviceId !== id || !Array.isArray(data.wifiAccessPoints) || data.wifiAccessPoints.length > 12) return fail("invalid_request");
  const aps = [], seen = new Set();
  for (const ap of data.wifiAccessPoints) {
    if (!ap || typeof ap.macAddress !== "string") continue;
    const mac = ap.macAddress.toUpperCase();
    if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac) || (parseInt(mac.slice(0,2),16)&3) || mac === "00:00:00:00:00:00" || seen.has(mac)) continue;
    if (!Number.isInteger(ap.signalStrength) || ap.signalStrength < -127 || ap.signalStrength > -1) continue;
    const entry = {macAddress:mac,signalStrength:ap.signalStrength};
    if (Number.isInteger(ap.channel) && ap.channel >= 1 && ap.channel <= 196) entry.channel=ap.channel;
    seen.add(mac); aps.push(entry);
  }
  if (aps.length < 2) return fail("insufficient_access_points");
  const now=Date.now();
  if (geoInFlight.has(id)) return fail("request_in_progress");
  if (now-(geoLastAttempt.get(id)||0)<30000) return fail("rate_limited");
  geoGlobalAttempts=geoGlobalAttempts.filter(t=>now-t<60000);
  if (geoGlobalAttempts.length>=20 || geoInFlight.size>=4) return fail("server_rate_limited");
  geoLastAttempt.set(id,now); geoGlobalAttempts.push(now); geoInFlight.add(id);
  try {
    const url=new URL("https://www.googleapis.com/geolocation/v1/geolocate");
    url.searchParams.set("key",GOOGLE_GEOLOCATION_API_KEY);
    const response=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({considerIp:false,wifiAccessPoints:aps}),signal:AbortSignal.timeout(15000),redirect:"error"});
    if (!response.ok) return fail(`google_http_${response.status}`);
    const result=await response.json();
    const lat=result.location?.lat, lng=result.location?.lng, accuracy=result.accuracy;
    if (!Number.isFinite(lat)||Math.abs(lat)>90||!Number.isFinite(lng)||Math.abs(lng)>180||!Number.isFinite(accuracy)||accuracy<0) return fail("invalid_provider_response");
    publishGeoResult(id,{result:"success",latitude:lat,longitude:lng,accuracy,timestamp:Math.floor(Date.now()/1000),provider:"google"});
  } catch(err) {
    fail(err?.name==="TimeoutError"||err?.name==="AbortError"?"provider_timeout":"provider_request_failed");
  } finally { geoInFlight.delete(id); }
}

const mqttClient = mqtt.connect(MQTT_URL, { username: MQTT_USER, password: MQTT_PASS, clientId:`sauna-backend-${randomInt(0x7fffffff).toString(16)}`, reconnectPeriod:3000, clean:true });
mqttClient.on("connect", () => { console.log("MQTT connected"); mqttClient.subscribe([`${MQTT_PREFIX}/+/status`, `${MQTT_PREFIX}/+/geolocation/request`, `${ICEMAKER_PREFIX}/+/status`, `${ICEMAKER_PREFIX}/+/profile`, `${ICEMAKER_PREFIX}/+/settings/verify/result`], err => { if (err) console.error("MQTT subscribe failed:",err.message); else console.log("Subscribed to Sauna, Ice Maker and geolocation topics"); }); });
mqttClient.on("error", err => console.error("MQTT error:",err.message));
mqttClient.on("message", (topic,payload,packet) => {
  const parts=topic.split("/");
  if (![MQTT_PREFIX,ICEMAKER_PREFIX].includes(parts[0])) return;
  const id=cleanDeviceId(parts[1]);
  if (!deviceAllowed(id)) return;
  let parsed;
  try { parsed=JSON.parse(payload.toString()); } catch { return; }
  if (!parsed || typeof parsed!=="object" || Array.isArray(parsed)) return;
  if (parts[0]===MQTT_PREFIX && parts.length===4 && parts[2]==="geolocation" && parts[3]==="request") {
    if (!packet?.retain && parts[1]===id && payload.length<=8192) void handleGeoRequest(id,parsed);
    return;
  }
  if (parts[0]===ICEMAKER_PREFIX && parts.length===5 && parts.slice(2).join("/")==="settings/verify/result") {
    const key=`${id}:${Number(parsed.settingsVerifyNonce)}`;
    const pending=iceVerifyPending.get(key);
    if(pending){clearTimeout(pending.timer);iceVerifyPending.delete(key);pending.resolve(parsed.settingsVerifyValid===true);}
    return;
  }
  if (parts.length!==3) return;
  if (parts[0]===ICEMAKER_PREFIX && parts[2]==="profile") {
    const profile={model:String(parsed.model||"").slice(0,64),location:String(parsed.location||"").slice(0,96),manufactured:String(parsed.manufactured||"").slice(0,10),capacity:Number(parsed.capacity)||0};
    iceProfiles.set(id,profile);
    const pending=iceProfilePending.get(id);
    if(pending && pending.predicate(profile)){clearTimeout(pending.timer);iceProfilePending.delete(id);pending.resolve(profile);}
    return;
  }
  if(parts[2]!=="status")return;
  parsed._deviceId=id;
  parsed._receivedAt=new Date().toISOString();
  const isIce=parts[0]===ICEMAKER_PREFIX;
  (isIce?iceStatuses:lastStatus).set(id,parsed);
  if(!isIce && parsed.settingsVerifyNonce!==undefined){
    const key=`${id}:${Number(parsed.settingsVerifyNonce)}`;
    const pending=pendingSettingsVerifications.get(key);
    if(pending){clearTimeout(pending.timer);pendingSettingsVerifications.delete(key);pending.resolve(booleanValue(parsed.settingsVerifyValid));}
  }
  const clients=(isIce?iceWsClients:wsClients).get(id);
  if(clients){const msg=JSON.stringify({type:"status",deviceId:id,status:parsed});for(const ws of clients)if(ws.readyState===ws.OPEN)ws.send(msg);}
});

wss.on("connection", ws => {
  let subscribedDeviceId=null;
  ws.on("message", raw => {
    let msg;
    try { msg=JSON.parse(raw.toString()); } catch { ws.send(JSON.stringify({type:"error",error:"Invalid JSON"})); return; }
    if (msg?.type!=="subscribe") return;
    const deviceId=cleanDeviceId(msg.deviceId);
    const isIce = msg.product === "icemaker";
    const clientMap = isIce ? iceWsClients : wsClients;
    if (!deviceAllowed(deviceId)) { ws.send(JSON.stringify({type:"error",error:"Device not allowed"})); return; }
    if (subscribedDeviceId) {
      const oldMap = ws._iceSubscription ? iceWsClients : wsClients;
      const previous=oldMap.get(subscribedDeviceId);
      if (previous) { previous.delete(ws); if (!previous.size) oldMap.delete(subscribedDeviceId); }
    }
    subscribedDeviceId=deviceId;
    ws._iceSubscription=isIce;
    if (!clientMap.has(deviceId)) clientMap.set(deviceId,new Set());
    clientMap.get(deviceId).add(ws);
    const status=(isIce ? iceStatuses : lastStatus).get(deviceId);
    if (status) ws.send(JSON.stringify({type:"status",deviceId,status}));
  });
  ws.on("close", () => { if (!subscribedDeviceId) return; const clientMap=ws._iceSubscription ? iceWsClients : wsClients; const clients=clientMap.get(subscribedDeviceId); if (clients) { clients.delete(ws); if (!clients.size) clientMap.delete(subscribedDeviceId); } });
});

app.get("/api/health", (_req,res) => res.json({ok:true,mqttConnected:mqttClient.connected,wsDevices:wsClients.size}));
app.get("/api/device/:deviceId/status", (req,res) => {
  const id=cleanDeviceId(req.params.deviceId);
  if (!deviceAllowed(id)) return res.status(403).json({error:"Device not allowed"});
  return res.json(lastStatus.get(id)||null);
});

// Separate Ice Maker API. Sauna endpoints and MQTT command semantics remain unchanged.
app.get("/api/icemaker/:deviceId/status", (req,res) => {
  const id=cleanDeviceId(req.params.deviceId);
  if (!deviceAllowed(id)) return res.status(403).json({error:"Device not allowed"});
  return res.json(iceStatuses.get(id)||null);
});
// Equipment profile is published by the ESP32 as retained public metadata.
app.get("/api/icemaker/:deviceId/profile",(req,res)=>{
  const id=cleanDeviceId(req.params.deviceId);
  if(!deviceAllowed(id))return res.status(403).json({error:"Device not allowed"});
  res.json(publicIceProfile(getIceProfile(id)));
});
app.post("/api/icemaker/:deviceId/settings/login",async(req,res)=>{
  const id=cleanDeviceId(req.params.deviceId);
  if(!deviceAllowed(id))return res.status(403).json({error:"Device not allowed"});
  const key=`${id}:${req.ip}`;
  const attempt=iceLoginAttempts.get(key)||{count:0,until:0};
  if(attempt.until>Date.now())return res.status(429).json({error:"Too many attempts. Try again later."});
  const password=String(req.body?.password||"");
  if(password.length<7||password.length>128)return res.status(400).json({error:"Invalid password length"});
  try{
    const valid=await verifyIcePassword(id,password);
    if(!valid){attempt.count++;if(attempt.count>=5){attempt.count=0;attempt.until=Date.now()+5*60*1000;}iceLoginAttempts.set(key,attempt);return res.status(401).json({error:"Incorrect password"});}
    iceLoginAttempts.delete(key);
    const token=randomBytes(32).toString("hex");
    iceSessions.set(token,{id,password,expires:Date.now()+ICE_SESSION_MS});
    res.json({ok:true,token});
  }catch(err){res.status(503).json({error:err.message});}
});
app.put("/api/icemaker/:deviceId/profile",async(req,res)=>{
  const id=cleanDeviceId(req.params.deviceId);
  if(!deviceAllowed(id))return res.status(403).json({error:"Device not allowed"});
  const session=iceRequireAuth(req,res,id);if(!session)return;
  const body=req.body||{};
  const model=String(body.model||"").trim();
  const location=String(body.location||"").trim();
  const manufactured=String(body.manufactured||"").trim();
  const capacity=body.capacity===""||body.capacity==null?0:Number(body.capacity);
  if(model.length>64||location.length>96)return res.status(400).json({error:"Model (64) or location (96) is too long"});
  if(manufactured && !/^\d{4}-\d{2}-\d{2}$/.test(manufactured))return res.status(400).json({error:"Manufacturing date must be YYYY-MM-DD"});
  if(!Number.isFinite(capacity)||capacity<0||capacity>10000)return res.status(400).json({error:"Invalid capacity"});
  const wanted={model,location,manufactured,capacity};
  try{
    const confirmed=await Promise.all([awaitIceProfile(id,p=>Object.keys(wanted).every(k=>String(p[k])===String(wanted[k]))),publishIceUpdate(id,{password:session.password,...wanted})]);
    res.json({ok:true,profile:publicIceProfile(confirmed[0])});
  }catch(err){res.status(504).json({error:err.message});}
});
app.post("/api/icemaker/:deviceId/settings/password",async(req,res)=>{
  const id=cleanDeviceId(req.params.deviceId);
  if(!deviceAllowed(id))return res.status(403).json({error:"Device not allowed"});
  const session=iceRequireAuth(req,res,id);if(!session)return;
  const newPassword=String(req.body?.newPassword||"");
  if(newPassword.length<8||newPassword.length>128)return res.status(400).json({error:"New password must be 8 to 128 characters"});
  try{
    await publishIceUpdate(id,{password:session.password,newPassword});
    // Firmware does not provide a dedicated write acknowledgement. Verify the NEW credential.
    let valid=false;
    for(let i=0;i<4;i++){
      await new Promise(resolve=>setTimeout(resolve,400));
      valid=await verifyIcePassword(id,newPassword);
      if(valid)break;
    }
    if(!valid)return res.status(504).json({error:"ESP32 did not confirm the new password"});
    // Invalidate other sessions for this device after a password change.
    for(const [token,record] of iceSessions)if(record.id===id)iceSessions.delete(token);
    res.json({ok:true,relogin:true});
  }catch(err){res.status(504).json({error:err.message});}
});
app.post("/api/icemaker/:deviceId/cmd/:command", (req,res) => {
  const id=cleanDeviceId(req.params.deviceId);
  if (!deviceAllowed(id)) return res.status(403).json({error:"Device not allowed"});
  const command=String(req.params.command||"");
  if (!Object.prototype.hasOwnProperty.call(ICE_COMMANDS,command)) return res.status(400).json({error:"Unsupported Ice Maker command"});
  if (!iceStatuses.has(id)) return res.status(409).json({error:"Ice Maker status not received yet"});
  if (["displaybright","overheatthresh","drytime","icingtime","deliverytime"].includes(command) && !iceRequireAuth(req,res,id)) return;
  let value=req.body?.value;
  if (value===undefined || value===null) return res.status(400).json({error:"Missing value"});
  if (command==="power" || command==="leds") {
    if (!["on","off"].includes(String(value))) return res.status(400).json({error:"Expected on or off"});
  } else if (command==="stopaftercycle") {
    if (!["request","cancel"].includes(String(value)))
      return res.status(400).json({error:"Expected request or cancel"});
    const st=iceStatuses.get(id);
    if (value==="request" && !booleanValue(st.on))
      return res.status(409).json({error:"Ice Maker is not running"});
  } else if (command==="flush") {
    if (!["arm","confirm","stop"].includes(String(value))) return res.status(400).json({error:"Expected arm, confirm, or stop"});
    const st=iceStatuses.get(id);
    if (value!=="stop" && (booleanValue(st.on) || booleanValue(st.ohAlarm))) return res.status(409).json({error:"Flush unavailable while machine is running or overheat alarm is active"});
    // Firmware enforces the arm/confirm window; status can lag the arm command.
  } else {
    const [min,max]=ICE_COMMANDS[command];
    const n=Number(value);
    if (!Number.isFinite(n) || n<min || n>max || (command!=="overheatthresh" && !Number.isInteger(n)))
      return res.status(400).json({error:`Invalid ${command}: expected ${min} to ${max}`});
    value=n;
  }
  return publishCommand(`${ICEMAKER_PREFIX}/${id}/cmd/${command}`,String(value),res);
});

function publishCommand(topic,value,res) {
  if (!mqttClient.connected) return res.status(503).json({error:"MQTT broker not connected"});
  mqttClient.publish(topic,typeof value==="string"?value:JSON.stringify(value),{qos:0,retain:false},err => {
    if (err) return res.status(500).json({error:err.message});
    return res.json({ok:true,topic,value});
  });
}

app.post("/api/device/:deviceId/cmd/:command", (req,res) => {
  const id=cleanDeviceId(req.params.deviceId), command=String(req.params.command||"");
  if (!deviceAllowed(id)) return res.status(403).json({error:"Device not allowed"});
  const allowed=new Set(["power","target","timer","irtime","mode","leds","bright","room","aroma-fragrance","aroma-enable","aroma-period","aroma-manual","steam"]);
  if (!allowed.has(command)) return res.status(400).json({error:"Invalid command"});
  let value=req.body?.value;
  if (value===undefined || value===null) return res.status(400).json({error:"Missing value"});
  if (["power","leds","aroma-enable","aroma-manual","steam"].includes(command) && !isBooleanCommandValue(value)) return res.status(400).json({error:`Invalid ${command} value`});
  const ranges={target:[120,220],timer:[0,120],irtime:[0,120],mode:[0,12],bright:[0,255],room:[1,3],"aroma-fragrance":[1,4],"aroma-period":[10,300]};
  if (ranges[command]) {
    const [min,max]=ranges[command];
    if (command==="target" ? (value==="" || !Number.isFinite(Number(value)) || Number(value)<min || Number(value)>max) : !intRange(value,min,max)) return res.status(400).json({error:`Invalid ${command} value (${min}-${max})`});
    value=Number(value);
  }
  const suffix={"aroma-fragrance":"aroma/fragrance","aroma-enable":"aroma/enable","aroma-period":"aroma/period","aroma-manual":"aroma/manual"}[command] || command;
  return publishCommand(`${MQTT_PREFIX}/${id}/cmd/${suffix}`,String(value),res);
});

app.post("/api/device/:deviceId/settings/verify",async(req,res) => {
  const id=cleanDeviceId(req.params.deviceId);
  if (!deviceAllowed(id)) return res.status(403).json({error:"Device not allowed"});
  const password=String(req.body?.password||"").trim();
  if (!password) return res.status(400).json({error:"Settings password required"});
  if (!mqttClient.connected) return res.status(503).json({error:"MQTT broker not connected"});
  let nonce,key;
  do { nonce=randomInt(1,0x7fffffff); key=`${id}:${nonce}`; } while (pendingSettingsVerifications.has(key));
  const verificationPromise=new Promise(resolve => {
    const timer=setTimeout(() => { pendingSettingsVerifications.delete(key); resolve(null); },5000);
    pendingSettingsVerifications.set(key,{resolve,timer});
  });
  const topic=`${MQTT_PREFIX}/${id}/cmd/settings/verify`;
  mqttClient.publish(topic,JSON.stringify({password,nonce}),{qos:0,retain:false},async err => {
    if (err) { const p=pendingSettingsVerifications.get(key); if (p) { clearTimeout(p.timer); pendingSettingsVerifications.delete(key); p.resolve(null); } return res.status(500).json({error:err.message}); }
    const valid=await verificationPromise;
    if (valid===null) return res.status(504).json({error:"Controller did not respond to password verification"});
    if (!valid) return res.status(401).json({error:"Incorrect password"});
    return res.json({ok:true});
  });
});

// Only firmware with the new hardware fields can safely receive multi-light settings.
// Older or unknown firmware always uses the legacy payload.
function modernFirmware(status) {
  if (!status || !["name1","name2","type1","type2","shareRGB"].every(k => status[k] !== undefined)) return false;
  const match=String(status.fw||"").match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!match) return false;
  const [,major,minor,patch]=match.map(Number);
  return major>2 || (major===2 && (minor>4 || (minor===4 && patch>=3)));
}

app.post("/api/device/:deviceId/settings",(req,res) => {
  const id=cleanDeviceId(req.params.deviceId);
  if (!deviceAllowed(id)) return res.status(403).json({error:"Device not allowed"});
  const body=req.body||{};
  const password=String(body.password||"");
  if (!password) return res.status(400).json({error:"Settings password required"});
  const existing=lastStatus.get(id);
  if (!existing) return res.status(409).json({error:"No controller status available. Wait for the device to connect before saving settings."});
  const modern=modernFirmware(existing);
  if (body.controllerGeneration && body.controllerGeneration !== (modern ? "modern" : "legacy"))
    return res.status(409).json({error:"Controller firmware changed. Refresh the page before saving settings."});
  const ledTotal=Number(body.ledTotal ?? existing.ledTotal ?? 600);
  const r1Start=Number(body.r1Start ?? existing.r1Start ?? 3);
  const r1End=Number(body.r1End ?? existing.r1End ?? 272);
  const r2Start=Number(body.r2Start ?? existing.r2Start ?? 300);
  const r2End=Number(body.r2End ?? existing.r2End ?? 599);
  if (!validRange(ledTotal,r1Start,r1End) || !validRange(ledTotal,r2Start,r2End))
    return res.status(400).json({error:"Invalid LED ranges"});
  const settingsPayload={
    password,
    aromaUI:body.aromaUI===undefined ? booleanValue(existing.aromaUI) : booleanValue(body.aromaUI),
    infraredUI:body.infraredUI===undefined ? (existing.infraredUI===undefined ? true : booleanValue(existing.infraredUI)) : booleanValue(body.infraredUI),
    ledTotal,r1Start,r1End,r2Start,r2End
  };
  // SAUNA_HEATER_CONFIGURATION_V2_4_14
  const hasHeaterCount = Object.hasOwn(body, "heaterCount");
  const hasExpectedHeating = Object.hasOwn(body, "expectedHeatingConfiguration");
  const matchHeatingFw=String(existing.fw||"").match(/^(\d+)\.(\d+)\.(\d+)(?:$|[-+])/);
  const [hMajor,hMinor,hPatch]=matchHeatingFw ? matchHeatingFw.slice(1).map(Number) : [0,0,0];
  const newHeatingFw=hMajor>2 || (hMajor===2 && (hMinor>4 || (hMinor===4 && hPatch>=14)));
  const supportsHeating=newHeatingFw && [1,2].includes(existing.heaterCount) &&
    typeof existing.infraredUI==="boolean" && !(existing.infraredUI && existing.heaterCount===2);
  if (!supportsHeating) {
    if (hasHeaterCount || hasExpectedHeating || newHeatingFw || existing.heaterCount!==undefined)
      return res.status(409).json({error:"Controller has no valid dual-heater configuration report. Refresh its status before saving."});
  } else {
    if (hasHeaterCount && ![1,2].includes(body.heaterCount))
      return res.status(400).json({error:"heaterCount must be the integer 1 or 2."});
    const count=hasHeaterCount ? body.heaterCount : existing.heaterCount;
    const infra=settingsPayload.infraredUI;
    if (infra && count===2)
      return res.status(400).json({error:"Infrared and Heater 2 cannot share the auxiliary relay. Select one heater first."});
    if (hasExpectedHeating && (body.expectedHeatingConfiguration?.heaterCount!==existing.heaterCount ||
        body.expectedHeatingConfiguration?.infraredUI!==existing.infraredUI))
      return res.status(409).json({error:"Heating configuration changed. Reopen Settings."});
    const changed=existing.heaterCount!==count || existing.infraredUI!==infra;
    if (changed) {
      const idle=["on","iron","steam","apump","amanual","heater1On","heater2On"].every(k=>existing[k]===false) &&
        existing.tm===0 && existing.itm===0;
      const observed=Date.parse(existing._receivedAt||"");
      if (!idle || (Number.isFinite(observed) && Date.now()-observed>30000))
        return res.status(409).json({error:"Stop all therapy and wait for a current idle status before changing heating configuration."});
    }
    // Old clients leave the heater count unchanged; never silently reassign Heater 2.
    if (hasHeaterCount) settingsPayload.heaterCount=count;
  }
  if (modern) {
    const name1=Number(body.name1 ?? existing.name1 ?? 1);
    const name2=Number(body.name2 ?? existing.name2 ?? 2);
    const type1=Number(body.type1 ?? existing.type1 ?? 1);
    const type2=Number(body.type2 ?? existing.type2 ?? 1);
    const shareRGB=Number(body.shareRGB ?? existing.shareRGB ?? 1);
    const led2Total=Number(body.led2Total ?? existing.led2Total ?? 300);
    const led2Start=Number(body.led2Start ?? existing.led2Start ?? 0);
    const led2End=Number(body.led2End ?? existing.led2End ?? 299);
    if (![1,2].includes(name1) || ![0,1,2].includes(name2)) return res.status(400).json({error:"Invalid room names"});
    if (![1,2].includes(type1) || ![0,1,2].includes(type2) || (name2===0)!==(type2===0)) return res.status(400).json({error:"Invalid room LED types"});
    if (![0,1].includes(shareRGB)) return res.status(400).json({error:"Invalid shared RGB setting"});
    if (type2===1 && !(type1===1 && shareRGB===1) && !validRange(led2Total,led2Start,led2End)) return res.status(400).json({error:"Invalid GPIO42 LED range"});
    Object.assign(settingsPayload,{name1,name2,type1,type2,shareRGB,led2Total,led2Start,led2End,
      reverseEncoder:body.reverseEncoder===undefined ? booleanValue(existing.reverseEncoder) : booleanValue(body.reverseEncoder)});
  } else {
    // Older firmware (including v2.4.02) REQUIRES reverseRooms in its settings JSON.
    settingsPayload.reverseRooms=body.reverseRooms===undefined ? booleanValue(existing.reverseRooms) : booleanValue(body.reverseRooms);
    if (existing.reverseEncoder!==undefined || body.reverseEncoder!==undefined)
      settingsPayload.reverseEncoder=body.reverseEncoder===undefined ? booleanValue(existing.reverseEncoder) : booleanValue(body.reverseEncoder);
    if (existing.whiteMode!==undefined) settingsPayload.whiteMode=body.whiteMode===undefined ? booleanValue(existing.whiteMode) : booleanValue(body.whiteMode);
    if (existing.white2!==undefined) settingsPayload.white2=body.white2===undefined ? booleanValue(existing.white2) : booleanValue(body.white2);
  }
  if (String(body.newPassword||"").trim()) settingsPayload.newPassword=String(body.newPassword).trim();
  if (!mqttClient.connected) return res.status(503).json({error:"MQTT broker not connected"});
  const topic=`${MQTT_PREFIX}/${id}/cmd/settings`;
  mqttClient.publish(topic,JSON.stringify(settingsPayload),{qos:0,retain:false},err => {
    if (err) return res.status(500).json({error:err.message});
    const {password:_secret,newPassword:_newSecret,...settings}=settingsPayload;
    return res.json({ok:true,topic,settings});
  });
});

installAdmin(app,mqttClient,[[MQTT_PREFIX,"GeyserSteam"],[ICEMAKER_PREFIX,"A&V Ice Maker"]],deviceAllowed);

server.listen(PORT,()=>console.log(`Backend running on port ${PORT}`));