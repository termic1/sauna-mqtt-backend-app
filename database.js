import pg from 'pg';
export function createDatabase(){
 if(!process.env.DATABASE_URL) throw Error('DATABASE_URL missing');
 const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,statement_timeout:5000,max:5});
 pool.on('error',()=>console.error('Admin database connection lost'));
 return pool;
}
export async function initialize(pool, prefixes){
 const c=await pool.connect();
 try{await c.query('BEGIN'); await c.query(`
 CREATE TABLE IF NOT EXISTS equipment_projects(prefix text PRIMARY KEY,name text NOT NULL,config jsonb NOT NULL DEFAULT '{}');
 CREATE TABLE IF NOT EXISTS equipment_devices(project text REFERENCES equipment_projects(prefix),device_id text,first_seen timestamptz NOT NULL DEFAULT now(),last_seen timestamptz,firmware text,customer jsonb NOT NULL DEFAULT '{}',geo_blocked boolean NOT NULL DEFAULT false,PRIMARY KEY(project,device_id));
 CREATE TABLE IF NOT EXISTS equipment_users(username text PRIMARY KEY,password_hash text NOT NULL,role text NOT NULL CHECK(role IN ('master','admin','viewer')),project text REFERENCES equipment_projects(prefix));
 CREATE TABLE IF NOT EXISTS equipment_sessions(token_hash text PRIMARY KEY,username text REFERENCES equipment_users(username) ON DELETE CASCADE,expires timestamptz NOT NULL);
 ALTER TABLE equipment_sessions ADD COLUMN IF NOT EXISTS active_project text REFERENCES equipment_projects(prefix);
 DELETE FROM equipment_sessions;
 CREATE TABLE IF NOT EXISTS equipment_audit(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,actor text NOT NULL,action text NOT NULL,created_at timestamptz DEFAULT now());
 `); for(const [prefix,name] of prefixes) await c.query('INSERT INTO equipment_projects(prefix,name) VALUES($1,$2) ON CONFLICT DO NOTHING',[prefix,name]); await c.query('COMMIT');}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}
