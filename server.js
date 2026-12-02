const express = require('express');
const http = require('http');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { Server } = require('socket.io');

const app = express();
const httpServer = http.createServer(app);
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
if (!JWT_SECRET || !DATABASE_URL) {
  console.error('Missing required environment variables: JWT_SECRET and DATABASE_URL');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});
const io = new Server(httpServer, {
  cors: { origin: (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim()), methods: ['GET','POST'] }
});
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({ origin: (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim()) }));
app.use(express.json({ limit: '32kb' }));

const rooms = new Map();
const online = new Map();
const cleanName = s => String(s || '').trim();
const publicUser = u => ({ id: u.id, username: u.username, createdAt: u.created_at });
function sign(u) { return jwt.sign({ sub: u.id, username: u.username }, JWT_SECRET, { expiresIn: '30d' }); }
async function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const payload = jwt.verify(token, JWT_SECRET);
    const result = await pool.query('SELECT id, username, created_at FROM users WHERE id=$1', [payload.sub]);
    if (!result.rowCount) return res.status(401).json({ error: 'Account not found.' });
    req.user = result.rows[0]; next();
  } catch { res.status(401).json({ error: 'Please sign in again.' }); }
}
function roomSummary(room) {
  return { code: room.code, host: room.host, players: [...room.players.values()].map(p => ({ id:p.id, username:p.username, ready:p.ready })), count: room.players.size, maxPlayers: room.maxPlayers, status: room.status };
}
function friendsOf(id) {
  return pool.query(
    `SELECT u.id,u.username,u.created_at FROM friendships f JOIN users u ON u.id=CASE WHEN f.user_a=$1 THEN f.user_b ELSE f.user_a END WHERE (f.user_a=$1 OR f.user_b=$1) AND f.status='accepted' ORDER BY lower(u.username)`,
    [id]
  );
}
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(16) NOT NULL,
      username_lower VARCHAR(16) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS friendships (
      id BIGSERIAL PRIMARY KEY,
      user_a BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      user_b BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      requested_by BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      status VARCHAR(12) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CHECK (user_a < user_b),
      UNIQUE(user_a,user_b)
    );
  `);
}

app.get('/health', (_req,res) => res.json({ ok:true, service:'chaos-uno-api' }));
app.post('/api/auth/register', async (req,res) => {
  try {
    const username = cleanName(req.body.username);
    const password = String(req.body.password || '');
    if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) return res.status(400).json({ error:'Username must be 3–16 characters using letters, numbers, or underscores.' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error:'Password must be 8–72 characters.' });
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query('INSERT INTO users(username,username_lower,password_hash) VALUES($1,$2,$3) RETURNING id,username,created_at', [username,username.toLowerCase(),hash]);
    const user = r.rows[0]; res.status(201).json({ token:sign(user), user:publicUser(user) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error:'That username is already taken.' });
    console.error(e); res.status(500).json({ error:'Could not create account.' });
  }
});
app.post('/api/auth/login', async (req,res) => {
  try {
    const username = cleanName(req.body.username).toLowerCase();
    const r = await pool.query('SELECT id,username,created_at,password_hash FROM users WHERE username_lower=$1',[username]);
    if (!r.rowCount || !(await bcrypt.compare(String(req.body.password || ''),r.rows[0].password_hash))) return res.status(401).json({ error:'Username or password is incorrect.' });
    const user = r.rows[0]; res.json({ token:sign(user), user:publicUser(user) });
  } catch(e) { console.error(e); res.status(500).json({ error:'Could not sign in.' }); }
});
app.get('/api/me',auth,(req,res)=>res.json({user:publicUser(req.user)}));
app.get('/api/users/search',auth,async(req,res)=>{
  const q=cleanName(req.query.q).toLowerCase();
  if(q.length<2) return res.json({users:[]});
  const r=await pool.query('SELECT id,username FROM users WHERE username_lower LIKE $1 AND id<>$2 ORDER BY username_lower LIMIT 10',[q.replace(/[\\%_]/g,'\\$&')+'%',req.user.id]);
  res.json({users:r.rows});
});
app.post('/api/friends/request',auth,async(req,res)=>{
  try {
    const targetName=cleanName(req.body.username).toLowerCase();
    const found=await pool.query('SELECT id,username FROM users WHERE username_lower=$1',[targetName]);
    if(!found.rowCount) return res.status(404).json({error:'Player not found.'});
    const target=found.rows[0];
    if(String(target.id)===String(req.user.id)) return res.status(400).json({error:'You cannot add yourself.'});
    const a=Math.min(Number(req.user.id),Number(target.id)), b=Math.max(Number(req.user.id),Number(target.id));
    const prior=await pool.query('SELECT status,requested_by FROM friendships WHERE user_a=$1 AND user_b=$2',[a,b]);
    if(prior.rowCount) return res.status(409).json({error:prior.rows[0].status==='accepted'?'You are already friends.':'A friend request already exists.'});
    await pool.query('INSERT INTO friendships(user_a,user_b,requested_by,status) VALUES($1,$2,$3,\'pending\')',[a,b,req.user.id]);
    res.status(201).json({message:'Friend request sent.'});
  } catch(e){console.error(e);res.status(500).json({error:'Could not send request.'});}
});
app.get('/api/friends',auth,async(req,res)=>{
  const [f,incoming,outgoing]=await Promise.all([
    friendsOf(req.user.id),
    pool.query(`SELECT u.id,u.username FROM friendships f JOIN users u ON u.id=f.requested_by WHERE (f.user_a=$1 OR f.user_b=$1) AND f.status='pending' AND f.requested_by<>$1 ORDER BY f.created_at DESC`,[req.user.id]),
    pool.query(`SELECT u.id,u.username FROM friendships f JOIN users u ON u.id=CASE WHEN f.user_a=$1 THEN f.user_b ELSE f.user_a END WHERE (f.user_a=$1 OR f.user_b=$1) AND f.status='pending' AND f.requested_by=$1 ORDER BY f.created_at DESC`,[req.user.id])
  ]);
  res.json({friends:f.rows.map(u=>({...u,online:online.has(String(u.id)),room:online.get(String(u.id))?.room||null})),incoming:incoming.rows,outgoing:outgoing.rows});
});
app.post('/api/friends/respond',auth,async(req,res)=>{
  const id=String(req.body.requesterId||'');
  const action=req.body.action;
  if(!/^\d+$/.test(id)||!['accept','decline'].includes(action)) return res.status(400).json({error:'Invalid request.'});
  const r=await pool.query(`SELECT id FROM friendships WHERE user_a=LEAST($1::bigint,$2::bigint) AND user_b=GREATEST($1::bigint,$2::bigint) AND requested_by=$2 AND status='pending'`,[req.user.id,id]);
  if(!r.rowCount) return res.status(404).json({error:'Friend request not found.'});
  if(action==='accept') await pool.query("UPDATE friendships SET status='accepted' WHERE id=$1",[r.rows[0].id]);
  else await pool.query('DELETE FROM friendships WHERE id=$1',[r.rows[0].id]);
  res.json({ok:true});
});
app.delete('/api/friends/:id',auth,async(req,res)=>{
  await pool.query('DELETE FROM friendships WHERE user_a=LEAST($1::bigint,$2::bigint) AND user_b=GREATEST($1::bigint,$2::bigint) AND status=\'accepted\'',[req.user.id,req.params.id]);
  res.json({ok:true});
});

function authSocket(socket,next){
  try { const token=socket.handshake.auth?.token; const p=jwt.verify(token,JWT_SECRET); socket.userId=String(p.sub); socket.username=p.username; next(); }
  catch { next(new Error('Please sign in to use online play.')); }
}
io.use(authSocket);
io.on('connection',async socket=>{
  const uid=socket.userId;
  online.set(uid,{username:socket.username,socketId:socket.id,room:null});
  io.emit('presence:changed',{userId:uid,online:true});
  socket.emit('rooms:list', [...rooms.values()].filter(r=>r.status==='waiting').map(roomSummary));
  socket.on('rooms:create',({maxPlayers=4}={},ack=()=>{})=>{
    maxPlayers=Math.max(2,Math.min(4,Number(maxPlayers)||4));
    if([...rooms.values()].some(r=>r.players.has(uid))) return ack({error:'Leave your current room first.'});
    let code; do { code=Math.random().toString(36).slice(2,8).toUpperCase(); } while(rooms.has(code));
    const room={code,host:uid,maxPlayers,status:'waiting',players:new Map(),createdAt:Date.now()};
    room.players.set(uid,{id:uid,username:socket.username,ready:false});
    rooms.set(code,room); socket.join(code); online.get(uid).room=code;
    io.emit('rooms:updated',{rooms:[...rooms.values()].filter(r=>r.status==='waiting').map(roomSummary)});
    io.to(code).emit('room:updated',roomSummary(room)); ack({room:roomSummary(room)});
  });
  socket.on('rooms:join',({code}={},ack=()=>{})=>{
    code=cleanName(code).toUpperCase(); const room=rooms.get(code);
    if(!room||room.status!=='waiting') return ack({error:'Room not found or already started.'});
    if(room.players.has(uid)) return ack({room:roomSummary(room)});
    if(room.players.size>=room.maxPlayers) return ack({error:'That room is full.'});
    if([...rooms.values()].some(r=>r.players.has(uid))) return ack({error:'Leave your current room first.'});
    room.players.set(uid,{id:uid,username:socket.username,ready:false}); socket.join(code); online.get(uid).room=code;
    io.to(code).emit('room:updated',roomSummary(room));
    io.emit('rooms:updated',{rooms:[...rooms.values()].filter(r=>r.status==='waiting').map(roomSummary)});
    ack({room:roomSummary(room)});
  });
  socket.on('rooms:leave',()=>{
    for(const [code,room] of rooms){
      if(!room.players.has(uid)) continue;
      room.players.delete(uid); socket.leave(code); if(online.has(uid)) online.get(uid).room=null;
      if(!room.players.size) rooms.delete(code);
      else { if(room.host===uid) room.host=room.players.keys().next().value; io.to(code).emit('room:updated',roomSummary(room)); }
    }
    io.emit('rooms:updated',{rooms:[...rooms.values()].filter(r=>r.status==='waiting').map(roomSummary)});
  });
  socket.on('room:ready',({ready}={})=>{
    for(const room of rooms.values()) if(room.players.has(uid)){room.players.get(uid).ready=!!ready;io.to(room.code).emit('room:updated',roomSummary(room));}
  });
  socket.on('disconnect',()=>{
    online.delete(uid); io.emit('presence:changed',{userId:uid,online:false});
    for(const [code,room] of rooms){
      if(!room.players.has(uid)) continue;
      room.players.delete(uid); if(!room.players.size) rooms.delete(code);
      else { if(room.host===uid) room.host=room.players.keys().next().value; io.to(code).emit('room:updated',roomSummary(room)); }
    }
    io.emit('rooms:updated',{rooms:[...rooms.values()].filter(r=>r.status==='waiting').map(roomSummary)});
  });
});
app.get('/api/rooms',auth,(_req,res)=>res.json({rooms:[...rooms.values()].filter(r=>r.status==='waiting').map(roomSummary)}));

initDb().then(()=>httpServer.listen(PORT,()=>console.log('Chaos UNO server listening on '+PORT))).catch(e=>{console.error('Database startup failed',e);process.exit(1);});
