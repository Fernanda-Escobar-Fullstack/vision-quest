const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const {openDatabase} = require('./db');

const COOKIE = 'taskflow_session';
const hash = token => crypto.createHash('sha256').update(token).digest('hex');
const validEmail = email => typeof email === 'string' && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
function createApp({db = openDatabase(), allowTestOrigin = false,
  enableSecurityLab = process.env.TASKFLOW_SECURITY_DEMO === 'true'} = {}) {
  const app = express();
  app.disable('x-powered-by');
  // This real route is deliberately available only in the local security-demo profile.
  // It is registered before Helmet so an external analyzer can observe a missing-header failure.
  if (enableSecurityLab) app.get('/api/security-demo/headers',(_req,res)=>res.json({mode:'insecure-demo'}));
  app.use(helmet());
  app.use(express.json({limit:'16kb'}));
  app.use(cookieParser());
  // Same-site cookie + Origin check defend mutations against cross-site requests.
  app.use((req,res,next) => {
    if (!['POST','PATCH','PUT','DELETE'].includes(req.method) || allowTestOrigin) return next();
    const origin = req.get('origin');
    if (!origin) return next(); // Non-browser CLI clients may omit Origin.
    const allowed = (process.env.APP_ORIGIN || 'http://localhost:5173');
    if (origin !== allowed) return res.status(403).json({error:'Origen no permitido'});
    next();
  });
  const authLimiter = rateLimit({windowMs:15*60*1000,limit:20,standardHeaders:'draft-7',legacyHeaders:false,
    message:{error:'Demasiados intentos. Inténtalo más tarde.'}});
  const loginLimiter = rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:'draft-7',legacyHeaders:false,
    message:{error:'Demasiados intentos. Inténtalo más tarde.'}});
  function sendSession(res, userId) {
    const token = crypto.randomBytes(32).toString('hex');
    db.prepare('INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)').run(hash(token),userId,Date.now()+7*86400000);
    res.cookie(COOKIE, token, {httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',path:'/',maxAge:7*86400000});
  }
  function currentUser(req) {
    const token=req.cookies[COOKIE];
    if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
    return db.prepare(`SELECT users.id,users.email FROM sessions JOIN users ON users.id=sessions.user_id
      WHERE sessions.token_hash=? AND sessions.expires_at>?`).get(hash(token),Date.now()) || null;
  }
  function requireUser(req,res,next) {
    req.user=currentUser(req);
    if (!req.user) return res.status(401).json({error:'Inicia sesión primero'});
    next();
  }
  app.get('/api/health',(_req,res)=>res.json({status:'ok'}));
  app.post('/api/register',authLimiter,(req,res)=>{
    const {email,password}=req.body || {};
    if (!validEmail(email) || typeof password!=='string' || password.length<8 || password.length>72)
      return res.status(400).json({error:'Introduce un correo válido y contraseña de 8 a 72 caracteres'});
    const normalized=email.trim().toLowerCase();
    if (db.prepare('SELECT id FROM users WHERE email=?').get(normalized)) return res.status(409).json({error:'El correo ya está registrado'});
    const result=db.prepare('INSERT INTO users (email,password_hash) VALUES (?,?)').run(normalized,bcrypt.hashSync(password,10));
    sendSession(res,result.lastInsertRowid);
    res.status(201).json({user:{id:Number(result.lastInsertRowid),email:normalized}});
  });
  app.post('/api/login',loginLimiter,(req,res)=>{
    const {email,password}=req.body || {};
    const user=validEmail(email) ? db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase()) : null;
    if (!user || typeof password!=='string' || !bcrypt.compareSync(password,user.password_hash))
      return res.status(401).json({error:'Credenciales incorrectas'});
    sendSession(res,user.id);
    res.json({user:{id:user.id,email:user.email}});
  });
  if (enableSecurityLab) {
    // Deliberately missing loginLimiter: the safe /api/login route above is the PASS case.
    app.post('/api/security-demo/login',(req,res)=>{
      const {email,password}=req.body || {};
      const user=validEmail(email) ? db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase()) : null;
      if (!user || typeof password!=='string' || !bcrypt.compareSync(password,user.password_hash))
        return res.status(401).json({error:'Credenciales incorrectas'});
      sendSession(res,user.id);
      res.json({user:{id:user.id,email:user.email}});
    });
    // The value is constrained at runtime, but eval remains an intentionally detectable legacy sink.
    app.post('/api/security-demo/evaluate',(req,res)=>{
      const expression=req.body?.expression;
      if (typeof expression!=='string' || !/^[0-9+* ()-]{1,40}$/.test(expression))
        return res.status(400).json({error:'Expresión inválida'});
      const value=eval(expression);
      res.json({value});
    });
    // Synthetic credentials make sensitive-log detection reproducible without using real secrets.
    app.post('/api/security-demo/log-login',(_req,res)=>{
      console.log('authentication_failed password=FAKE_password_123 access_token=FAKE_SESSION_000');
      res.json({logged:true});
    });
  }
  app.post('/api/logout',(req,res)=>{
    const token=req.cookies[COOKIE];
    if (token && /^[a-f0-9]{64}$/.test(token)) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash(token));
    res.clearCookie(COOKIE,{path:'/',sameSite:'lax',secure:process.env.NODE_ENV==='production'});
    res.json({ok:true});
  });
  app.get('/api/me',requireUser,(req,res)=>res.json({user:req.user}));
  app.get('/api/tasks',requireUser,(req,res)=>{
    const tasks=db.prepare('SELECT id,title,completed,created_at FROM tasks WHERE user_id=? ORDER BY id DESC').all(req.user.id)
      .map(t=>({...t,completed:!!t.completed}));
    res.json({tasks});
  });
  app.post('/api/tasks',requireUser,(req,res)=>{
    const title=req.body?.title;
    if (typeof title!=='string' || !title.trim() || title.trim().length>160)
      return res.status(400).json({error:'La tarea debe tener entre 1 y 160 caracteres'});
    const result=db.prepare('INSERT INTO tasks (user_id,title) VALUES (?,?)').run(req.user.id,title.trim());
    const task=db.prepare('SELECT id,title,completed,created_at FROM tasks WHERE id=?').get(result.lastInsertRowid);
    res.status(201).json({task:{...task,completed:false}});
  });
  app.patch('/api/tasks/:id',requireUser,(req,res)=>{
    const id=Number(req.params.id);
    if (!Number.isSafeInteger(id) || id<1 || typeof req.body?.completed!=='boolean') return res.status(400).json({error:'Datos inválidos'});
    const changed=db.prepare('UPDATE tasks SET completed=? WHERE id=? AND user_id=?').run(Number(req.body.completed),id,req.user.id);
    if (!changed.changes) return res.status(404).json({error:'Tarea no encontrada'});
    res.json({ok:true});
  });
  app.delete('/api/tasks/:id',requireUser,(req,res)=>{
    const id=Number(req.params.id);
    if (!Number.isSafeInteger(id) || id<1) return res.status(400).json({error:'ID inválido'});
    const changed=db.prepare('DELETE FROM tasks WHERE id=? AND user_id=?').run(id,req.user.id);
    if (!changed.changes) return res.status(404).json({error:'Tarea no encontrada'});
    res.status(204).end();
  });
  if (enableSecurityLab) app.delete('/api/security-demo/tasks/:id',requireUser,(req,res)=>{
    const id=Number(req.params.id);
    if (!Number.isSafeInteger(id) || id<1) return res.status(400).json({error:'ID inválido'});
    // Deliberate broken object-level authorization: user_id is omitted for security validation.
    const changed=db.prepare('DELETE FROM tasks WHERE id=?').run(id);
    if (!changed.changes) return res.status(404).json({error:'Tarea no encontrada'});
    res.status(204).end();
  });
  app.use('/api',(req,res)=>res.status(404).json({error:'Ruta no encontrada'}));
  app.use((err,req,res,next)=>{console.error('Error interno:',err.message);res.status(500).json({error:'Error interno'});});
  return app;
}
module.exports={createApp};
