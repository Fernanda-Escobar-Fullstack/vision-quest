import {useEffect,useState,type FormEvent} from 'react';
import {runtimeConfig} from './securityDemo';

type User={id:number;email:string};
type Task={id:number;title:string;completed:boolean;created_at:string};
type Screen='login'|'register'|'tasks';
async function api<T>(path:string,options:RequestInit={}):Promise<T>{
 const res=await fetch(runtimeConfig.apiBase+path,{credentials:'same-origin',headers:{'Content-Type':'application/json'},...options});
 const data=await res.json().catch(()=>({}));
 if(!res.ok)throw new Error(data.error||'Ha ocurrido un error');
 return data as T;
}
export default function App(){
 const [user,setUser]=useState<User|null>(null);
 const [screen,setScreen]=useState<Screen>('login');
 const [loading,setLoading]=useState(true);
 const [busy,setBusy]=useState(false);
 const [error,setError]=useState('');
 const [email,setEmail]=useState('');
 const [password,setPassword]=useState('');
 const [tasks,setTasks]=useState<Task[]>([]);
 const [title,setTitle]=useState('');
 const [filter,setFilter]=useState<'all'|'pending'|'done'>('all');
 useEffect(()=>{api<{user:User}>('/me').then(r=>{setUser(r.user);setScreen('tasks');}).catch(()=>{}).finally(()=>setLoading(false));},[]);
 useEffect(()=>{if(user)api<{tasks:Task[]}>('/tasks').then(r=>setTasks(r.tasks)).catch(e=>setError(e.message));},[user]);
 const complete=tasks.filter(t=>t.completed).length;
 const filtered=tasks.filter(t=>filter==='all'||(filter==='done'?t.completed:!t.completed));
 async function submitAuth(e:FormEvent){e.preventDefault();setError('');setBusy(true);
  try{const r=await api<{user:User}>(screen==='login'?'/login':'/register',{method:'POST',body:JSON.stringify({email,password})});setUser(r.user);setScreen('tasks');setPassword('');}catch(e){setError((e as Error).message);}finally{setBusy(false);}
 }
 async function addTask(e:FormEvent){e.preventDefault();if(!title.trim())return;setBusy(true);setError('');try{const r=await api<{task:Task}>('/tasks',{method:'POST',body:JSON.stringify({title})});setTasks(s=>[r.task,...s]);setTitle('');}catch(e){setError((e as Error).message);}finally{setBusy(false);}}
 async function toggle(t:Task){setError('');try{await api('/tasks/'+t.id,{method:'PATCH',body:JSON.stringify({completed:!t.completed})});setTasks(s=>s.map(x=>x.id===t.id?{...x,completed:!x.completed}:x));}catch(e){setError((e as Error).message);}}
 async function remove(id:number){setError('');try{await api('/tasks/'+id,{method:'DELETE'});setTasks(s=>s.filter(t=>t.id!==id));}catch(e){setError((e as Error).message);}}
 async function logout(){try{await api('/logout',{method:'POST'});}finally{setUser(null);setTasks([]);setScreen('login');setError('');}}
 if(loading)return <div className="loading-screen">Cargando TaskFlow…</div>;
 return <div className="app-shell">
  <header className="site-header">
   <div className="header-content">
    <span className="wordmark">TaskFlow</span>
    {user?<button onClick={logout} className="text-button logout-button">Cerrar sesión</button>:<span className="header-note">Tus tareas, en orden.</span>}
   </div>
  </header>
  {!user?<main className="auth-layout">
   <div className="auth-intro">
    <h1>Menos caos.<br/>Más cosas hechas.</h1>
    <p>Tus pendientes en un solo lugar. Organiza tus tareas y concéntrate en lo que importa.</p>
   </div>
   <section className="auth-panel" aria-labelledby="auth-heading">
    <h2 id="auth-heading">{screen==='login'?'Inicia sesión':'Crea tu cuenta'}</h2>
    <p className="section-description">{screen==='login'?'Qué bueno verte. Continúa donde lo dejaste.':'Un espacio sencillo para organizar tu día.'}</p>
    <form onSubmit={submitAuth} className="auth-form">
     <div className="form-group">
      <label htmlFor="email">Correo electrónico</label>
      <input id="email" type="email" required maxLength={254} autoComplete="email" className="field" placeholder="tu@correo.com" value={email} onChange={e=>setEmail(e.target.value)}/>
     </div>
     <div className="form-group">
      <label htmlFor="password">Contraseña</label>
      <input id="password" type="password" required minLength={screen==='register'?8:1} autoComplete={screen==='login'?'current-password':'new-password'} className="field" placeholder={screen==='register'?'Mínimo 8 caracteres':'Tu contraseña'} value={password} onChange={e=>setPassword(e.target.value)}/>
     </div>
     {error&&<p role="alert" className="form-error">{error}</p>}
     <button disabled={busy} className="primary auth-submit">{busy?'Procesando…':screen==='login'?'Iniciar sesión':'Registrarme'}</button>
    </form>
    <p className="auth-switch">{screen==='login'?'¿Aún no tienes una cuenta? ':'¿Ya tienes una cuenta? '}<button className="text-button" onClick={()=>{setScreen(screen==='login'?'register':'login');setError('');}}>{screen==='login'?'Regístrate':'Inicia sesión'}</button></p>
   </section>
  </main>
  :<main className="tasks-layout">
   <div className="tasks-heading">
    <div>
     <h1>Mis tareas</h1>
     <p className="section-description">Hola, {user.email.split('@')[0]}. Cada pequeño avance cuenta.</p>
    </div>
    <p className="task-progress"><strong>{complete} de {tasks.length}</strong> completadas</p>
   </div>
   <section className="tasks-panel" aria-labelledby="task-list-heading">
    <form onSubmit={addTask} className="task-form">
     <div className="form-group task-input-group">
      <label htmlFor="task-title">Nueva tarea</label>
      <input id="task-title" aria-label="Nueva tarea" maxLength={160} required className="field" placeholder="¿Qué necesitas hacer hoy?" value={title} onChange={e=>setTitle(e.target.value)}/>
     </div>
     <button disabled={busy||!title.trim()} className="primary">Agregar tarea</button>
    </form>
    {error&&<p role="alert" className="form-error task-error">{error}</p>}
    <div className="list-toolbar">
     <h2 id="task-list-heading">Tu lista <span className="list-count">({tasks.length})</span></h2>
     <div className="task-filters" role="group" aria-label="Filtrar tareas">
      {([['all','Todas'],['pending','Pendientes'],['done','Hechas']] as const).map(([key,label])=><button key={key} aria-pressed={filter===key} className={`filter-button ${filter===key?'is-active':''}`} onClick={()=>setFilter(key)}>{label}</button>)}
     </div>
    </div>
    {filtered.length===0?<div className="empty-state">
     <h3>{tasks.length===0?'Todo empieza con una tarea':'Nada por aquí'}</h3>
     <p>{tasks.length===0?'Agrega tu primera tarea arriba y empieza a avanzar.':'No hay tareas en este filtro.'}</p>
    </div>:<ul className="task-list">
     {filtered.map(t=><li key={t.id} className={`task-row ${t.completed?'is-complete':''}`}>
      <input type="checkbox" aria-label={t.completed?'Marcar pendiente':'Marcar completada'} checked={t.completed} onChange={()=>toggle(t)} className="task-checkbox"/>
      <span className="task-title">{t.title}</span>
      <button aria-label={`Eliminar ${t.title}`} title="Eliminar tarea" onClick={()=>remove(t.id)} className="delete-button">Eliminar</button>
     </li>)}
    </ul>}
   </section>
   <p className="page-note">Un día a la vez.</p>
  </main>}
 </div>;
}
