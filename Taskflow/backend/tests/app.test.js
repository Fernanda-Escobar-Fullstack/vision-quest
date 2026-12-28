const {test,afterEach}=require('node:test');
const assert=require('node:assert/strict');
const request=require('supertest');
const {createApp}=require('../src/app');
const {openDatabase}=require('../src/db');
function setup(){const db=openDatabase(':memory:');return {db,app:createApp({db,allowTestOrigin:true})};}
const databases=[];
afterEach(()=>{while(databases.length)databases.pop().close();});
async function register(app,email){return request.agent(app).post('/api/register').send({email,password:'example-pass-123'});}
test('registro, sesión y login',async()=>{
  const {db,app}=setup();databases.push(db);
  const agent=request.agent(app);
  assert.equal((await agent.post('/api/register').send({email:'ana@example.test',password:'password123'})).status,201);
  assert.equal((await agent.get('/api/me')).body.user.email,'ana@example.test');
  assert.equal((await agent.post('/api/logout')).status,200);
  assert.equal((await agent.get('/api/me')).status,401);
  assert.equal((await agent.post('/api/login').send({email:'ana@example.test',password:'incorrecta'})).status,401);
  assert.equal((await agent.post('/api/login').send({email:'ana@example.test',password:'password123'})).status,200);
  assert.equal((await agent.get('/api/me')).status,200);
});
test('crear, completar y eliminar tareas',async()=>{
  const {db,app}=setup();databases.push(db);
  const agent=request.agent(app);
  await agent.post('/api/register').send({email:'ana@example.test',password:'password123'});
  const r=await agent.post('/api/tasks').send({title:'Leer un libro'});
  assert.equal(r.status,201);const id=r.body.task.id;
  assert.equal((await agent.get('/api/tasks')).body.tasks.length,1);
  assert.equal((await agent.patch('/api/tasks/'+id).send({completed:true})).status,200);
  assert.equal((await agent.get('/api/tasks')).body.tasks[0].completed,true);
  assert.equal((await agent.delete('/api/tasks/'+id)).status,204);
  assert.deepEqual((await agent.get('/api/tasks')).body.tasks,[]);
});
test('el usuario B no ve, cambia ni borra las tareas del usuario A',async()=>{
  const {db,app}=setup();databases.push(db);
  const a=request.agent(app),b=request.agent(app);
  await a.post('/api/register').send({email:'a@example.test',password:'password123'});
  await b.post('/api/register').send({email:'b@example.test',password:'password123'});
  const id=(await a.post('/api/tasks').send({title:'Privada'})).body.task.id;
  assert.deepEqual((await b.get('/api/tasks')).body.tasks,[]);
  assert.equal((await b.patch('/api/tasks/'+id).send({completed:true})).status,404);
  assert.equal((await b.delete('/api/tasks/'+id)).status,404);
  assert.equal((await a.get('/api/tasks')).body.tasks[0].completed,false);
});
