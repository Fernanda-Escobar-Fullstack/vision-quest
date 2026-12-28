const {test,afterEach}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const request=require('supertest');
const {createApp}=require('../src/app');
const {openDatabase}=require('../src/db');

const databases=[];
afterEach(()=>{while(databases.length)databases.pop().close();});
function setup(enableSecurityLab){
  const db=openDatabase(':memory:');databases.push(db);
  return {db,app:createApp({db,allowTestOrigin:true,enableSecurityLab})};
}

test('el perfil normal no expone ninguna ruta deliberadamente insegura',async()=>{
  const {app}=setup(false);
  assert.equal((await request(app).get('/api/security-demo/headers')).status,404);
  assert.equal((await request(app).post('/api/security-demo/evaluate').send({expression:'2+2'})).status,404);
});

test('los casos PASS y FAIL viven en el backend real y son observables',async()=>{
  const {db,app}=setup(true);
  const owner=request.agent(app),other=request.agent(app);
  await owner.post('/api/register').send({email:'owner@example.test',password:'password123'});
  await other.post('/api/register').send({email:'other@example.test',password:'password123'});
  const first=(await owner.post('/api/tasks').send({title:'Protegida'})).body.task.id;
  assert.equal((await other.delete('/api/tasks/'+first)).status,404);
  assert.equal(db.prepare('SELECT count(*) AS n FROM tasks WHERE id=?').get(first).n,1);
  assert.equal((await other.delete('/api/security-demo/tasks/'+first)).status,204);
  assert.equal(db.prepare('SELECT count(*) AS n FROM tasks WHERE id=?').get(first).n,0);
  const safeHeaders=await request(app).get('/api/health');
  const unsafeHeaders=await request(app).get('/api/security-demo/headers');
  assert.match(safeHeaders.headers['content-security-policy'],/default-src/);
  assert.equal(unsafeHeaders.headers['content-security-policy'],undefined);
  assert.equal((await request(app).post('/api/security-demo/evaluate').send({expression:'2+3*4'})).body.value,14);
});

test('los analizadores apuntan a frontend, backend, logs y manifiestos reales',()=>{
  const root=path.resolve(__dirname,'../..');
  const frontend=fs.readFileSync(path.join(root,'frontend/src/securityDemo.ts'),'utf8');
  const backend=fs.readFileSync(path.join(root,'backend/src/app.js'),'utf8');
  const logs=fs.readFileSync(path.join(root,'backend/logs/application.log'),'utf8');
  const manifest=JSON.parse(fs.readFileSync(path.join(root,'backend/package.json'),'utf8'));
  assert.match(frontend,/sk_test_TASKFLOW_FAKE_/);
  assert.match(frontend,/localStorage\.setItem\('taskflow_access_token'/);
  assert.match(backend,/const value=eval\(expression\)/);
  assert.match(backend,/DELETE FROM tasks WHERE id=\?'/);
  assert.match(logs,/password=FAKE_password_123/);
  assert.equal(manifest.dependencies.lodash,'4.17.15');
});
