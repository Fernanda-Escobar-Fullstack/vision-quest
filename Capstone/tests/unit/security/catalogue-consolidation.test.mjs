import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtemp,writeFile,rm,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createDefaultVerifierRegistry} from '../../../src/security/registry/index.ts';
import {createBuiltinVerifiers} from '../../../src/security/engine/BuiltinVerifierFactory.ts';
import {SecurityEngine} from '../../../src/security/engine/SecurityEngine.ts';
import {SecurityRequestValidator} from '../../../src/security/engine/SecurityRequestValidator.ts';
import {ExpectationEvaluator} from '../../../src/security/engine/ExpectationEvaluator.ts';
import {parseSource} from '../../../src/language/parser/index.ts';
import {SemanticAnalyzer} from '../../../src/language/semantic/index.ts';

const registry=createDefaultVerifierRegistry();
const request=(id,props={})=>({name:'regression',verifierId:id,options:{},expectations:{},...props});
async function withFiles(fn){const root=await mkdtemp(join(tmpdir(),'vq-catalogue-'));try{return await fn(root,(name,value)=>writeFile(join(root,name),value));}finally{await rm(root,{recursive:true,force:true});}}
async function withServer(fn){
 const server=createServer((req,res)=>{
  if(req.url==='/slow')return setTimeout(()=>{res.writeHead(200);res.end('healthy');},80);
  if(req.url==='/slow-body'){res.writeHead(200);res.write('start');return setTimeout(()=>res.end('end'),80);}
  res.writeHead(req.url==='/protected'?401:req.url==='/forbidden'?403:req.url==='/healthy'?200:404);res.end('fixture');
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const origin='http://127.0.0.1:'+server.address().port;
 try{return await fn(origin,new SecurityEngine(registry,{}, {authorized:true,allowHttp:true,allowedOrigins:[origin],limits:{requestTimeoutMs:1000}}));}
 finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
}

test('consolidated catalogue has exactly five IDs per module and only registered adapters',async()=>{
 assert.equal(registry.size,40);
 const modules=new Map();for(const c of registry.list())modules.set(c.module,(modules.get(c.module)??0)+1);
 assert.equal(modules.size,8);assert.deepEqual([...modules.values()],Array(8).fill(5));
 assert.deepEqual([...createBuiltinVerifiers().keys()].sort(),registry.list().map(c=>c.id).sort());
 const legacy=JSON.parse(await readFile('tests/fixtures/contracts/catalogue-v0.1.1.json','utf8'));
 const retired=legacy.filter(c=>!registry.getById(c.id));assert.equal(retired.length,24);
 for(const c of retired){
  const source=`let r=check "retired" {use ${c.id};};`;
  assert.ok(new SemanticAnalyzer(registry).analyze(parseSource(source)).diagnostics.some(d=>d.code==='UNKNOWN_VERIFIER'),c.id);
  await assert.rejects(new SecurityEngine(registry).execute(request(c.id)),e=>e.code==='UNREGISTERED_VERIFIER');
 }
 assert.ok(registry.has('authentication','brute_force'));assert.ok(!registry.has('authentication','mfa'));
});

test('anonymous 404 is inconclusive, genuine 401/403 are observed denials',()=>withServer(async(origin,engine)=>{
 for(const [path,status]of [['/missing','NOT_VERIFIED'],['/protected','PASS'],['/forbidden','PASS'],['/healthy','FAIL']]){
  const result=await engine.execute(request('api.authentication_required',{target:origin+path,options:{method:'GET'},expectations:{unauthenticated_denied:true}}));
  assert.equal(result.status,status,path);if(path==='/missing')assert.equal(result.reason,'INSUFFICIENT_EVIDENCE');
 }
}));

test('health timeout_ms bounds delayed headers and response-body streaming',()=>withServer(async(origin,engine)=>{
 for(const path of ['/slow','/slow-body']){
  const result=await engine.execute(request('monitoring.health_check',{target:origin+path,options:{timeout_ms:10n},expectations:{status_code:200n}}));
  assert.equal(result.status,'NOT_VERIFIED',path);assert.equal(result.reason,'TIMEOUT');
 }
 const good=await engine.execute(request('monitoring.health_check',{target:origin+'/healthy',options:{timeout_ms:500n},expectations:{status_code:200n}}));
 assert.equal(good.status,'PASS');
}));

test('alert declarations require valid channels and never prove delivery',()=>withFiles(async(root,write)=>{
 const engine=new SecurityEngine(registry,{}, {projectRoot:root});
 const input=request('monitoring.alerts',{source:'.',options:{evidence_ref:'alerts.json'},expectations:{security_alerts_configured:true}});
 for(const channels of [[null],[1],[''],['  '],[{}]]){
  await write('alerts.json',JSON.stringify({enabled:true,channels}));
  assert.equal((await engine.execute(input)).status,'NOT_VERIFIED');
 }
 await write('alerts.json',JSON.stringify({enabled:false,channels:[]}));assert.equal((await engine.execute(input)).status,'FAIL');
 await write('alerts.json',JSON.stringify({enabled:true,channels:['test-channel']}));
 const configured=await engine.execute(input);assert.equal(configured.status,'WARNING');assert.ok(configured.evidence.some(x=>x.includes('not independently tested')));
}));

test('lifecycle contract accepts npm and rejects advertised-but-unimplemented managers',async()=>{
 const engine=new SecurityEngine(registry);
 for(const package_manager of ['yarn','pnpm'])await assert.rejects(engine.execute(request('dependencies.install_scripts',{source:'.',options:{package_manager}})),e=>e.code==='INVALID_SECURITY_CONFIGURATION');
 assert.deepEqual(registry.getById('dependencies.install_scripts').options.package_manager.allowedValues,['npm']);
});

test('expectation comparisons use explicit metadata rather than English wording',()=>{
 const evaluator=new ExpectationEvaluator(new SecurityRequestValidator());
 const evaluate=(comparison,description,actual,expected)=>evaluator.evaluate({expectations:{limit:expected}},{status:'PASS',observations:{limit:actual}},{expectations:{limit:{type:'int',required:false,comparison,description}}}).status;
 assert.equal(evaluate('maximum','Cantidad permitida',2n,3n),'PASS');
 assert.equal(evaluate('maximum','Cantidad permitida',4n,3n),'FAIL');
 assert.equal(evaluate('minimum','Cantidad requerida',4n,3n),'PASS');
 assert.equal(evaluate('minimum','Cantidad requerida',2n,3n),'FAIL');
 assert.equal(evaluate(undefined,'Maximum is merely a label',2n,3n),'FAIL');
});

test('external high findings remain suspected and satisfy the real count schema',()=>withFiles(async(root,write)=>{
 await write('source.ts','const answer=42;');
 const engine=new SecurityEngine(registry,{}, {projectRoot:root,staticAnalyzer:async()=>[{path:'source.ts',line:1,rule:'xss',severity:'HIGH',confidence:'confirmed'}]});
 const result=await engine.execute(request('code.static_analysis',{source:'.',options:{languages:['typescript']},expectations:{high_findings:0n}}));
 assert.equal(result.status,'FAIL');assert.match(result.findings[0].explanation,/Suspected/);
}));


test('aggregate SAST retains its existing subrules even when their standalone IDs are retired',()=>withFiles(async(root,write)=>{
 await write('source.ts','const answer=42;');
 for(const rule of ['input_validation','error_disclosure','file_uploads']) {
  const engine=new SecurityEngine(registry,{}, {projectRoot:root,staticAnalyzer:async()=>[{path:'source.ts',line:1,rule,severity:'HIGH',confidence:'confirmed'}]});
  const result=await engine.execute(request('code.static_analysis',{source:'.',options:{languages:['typescript']},expectations:{high_findings:0n}}));
  assert.equal(result.status,'FAIL',rule);assert.match(result.findings[0].explanation,/Suspected/);
  assert.ok(!registry.getById('code.'+rule));
 }
}));
