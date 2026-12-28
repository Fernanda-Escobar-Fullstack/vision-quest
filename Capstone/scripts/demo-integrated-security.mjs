import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {parseSource} from '../src/language/parser/index.ts';
import {SemanticAnalyzer} from '../src/language/semantic/index.ts';
import {createDefaultVerifierRegistry} from '../src/security/registry/index.ts';
import {SecurityEngine} from '../src/security/engine/SecurityEngine.ts';
import {Interpreter} from '../src/language/interpreter/Interpreter.ts';
import {Optimizer} from '../src/language/optimizer/index.ts';
import {CTranspiler,NativeCCompiler} from '../src/language/transpiler/index.ts';
import {X86Compiler} from '../src/language/backends/x86/X86Compiler.ts';
import {CSecurityBridgeRunner} from '../src/security/bridge/index.ts';
import {WasmGenerator} from '../src/language/backends/wasm/WasmGenerator.ts';
import {WasmBinaryCompiler} from '../src/language/backends/wasm/WasmBinaryCompiler.ts';
import {WasmRunner} from '../src/runtime/wasm/WasmRunner.ts';

/** Exercises the same official policy with independent fixtures and real engine calls. */
export async function runIntegratedDemonstration() {
 const directory=await mkdtemp(join(tmpdir(),'vq-integrated-'));
 const fixtures=new URL('../examples/integrated-security/',import.meta.url);
 const source=await readFile(new URL('integrated-security-demo.vq',fixtures),'utf8');
 const registry=createDefaultVerifierRegistry(),analyzer=new SemanticAnalyzer(registry);
 const ast=parseSource(source,'integrated-security-demo.vq');analyzer.assertValid(ast);
 const optimizer=new Optimizer(analyzer),inspection=optimizer.inspect(ast);
 const changes=inspection.passes.reduce((n,pass)=>n+pass.changes.length,0);
 assert.ok(changes>0,'The fixed check-budget arithmetic offers a real optimization');
 const rows=[];
 try {
  await mkdir(join(directory,'frontend/src'),{recursive:true});await mkdir(join(directory,'backend/src'),{recursive:true});
  await writeFile(join(directory,'frontend/src/index.ts'),await readFile(new URL('frontend/src/index.ts',fixtures)));
  for(const scenario of ['safe','unsafe','inconclusive']) {
   const backend=join(directory,'backend/src/app.ts');
   if(scenario==='inconclusive')await rm(join(directory,'backend/src'),{recursive:true});
   else await writeFile(backend,await readFile(new URL(scenario==='safe'?'backend/src/app.ts':'fixtures/unsafe-backend.ts',fixtures)));
   for(const optimized of [false,true])for(const target of ['interpreter','c','x86','wasm']) {
    const program=optimized?inspection.program:ast,calls=[];
    const engine=new SecurityEngine(registry,{}, {projectRoot:directory});
    const executor={async execute(request){const result=await engine.execute(request);calls.push({id:request.verifierId,status:result.status,count:String(result.findings_count)});return result;}};
    let code=0,output=[];
    if(target==='interpreter') {
     try{output=(await new Interpreter(analyzer,{securityExecutor:executor}).run(program)).output;}
     catch(error){assert.equal(error.code,'ASSERTION_FAILED');code=1;output=error.output??[];}
    } else if(target==='wasm') {
     const {wat,manifest}=new WasmGenerator().generate(program);
     const binary=new WasmBinaryCompiler().compile(wat);assert.ok(WebAssembly.validate(binary));
     ({exitCode:code,output}=await new WasmRunner().run(binary,manifest,executor));
    } else {
     const c=join(directory,'program.c'),exe=join(directory,'program'),assembly=join(directory,'program.s');
     const result=new CTranspiler(analyzer).transpile(program,'integrated-security-demo.vq',{securityBridge:true});
     assert.deepEqual(result.diagnostics,[]);await writeFile(c,result.code);
     const compiler=target==='c'?new NativeCCompiler():new X86Compiler(assembly,true);
     assert.deepEqual((await compiler.compile(c,exe,'integrated-security-demo.vq')).diagnostics,[]);
     ({exitCode:code,output}=await new CSecurityBridgeRunner(executor).run(exe));
    }
    assert.equal(calls.length,2);
    assert.deepEqual(calls.map(c=>c.status),scenario==='safe'?['PASS','PASS']:scenario==='unsafe'?['PASS','FAIL']:['PASS','NOT_VERIFIED']);
    assert.equal(code,scenario==='safe'?0:1);
    if(scenario==='safe')assert.deepEqual(output,['0','0','2','APPROVE']);
    else assert.deepEqual(output,scenario==='unsafe'?['0','1','1','REVIEW']:['0','0','1','REVIEW']);
    rows.push({scenario,optimized,target,exitCode:code,output,checks:calls});
   }
  }
  return {executions:rows.length,astChanges:changes,passes:inspection.passes.map(p=>({id:p.id,changes:p.changes.length})),rows};
 } finally {await rm(directory,{recursive:true,force:true});}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(await runIntegratedDemonstration(),null,2));
