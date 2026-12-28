import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request as httpRequest } from 'node:http';
import { startDocsServer, executeDocsCommand } from '../../../src/cli/DocsCommand.ts';
import { DEFAULT_VERIFIER_CONTRACTS } from '../../../src/security/contracts/defaultVerifierContracts.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { SecurityRequestValidator } from '../../../src/security/engine/SecurityRequestValidator.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { policyFor, VERIFIER_NOTES } from '../../../docs/site/src/reference.ts';
import { LANGUAGE_EXAMPLES, SECTIONS } from '../../../docs/site/src/content.ts';

const analyzer = () => new SemanticAnalyzer(createDefaultVerifierRegistry());

test('all 40 documented templates produce runtime requests accepted by their real contracts', async () => {
  assert.deepEqual(Object.keys(VERIFIER_NOTES).sort(), DEFAULT_VERIFIER_CONTRACTS.map(c => c.id).sort());
  const validator = new SecurityRequestValidator();
  for (const contract of DEFAULT_VERIFIER_CONTRACTS) {
    const requests = [];
    const interpreter = new Interpreter(analyzer(), { securityExecutor: { async execute(request) {
      validator.validateRequest(request, contract);
      requests.push(request);
      return { id: request.verifierId, status: 'NOT_VERIFIED', reason: 'INSUFFICIENT_EVIDENCE', findings_count: 0n, severity: null, evidence: [] };
    } } });
    const result = await interpreter.runSource(policyFor(contract));
    assert.equal(requests.length, 1, contract.id);
    assert.equal(requests[0].verifierId, contract.id);
    assert.equal(result.output[0], 'NOT_VERIFIED');
    assert.ok(VERIFIER_NOTES[contract.id].en.length > 40 && VERIFIER_NOTES[contract.id].es.length > 40);
  }
});

test('documented computational examples execute with the stated output', async () => {
  const expected = {hello:['Hello from Vision Quest'], declarations:['4','true','review'], scopes:['9','3'], operators:['20','true','-2'], control:['ready'], assertions:['6'], compilation:['0'], optimization:['6','20']};
  for (const [name, output] of Object.entries(expected)) {
    assert.deepEqual((await new Interpreter(analyzer()).runSource(LANGUAGE_EXAMPLES[name])).output, output, name);
  }
  assert.equal(new Set(SECTIONS.map(s => s.id)).size, SECTIONS.length);
  for (const section of SECTIONS) for (const locale of ['en','es']) assert.ok(section.html[locale].length > 100, `${section.id}:${locale}`);
});

test('guide server serves only packaged static assets over loopback and denies unrelated files and methods', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'vq-guide-server-'));
  let server;
  try {
    await mkdir(join(directory, 'guide'));
    for (const [file, body] of Object.entries({'index.html':'<!doctype html><h1>Guide</h1>','app.js':'console.log("guide")','verifiers.json':'[]','styles.css':'body{color:black}'})) await writeFile(join(directory, 'guide', file), body);
    await writeFile(join(directory, 'secret.txt'), 'private test data');
    await symlink(join(directory, 'secret.txt'), join(directory, 'guide', 'leak.json'));
    server = await startDocsServer(0, join(directory, 'guide'));
    assert.equal(new URL(server.url).hostname, '127.0.0.1');
    const index = await fetch(server.url);
    assert.equal(index.status, 200);
    assert.match(await index.text(), /Guide/);
    assert.match(index.headers.get('content-security-policy'), /default-src 'none'/);
    assert.equal((await fetch(server.url+'/app.js')).headers.get('content-type'), 'text/javascript; charset=utf-8');
    for (const path of ['/package.json','/secret.txt','/leak.json','/%2e%2e/secret.txt','/..%2fsecret.txt']) assert.equal((await fetch(server.url+path)).status,404,path);
    assert.equal((await fetch(server.url,{method:'POST'})).status,405);
    assert.equal(await new Promise((resolve,reject)=>{const req=httpRequest(server.url,{headers:{host:'evil.example'}},res=>{res.resume();resolve(res.statusCode)});req.on('error',reject);req.end()}),403);
    assert.equal((await fetch(server.url,{headers:{'sec-fetch-site':'cross-site'}})).status,403);
    assert.equal(await (await fetch(server.url,{method:'HEAD'})).text(),'');
  } finally { await server?.close(); await rm(directory,{recursive:true,force:true}); }
});

test('docs rejects invalid ports/options and explains its standalone usage', async () => {
  const output=[],errors=[],io={out:s=>output.push(s),error:s=>errors.push(s)};
  for (const args of [['--port','0'],['--port','65536'],['--port','abc'],['--unknown'],['--port']]) assert.equal(await executeDocsCommand(args,io),2);
  assert.equal(await executeDocsCommand(['--help'],io),0);
  assert.match(output.join('\n'),/loopback/);
  assert.equal(errors.length,5);
  await assert.rejects(()=>startDocsServer(-1),/DOCS_INVALID_PORT/);
});

test('beginner tutorial scans its isolated root and preserves existing application sources', async () => {
  const { runCli } = await import('../../../src/cli/visionquest.ts');
  const { readFile, readdir } = await import('node:fs/promises');
  const directory = await mkdtemp(join(tmpdir(), 'vq-beginner-'));
  try {
    const root = join(directory, 'visionquest-tutorial');
    await mkdir(join(directory, 'src'), { recursive: true });
    const existing = 'const applicationSetting = "existing application content";\n';
    await writeFile(join(directory, 'src', 'application.js'), existing);
    await mkdir(join(root, 'src'), { recursive: true });
    await mkdir(join(root, 'policies'));
    await writeFile(join(root, 'src', 'example.js'), 'const greeting = "Hello";\n');
    await writeFile(join(root, 'policies', 'first-check.vq'), LANGUAGE_EXAMPLES.firstPolicy);
    const reports = join(directory, 'reports');
    const output = [], errors = [], io = {out:s=>output.push(s),error:s=>errors.push(s)};
    for (const args of [['run',join(root,'policies','first-check.vq')],['run-all',join(root,'policies')]]) {
      assert.equal(await runCli([...args,'--project-root',root,'--report-dir',reports],io),0,errors.join('\n'));
    }
    assert.match(output.join('\n'),/PASS/);
    assert.equal((await readdir(reports)).filter(p=>p.endsWith('.json')).length,2);
    assert.equal(await readFile(join(directory,'src','application.js'),'utf8'),existing);
    for (const locale of ['en','es']) {
      const policy = SECTIONS.find(s=>s.id==='first-policy').html[locale];
      assert.match(policy,/visionquest-tutorial\/src\/example\.js/);
      assert.match(policy,/--project-root visionquest-tutorial/);
      assert.doesNotMatch(policy,/keep only this file|deja solo ese archivo/);
      const install = SECTIONS.find(s=>s.id==='start').html[locale];
      assert.match(install,/visionquest-capstone-0\.1\.4\.tgz/);
      assert.match(SECTIONS.find(s=>s.id==='reference').html[locale],/Configuration templates|Plantillas de configuración/);
    }
  } finally { await rm(directory,{recursive:true,force:true}); }
});

test('v0.1.4 product guide uses GitHub installation first in both languages', () => {
  const official = 'npm install --save-dev "https://github.com/Fernanda-Escobar-Fullstack/vision-quest/releases/download/v0.1.4/visionquest-capstone-0.1.4.tgz"';
  for (const locale of ['en','es']) {
    const start = SECTIONS.find(s=>s.id==='start').html[locale];
    const firstCommand = start.match(/<pre><code[^>]*>([\s\S]*?)<\/code>/)[1];
    assert.ok(firstCommand.startsWith(official));
    assert.match(firstCommand,/npm ls visionquest-capstone/);
    assert.match(firstCommand,/npx --no-install visionquest --help/);
    assert.ok(start.indexOf(official) < start.indexOf('npm install --save-dev ./visionquest-capstone'));
    assert.match(start,/npx --no-install visionquest docs/);
    assert.match(start,locale==='en'?/40 security verifiers across 8 modules/:/40 verificadores de seguridad en 8 módulos/);
    for (const section of SECTIONS) {
      assert.doesNotMatch(section.html[locale],/not (?:yet )?published|has not been published|before publication|after publication only|future locations|en preparación|aún no se publicó|antes de la publicación|solo después de publicar/i,section.id);
      assert.doesNotMatch(section.eyebrow[locale],/development catalogue|catálogo de desarrollo/i);
      assert.doesNotMatch(section.html[locale],/v?0\.1\.[123]\b|MIGRATION_40|migration|migración|retired verifiers|verificadores retirados|64 verifiers|64 verificadores|breaking.change|cambio incompatible/i,section.id);
    }
  }
});

test('documented HTTP policy enforces authorization, HTTP permission and the exact local origin', async () => {
  const { createServer } = await import('node:http');
  const { runCli } = await import('../../../src/cli/visionquest.ts');
  const directory = await mkdtemp(join(tmpdir(), 'vq-guide-http-'));
  const server = createServer((request,response)=>{response.writeHead(200,{'Content-Type':'text/plain'});response.end('ok');});
  try {
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    const file = join(directory,'health.vq');
    await writeFile(file,LANGUAGE_EXAMPLES.httpPolicy.replace('http://127.0.0.1:4188',origin));
    const execute = async flags => {
      const out=[],errors=[];
      const code=await runCli(['run',file,'--project-root',directory,'--report-dir',join(directory,'reports'),...flags],{out:s=>out.push(s),error:s=>errors.push(s)});
      return {code,text:[...out,...errors].join('\n')};
    };
    const unauthorized=await execute([]);
    assert.equal(unauthorized.code,2);assert.match(unauthorized.text,/AUTHORIZATION_REQUIRED/);
    const networkDisabled=await execute(['--authorize']);
    assert.equal(networkDisabled.code,3);assert.match(networkDisabled.text,/NETWORK_DISABLED/);
    const outOfScope=await execute(['--authorize','--allow-http','--allow-origin','http://localhost:1']);
    assert.equal(outOfScope.code,3);assert.match(outOfScope.text,/OUT_OF_SCOPE/);
    const permitted=await execute(['--authorize','--allow-http','--allow-origin',origin]);
    assert.equal(permitted.code,0);assert.match(permitted.text,/PASS/);
    for (const locale of ['en','es']) {
      const permissions=SECTIONS.find(s=>s.id==='checks').html[locale];
      for(const flag of ['--project-root','--authorize','--allow-http','--allow-origin','--report-dir','--test-identities','--max-requests','--timeout-ms','--steps','--iterations']) assert.ok(permissions.includes(flag),`${locale}:${flag}`);
      for(const reason of ['AUTHORIZATION_REQUIRED','NETWORK_DISABLED','OUT_OF_SCOPE']) assert.ok(permissions.includes(reason),`${locale}:${reason}`);
    }
  } finally {
    await new Promise(resolve=>server.close(resolve));
    await rm(directory,{recursive:true,force:true});
  }
});
