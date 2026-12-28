import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { runCli } from '../../src/cli/visionquest.ts';
import { parseSource } from '../../src/language/parser/index.ts';
import { Interpreter } from '../../src/language/interpreter/Interpreter.ts';
import { SemanticAnalyzer } from '../../src/language/semantic/index.ts';
import { createDefaultVerifierRegistry } from '../../src/security/registry/index.ts';
import { SecurityEngine } from '../../src/security/engine/SecurityEngine.ts';
import { CTranspiler, NativeCCompiler, CExecutableRunner } from '../../src/language/transpiler/index.ts';
import { CSecurityBridgeRunner } from '../../src/security/bridge/index.ts';
import { X86Compiler } from '../../src/language/backends/x86/X86Compiler.ts';
import { WasmGenerator } from '../../src/language/backends/wasm/WasmGenerator.ts';
import { WasmBinaryCompiler } from '../../src/language/backends/wasm/WasmBinaryCompiler.ts';
import { WasmRunner } from '../../src/runtime/wasm/WasmRunner.ts';
import { startWasmBrowserServer } from '../../src/runtime/wasm/WasmBrowserServer.ts';
import { startFixtureService, testIdentities } from '../helpers/localSecurityService.mjs';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const nativeAvailable = process.platform === 'linux' && process.arch === 'x64' && spawnSync('cc', ['--version']).status === 0;
function wasm(source, steps, iterations) {
  const program = parseSource(source);
  analyzer.assertValid(program);
  const { wat, manifest } = new WasmGenerator().generate(program, steps, iterations);
  const binary = new WasmBinaryCompiler().compile(wat);
  assert.equal(WebAssembly.validate(binary), true);
  return { wat, manifest, binary };
}

async function native(source, target, executor) {
  const directory = await mkdtemp(join(tmpdir(), 'vq-target-'));
  try {
    const c = join(directory, 'program.c'), assembly = join(directory, 'program.s'), executable = join(directory, 'program');
    const result = new CTranspiler(analyzer).transpile(parseSource(source), '<source>', { securityBridge: !!executor });
    assert.deepEqual(result.diagnostics, []);
    await writeFile(c, result.code);
    const compiler = target === 'x86' ? new X86Compiler(assembly, true) : new NativeCCompiler();
    const compiled = await compiler.compile(c, executable, '<source>');
    assert.deepEqual(compiled.diagnostics, []);
    if (target === 'x86') assert.match(await readFile(assembly, 'utf8'), /\.intel_syntax/);
    if (executor) return new CSecurityBridgeRunner(executor).run(executable);
    const execution = await new CExecutableRunner().run(executable);
    return { exitCode: execution.exitCode, output: execution.stdout.trimEnd().split('\n') };
  } finally { await rm(directory, { recursive: true, force: true }); }
}

// Compares actual execution rather than only generated source snapshots.
test('compiled targets preserve arithmetic, lexical scopes, branches and nested loops', { skip: !nativeAvailable }, async () => {
  const source = `let a = 3; let b = 5; let c = a * b;
    while (c > 0) { let d = 2; while (d > 0) { d = d - 1; } c = c - 1; }
    if (c == 0 && b > a) { let a = 9; print(a); } else { print(99); }
    print(a); print(c); print("complete"); assert(c == 0);`;
  const original = await new Interpreter(analyzer).runSource(source);
  assert.deepEqual(original.output, ['9', '3', '0', 'complete']);
  for (const target of ['c', 'x86']) {
    const result = await native(source, target);
    assert.equal(result.exitCode, 0); assert.deepEqual(result.output, original.output);
  }
  const { binary, manifest, wat } = wasm(source);
  assert.match(wat, /i64\.mul/); assert.match(wat, /br_if/); assert.match(wat, /local\.set/);
  const result = await new WasmRunner().run(binary, manifest);
  assert.equal(result.exitCode, 0); assert.deepEqual(result.output, original.output);
});

test('WASM checks signed overflow, division, assertion and execution budgets', async () => {
  for (const [source, error, exitCode, steps, iterations] of [
    ['let a = 2147483647; print(a + 1);', 'INTEGER_OVERFLOW', 2],
    ['print(3 / 0);', 'DIVISION_BY_ZERO', 2],
    ['assert(false);', 'ASSERTION_FAILED', 1],
    ['let a = 1; while (a > 0) { a = a + 1; }', 'ITERATION_LIMIT', 2, 10000, 2],
    ['let a = 1; print(a);', 'STEP_LIMIT', 2, 2, 1000],
  ]) {
    const { binary, manifest } = wasm(source, steps, iterations);
    const actual = await new WasmRunner().run(binary, manifest);
    assert.equal(actual.exitCode, exitCode); assert.equal(actual.error, error);
  }
  const minimum = wasm('print(-2147483648); print(-7 / 3);');
  assert.deepEqual((await new WasmRunner().run(minimum.binary, minimum.manifest)).output, ['-2147483648', '-2']);
});

test('all eight security families use the same real engine across four targets', { skip: !nativeAvailable }, async () => {
  const root = resolve('tests/fixtures/integration');
  const service = await startFixtureService();
  try {
    const source = (await readFile(join(root, 'vq/all-modules.vq'), 'utf8')).replaceAll('http://127.0.0.1:3333', service.origin);
    const make = () => {
      const engine = new SecurityEngine(registry, {}, { projectRoot: root, authorized: true, allowHttp: true, allowedOrigins: [service.origin], testIdentities });
      const calls = [];
      const executor = { async execute(request) {
        const result = await engine.execute(request);
        calls.push({ request, status: result.status, findingsCount: result.findings_count, findings: result.findings, evidence: result.evidence, evidenceRefs: result.evidenceRefs, severity: result.severity, reason: result.reason, executionStatus: result.executionStatus });
        return result;
      } };
      return { executor, calls };
    };
    const expected = make();
    const original = await new Interpreter(analyzer, { securityExecutor: expected.executor }).runSource(source);
    assert.equal(expected.calls.length, 8);
    for (const target of ['c', 'x86', 'wasm']) {
      const actual = make();
      const artifact = target === 'wasm' ? wasm(source) : null;
      const result = artifact ? await new WasmRunner().run(artifact.binary, artifact.manifest, actual.executor) : await native(source, target, actual.executor);
      assert.equal(result.exitCode, 0, target);
      assert.deepEqual(result.output, original.output, target);
      assert.deepEqual(JSON.parse(JSON.stringify(actual.calls, (_key, value) => typeof value === "bigint" ? value.toString() : value)), JSON.parse(JSON.stringify(expected.calls, (_key, value) => typeof value === "bigint" ? value.toString() : value)), target);
    }
  } finally { await service.close(); }
});

test('browser gateway denies unauthorized requests and returns actual engine results', async () => {
  const root = resolve('tests/fixtures/integration');
  const source = 'let r = check "safe" { use secrets.hardcoded; source "source/safe.ts"; }; print(r.status);';
  const artifact = wasm(source);
  const engine = new SecurityEngine(registry, {}, { authorized: true, projectRoot: root });
  const server = await startWasmBrowserServer(artifact.binary, artifact.manifest, engine);
  try {
    const config = await (await fetch(`${server.url}/config`)).json();
    const post = token => fetch(`${server.url}/check`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Origin': server.url, 'X-VQ-Token': token }, body: JSON.stringify({ id: 0, values: [] }) });
    assert.equal((await post('bad')).status, 403);
    const response = await post(config.token);
    assert.equal(response.status, 200);
    const value = await response.json();
    assert.equal(value.result.status, 'PASS'); assert.equal(value.result.findings_count, '0'); assert.ok(value.result.evidence.length);
    assert.equal((await new WasmRunner().run(artifact.binary, artifact.manifest)).exitCode, 2);
  } finally { await server.close(); }
});

test('compiled CLI maps real FAIL and NOT_VERIFIED results to shared policy exit codes', { skip: !nativeAvailable }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'vq-policy-target-'));
  try {
    const root = resolve('tests/fixtures/integration');
    for (const [fixture, status, expectedCode] of [['insecure-secrets', 'FAIL', 1], ['incomplete-secrets', 'NOT_VERIFIED', 3]]) {
      for (const [target, extension] of [['c', 'c'], ['x86', 's'], ['wasm', 'wat']]) {
        const output = [], errors = [];
        const code = await runCli(['build', join(root, 'vq', `${fixture}.vq`), '--target', target, '--output', join(directory, `${target}.${extension}`), '--run', '--security-mode', 'live', '--authorize', '--project-root', root], { out: line => output.push(line), error: line => errors.push(line) });
        assert.equal(code, expectedCode, `${target}: ${errors.join(' ')}`);
        assert.ok(output.includes(status));
      }
    }
  } finally { await rm(directory, { recursive: true, force: true }); }
});
