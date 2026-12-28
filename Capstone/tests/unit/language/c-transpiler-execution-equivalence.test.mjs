import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import {
  CEquivalenceHarness, CExecutableRunner, CTranspiler, CTranspilationService, NativeCCompiler,
} from '../../../src/language/transpiler/index.ts';
import { runCli } from '../../../src/cli/visionquest.ts';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const harness = new CEquivalenceHarness(analyzer);
const cAvailable = spawnSync('cc', ['--version'], { encoding: 'utf8' }).status === 0;

async function tempFolder(callback) {
  const directory = await mkdtemp(join(tmpdir(), 'vq-execution-tests-'));
  try { return await callback(directory); }
  finally { await rm(directory, { recursive: true, force: true }); }
}

async function withCli(args) {
  const out = [];
  const errors = [];
  const code = await runCli(args, { out: (line) => out.push(line), error: (line) => errors.push(line) });
  return { code, out, errors };
}

for (const [name, source] of [
  ['declaration, assignment and final state', 'let points = 3; points = points * (2 + 1); print(points);'],
  ['integer truncation and comparisons', 'let value = -11 / 3; print(value); print(value <= -3 && value != 0);'],
  ['boolean short-circuit', 'let safe = false && (4 / 0 > 1); print(safe || true);'],
  ['nested scopes and shadowing', 'let a = 7; if (a == 7) { let a = 19; print(a); } print(a);'],
  ['nested loops and updates', 'let total = 0; let index = 3; while (index > 0) { let inner = 2; while (inner > 0) { total = total + index; inner = inner - 1; } index = index - 1; } print(total);'],
  ['escaped Unicode and value-based string equality', 'let greeting = "héllo 😀"; let same = greeting == "héllo 😀"; print(greeting); print(same);'],
  ['expressions and unary precedence', 'let value = -(2 + 3) * (4 - 1); print(value); assert(value == -15);'],
]) {
  test(`equivalence: ${name}`, { skip: !cAvailable }, async () => {
    const outcome = await harness.compare(parseSource(source, `${name}.vq`), `${name}.vq`);
    assert.equal(outcome.outcome, 'MATCH', JSON.stringify(outcome));
    assert.deepEqual(outcome.interpreted.variables, outcome.generated.variables);
  });
}

test('equivalence includes assertion and division-by-zero failures', { skip: !cAvailable }, async () => {
  for (const [source, expected] of [['assert(false);', 'ASSERTION_FAILED'], ['print(3 / 0);', 'DIVISION_BY_ZERO']]) {
    const outcome = await harness.compare(parseSource(source, 'failure.vq'), 'failure.vq');
    assert.equal(outcome.outcome, 'MATCH', JSON.stringify(outcome));
    assert.equal(outcome.interpreted.errorCode, expected);
    assert.equal(outcome.generated.errorCode, expected);
    assert.notEqual(outcome.generated.exitCode, 0);
  }
});

test('equivalence classifies signed 32-bit overflow as unsupported BigInt behavior', { skip: !cAvailable }, async () => {
  const outcome = await harness.compare(parseSource('let x = 2147483647; print(x + 1);', 'large.vq'), 'large.vq');
  assert.equal(outcome.outcome, 'UNSUPPORTED', JSON.stringify(outcome));
  assert.equal(outcome.generated.errorCode, 'INTEGER_OVERFLOW');
});

test('execution runner captures stdout, stderr, exit code, and final scalar values', { skip: !cAvailable }, () => tempFolder(async (directory) => {
  const service = new CTranspilationService(new CTranspiler(analyzer));
  const result = await service.transpileToFile(parseSource('let num = 12; let txt = "line\\nhello"; let ok = true; print(num);'),
    join(directory, 'program.c'), { executablePath: join(directory, 'program'), captureFinalVariables: true });
  assert.deepEqual(result.diagnostics, []);
  const run = await new CExecutableRunner().run(result.executablePath);
  assert.equal(run.exitCode, 0);
  assert.equal(run.stdout, '12\n');
  assert.equal(run.stderr, '');
  assert.deepEqual(run.variables, {
    num: { type: 'int', value: '12' }, txt: { type: 'string', value: 'line\nhello' },
    ok: { type: 'bool', value: 'true' },
  });
}));

test('execution runner terminates an infinite native process after the requested timeout', { skip: !cAvailable }, () => tempFolder(async (directory) => {
  const source = join(directory, 'infinite.c');
  const executable = join(directory, 'infinite');
  await writeFile(source, 'int main(void) { for (;;) {} }');
  const compile = await new NativeCCompiler().compile(source, executable, source);
  assert.deepEqual(compile.diagnostics, []);
  const result = await new CExecutableRunner().run(executable, { timeoutMs: 100 });
  assert.equal(result.timedOut, true);
  assert.equal(result.exitCode, 2);
  assert.match(result.stderr, /EXECUTION_TIMEOUT/);
}));

test('compiler diagnostics are distinct from runtime and source errors', () => tempFolder(async (directory) => {
  const file = join(directory, 'broken.c');
  await writeFile(file, 'int main( { return 0; }');
  if (cAvailable) {
    const failure = await new NativeCCompiler().compile(file, join(directory, 'program'), file);
    assert.equal(failure.executablePath, null);
    assert.equal(failure.diagnostics[0].code, 'C_COMPILER_ERROR');
  }
  const missing = await new NativeCCompiler('missing-vq-compiler-binary').compile(file, join(directory, 'program'), file);
  assert.equal(missing.diagnostics[0].code, 'C_COMPILER_NOT_FOUND');
}));

test('the original CLI accepts transpile, writes C, compiles and runs it', { skip: !cAvailable }, () => tempFolder(async (directory) => {
  const file = join(directory, 'program.vq');
  const destination = join(directory, 'dist', 'program.c');
  await writeFile(file, 'let answer = 3 * 7; print(answer);');
  const run = await withCli(['transpile', file, '--target', 'c', '--output', destination,
    '--compile', '--run', '--capture-vars', '--compiler', 'cc']);
  assert.equal(run.code, 0, JSON.stringify(run));
  assert.ok(run.out.some((line) => line === '21'));
  assert.ok(run.out.some((line) => line.startsWith('Final variables: ')));
  assert.ok(run.out.some((line) => line.startsWith('Compiled: ')));
  assert.ok(run.out.some((line) => line === 'Exit code: 0'));
  assert.match(await readFile(destination, 'utf8'), /int main\(void\)/);
  assert.deepEqual(run.errors, []);
}));

test('CLI shows source-located diagnostics and returns nonzero for invalid AST and imports', () => tempFolder(async (directory) => {
  const invalid = join(directory, 'invalid.vq');
  await writeFile(invalid, 'print(unknown);');
  const diagnostic = await withCli(['transpile', invalid, '--target', 'c']);
  assert.equal(diagnostic.code, 2);
  assert.match(diagnostic.errors.join('\n'), /SEMANTIC_ERROR/);
  assert.match(diagnostic.errors.join('\n'), /:1:7:/);
  const imports = join(directory, 'missing-import.vq');
  await writeFile(imports, 'import "not-present.vq";');
  const failedImport = await withCli(['transpile', imports, '--project-root', directory]);
  assert.equal(failedImport.code, 2);
  assert.match(failedImport.errors.join('\n'), /IMPORT_ERROR/);
}));

test('CLI refuses unsafe target, unknown options, and unavailable compiler', () => tempFolder(async (directory) => {
  const file = join(directory, 'ok.vq');
  await writeFile(file, 'print(true);');
  assert.equal((await withCli(['transpile', file, '--target', 'cpp'])).code, 2);
  assert.equal((await withCli(['transpile', file, '--unknown'])).code, 2);
  assert.equal((await withCli(['transpile', file, '--integer-width', '123'])).code, 2);
  const failure = await withCli(['transpile', file, '--compile', '--compiler', 'missing-vq-compiler-binary']);
  assert.equal(failure.code, 2);
  assert.match(failure.errors.join('\n'), /C_COMPILER_NOT_FOUND/);
}));

test('CLI preserves nonzero assertion exit codes and source locations', { skip: !cAvailable }, () => tempFolder(async (directory) => {
  const file = join(directory, 'assertion.vq');
  await writeFile(file, 'let passed = false; assert(passed);');
  const result = await withCli(['transpile', file, '--run']);
  assert.equal(result.code, 1);
  assert.match(result.errors.join('\n'), /ASSERTION_FAILED/);
  assert.match(result.errors.join('\n'), /assertion\.vq:1:/);
}));

test('CLI reports missing or unauthorized runtime instead of inventing security results', { skip: !cAvailable }, () => tempFolder(async (directory) => {
  const source = join(directory, 'security.vq');
  await writeFile(source, 'let checked = check "scan" { use secrets.hardcoded; source "file.ts"; }; print(checked.status);');
  const withoutBridge = await withCli(['transpile', source, '--run']);
  assert.equal(withoutBridge.code, 2);
  assert.match(withoutBridge.errors.join('\n'), /UNSUPPORTED_NODE/);
  const unauthorized = await withCli(['transpile', source, '--run', '--security-mode', 'live']);
  assert.equal(unauthorized.code, 2);
  assert.match(unauthorized.errors.join('\n'), /AUTHORIZATION_REQUIRED/);
  const missingId = await withCli(['transpile', source, '--run', '--security-mode', 'snapshot']);
  assert.equal(missingId.code, 2);
  assert.match(missingId.errors.join('\n'), /SNAPSHOT_ANALYSIS_ID_REQUIRED/);
}));

test('multi-file imports preserve initialization order and final variable values', { skip: !cAvailable }, () => tempFolder(async (directory) => {
  const entry = join(directory, 'main.vq');
  const shared = join(directory, 'shared.vq');
  await writeFile(shared, 'let count = 2; print("imported");');
  await writeFile(entry, 'import "shared.vq"; import "shared.vq"; count = count + 3; print(count);');
  const result = await withCli(['transpile', entry, '--project-root', directory, '--output',
    join(directory, 'dist', 'main.c'), '--run', '--capture-vars']);
  assert.equal(result.code, 0, JSON.stringify(result));
  assert.equal(result.out.filter((line) => line === 'imported').length, 1);
  assert.ok(result.out.includes('5'));
  assert.ok(result.out.some((line) => line.includes('"count":{"type":"int","value":"5"}')));
}));

test('the transpile CLI can evaluate a saved security snapshot without a new scan',
  { skip: !cAvailable }, () => tempFolder(async (directory) => {
    const { LocalReportStore } = await import('../../../src/reporting/LocalReportStore.ts');
    const { createAnalysisReport } = await import('../../../src/reporting/AnalysisReport.ts');
    const file = join(directory, 'historical.vq');
    await writeFile(file, `let result = check "recorded" { use secrets.hardcoded; source "source/safe.ts"; };
      print(result.status); print(result.origin); print(result.analysis_id);`);
    const report = createAnalysisReport(file,
      { output: [], trace: [], variables: {}, steps: 0, iterations: 0 }, [{
        request: { name: 'recorded', verifierId: 'secrets.hardcoded', source: 'source/safe.ts',
          options: {}, expectations: {} },
        result: { id: 'secrets.hardcoded', status: 'PASS', findings_count: 0n,
          severity: null, evidence: ['Existing recorded evidence'], executionStatus: 'COMPLETED' },
      }]);
    const reports = join(directory, 'reports');
    await new LocalReportStore(reports).save(report);
    const result = await withCli(['transpile', file, '--security-mode', 'snapshot', '--run',
      '--analysis-id', report.analysisId, '--report-dir', reports]);
    assert.equal(result.code, 0, JSON.stringify(result));
    assert.ok(result.out.includes('PASS'));
    assert.ok(result.out.includes('SNAPSHOT'));
    assert.ok(result.out.includes(report.analysisId));
    assert.ok(result.errors.some((line) => /no live scan/.test(line)));
  }));

test('the transpile CLI requires authorization before a live security scan',
  { skip: !cAvailable }, () => tempFolder(async (directory) => {
    const result = await withCli(['transpile', 'examples/security-bridge.vq', '--run',
      '--security-mode', 'live', '--authorize', '--project-root', 'examples',
      '--output', join(directory, 'live.c')]);
    assert.equal(result.code, 0, JSON.stringify(result));
    assert.ok(result.out.includes('PASS'));
    assert.ok(result.out.includes('0'));
  }));
