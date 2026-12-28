import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Optimizer } from '../../../src/language/optimizer/index.ts';
import { OptimizationEquivalenceHarness, OptimizedProgramPreparation } from '../../../src/language/pipeline/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { SnapshotSecurityExecutor } from '../../../src/security/bridge/index.ts';
import { LocalReportStore } from '../../../src/reporting/LocalReportStore.ts';
import { createAnalysisReport } from '../../../src/reporting/AnalysisReport.ts';
import { runCli } from '../../../src/cli/visionquest.ts';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const harness = new OptimizationEquivalenceHarness(analyzer);
const nativeAvailable = spawnSync('cc', ['--version'], { stdio: 'ignore' }).status === 0;

async function withDirectory(action) {
  const directory = await mkdtemp(join(tmpdir(), 'vq-optimization-pipeline-'));
  try { return await action(directory); }
  finally { await rm(directory, { recursive: true, force: true }); }
}

async function cli(args) {
  const output = [];
  const errors = [];
  const code = await runCli(args, { out: (line) => output.push(line), error: (line) => errors.push(line) });
  return { code, output, errors };
}

test('preparation is opt-in and does not mutate the original AST', () => {
  const program = parseSource('let x = 2 * 3; print(x);');
  const original = structuredClone(program);
  assert.equal(new OptimizedProgramPreparation(analyzer, { enabled: false }).prepare(program, 'test.vq'), program);
  const optimized = new OptimizedProgramPreparation(analyzer).prepare(program, 'test.vq');
  assert.equal(optimized.body[0].initializer.kind, 'IntegerLiteral');
  assert.deepEqual(program, original);
});

for (const width of [32, 64]) {
  test(`four-way equivalence with ${width}-bit C and nested loops`, { skip: !nativeAvailable }, async () => {
    const program = parseSource('let total = 2 * 3; let n = 2; while (n > 0) { total = total + (3 * 4); n = n - 1; } if (2 < 3) { print(total + 0); } assert(total == 30);');
    const result = await harness.compare(program, 'loops.vq', { integerWidth: width });
    assert.equal(result.outcome, 'MATCH', JSON.stringify(result));
    assert.deepEqual(result.optimized.generated.output, ['30']);
  });
}

for (const [label, source, limits, expected] of [
  ['assertion', 'print(2 * 3); assert(3 < 1);', {}, 'ASSERTION_FAILED'],
  ['division', 'print(2 * 3); print(4 / (2 - 2));', {}, 'DIVISION_BY_ZERO'],
  ['step limit', 'print(2 * 3); while (true) { print(1 + 1); }', { maxSteps: 8 }, 'STEP_LIMIT'],
  ['iteration limit', 'print(2 * 3); while (true) { print(1 + 1); }', { maxIterations: 2 }, 'ITERATION_LIMIT'],
]) {
  test(`four-way equivalence preserves ${label} failures and prior output`, { skip: !nativeAvailable }, async () => {
    const result = await harness.compare(parseSource(source), 'failure.vq', { limits });
    assert.equal(result.outcome, 'MATCH', JSON.stringify(result));
    assert.equal(result.optimized.interpreted.errorCode, expected);
    assert.equal(result.optimized.generated.errorCode, expected);
    assert.equal(result.optimized.generated.output[0], '6');
  });
}

test('four-way equivalence does not report bounded C overflow as a match', { skip: !nativeAvailable }, async () => {
  const result = await harness.compare(parseSource('print(2147483647 + 1);'));
  assert.equal(result.outcome, 'UNSUPPORTED');
});

test('both CLI commands optimize resolved imports and preserve default execution', { skip: !nativeAvailable }, () => withDirectory(async (directory) => {
  const entry = join(directory, 'main.vq');
  await writeFile(join(directory, 'values.vq'), 'let base = 3 * 4;');
  await writeFile(entry, 'import "values.vq"; print(base + 0);');
  const original = await cli(['run', entry, '--report-dir', directory]);
  const optimized = await cli(['run', entry, '--report-dir', directory, '--optimize']);
  assert.equal(original.code, 0, JSON.stringify(original));
  assert.equal(optimized.code, 0, JSON.stringify(optimized));
  assert.equal(original.output[0], '12');
  assert.equal(optimized.output[0], '12');
  const originalC = join(directory, 'original.c');
  const optimizedC = join(directory, 'optimized.c');
  const nativeOriginal = await cli(['transpile', entry, '--output', originalC, '--run']);
  const nativeOptimized = await cli(['transpile', entry, '--output', optimizedC, '--run', '--optimize']);
  assert.equal(nativeOriginal.code, 0, JSON.stringify(nativeOriginal));
  assert.equal(nativeOptimized.code, 0, JSON.stringify(nativeOptimized));
  assert.ok(nativeOriginal.output.includes('12'));
  assert.ok(nativeOptimized.output.includes('12'));
  assert.notEqual(await readFile(originalC, 'utf8'), await readFile(optimizedC, 'utf8'));
  assert.equal(spawnSync('cc', ['-std=c11', '-Wall', '-Wextra', '-pedantic', '-Werror', optimizedC, '-o', join(directory, 'strict')]).status, 0);
}));

test('invalid input keeps source diagnostics when optimization is enabled', () => withDirectory(async (directory) => {
  const entry = join(directory, 'invalid.vq');
  await writeFile(entry, 'print(unknown);');
  const result = await cli(['transpile', entry, '--optimize']);
  assert.equal(result.code, 2);
  assert.match(result.errors.join('\n'), /:1:7: SEMANTIC_ERROR/);
  assert.equal((await cli(['report', 'invalid', '--optimize'])).code, 2);
}));

async function withSnapshot(action) {
  return withDirectory(async (directory) => {
    const statuses = ['PASS', 'FAIL', 'WARNING', 'NOT_VERIFIED', 'NOT_APPLICABLE'];
    const records = statuses.map((status, index) => ({
      request: { name: `scan-${index}`, verifierId: 'secrets.hardcoded', source: 'source/safe.ts', options: {}, expectations: {} },
      result: { id: 'secrets.hardcoded', status, findings_count: status === 'FAIL' ? 2n : 0n, severity: status === 'FAIL' ? 'HIGH' : null,
        executionStatus: status === 'NOT_APPLICABLE' ? 'SKIPPED' : status === 'NOT_VERIFIED' ? 'INCOMPLETE' : 'COMPLETED',
        ...(status === 'NOT_VERIFIED' ? { reason: 'INSUFFICIENT_EVIDENCE' } : {}), evidence: [`Checked ${index + 1} authorized files`] },
    }));
    const report = createAnalysisReport('snapshot.vq', { output: [], variables: {}, trace: [], steps: 0, iterations: 0 }, records);
    const store = new LocalReportStore(directory);
    await store.save(report);
    const source = statuses.map((status, index) => `let score${index} = 3 * 2; let scan${index} = check "scan-${index}" { use secrets.hardcoded; source "source/safe.ts"; }; assert(scan${index}.status == "${status}"); print(score${index}); print(scan${index}.status); print(scan${index}.analysis_id); print(scan${index}.evidence_refs); print(scan${index}.findings_count);`).join('\n');
    return action({ directory, report, store, source });
  });
}

test('four-way snapshot replay preserves all statuses, requests, findings and report identity', { skip: !nativeAvailable }, () => withSnapshot(async ({ directory, report, store, source }) => {
  const reportPath = join(directory, `${report.analysisId}.json`);
  const before = await readFile(reportPath, 'utf8');
  let loads = 0;
  const result = await harness.compare(parseSource(source), 'snapshot.vq', { securityExecutorFactory: async () => {
    loads++;
    return SnapshotSecurityExecutor.load(store, report.analysisId, registry);
  } });
  assert.equal(result.outcome, 'MATCH', JSON.stringify(result));
  assert.equal(loads, 4);
  assert.equal(result.optimized.generated.output[2], report.analysisId);
  assert.equal(await readFile(reportPath, 'utf8'), before);
  const entry = join(directory, 'snapshot.vq');
  await writeFile(entry, source);
  const native = await cli(['transpile', entry, '--optimize', '--run', '--security-mode', 'snapshot', '--analysis-id', report.analysisId, '--report-dir', directory]);
  assert.equal(native.code, 0, JSON.stringify(native));
  assert.ok(native.output.includes(report.analysisId));
  assert.equal(await readFile(reportPath, 'utf8'), before);
}));

test('comparison refuses shared snapshot executors', { skip: !nativeAvailable }, () => withSnapshot(async ({ report, store, source }) => {
  const executor = await SnapshotSecurityExecutor.load(store, report.analysisId, registry);
  await assert.rejects(harness.compare(parseSource(source), 'snapshot.vq', { securityExecutorFactory: () => executor }), /fresh security executor/);
}));

test('comparison detects changes even when both backends agree on the wrong result', { skip: !nativeAvailable }, async () => {
  const pass = { id: 'incorrect', transform(program) { return { ...program, body: [] }; } };
  const incorrect = new OptimizationEquivalenceHarness(analyzer, new Optimizer(analyzer, [pass]));
  const result = await incorrect.compare(parseSource('print(6);'));
  assert.equal(result.original.outcome, 'MATCH');
  assert.equal(result.optimized.outcome, 'MATCH');
  assert.equal(result.outcome, 'DIFFERENCE');
});

test('native optimized live mode still requires explicit authorization', { skip: !nativeAvailable }, () => withDirectory(async (directory) => {
  const entry = join(directory, 'security.vq');
  await writeFile(entry, 'let score = 2 * 3; let scanned = check "scan" { use secrets.hardcoded; source "source/safe.ts"; }; print(score); print(scanned.status);');
  for (const flags of [[], ['--optimize']]) {
    const result = await cli(['transpile', entry, '--run', '--security-mode', 'live', ...flags]);
    assert.equal(result.code, 2, JSON.stringify(result));
    assert.match(result.errors.join('\n'), /AUTHORIZATION_REQUIRED/);
    assert.ok(!result.output.includes('6'));
  }
}));
