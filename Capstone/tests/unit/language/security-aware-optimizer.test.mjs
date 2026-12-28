import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { Optimizer, AstValidationError } from '../../../src/language/optimizer/index.ts';
import { CEquivalenceHarness, CTranspiler } from '../../../src/language/transpiler/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { SecurityEngine } from '../../../src/security/engine/SecurityEngine.ts';
import { SnapshotSecurityExecutor } from '../../../src/security/bridge/index.ts';
import { LocalReportStore } from '../../../src/reporting/LocalReportStore.ts';
import { createAnalysisReport } from '../../../src/reporting/AnalysisReport.ts';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const optimizer = new Optimizer(analyzer);
const sourceName = 'security-optimization.vq';
const parse = (source) => parseSource(source, sourceName);
const optimize = (program) => optimizer.optimize(program, {}, sourceName);
const statuses = ['PASS', 'FAIL', 'WARNING', 'NOT_VERIFIED', 'NOT_APPLICABLE'];
const check = (name) => `check "${name}" { use dependencies.third_party; source "./package.json"; }`;
const cAvailable = spawnSync('cc', ['--version']).status === 0;
const resultFor = (status) => ({ id: `record-${status}`, status, findings_count: status === 'FAIL' ? 2n : 0n,
  severity: status === 'FAIL' ? 'HIGH' : null, evidence: ['Recorded evidence'], origin: 'SNAPSHOT',
  analysisId: '11111111-1111-4111-8111-111111111111', evidenceRefs: ['ev:1'],
  findings: [{ id: 'finding:1', severity: 'HIGH', explanation: 'Recorded finding', evidenceRefs: ['ev:1'] }],
  executionStatus: status === 'NOT_VERIFIED' ? 'INCOMPLETE' : status === 'NOT_APPLICABLE' ? 'SKIPPED' : 'COMPLETED',
  ...(status === 'NOT_VERIFIED' ? { reason: 'INSUFFICIENT_EVIDENCE' } : {}) });

async function capture(program, limits, status = 'FAIL') {
  const calls = [];
  const interpreter = new Interpreter(analyzer, { limits, securityExecutor: { execute(request) {
    calls.push(request); return resultFor(status);
  } } });
  try { return { calls, result: await interpreter.run(program, sourceName) }; }
  catch (error) { return { calls, error: { code: error.code, message: error.message, span: error.span, trace: error.trace } }; }
}

test('all security statuses, properties, evidence and check order survive ordinary folding', async () => {
  const program = parse(`let multiplier = 2; let score = 3 * multiplier;
    let first = ${check('first')}; let second = ${check('second')};
    if (first.status == "FAIL" && true) { print(score); }
    print(first.status); print(second.id); print(first.findings_count + 0);
    print(first.analysis_id); print(first.evidence_refs); print(first.finding_refs);
    assert(first.status == second.status);`);
  const optimized = optimize(program);
  assert.equal(optimized.body[1].initializer.value, '6');
  assert.deepEqual(optimized.body[2], program.body[2]);
  assert.deepEqual(optimized.body[3], program.body[3]);
  for (const status of statuses) {
    const original = await capture(program, {}, status);
    assert.deepEqual(await capture(optimized, {}, status), original);
    assert.deepEqual(original.calls.map((request) => request.name), ['first', 'second']);
    assert.equal(original.result.variables.first.status, status);
  }
});

test('source target options and expectations remain unchanged with computed configuration values', async () => {
  const program = parse(`let threshold = 2 - 2; let result = check "review" {
    use code.static_analysis; source "./src"; options { languages: ["typescript"]; }
    expect { critical_findings: threshold; } };
    let endpoint = check "endpoint" { use web.https; target "https://example.test"; expect { https_required: true; } };
    assert(result.status == endpoint.status);`);
  const original = await capture(program, {});
  assert.deepEqual(await capture(optimize(program), {}), original);
  assert.equal(original.calls[0].source, './src');
  assert.deepEqual(original.calls[0].options.languages, ['typescript']);
  assert.equal(original.calls[0].expectations.critical_findings, 0n);
  assert.equal(original.calls[1].target, 'https://example.test');
});

test('original and optimized programs stop at identical step and iteration boundaries', async () => {
  const program = parse(`let n = 0; let negative = 1 - 3; print(negative);
    while (n < 3 && true) { let flag = n == 1; if (false || flag) { print(n + 0); }
      else { print(0 + n); } n = n + 1; }
    while (2 > 5) { assert(false); }
    let checked = ${check('after-loop')}; assert(checked.status != "PASS");`);
  const optimized = optimize(program);
  const serialized = JSON.parse(JSON.stringify(optimized));
  const full = await capture(program, {});
  assert.ok(full.result);
  assert.deepEqual(await capture(serialized, {}), full);
  assert.deepEqual(await capture(optimize(serialized), {}), full);
  for (let maxSteps = 1; maxSteps <= full.result.steps + 1; maxSteps += 1) {
    assert.deepEqual(await capture(serialized, { maxSteps }), await capture(program, { maxSteps }), `maxSteps=${maxSteps}`);
  }
  for (const maxIterations of [1, 2, 3, 4]) {
    assert.deepEqual(await capture(optimized, { maxIterations }), await capture(program, { maxIterations }));
  }
});

test('short-circuit step accounting does not evaluate an unsafe operand or move its failure', async () => {
  for (const source of [
    'let flag = true; print((flag && true) || false); print(false && (1 / 0 == 0));',
    'let flag = false; print((flag || false) && true); print(true || (1 / 0 == 0));',
    'let flag = true; print(true && ((1 / 0 == 0) || false));',
    'let value = 1; while (value > 0) { print((1 / 0) + 0); }',
    'let value = 1; while (value > 0) { print(0 + (1 / 0)); }',
    'let n = 0; while (true && true) { n = n + 1; }',
  ]) {
    const original = parse(source); const optimized = optimize(original);
    for (let maxSteps = 1; maxSteps <= 35; maxSteps += 1) {
      const limits = { maxSteps, maxIterations: 3 };
      assert.deepEqual(await capture(optimized, limits), await capture(original, limits), `${source}: ${maxSteps}`);
    }
  }
});

test('unverified passes cannot remove, duplicate, move, or weaken protected operations', () => {
  const program = parse(`let enabled = true; if (enabled) { let checked = ${check('first')}; assert(checked.status != "PASS"); } let later = ${check('second')};`);
  const transforms = [
    (p) => ({ ...p, body: p.body.slice(0, -1) }),
    (p) => ({ ...p, body: [...p.body, structuredClone(p.body.at(-1))] }),
    (p) => ({ ...p, body: [p.body[0], p.body[2], p.body[1]] }),
    (p) => { p.body[0].initializer.value = false; return p; },
    (p) => { p.body[1].consequent.body[1].argument.operator = '=='; return p; },
    (p) => { p.body[2].initializer.items[1].path.value = './other.json'; return p; },
  ];
  for (const transform of transforms) {
    const custom = new Optimizer(analyzer, [{ id: 'constant-folding', transform }]);
    assert.throws(() => custom.optimize(program), AstValidationError);
  }
  const loop = parse('while (true) { print(1); }');
  assert.throws(() => new Optimizer(analyzer, [{ id: 'erase-loop', transform: (p) => ({ ...p, body: [] }) }]).optimize(loop), AstValidationError);
});

test('unreachable security checks are retained in the AST but never executed', async () => {
  const program = parse(`if (2 > 5) { let skipped = ${check('skipped')}; } while (false) { let skipped = ${check('loop-skipped')}; } let actual = ${check('actual')};`);
  const optimized = optimize(program);
  assert.deepEqual(optimized.body[0].consequent, program.body[0].consequent);
  assert.deepEqual(optimized.body[1].body, program.body[1].body);
  const original = await capture(program, {});
  assert.deepEqual(await capture(optimized, {}), original);
  assert.deepEqual(original.calls.map((request) => request.name), ['actual']);
});

test('real security engine still rejects unauthorized targets and invalid configuration', async () => {
  for (const [source, code, verifier] of [
    ['let score = 3 * 2; let result = check "endpoint" { use web.https; target "https://example.test"; expect { https_required: true; } };', 'AUTHORIZATION_REQUIRED', 'web.https'],
    ['let threshold = 1 - 2; let result = check "review" { use code.static_analysis; source "./src"; options { languages: ["typescript"]; } expect { critical_findings: threshold; } };', 'INVALID_SECURITY_CONFIGURATION', 'code.static_analysis'],
  ]) {
    const program = parse(source);
    let calls = 0;
    for (const candidate of [program, optimize(program)]) {
      const engine = new SecurityEngine(registry, { [verifier]: { execute() { calls += 1; return resultFor('PASS'); } } });
      await assert.rejects(new Interpreter(analyzer, { securityExecutor: engine }).run(candidate, sourceName), { code });
    }
    assert.equal(calls, 0);
  }
});

test('native C retains exact loop budgets and security check order', { skip: !cAvailable }, async () => {
  const program = parse(`let n = 0; let score = 2 * 3; while (n < 2 && true) { n = n + 1; }
    let first = ${check('first')}; let second = ${check('second')};
    if (first.status == "FAIL" || false) { print(score); } assert(second.status != "PASS");`);
  const optimized = optimize(program);
  const baseline = await capture(program, {});
  const harness = new CEquivalenceHarness(analyzer);
  for (const integerWidth of [32, 64]) {
    for (const limits of [{ maxSteps: 7 }, { maxSteps: 25 }, { maxSteps: baseline.result.steps - 1 }, { maxSteps: baseline.result.steps }, { maxIterations: 1 }]) {
      const calls = [];
      const options = { integerWidth, limits, securityExecutorFactory: () => ({ execute(request) { calls.push(request.name); return resultFor('FAIL'); } }) };
      const original = await harness.compare(program, sourceName, options);
      const originalCalls = calls.splice(0);
      const candidate = await harness.compare(optimized, sourceName, options);
      assert.equal(original.outcome, 'MATCH', JSON.stringify(original));
      assert.deepEqual(candidate, original);
      assert.deepEqual(calls, originalCalls);
    }
  }
});

test('historical reports preserve every status, analysis ID, evidence and finding references in both backends', { skip: !cAvailable }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'vq-optimizer-report-'));
  try {
    const records = statuses.map((status, index) => ({ request: { name: `record-${index}`, verifierId: 'dependencies.third_party', source: './package.json', options: {}, expectations: {} }, result: resultFor(status) }));
    const report = createAnalysisReport(sourceName, { output: [], trace: [], steps: 0, iterations: 0, variables: {} }, records);
    const store = new LocalReportStore(directory); await store.save(report);
    const source = 'let score = 3 * 2; ' + statuses.map((status, index) => `let r${index} = ${check(`record-${index}`)}; assert(r${index}.status == "${status}"); print(r${index}.status); print(r${index}.analysis_id); print(r${index}.evidence_refs); print(r${index}.finding_refs);`).join('\n') + ' print(score);';
    const program = parse(source); const optimized = optimize(program);
    const factory = () => SnapshotSecurityExecutor.load(store, report.analysisId, registry);
    const original = await new Interpreter(analyzer, { securityExecutor: await factory() }).run(program, sourceName);
    assert.deepEqual(await new Interpreter(analyzer, { securityExecutor: await factory() }).run(optimized, sourceName), original);
    const harness = new CEquivalenceHarness(analyzer);
    const comparison = await harness.compare(optimized, sourceName, { securityExecutorFactory: factory });
    assert.equal(comparison.outcome, 'MATCH', JSON.stringify(comparison));
    assert.deepEqual(comparison.generated.output, original.output);
    assert.equal(original.output.filter((line) => line === report.analysisId).length, statuses.length);
    assert.deepEqual(await store.load(report.analysisId), report);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('wide integer diagnostics are not hidden by arithmetic simplification', () => {
  const program = parse('print(-(2147483648 + 0));');
  const transpiler = new CTranspiler(analyzer);
  assert.deepEqual(transpiler.transpile(optimize(program)).diagnostics, transpiler.transpile(program).diagnostics);
});

test('repeated checks inside a loop preserve request order, report data and execution limits', async () => {
  const program = parse(`let n = 0; while (n < 3 && true) {
    let threshold = n + 0; let checked = check "loop-review" { use code.static_analysis; source "./src";
      options { languages: ["typescript"]; } expect { critical_findings: threshold; } };
    assert(checked.status != "PASS"); n = n + 1;
  } print(n);`);
  const optimized = optimize(program);
  const original = await capture(program, {});
  assert.ok(original.result);
  assert.deepEqual(original.calls.map((request) => request.expectations.critical_findings), [0n, 1n, 2n]);
  assert.deepEqual(await capture(optimized, {}), original);
  for (let maxSteps = 1; maxSteps <= original.result.steps; maxSteps += 1) {
    assert.deepEqual(await capture(optimized, { maxSteps }), await capture(program, { maxSteps }));
  }
  const optimizedResult = await capture(optimized, {});
  const reportFor = ({ calls, result }) => createAnalysisReport(sourceName, result,
    calls.map((request) => ({ request, result: resultFor('FAIL') })));
  const comparable = ({ analysisId, createdAt, ...report }) => report;
  assert.deepEqual(comparable(reportFor(optimizedResult)), comparable(reportFor(original)));
});
