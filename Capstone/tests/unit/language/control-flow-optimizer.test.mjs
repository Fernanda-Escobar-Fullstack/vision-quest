import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { CEquivalenceHarness } from '../../../src/language/transpiler/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { Optimizer } from '../../../src/language/optimizer/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const optimizer = new Optimizer(analyzer);
const sourceName = 'control-flow.vq';
const parse = (source) => parseSource(source, sourceName);
const run = (program, options = {}) => new Interpreter(analyzer, options).run(program, sourceName);
const optimize = (program, options = {}) => optimizer.optimize(program, options, sourceName);

async function compare(program, optimized) {
  const original = await run(program);
  const result = await run(optimized);
  assert.deepEqual(result.output, original.output);
  assert.deepEqual(result.variables, original.variables);
  assert.equal(result.iterations, original.iterations);
  assert.deepEqual(result.trace.map(({ kind, detail }) => ({ kind, detail })), original.trace.map(({ kind, detail }) => ({ kind, detail })));
}

test('folds nested constant comparisons and boolean expressions', async () => {
  const program = parse('print(!((2 + 3) < 4) && (true == true)); print(2 >= 3);');
  const optimized = optimize(program);
  assert.equal(optimized.body[0].argument.kind, 'BooleanLiteral');
  assert.equal(optimized.body[0].argument.value, true);
  assert.equal(optimized.body[1].argument.value, false);
  await compare(program, optimized);
});

test('removes unreachable branches while preserving nested scopes', async () => {
  const program = parse('let x = 1; if (2 < 3) { let x = 7; if (false) { assert(false); } else { print(x); } } else { print("unreachable"); } if (false) { x = 99; } else { x = 2; } print(x);');
  const snapshot = structuredClone(program);
  const optimized = optimize(program);
  assert.deepEqual(optimized.body[1].alternate.body, []);
  assert.deepEqual(optimized.body[1].consequent.body[1].consequent.body, []);
  assert.deepEqual(optimized.body[2].consequent.body, []);
  assert.equal(optimized.body[1].consequent.body[0].kind, 'VariableDeclaration');
  assert.deepEqual(program, snapshot);
  await compare(program, optimized);
});

test('keeps short-circuit behavior and does not hide evaluated errors', async () => {
  const program = parse('print(false && (1 / 0 == 0)); print(true || (1 / 0 == 0));');
  const optimized = optimize(program);
  assert.equal(optimized.body[0].argument.value, false);
  assert.equal(optimized.body[1].argument.value, true);
  await compare(program, optimized);
  for (const source of ['print((1 / 0 == 0) && false);', 'print((1 / 0 == 0) || true);', 'print(true && (1 / 0 == 0));']) {
    const input = parse(source);
    for (const candidate of [input, optimize(input)]) await assert.rejects(run(candidate), { code: 'DIVISION_BY_ZERO' });
  }
});

test('simplifies neutral boolean operands without removing variable reads', async () => {
  const program = parse('let flag = true; print(flag && true); print(false || flag); print(flag || false);');
  const optimized = optimize(program);
  for (const statement of optimized.body.slice(1)) assert.equal(statement.argument.kind, 'Identifier');
  await compare(program, optimized);
});

test('prunes false loops and keeps live loop conditions and iteration counts', async () => {
  const program = parse('let n = 0; while (1 > 2) { assert(false); } while (n < 3 && true) { n = n + 1; } print(n);');
  const optimized = optimize(program);
  assert.deepEqual(optimized.body[1].body.body, []);
  assert.equal(optimized.body[2].test.kind, 'BinaryExpression');
  await compare(program, optimized);
  assert.equal((await run(optimized)).iterations, 3);
});

test('preserves iteration guards and assertion failure locations', async () => {
  const loop = parse('while (true && true) { print(1); }');
  for (const candidate of [loop, optimize(loop)]) await assert.rejects(run(candidate, { limits: { maxIterations: 3, maxSteps: 100 } }), (error) => {
    assert.equal(error.code, 'ITERATION_LIMIT');
    assert.deepEqual(error.span, loop.body[0].span);
    return true;
  });
  const program = parse('if (true) { assert(2 == 3); }');
  for (const candidate of [program, optimize(program)]) await assert.rejects(run(candidate), (error) => {
    assert.equal(error.code, 'ASSERTION_FAILED');
    assert.deepEqual(error.span, program.body[0].consequent.body[0].span);
    return true;
  });
});

test('keeps security checks and their evaluation order', async () => {
  const program = parse('if (false) { let skipped = check "skip" { use secrets.hardcoded; source "assets/safe.ts"; expect { exposed_secrets: 0; } }; } if (true) { let first = check "first" { use secrets.hardcoded; source "assets/safe.ts"; expect { exposed_secrets: 0; } }; let second = check "second" { use secrets.hardcoded; source "assets/safe.ts"; expect { exposed_secrets: 0; } }; print(second.status); }');
  const optimized = optimize(program);
  assert.deepEqual(optimized.body[0].consequent, program.body[0].consequent);
  for (const candidate of [program, optimized]) {
    const calls = [];
    const result = await run(candidate, { securityExecutor: { execute(request) { calls.push(request.name); return { id: request.name, status: 'PASS', findings_count: 0n, severity: null, evidence: ['Measured test observation'] }; } } });
    assert.deepEqual(calls, ['first', 'second']);
    assert.deepEqual(result.output, ['PASS']);
  }
});

test('does not hide backend-sensitive literals or invalid source programs', () => {
  const program = parse('if (false) { print(2147483648); } print(false && (2147483648 > 0));');
  assert.deepEqual(optimize(program), program);
  assert.throws(() => optimize(parse('if (false) { print(missing); }')), /UNDEFINED_IDENTIFIER/);
});

test('supports independent pass selection and disabled optimization', () => {
  const program = parse('if (1 < 2) { print(1); } else { print(2); }');
  assert.deepEqual(optimize(program, { enabled: false }), program);
  const folded = optimize(program, { enabledPasses: ['constant-condition'] });
  assert.equal(folded.body[0].test.kind, 'BooleanLiteral');
  assert.equal(folded.body[0].alternate.body.length, 1);
  const pruned = optimize(program, { enabledPasses: ['unreachable-branch'] });
  assert.deepEqual(pruned.body[0].alternate.body, []);
  assert.deepEqual(pruned.body[0].test, program.body[0].test);
});

test('original and optimized programs match compiled C at both integer widths', { skip: spawnSync('cc', ['--version']).status !== 0 }, async () => {
  const harness = new CEquivalenceHarness(analyzer);
  const program = parse('let n = 0; if (2 < 3) { let n = 9; print(n); } else { assert(false); } while (false) { print(99); } while (n < 3 && true) { n = n + 1; } assert(n == 3); print(false && (1 / 0 == 0)); print(n);');
  for (const integerWidth of [32, 64]) {
    const original = await harness.compare(program, sourceName, { integerWidth });
    const optimized = await harness.compare(optimize(program), sourceName, { integerWidth });
    assert.equal(original.outcome, 'MATCH');
    assert.deepEqual(optimized, original);
  }
});

test('branch removal alone preserves exact step accounting and trace', async () => {
  const program = parse('if (1 < 2) { print(1); } else { print(2); } while (false) { assert(false); }');
  const optimized = optimize(program, { enabledPasses: ['unreachable-branch'] });
  const original = await run(program);
  assert.deepEqual(await run(optimized), original);
  for (const candidate of [program, optimized]) await assert.rejects(run(candidate, { limits: { maxSteps: original.steps - 1 } }), { code: 'STEP_LIMIT' });
});

test('native execution retains iteration limits and reachable runtime failures', { skip: spawnSync('cc', ['--version']).status !== 0 }, async () => {
  const harness = new CEquivalenceHarness(analyzer);
  for (const [source, errorCode] of [
    ['while (true && true) { print(1); }', 'ITERATION_LIMIT'],
    ['assert(false || (2 > 3));', 'ASSERTION_FAILED'],
    ['print((1 / 0 == 0) || true);', 'DIVISION_BY_ZERO'],
  ]) {
    const program = parse(source);
    const options = { limits: { maxIterations: 3, maxSteps: 100 } };
    const original = await harness.compare(program, sourceName, options);
    const optimized = await harness.compare(optimize(program), sourceName, options);
    assert.equal(original.outcome, 'MATCH');
    assert.equal(original.generated.errorCode, errorCode);
    assert.deepEqual(optimized, original);
  }
});
