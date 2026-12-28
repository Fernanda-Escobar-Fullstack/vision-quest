import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { CEquivalenceHarness } from '../../../src/language/transpiler/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { Optimizer, ConstantFoldingPass, ConstantPropagationPass, ArithmeticSimplificationPass } from '../../../src/language/optimizer/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const optimizer = new Optimizer(analyzer);
const parse = (source) => parseSource(source, 'arithmetic.vq');
const only = (pass, source) => new Optimizer(analyzer, [pass]).optimize(parse(source));
const run = (program) => new Interpreter(analyzer).run(program);

test('folds nested arithmetic with integer division and precedence', async () => {
  const program = parse('print((2 + 3) * 4 - 7 / 2); print((2 - 9) / 2);');
  const optimized = optimizer.optimize(program);
  assert.equal(optimized.body[0].argument.value, '17');
  assert.equal(optimized.body[1].argument.kind, 'UnaryExpression');
  assert.deepEqual((await run(optimized)).output, ['17', '-3']);
  assert.deepEqual(optimized.body[0].argument.span, program.body[0].argument.span);
});

test('propagates known values and updates facts after assignment', async () => {
  const program = parse('let maxAttempts = 3; let multiplier = 2; let total = maxAttempts * multiplier; total = total + 1; print(total);');
  const optimized = optimizer.optimize(program);
  assert.equal(optimized.body[2].initializer.value, '6');
  assert.equal(optimized.body[3].value.value, '7');
  assert.equal(optimized.body[4].argument.value, '7');
  assert.deepEqual((await run(optimized)).variables, (await run(program)).variables);
  assert.equal(program.body[2].initializer.kind, 'BinaryExpression');
});

test('does not propagate stale facts across branches, shadowing or loop back edges', async () => {
  const program = parse('let x = 1; if (true) { let x = 9; print(x); } if (true) { x = 2; } while (x < 4) { x = x + 1; } print(x);');
  const optimized = optimizer.optimize(program);
  assert.equal(optimized.body[3].test.left.kind, 'Identifier');
  assert.deepEqual((await run(optimized)).output, ['9', '4']);
  assert.deepEqual((await run(optimized)).variables, (await run(program)).variables);
});

test('simplifies identities without discarding potentially failing operands', async () => {
  const pass = new ArithmeticSimplificationPass();
  const optimized = only(pass, 'let x = 4; print((x + 0) * 1); print(0 + x); print(x / 1);');
  assert.equal(optimized.body[1].argument.expression.kind, 'Identifier');
  assert.equal(optimized.body[2].argument.kind, 'Identifier');
  assert.equal(optimized.body[3].argument.kind, 'Identifier');
  const unsafe = only(pass, 'print((1 / 0) * 0);');
  await assert.rejects(run(unsafe), { code: 'DIVISION_BY_ZERO' });
});

test('retains unsafe arithmetic including intermediate overflow and minimum magnitude', async () => {
  const pass = new ConstantFoldingPass();
  for (const source of ['print(1 / 0);', 'print(2147483647 + 1);', 'print((2147483647 + 1) - 1);', 'print(-2147483648 / -1);', 'print(9223372036854775807 + 1);']) {
    assert.deepEqual(only(pass, source), parse(source));
  }
  const original = parse('print((1 / 0) + 0);');
  const optimized = optimizer.optimize(original);
  for (const input of [original, optimized]) await assert.rejects(run(input), (error) => {
    assert.equal(error.code, 'DIVISION_BY_ZERO');
    assert.deepEqual(error.span, original.body[0].argument.left.expression.span);
    return true;
  });
});

test('rejects incompatible arithmetic before any pass can hide it', () => {
  assert.throws(() => optimizer.optimize(parse('print(true + 0);')), /INVALID_OPERATOR/);
});

test('individual passes and global disable are supported', () => {
  const program = parse('let x = 2; print(x * 3);');
  assert.deepEqual(optimizer.optimize(program, { enabled: false }), program);
  const propagated = optimizer.optimize(program, { enabledPasses: [new ConstantPropagationPass().id] });
  assert.equal(propagated.body[1].argument.left.value, '2');
  assert.equal(propagated.body[1].argument.kind, 'BinaryExpression');
  assert.equal(optimizer.optimize(program, { disabledPasses: ['constant-folding'] }).body[1].argument.kind, 'BinaryExpression');
});

test('optimized arithmetic matches native C at both supported integer widths', { skip: spawnSync('cc', ['--version']).status !== 0 }, async () => {
  const program = parse('let x = 3; let y = x * 2; print(y); print((2 - 9) / 2); while (x < 5) { x = x + 1; } print(x * 1);');
  const harness = new CEquivalenceHarness(analyzer);
  for (const integerWidth of [32, 64]) {
    const baseline = await harness.compare(program, 'arithmetic.vq', { integerWidth });
    const result = await harness.compare(optimizer.optimize(program), 'arithmetic.vq', { integerWidth });
    assert.equal(baseline.outcome, 'MATCH');
    assert.equal(result.outcome, 'MATCH');
    assert.deepEqual(result.interpreted, baseline.interpreted);
    assert.deepEqual(result.generated, baseline.generated);
  }
});

test('native overflow and division errors are not masked by optimization', { skip: spawnSync('cc', ['--version']).status !== 0 }, async () => {
  const harness = new CEquivalenceHarness(analyzer);
  for (const source of ['print((2147483647 + 1) - 1);', 'print((1 / 0) + 0);']) {
    const program = parse(source);
    const baseline = await harness.compare(program, 'arithmetic.vq');
    const result = await harness.compare(optimizer.optimize(program), 'arithmetic.vq');
    assert.deepEqual(result, baseline);
    assert.notEqual(result.generated.errorCode, null);
  }
});
