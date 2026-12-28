import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { CEquivalenceHarness, CTranspiler } from '../../../src/language/transpiler/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { AstValidationError, Optimizer, RedundantBooleanGroupingPass } from '../../../src/language/optimizer/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const sourceName = 'optimizer.vq';
const parse = (source) => parseSource(source, sourceName);
const optimizer = new Optimizer(analyzer);
const passId = new RedundantBooleanGroupingPass().id;

function freeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

test('optimizer simplifies nested boolean grouping without mutating source references', () => {
  const original = freeze(parse('let flag = ((true)); print(flag);'));
  const snapshot = structuredClone(original);
  const optimized = optimizer.optimize(original);
  assert.deepEqual(original, snapshot);
  assert.equal(optimized.body[0].initializer.kind, 'BooleanLiteral');
  assert.deepEqual(optimized.body[0].initializer.span, original.body[0].initializer.span);
  assert.notEqual(optimized.body[0].initializer.span, original.body[0].initializer.span);
  assert.equal(analyzer.analyze(optimized).isValid, true);
});

test('global disable, empty selection and individual disable preserve the AST', async () => {
  const program = parse('let flag = (true); print(flag);');
  for (const options of [{ enabled: false }, { enabledPasses: [] }, { disabledPasses: [passId] }]) {
    const result = optimizer.optimize(program, options);
    assert.deepEqual(result, program);
    assert.notEqual(result, program);
    assert.deepEqual(await new Interpreter(analyzer).run(result), await new Interpreter(analyzer).run(program));
    assert.deepEqual(new CTranspiler(analyzer).transpile(result), new CTranspiler(analyzer).transpile(program));
  }
});

test('registered order controls execution and disabled passes are skipped', () => {
  const calls = [];
  const pass = (id) => ({ id, transform(program) { calls.push(id); return program; } });
  const engine = new Optimizer(analyzer, [pass('first'), pass('second'), pass('third')]);
  engine.optimize(parse('print(true);'), { enabledPasses: ['third', 'first'] });
  assert.deepEqual(calls, ['first', 'third']);
  assert.throws(() => engine.optimize(parse('print(true);'), { disabledPasses: ['unknown'] }), /Unknown optimization pass/);
  assert.throws(() => new Optimizer(analyzer, [pass('same'), pass('same')]), /unique/);
});

test('invalid pass results are rejected before subsequent passes run', () => {
  const program = parse('let flag = true; print(flag);');
  const snapshot = structuredClone(program);
  const invalid = [
    (p) => ({ ...p, body: [{ ...p.body[0], kind: 'Unknown' }] }),
    (p) => ({ ...p, body: [{ ...p.body[0], initializer: { ...p.body[0].initializer, value: 'true' } }] }),
    (p) => { p.body[0].initializer.span.start.line = 999; return p; },
    (p) => ({ ...p, body: [p.body[1]] }),
    (p) => { p.body[0].initializer = p.body[0]; return p; },
    (p) => ({ ...p, body: [{ ...p.body[0], initializer: { ...p.body[0].initializer, kind: 'IntegerLiteral', value: '-1' } }] }),
  ];
  for (const transform of invalid) {
    const engine = new Optimizer(analyzer, [{ id: 'invalid', transform }, { id: 'next', transform() { assert.fail('Invalid AST reached next pass'); } }]);
    assert.throws(() => engine.optimize(program), (error) => error instanceof AstValidationError && error.stage === 'invalid');
    assert.deepEqual(program, snapshot);
  }
});

test('semantic errors in the original AST cannot be hidden by an optimization', () => {
  const engine = new Optimizer(analyzer, [{ id: 'erase', transform(p) { return { ...p, body: [] }; } }]);
  assert.throws(() => engine.optimize(parse('print(missing);')), (error) => error instanceof AstValidationError && error.stage === 'input');
});

test('optimized and original programs retain output and final variables in both backends', { skip: spawnSync('cc', ['--version']).status !== 0 }, async () => {
  const program = parse('let flag = ((true)); let count = 0; while (count < 2) { if ((true)) { count = count + 1; } } assert((true)); print(flag); print(count);');
  const harness = new CEquivalenceHarness(analyzer);
  const baseline = await harness.compare(program, sourceName);
  const optimized = await harness.compare(optimizer.optimize(program), sourceName);
  assert.equal(baseline.outcome, 'MATCH');
  assert.equal(optimized.outcome, 'MATCH');
  assert.deepEqual(optimized.interpreted, baseline.interpreted);
  assert.deepEqual(optimized.generated, baseline.generated);
});

test('runtime errors retain their original source spans', async () => {
  const program = parse('let flag = (true); assert(false);');
  const optimized = optimizer.optimize(program);
  assert.deepEqual(optimized.body[1], program.body[1]);
  for (const input of [program, optimized]) {
    await assert.rejects(new Interpreter(analyzer).run(input, sourceName), (error) => {
      assert.equal(error.code, 'ASSERTION_FAILED');
      assert.equal(error.sourceName, sourceName);
      assert.deepEqual(error.span, program.body[1].span);
      return true;
    });
  }
});

test('security checks and configuration remain unchanged', () => {
  const program = parse('let checked = check "scan" { use secrets.hardcoded; source "assets/safe.ts"; expect { exposed_secrets: 0; } }; print(checked.status);');
  assert.deepEqual(optimizer.optimize(program), program);
});

test('resolved multi-file projects retain the original file locations', async () => {
  const { VqProjectResolver } = await import('../../../src/language/project/VqProjectResolver.ts');
  const program = await new VqProjectResolver().resolve('examples/sample-project/main.vq');
  const result = optimizer.optimize(program);
  assert.deepEqual(result.span, program.span);
  assert.deepEqual(result.body.map((statement) => statement.span), program.body.map((statement) => statement.span));
  assert.deepEqual((await new Interpreter(analyzer).run(result)).output, (await new Interpreter(analyzer).run(program)).output);
});
