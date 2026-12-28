import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { CTranspiler, CTranspilationService } from '../../../src/language/transpiler/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const transpiler = new CTranspiler(analyzer);
const service = new CTranspilationService(transpiler);
const compilerAvailable = spawnSync('cc', ['--version'], { stdio: 'ignore' }).status === 0;

// Compiles and runs a supported program while keeping all generated files temporary.
async function executeGenerated(source, options = {}) {
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-control-flow-'));
  try {
    const sourcePath = join(folder, 'generated.c');
    const executablePath = join(folder, 'generated');
    const compilation = await service.transpileToFile(parseSource(source, 'control-flow.vq'), sourcePath, {
      sourceName: 'control-flow.vq', executablePath, ...options,
    });
    assert.deepEqual(compilation.diagnostics, []);
    assert.equal(compilation.executablePath, executablePath);
    const cSource = await readFile(sourcePath, 'utf8');
    assert.equal(cSource, compilation.code);
    const strict = spawnSync('cc', ['-std=c11', '-Wall', '-Wextra', '-pedantic', '-Werror',
      sourcePath, '-o', executablePath], { encoding: 'utf8' });
    assert.equal(strict.status, 0, strict.stderr);
    const execution = spawnSync(executablePath, [], { encoding: 'utf8', timeout: 3000 });
    assert.equal(execution.error, undefined);
    return { cSource, execution };
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

// Compares the C program output with the existing interpreter for supported values.
async function assertEquivalent(source, options = {}) {
  const interpreted = await new Interpreter(analyzer, { limits: options.limits }).runSource(source, 'control-flow.vq');
  const { cSource, execution } = await executeGenerated(source, options);
  assert.equal(execution.status, 0, execution.stderr);
  assert.equal(execution.stdout, interpreted.output.map((line) => `${line}\n`).join(''));
  return { interpreted, cSource };
}

// Compares native runtime error categories with interpreter errors.
async function assertRuntimeError(source, errorCode, options = {}) {
  await assert.rejects(new Interpreter(analyzer, { limits: options.limits }).runSource(source, 'control-flow.vq'),
    (error) => error.code === errorCode);
  const { execution } = await executeGenerated(source, options);
  assert.equal(execution.status, 2);
  assert.match(execution.stderr, new RegExp(`\\b${errorCode}\\b`));
}

test('arithmetic precedence, parentheses, nesting, signed division and unary negation match the interpreter',
  { skip: !compilerAvailable }, async () => {
    await assertEquivalent(`
      print(2 + 3 * 4);
      print((2 + 3) * 4);
      print(-(8 - 3) * (2 + 1));
      print(9 - 8 / 3 * 2);
      print(7 / 2);
      print(-7 / 2);
      print(7 / -2);
      print(-7 / -2);
      print((2 + 3) * (9 - (4 + 1)));
    `);
  });

test('arithmetic generated code uses checked operations rather than unchecked C arithmetic', () => {
  const code = transpiler.transpile(parseSource('print(-(2 + 3 * 4) / 2);')).code;
  assert.match(code, /vq_add\(/);
  assert.match(code, /vq_mul\(/);
  assert.match(code, /vq_neg\(/);
  assert.match(code, /vq_div\(/);
  assert.match(code, /int32_t/);
});

test('all comparison operators support signed integers, booleans and value-based string equality',
  { skip: !compilerAvailable }, async () => {
    const { cSource } = await assertEquivalent(`
      let high = 8;
      let low = -3;
      print(high > low);
      print(low < high);
      print(high >= high);
      print(low <= low);
      print(high == low);
      print(high != low);
      print(true == true);
      print(true != false);
      let text = "same";
      let other = "same";
      print(text == other);
      print(text != "different");
      print("á😀" == "á😀");
    `);
    assert.match(cSource, /strcmp\(/);
  });

test('logical precedence, parentheses and logical negation preserve boolean behavior',
  { skip: !compilerAvailable }, async () => {
    await assertEquivalent(`
      print(true || false && false);
      print((true || false) && false);
      print(!(true && false) || false);
      print(!(!true || false));
      print((2 > 1 && 3 <= 4) || 0 == 1);
    `);
  });

test('short-circuiting avoids unreachable arithmetic failures in boolean expressions and branches',
  { skip: !compilerAvailable }, async () => {
    await assertEquivalent(`
      print(false && (1 / 0 > 0));
      print(true || (2147483647 + 1 > 0));
      if (true || (1 / 0 > 0)) { print("safe"); } else { print(1 / 0); }
      if (false && (2147483647 + 1 > 0)) { print(1 / 0); } else { print("skipped"); }
    `);
  });

test('nested if/else branches and lexical shadowing match the interpreter',
  { skip: !compilerAvailable }, async () => {
    await assertEquivalent(`
      let level = 7;
      let label = "outer";
      if (level > 5) {
        let label = "inner";
        if (level < 10) {
          print(label);
          level = level - 2;
        } else { print("wrong"); }
      } else { print("wrong"); }
      if (level == 5) { print(label); } else { print("wrong"); }
      print(level);
    `);
  });

test('zero-iteration loops and condition updates preserve evaluation timing',
  { skip: !compilerAvailable }, async () => {
    await assertEquivalent(`
      let count = 0;
      while (count < 0) { count = count + 1; }
      print(count);
      while (count < 4) { count = count + 1; print(count); }
      print(count);
    `);
  });

test('nested loops use scoped counters and preserve updates to outer variables',
  { skip: !compilerAvailable }, async () => {
    const { interpreted, cSource } = await assertEquivalent(`
      let row = 0;
      let sum = 0;
      while (row < 3) {
        let col = 0;
        while (col < 2) {
          if (row + col >= 2) { sum = sum + row; }
          else { sum = sum + col; }
          col = col + 1;
        }
        row = row + 1;
      }
      print(sum);
      print(row);
    `);
    assert.equal(interpreted.iterations, 9);
    assert.match(cSource, /vq_iteration\(\);/);
  });

test('the configured iteration limit counts all nested loop iterations',
  { skip: !compilerAvailable }, async () => {
    const source = `let i = 0; while (i < 3) {
      let j = 0; while (j < 2) { j = j + 1; }
      i = i + 1;
    } print(i);`;
    await assertEquivalent(source, { limits: { maxIterations: 9 } });
    await assertRuntimeError(source, 'ITERATION_LIMIT', { limits: { maxIterations: 8 } });
  });

test('the configured step limit also counts loop conditions and short-circuit evaluation',
  { skip: !compilerAvailable }, async () => {
    const source = `let index = 0; while (index < 3 && true) {
      index = index + 1;
    } print(index);`;
    const interpreted = await new Interpreter(analyzer).runSource(source);
    await assertEquivalent(source, { limits: { maxSteps: interpreted.steps } });
    await assertRuntimeError(source, 'STEP_LIMIT', { limits: { maxSteps: interpreted.steps - 1 } });
  });

test('division by zero and integer overflow use the expected native error categories',
  { skip: !compilerAvailable }, async () => {
    await assertRuntimeError('let x = 5; print(x / (3 - 3));', 'DIVISION_BY_ZERO');
    const { execution } = await executeGenerated('print(2147483647 + 1);');
    assert.equal(execution.status, 2);
    assert.match(execution.stderr, /INTEGER_OVERFLOW/);
  });

test('supported arithmetic and comparisons preserve optional 64-bit integer behavior',
  { skip: !compilerAvailable }, async () => {
    await assertEquivalent(`
      let high = 9223372036854775807;
      print(high > 2147483647);
      print((high - 2) / 3);
      print(-9223372036854775808 < high);
      print(-7 / 2);
    `, { integerWidth: 64 });
  });

test('unsupported logical and comparison operand types produce semantic diagnostics', () => {
  for (const source of [
    'print("hello" > "world");',
    'print(true && 1);',
    'if (3) { print("invalid"); }',
    'while ("text") { print(true); }',
  ]) {
    const result = transpiler.transpile(parseSource(source, 'invalid-control-flow.vq'), 'invalid-control-flow.vq');
    assert.equal(result.code, null);
    assert.equal(result.diagnostics[0].code, 'SEMANTIC_ERROR');
    assert.equal(result.diagnostics[0].sourceName, 'invalid-control-flow.vq');
    assert.ok(result.diagnostics[0].span.start.line > 0);
  }
});

test('a non-terminating loop is stopped by the configured native runtime guard',
  { skip: !compilerAvailable }, async () => {
    const source = 'while (true) { print(1); }';
    await assertRuntimeError(source, 'ITERATION_LIMIT', { limits: { maxIterations: 3 } });
    const { execution } = await executeGenerated(source, { limits: { maxIterations: 3 } });
    assert.equal(execution.stdout, '1\n1\n1\n');
  });
