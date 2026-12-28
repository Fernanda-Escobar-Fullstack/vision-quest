import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { CTypeMapper, CTranspiler } from '../../../src/language/transpiler/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const transpiler = new CTranspiler(analyzer);
const compilerAvailable = (() => {
  try { execFileSync('cc', ['--version'], { stdio: 'ignore' }); return true; }
  catch { return false; }
})();

// Compiles C with strict C11 warnings and executes it in a disposable directory.
async function runGenerated(source, options = {}) {
  const transpilation = transpiler.transpile(parseSource(source, 'types.vq'), 'types.vq', options);
  assert.deepEqual(transpilation.diagnostics, []);
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-c-types-'));
  try {
    const input = join(folder, 'generated.c');
    const binary = join(folder, 'generated');
    await writeFile(input, transpilation.code, 'utf8');
    execFileSync('cc', ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', input, '-o', binary]);
    return { code: transpilation.code, output: execFileSync(binary, { encoding: 'utf8' }) };
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

// Extracts runtime failures without writing executable artifacts outside the test scope.
async function runtimeFailure(source, expectedError, options = {}) {
  const code = transpiler.transpile(parseSource(source, 'overflow.vq'), 'overflow.vq', options);
  assert.deepEqual(code.diagnostics, []);
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-c-errors-'));
  try {
    const input = join(folder, 'program.c');
    const binary = join(folder, 'program');
    await writeFile(input, code.code, 'utf8');
    execFileSync('cc', ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', input, '-o', binary]);
    assert.throws(() => execFileSync(binary, { stdio: 'pipe', encoding: 'utf8' }), (error) => {
      assert.equal(error.status, 2);
      assert.match(error.stderr, expectedError);
      return true;
    });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

test('maps all supported language types to explicit C11 representations', () => {
  const mapper = new CTypeMapper();
  assert.equal(mapper.cType('int'), 'int32_t');
  assert.equal(mapper.cType('bool'), 'bool');
  assert.equal(mapper.cType('string'), 'const char *');
  assert.equal(mapper.cType('SecurityCheckResult'), 'vq_security_check_result');
  assert.equal(mapper.isScalar('string'), true);
  assert.equal(mapper.isScalar('SecurityCheckResult'), false);
  assert.equal(new CTypeMapper(64).cType('int'), 'int64_t');
  assert.throws(() => new CTypeMapper(16), RangeError);
});

test('emits the required C11 headers, security structure and a readable main function', () => {
  const source = 'let maxAttempts = 3; let riskPoints = 0; riskPoints = maxAttempts * 2; print(riskPoints);';
  const result = transpiler.transpile(parseSource(source));
  assert.deepEqual(result.diagnostics, []);
  assert.match(result.code, /#include <stdint\.h>/);
  assert.match(result.code, /#include <stdbool\.h>/);
  assert.match(result.code, /typedef struct \{[\s\S]*\} vq_security_check_result;/);
  assert.match(result.code, /int main\(void\) \{\n/);
  assert.match(result.code, /  int32_t vq_user_maxAttempts = vq_temp_\d+;/);
  assert.match(result.code, /  int32_t vq_user_riskPoints = vq_temp_\d+;/);
  assert.match(result.code, /  vq_user_riskPoints = vq_temp_\d+;/);
  assert.match(result.code, /  return 0;\n\}/);
  assert.doesNotMatch(result.code, /\r/);
});

test('keeps the original semantic errors and source spans for bad declarations', () => {
  const cases = [
    ['let answer = 1; let answer = 2;', 'DUPLICATE_VARIABLE'],
    ['answer = 1;', 'UNDEFINED_IDENTIFIER'],
    ['let answer = 2; answer = "wrong";', 'TYPE_MISMATCH'],
    ['let answer = true; print(answer + 1);', 'INVALID_OPERATOR'],
  ];
  for (const [source, code] of cases) {
    const program = parseSource(source, 'invalid-types.vq');
    const result = transpiler.transpile(program, 'invalid-types.vq');
    assert.equal(result.code, null);
    assert.equal(result.semanticAnalysis.isValid, false);
    assert.equal(result.diagnostics[0].code, 'SEMANTIC_ERROR');
    assert.match(result.diagnostics[0].message, new RegExp(code));
    assert.equal(result.diagnostics[0].sourceName, 'invalid-types.vq');
    assert.ok(result.diagnostics[0].span.start.line >= 1);
  }
});

test('rejects out-of-range signed 32-bit literals with exact AST positions', () => {
  for (const literal of ['2147483648', '9223372036854775807', '-2147483649']) {
    const program = parseSource(`print(${literal});`, 'limits.vq');
    const result = transpiler.transpile(program, 'limits.vq');
    assert.equal(result.code, null);
    assert.equal(result.semanticAnalysis.isValid, true);
    assert.equal(result.diagnostics[0].code, 'INTEGER_OUT_OF_RANGE');
    assert.match(result.diagnostics[0].message, /32-bit/);
    assert.equal(result.diagnostics[0].sourceName, 'limits.vq');
    assert.equal(result.diagnostics[0].span.start.line, 1);
  }
});

test('rejects unsupported security expressions instead of fabricating checks', () => {
  const source = 'let result = check "scan" { use secrets.hardcoded; source "./src"; };';
  const result = transpiler.transpile(parseSource(source, 'scan.vq'), 'scan.vq');
  assert.equal(result.code, null);
  assert.equal(result.diagnostics[0].code, 'UNSUPPORTED_NODE');
  assert.equal(result.diagnostics[0].sourceName, 'scan.vq');
});

test('preserves int32 variable assignment and all supported scalar values', { skip: !compilerAvailable }, async () => {
  const source = 'let maxAttempts = 3; let riskPoints = 0; riskPoints = maxAttempts * 2; print(riskPoints); let active = true; let label = "safe"; print(active); print(label);';
  const interpreter = await new Interpreter(analyzer).runSource(source, 'types.vq');
  const compiled = await runGenerated(source);
  assert.equal(compiled.output, `${interpreter.output.join('\n')}\n`);
  assert.match(compiled.code, /bool vq_user_active/);
  assert.match(compiled.code, /const char \* vq_user_label/);
});

test('accepts the int32 minimum and maximum without losing precision', { skip: !compilerAvailable }, async () => {
  const source = 'let lowest = -2147483648; let highest = 2147483647; print(lowest); print(highest); print(00015);';
  const compiled = await runGenerated(source);
  assert.equal(compiled.output, '-2147483648\n2147483647\n15\n');
  assert.match(compiled.code, /INT32_MIN/);
});


test('accepts grouped minimum integer literals without losing step semantics', { skip: !compilerAvailable }, async () => {
  const source = 'print(-(2147483648)); print(-((2147483648)));';
  const interpreted = await new Interpreter(analyzer).runSource(source, 'types.vq');
  const compiled = await runGenerated(source);
  assert.equal(compiled.output, `${interpreted.output.join('\n')}\n`);
});

test('keeps string literals alive across assignments and preserves shadowed names', { skip: !compilerAvailable }, async () => {
  const source = `
    let title = "original";
    let alias = title;
    title = "changed";
    if (true) {
      let title = "nested";
      alias = title;
      print(title);
    }
    print(title);
    print(alias);
    print("á😀");
  `;
  const interpreted = await new Interpreter(analyzer).runSource(source, 'types.vq');
  const compiled = await runGenerated(source);
  assert.equal(compiled.output, `${interpreted.output.join('\n')}\n`);
  assert.match(compiled.code, /String variables borrow immutable string literals/);
});

test('keeps assignments to the nearest visible declaration across nested loops', { skip: !compilerAvailable }, async () => {
  const source = `
    let value = 1;
    let total = 0;
    while (value < 4) {
      let total = value * 2;
      print(total);
      value = value + 1;
    }
    print(total);
  `;
  const interpreted = await new Interpreter(analyzer).runSource(source, 'types.vq');
  const compiled = await runGenerated(source);
  assert.equal(compiled.output, `${interpreted.output.join('\n')}\n`);
});

test('preserves old 64-bit integer behavior when explicitly requested', { skip: !compilerAvailable }, async () => {
  const source = 'let big = 9223372036854775807; print(big); print(-9223372036854775808);';
  const compiled = await runGenerated(source, { integerWidth: 64 });
  assert.equal(compiled.output, '9223372036854775807\n-9223372036854775808\n');
  assert.match(compiled.code, /int64_t vq_user_big/);
});

test('detects 32-bit addition, subtraction, multiplication and negation overflow', { skip: !compilerAvailable }, async () => {
  const sources = [
    'print(2147483647 + 1);',
    'print(-2147483648 - 1);',
    'print(50000 * 50000);',
    'print(-(-2147483648));',
    'print(-2147483648 / -1);',
  ];
  for (const source of sources) await runtimeFailure(source, /INTEGER_OVERFLOW: Signed 32-bit range exceeded/);
});

test('detects division by zero without invoking undefined C behavior', { skip: !compilerAvailable }, async () => {
  await runtimeFailure('let divisor = 0; print(10 / divisor);', /DIVISION_BY_ZERO/);
  await runtimeFailure('print(-2147483648 / 0);', /DIVISION_BY_ZERO/);
});

test('avoids evaluating skipped expressions after short-circuit operators', { skip: !compilerAvailable }, async () => {
  const compiled = await runGenerated('print(true || (2147483647 + 1 > 0)); print(false && (1 / 0 > 0));');
  assert.equal(compiled.output, 'true\nfalse\n');
});
