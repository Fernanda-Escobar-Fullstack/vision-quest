import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { CTranspiler, CTranspilationService, NativeCCompiler } from '../../../src/language/transpiler/index.ts';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const transpiler = new CTranspiler(analyzer);
const service = new CTranspilationService(transpiler);
const compilerAvailable = (() => {
  try { execFileSync('cc', ['--version'], { stdio: 'ignore' }); return true; }
  catch { return false; }
})();

async function compileSource(source, run = true, options = {}) {
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-c-'));
  try {
    const program = parseSource(source, 'comparison.vq');
    const sourcePath = join(folder, 'comparison.c');
    const executablePath = join(folder, 'comparison');
    const result = await service.transpileToFile(program, sourcePath, {
      sourceName: 'comparison.vq', executablePath, ...options,
    });
    assert.deepEqual(result.diagnostics, []);
    assert.ok(result.code.includes('int main(void)'));
    assert.equal(await readFile(sourcePath, 'utf8'), result.code);
    assert.equal(result.executablePath, executablePath);
    if (!run) return { result };
    return { result, output: execFileSync(executablePath, { encoding: 'utf8' }) };
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

test('consumes the shared AST and reports semantic errors with the original span', () => {
  const program = parseSource('print(unknown);', 'invalid.vq');
  const result = transpiler.transpile(program, 'invalid.vq');
  assert.equal(result.code, null);
  assert.equal(result.semanticAnalysis.isValid, false);
  assert.equal(result.diagnostics[0].code, 'SEMANTIC_ERROR');
  assert.equal(result.diagnostics[0].sourceName, 'invalid.vq');
  assert.deepEqual(result.diagnostics[0].span, program.body[0].argument.span);
});

test('returns an unsupported-node diagnostic rather than pretending security checks run', () => {
  const program = parseSource('let result = check "scan" { use secrets.hardcoded; source "./src"; };', 'checks.vq');
  const result = transpiler.transpile(program, 'checks.vq');
  assert.equal(result.semanticAnalysis.isValid, true);
  assert.equal(result.code, null);
  assert.equal(result.diagnostics[0].code, 'UNSUPPORTED_NODE');
  assert.equal(result.diagnostics[0].sourceName, 'checks.vq');
  assert.ok(result.diagnostics[0].span.start.line === 1);
});

test('rejects integer literals outside signed 64-bit C range with a source location', () => {
  const program = parseSource('print(9223372036854775808);', 'large.vq');
  const result = transpiler.transpile(program, 'large.vq', { integerWidth: 64 });
  assert.equal(result.semanticAnalysis.isValid, true);
  assert.equal(result.code, null);
  assert.equal(result.diagnostics[0].code, 'INTEGER_OUT_OF_RANGE');
  assert.equal(result.diagnostics[0].span.start.column, 7);
});

test('rejects strings that cannot be represented without truncation', () => {
  const program = parseSource('print("hello\u0000");', 'nul.vq');
  const result = transpiler.transpile(program, 'nul.vq');
  assert.equal(result.code, null);
  assert.equal(result.diagnostics[0].code, 'UNSUPPORTED_STRING');
});

test('exposes a reusable source generator with no parser or file I/O dependency', () => {
  const program = parseSource('let answer = 4; print(answer);', 'simple.vq');
  const output = transpiler.transpile(program, 'simple.vq');
  assert.deepEqual(output.diagnostics, []);
  assert.equal(output.semanticAnalysis.variableTypes.answer, 'int');
  assert.match(output.code, /vq_user_answer/);
  assert.match(output.code, /vq_print_int/);
});

test('compiles and runs arithmetic, logic, control flow, shadowing and strings', { skip: !compilerAvailable }, async () => {
  const source = `
    let count = 3;
    let message = "before";
    while (count > 0) {
      if (count == 2) {
        let message = "middle";
        print(message);
      } else {
        print(count);
      }
      count = count - 1;
    }
    let accepted = (true && false) || !false;
    print(accepted);
    print(message);
    print("Hello, \\"C\\"!");
    print(9 / 2);
    print(-5 / 2);
    assert(accepted == true);
    assert("hello" == "hello");
    print("hello" != "world");
  `;
  const vq = await new Interpreter(analyzer).runSource(source, 'comparison.vq');
  const { output } = await compileSource(source);
  assert.equal(output, `${vq.output.join('\n')}\n`);
});

test('preserves short-circuiting so an unexecuted division is not evaluated', { skip: !compilerAvailable }, async () => {
  const source = 'print(false && (3 / 0 > 1)); print(true || (1 / 0 == 1));';
  const vq = await new Interpreter(analyzer).runSource(source, 'comparison.vq');
  const { output } = await compileSource(source);
  assert.equal(output, `${vq.output.join('\n')}\n`);
});

test('reports a safe runtime failure instead of signed overflow or undefined behavior', { skip: !compilerAvailable }, async () => {
  const source = 'print(9223372036854775807 + 1);';
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-overflow-'));
  try {
    const result = await service.transpileToFile(parseSource(source), join(folder, 'a.c'), {
      executablePath: join(folder, 'a'), integerWidth: 64,
    });
    assert.deepEqual(result.diagnostics, []);
    assert.throws(() => execFileSync(result.executablePath, { encoding: 'utf8' }), (error) => {
      assert.equal(error.status, 2);
      assert.match(error.stderr, /INTEGER_OVERFLOW/);
      return true;
    });
  } finally { await rm(folder, { recursive: true, force: true }); }
});

test('enforces interpreter loop limits in the native executable', { skip: !compilerAvailable }, async () => {
  const source = 'let value = 0; while (value < 5) { value = value + 1; }';
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-limits-'));
  try {
    const result = await service.transpileToFile(parseSource(source), join(folder, 'a.c'), {
      executablePath: join(folder, 'a'), limits: { maxIterations: 2 },
    });
    assert.deepEqual(result.diagnostics, []);
    assert.throws(() => execFileSync(result.executablePath, { encoding: 'utf8' }), (error) => {
      assert.equal(error.status, 2);
      assert.match(error.stderr, /ITERATION_LIMIT/);
      return true;
    });
  } finally { await rm(folder, { recursive: true, force: true }); }
});

test('keeps file creation failures and missing native compilers as diagnostics', async () => {
  const program = parseSource('print(true);', 'example.vq');
  const result = await service.transpileToFile(program, '/nonexistent-vq-directory/result.c');
  assert.equal(result.code !== null, true);
  assert.equal(result.sourcePath, null);
  assert.equal(result.diagnostics[0].code, 'C_FILE_ERROR');

  const folder = await mkdtemp(join(tmpdir(), 'visionquest-nocompiler-'));
  try {
    const custom = new CTranspilationService(transpiler, new NativeCCompiler('missing-visionquest-compiler'));
    const failure = await custom.transpileToFile(program, join(folder, 'a.c'), {
      executablePath: join(folder, 'a'),
    });
    assert.equal(failure.code !== null, true);
    assert.equal(failure.executablePath, null);
    assert.equal(failure.diagnostics[0].code, 'C_COMPILER_NOT_FOUND');
  } finally { await rm(folder, { recursive: true, force: true }); }
});


test('supports the signed 64-bit minimum and exact decimal literal normalization', { skip: !compilerAvailable }, async () => {
  const source = 'print(-9223372036854775808); print(00012); print(9223372036854775807);';
  const vq = await new Interpreter(analyzer).runSource(source, 'comparison.vq');
  const { output } = await compileSource(source, true, { integerWidth: 64 });
  assert.equal(output, `${vq.output.join('\n')}\n`);
});

test('preserves Unicode strings, escaped characters and empty strings', { skip: !compilerAvailable }, async () => {
  const source = 'print("áé⚡😀"); print("\\n"); print(""); print("á" == "á");';
  const vq = await new Interpreter(analyzer).runSource(source, 'comparison.vq');
  const { output } = await compileSource(source);
  assert.equal(output, `${vq.output.join('\n')}\n`);
});

test('enforces the same step-count limit for sequential scalar expressions', { skip: !compilerAvailable }, async () => {
  const source = 'let amount = 1; print(amount + 2);';
  const program = parseSource(source, 'steps.vq');
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-steps-'));
  try {
    const result = await service.transpileToFile(program, join(folder, 'a.c'), {
      executablePath: join(folder, 'a'), limits: { maxSteps: 5 },
    });
    assert.deepEqual(result.diagnostics, []);
    await assert.rejects(new Interpreter(analyzer, { limits: { maxSteps: 5 } }).runSource(source, 'steps.vq'),
      (error) => error.code === 'STEP_LIMIT');
    assert.throws(() => execFileSync(result.executablePath, { encoding: 'utf8', stdio: 'pipe' }),
      (error) => error.status === 2 && /STEP_LIMIT/.test(error.stderr));
  } finally { await rm(folder, { recursive: true, force: true }); }
});

test('returns compilation diagnostics without including compiler source excerpts', { skip: !compilerAvailable }, async () => {
  const folder = await mkdtemp(join(tmpdir(), 'visionquest-native-error-'));
  try {
    const sourcePath = join(folder, 'broken.c');
    const { writeFile } = await import('node:fs/promises');
    await writeFile(sourcePath, 'int main(void) { nonsense code; }\n', 'utf8');
    const result = await new NativeCCompiler().compile(sourcePath, join(folder, 'broken'), 'broken.vq');
    assert.equal(result.executablePath, null);
    assert.equal(result.diagnostics[0].code, 'C_COMPILER_ERROR');
    assert.equal(result.diagnostics[0].sourceName, 'broken.vq');
    assert.ok(!result.diagnostics[0].message.includes('int main(void)'));
  } finally { await rm(folder, { recursive: true, force: true }); }
});
