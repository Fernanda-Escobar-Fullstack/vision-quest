import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { parseSource } from '../../../src/language/parser/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { CTranspiler, CTranspilationService } from '../../../src/language/transpiler/index.ts';
import { VqProjectResolver, VqProjectError } from '../../../src/language/project/VqProjectResolver.ts';
import { CSecurityBridgeRunner } from '../../../src/security/bridge/index.ts';
import { SecurityEngine } from '../../../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';

const compilerAvailable = spawnSync('cc', ['--version'], { stdio: 'ignore' }).status === 0;
const registry = createDefaultVerifierRegistry();
const transpiler = new CTranspiler(new SemanticAnalyzer(registry));
const service = new CTranspilationService(transpiler);
const fixturesRoot = resolve('tests/fixtures/integration');
const safeCheck = `let checked = check "safe code" {
  use secrets.hardcoded;
  source "source/safe.ts";
  expect { exposed_secrets: 0; }
};`;

// Compiles test artifacts with strict C11 warnings and deletes them after completion.
async function withExecutable(source, options, callback) {
  const directory = await mkdtemp(join(tmpdir(), 'visionquest-security-'));
  try {
    const sourcePath = join(directory, 'program.c');
    const executablePath = join(directory, 'program');
    const result = await service.transpileToFile(parseSource(source, 'program.vq'), sourcePath, {
      sourceName: 'program.vq', executablePath, ...options,
    });
    assert.deepEqual(result.diagnostics, []);
    const strict = spawnSync('cc', ['-std=c11', '-Wall', '-Wextra', '-pedantic', '-Werror',
      sourcePath, '-o', executablePath], { encoding: 'utf8' });
    assert.equal(strict.status, 0, strict.stderr);
    return await callback({ executablePath, code: result.code });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

// Creates a temporary import graph while keeping the real project untouched.
async function withProject(files, callback) {
  const root = await mkdtemp(join(tmpdir(), 'visionquest-imports-'));
  try {
    for (const [name, source] of Object.entries(files)) {
      const path = join(root, name);
      await mkdir(resolve(path, '..'), { recursive: true });
      await writeFile(path, source, 'utf8');
    }
    return await callback(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('native printing matches integer, boolean, UTF-8, expression and newline output',
  { skip: !compilerAvailable }, async () => {
    const source = 'print(9); print(false); print("hé😀"); print((9 + 3) / 2); print("");';
    const expected = (await new Interpreter(new SemanticAnalyzer(registry)).runSource(source)).output;
    await withExecutable(source, {}, ({ executablePath }) => {
      const native = spawnSync(executablePath, { encoding: 'utf8' });
      assert.equal(native.status, 0, native.stderr);
      assert.equal(native.stdout, expected.map((line) => `${line}\n`).join(''));
    });
  });

test('assertions return a nonzero code with file, line and column',
  { skip: !compilerAvailable }, async () => {
    const source = 'let failures = 1;\nassert(failures == 0);';
    await withExecutable(source, {}, ({ executablePath }) => {
      const execution = spawnSync(executablePath, { encoding: 'utf8' });
      assert.equal(execution.status, 1);
      assert.match(execution.stderr, /ASSERTION_FAILED: program\.vq:2:1: Assertion failed/);
    });
  });

test('assertions that pass leave the process with status zero',
  { skip: !compilerAvailable }, async () => {
    await withExecutable('assert(2 == 2); print("ok");', {}, ({ executablePath }) => {
      const execution = spawnSync(executablePath, { encoding: 'utf8' });
      assert.equal(execution.status, 0);
      assert.equal(execution.stdout, 'ok\n');
    });
  });

test('C identifiers avoid C reserved words, internal names and lexical shadowing',
  { skip: !compilerAvailable }, async () => {
    const source = `let switch = 1; let vq_temp_1 = 2; if (true) { let switch = 3; print(switch); } print(switch); print(vq_temp_1);`;
    await withExecutable(source, {}, ({ executablePath, code }) => {
      assert.match(code, /vq_user_switch/);
      const execution = spawnSync(executablePath, { encoding: 'utf8' });
      assert.equal(execution.stdout, '3\n1\n2\n');
    });
  });

test('security checks are rejected unless the bridge is explicitly enabled', () => {
  const result = transpiler.transpile(parseSource(safeCheck));
  assert.equal(result.code, null);
  assert.equal(result.diagnostics[0].code, 'UNSUPPORTED_NODE');
  assert.match(result.diagnostics[0].message, /bridge/i);
});

test('a generated program fails closed without a configured bridge',
  { skip: !compilerAvailable }, async () => {
    await withExecutable(`${safeCheck}\nprint(checked.status);`, { securityBridge: true }, ({ executablePath }) => {
      const execution = spawnSync(executablePath, { encoding: 'utf8' });
      assert.equal(execution.status, 2);
      assert.match(execution.stderr, /SECURITY_BRIDGE_ERROR: NOT_CONFIGURED/);
    });
  });

test('the real Security Engine supplies native result status, count and evidence',
  { skip: !compilerAvailable }, async () => {
    const source = `print("VQ1|RUN"); ${safeCheck}
      print(checked.status); print(checked.findings_count); print(checked.id); print(checked.evidence);`;
    const engine = new SecurityEngine(registry, {}, { projectRoot: fixturesRoot });
    await withExecutable(source, { securityBridge: true }, async ({ executablePath }) => {
      const execution = await new CSecurityBridgeRunner(engine).run(executablePath);
      assert.equal(execution.exitCode, 0, execution.stderr);
      assert.deepEqual(execution.output.slice(0, 3), ['VQ1|RUN', 'PASS', '0']);
      assert.equal(execution.output[3], 'secrets.hardcoded');
      assert.ok(JSON.parse(execution.output[4]).length > 0);
    });
  });

test('security bridge transfers runtime options and expectations without pre-evaluating identifiers',
  { skip: !compilerAvailable }, async () => {
    const source = `let lang = "typescript"; let enabled = true;
      let checked = check "analyze" {
        use code.sql_injection;
        source "source/safe.ts";
        options { languages: [lang]; }
      };
      print(checked.status); print(checked.severity); print(checked.severity == "HIGH");`;
    const requests = [];
    const executor = { async execute(request) {
      requests.push(request);
      return { id: request.verifierId, status: 'NOT_VERIFIED', findings_count: 0n,
        severity: null, evidence: ['Not enough evidence'] };
    } };
    await withExecutable(source, { securityBridge: true }, async ({ executablePath }) => {
      const execution = await new CSecurityBridgeRunner(executor).run(executablePath);
      assert.equal(execution.exitCode, 0, execution.stderr);
      assert.deepEqual(execution.output, ['NOT_VERIFIED', 'null', 'false']);
      assert.equal(requests.length, 1);
      assert.deepEqual(requests[0].options.languages, ['typescript']);
    });
  });

test('a fake PASS with no evidence is rejected by the bridge protocol',
  { skip: !compilerAvailable }, async () => {
    const executor = { async execute() {
      return { id: 'secrets.hardcoded', status: 'PASS', findings_count: 0n, severity: null, evidence: [] };
    } };
    await withExecutable(`${safeCheck}\nprint(checked.status);`, { securityBridge: true }, async ({ executablePath }) => {
      const execution = await new CSecurityBridgeRunner(executor).run(executablePath);
      assert.equal(execution.exitCode, 2);
      assert.match(execution.stderr, /SECURITY_BRIDGE_ERROR: VERIFIER_ERROR/);
    });
  });

test('the Security Engine blocks unauthorized runtime verification',
  { skip: !compilerAvailable }, async () => {
    const source = `let checked = check "session" {
      use authentication.session_cookies;
      target "http://127.0.0.1:3333/";
      options { session_cookie: "sid"; }
    }; print(checked.status);`;
    const engine = new SecurityEngine(registry, {}, { projectRoot: fixturesRoot, authorized: false });
    await withExecutable(source, { securityBridge: true }, async ({ executablePath }) => {
      const execution = await new CSecurityBridgeRunner(engine).run(executablePath);
      assert.equal(execution.exitCode, 2);
      assert.match(execution.stderr, /SECURITY_BRIDGE_ERROR/);
    });
  });

test('imported statements execute once in first-import order in both runtimes',
  { skip: !compilerAvailable }, async () => {
    await withProject({
      'main.vq': `import "module/a.vq"; print(counter); import "module/a.vq"; print(counter + 1);`,
      'module/a.vq': 'let counter = 7; print(counter);',
    }, async (root) => {
      const entry = join(root, 'main.vq');
      const interpreter = new Interpreter(new SemanticAnalyzer(registry));
      const expected = (await interpreter.runFile(entry, root)).output;
      const dir = await mkdtemp(join(tmpdir(), 'visionquest-import-c-'));
      try {
        const generated = await service.transpileProjectToFile(entry, join(dir, 'combined.c'), {
          projectRoot: root, executablePath: join(dir, 'program'),
        });
        assert.deepEqual(generated.diagnostics, []);
        const execution = spawnSync(join(dir, 'program'), { encoding: 'utf8' });
        assert.equal(execution.status, 0, execution.stderr);
        assert.deepEqual(expected, ['7', '7', '8']);
        assert.equal(execution.stdout, expected.map((line) => `${line}\n`).join(''));
      } finally { await rm(dir, { recursive: true, force: true }); }
    });
  });

test('a direct import AST cannot execute without project resolution', async () => {
  const source = 'import "other.vq";';
  const program = parseSource(source);
  assert.equal(program.body[0].kind, 'ImportStatement');
  assert.equal(transpiler.transpile(program).diagnostics[0].code, 'SEMANTIC_ERROR');
  await assert.rejects(new Interpreter(new SemanticAnalyzer(registry)).run(program),
    (error) => error.name === 'SemanticAnalysisError');
});

test('imports are rejected inside nested blocks by the approved grammar', () => {
  assert.throws(() => parseSource('if (true) { import "other.vq"; }'));
});

test('the project resolver detects circular imports', async () => {
  await withProject({ 'main.vq': 'import "other.vq";', 'other.vq': 'import "main.vq";' }, async (root) => {
    await assert.rejects(new VqProjectResolver().resolve(join(root, 'main.vq')),
      (error) => error instanceof VqProjectError && error.code === 'CIRCULAR_IMPORT');
  });
});

test('the project resolver blocks parent-directory and symlink escapes', async () => {
  const outer = await mkdtemp(join(tmpdir(), 'visionquest-outside-'));
  try {
    await writeFile(join(outer, 'private.vq'), 'print(4);');
    await withProject({ 'main.vq': 'import "outside.vq";' }, async (root) => {
      await symlink(join(outer, 'private.vq'), join(root, 'outside.vq'));
      await assert.rejects(new VqProjectResolver().resolve(join(root, 'main.vq')),
        (error) => error instanceof VqProjectError && error.code === 'IMPORT_OUTSIDE_ROOT');
      await writeFile(join(root, 'main.vq'), `import "../${outer.split('/').pop()}/private.vq";`);
      await assert.rejects(new VqProjectResolver().resolve(join(root, 'main.vq')),
        (error) => error instanceof VqProjectError && ['IMPORT_OUTSIDE_ROOT', 'IMPORT_NOT_FOUND'].includes(error.code));
    });
  } finally { await rm(outer, { recursive: true, force: true }); }
});

test('missing import paths result in source-aware transpilation diagnostics', async () => {
  await withProject({ 'main.vq': 'import "missing.vq";' }, async (root) => {
    const result = await service.transpileProjectToFile(join(root, 'main.vq'), join(root, 'generated.c'));
    assert.equal(result.code, null);
    assert.equal(result.diagnostics[0].code, 'IMPORT_ERROR');
    assert.equal(result.diagnostics[0].span.start.line, 1);
  });
});

test('semantic errors retain the imported file location', async () => {
  await withProject({ 'main.vq': 'import "broken.vq";', 'broken.vq': 'print(unknown);' }, async (root) => {
    const program = await new VqProjectResolver().resolve(join(root, 'main.vq'));
    const result = transpiler.transpile(program, join(root, 'main.vq'));
    assert.equal(result.code, null);
    assert.equal(result.diagnostics[0].sourceName, await realpath(join(root, 'broken.vq')));
    assert.equal(result.diagnostics[0].span.start.line, 1);
  });
});

test('security protocol output remains distinct from ordinary program output',
  { skip: !compilerAvailable }, async () => {
    const source = 'print("VQ1|RUN"); print("VQ1|BEGIN|not-protocol");';
    await withExecutable(source, {}, ({ executablePath }) => {
      const run = spawnSync(executablePath, { encoding: 'utf8' });
      assert.equal(run.status, 0);
      assert.equal(run.stdout, 'VQ1|RUN\nVQ1|BEGIN|not-protocol\n');
    });
  });
