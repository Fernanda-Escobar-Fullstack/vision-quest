import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { CEquivalenceHarness, CTranspiler, CTranspilationService, CExecutableRunner } from '../../../src/language/transpiler/index.ts';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const transpiler = new CTranspiler(analyzer);
const harness = new CEquivalenceHarness(analyzer);
const cAvailable = spawnSync('cc', ['--version'], { stdio: 'ignore' }).status === 0;
const analysisId = '11111111-1111-4111-8111-111111111111';

// Explicit recorded fixtures preserve incomplete results without running a security scanner.
function recordedExecutor(contract) {
  return {
    execute(request) {
      assert.equal(request.verifierId, contract.id);
      return {
        id: contract.id, status: 'NOT_VERIFIED', findings_count: 2n, severity: 'MEDIUM',
        evidence: ['Recorded policy input'], reason: 'INSUFFICIENT_EVIDENCE',
        origin: 'SNAPSHOT', analysisId, executionStatus: 'INCOMPLETE',
        evidenceRefs: ['ev:fixture_1'], findings: [{
          id: 'finding:fixture_1', severity: 'MEDIUM', explanation: 'Recorded fixture', evidenceRefs: ['ev:fixture_1'],
        }],
      };
    },
  };
}

const families = new Map();
for (const contract of registry.list()) {
  if (!families.has(contract.module)) families.set(contract.module, contract);
}

test('all 40 registered verifiers belong to the eight shared security families', () => {
  assert.equal(registry.size, 40);
  assert.deepEqual([...families.keys()].sort(),
    ['api', 'authentication', 'code', 'dependencies', 'monitoring', 'production', 'secrets', 'web']);
});

for (const [family, contract] of families) {
  test(`security family ${family}: validated configuration, result properties and policy match the interpreter`,
    { skip: !cAvailable }, async () => {
      const source = await readFile(resolve(`tests/fixtures/transpiler/security-families/${family}.vq`), 'utf8');
      const parsed = parseSource(source, `${family}.vq`);
      const generated = transpiler.transpile(parsed, `${family}.vq`, { securityBridge: true });
      assert.deepEqual(generated.diagnostics, []);
      assert.ok(generated.code.includes(Buffer.from(contract.id, 'utf8').toString('hex')));
      const match = await harness.compare(parsed, `${family}.vq`, {
        securityExecutorFactory: () => recordedExecutor(contract),
      });
      assert.equal(match.outcome, 'MATCH', JSON.stringify(match));
      assert.deepEqual(match.generated.output, [
        'review', '["ev:fixture_1"]', '["finding:fixture_1"]', 'SNAPSHOT', 'INCOMPLETE',
      ]);
      assert.equal(match.generated.variables.risk.value, '6');
      assert.ok(!match.generated.output.includes('PASS'));
    });

  test(`security family ${family}: unknown options fail validation before C generation`, async () => {
    const source = await readFile(resolve(`tests/fixtures/transpiler/security-families/${family}-invalid.vq`), 'utf8');
    const result = transpiler.transpile(parseSource(source, `${family}-invalid.vq`),
      `${family}-invalid.vq`, { securityBridge: true });
    assert.equal(result.code, null);
    assert.equal(result.diagnostics[0].code, 'SEMANTIC_ERROR');
    assert.ok(result.diagnostics[0].span);
  });
}

for (const [family] of families) {
  test(`security family ${family}: a native program cannot run an unconfigured bridge`,
    { skip: !cAvailable }, async () => {
      const directory = await mkdtemp(join(tmpdir(), 'vq-missing-bridge-'));
      try {
        const source = await readFile(resolve(`tests/fixtures/transpiler/security-families/${family}.vq`), 'utf8');
        const entry = join(directory, 'test.c');
        const compiled = await new CTranspilationService(transpiler).transpileToFile(
          parseSource(source, `${family}.vq`), entry,
          { securityBridge: true, executablePath: join(directory, 'test') });
        assert.deepEqual(compiled.diagnostics, []);
        const execution = await new CExecutableRunner().run(compiled.executablePath);
        assert.notEqual(execution.exitCode, 0);
        assert.match(execution.stderr, /SECURITY_BRIDGE_ERROR: NOT_CONFIGURED/);
        assert.equal(execution.stdout, '');
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });
}
