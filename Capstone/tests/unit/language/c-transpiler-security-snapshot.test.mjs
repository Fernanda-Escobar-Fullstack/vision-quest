import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parseSource } from '../../../src/language/parser/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { CTranspiler, CTranspilationService } from '../../../src/language/transpiler/index.ts';
import { LocalReportStore } from '../../../src/reporting/LocalReportStore.ts';
import { createAnalysisReport } from '../../../src/reporting/AnalysisReport.ts';
import { SnapshotSecurityExecutor, SnapshotSecurityError, CSecurityBridgeRunner } from '../../../src/security/bridge/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { SecurityEngine } from '../../../src/security/engine/SecurityEngine.ts';

const registry = createDefaultVerifierRegistry();
const analyzer = new SemanticAnalyzer(registry);
const transpiler = new CTranspiler(analyzer);
const service = new CTranspilationService(transpiler);
const cAvailable = spawnSync('cc', ['--version'], { stdio: 'ignore' }).status === 0;
const TEST_CHECK = 'secrets.hardcoded';

// Creates a genuine report schema from recorded values without performing live scans.
async function withSnapshot(checks, callback) {
  const directory = await mkdtemp(join(tmpdir(), 'vq-snapshot-'));
  try {
    const records = checks.map(({ name, status, count = 0n, reason, severity = null }, index) => ({
      request: { name, verifierId: TEST_CHECK, source: 'source/safe.ts', options: {}, expectations: {} },
      result: {
        id: TEST_CHECK, status, findings_count: count, severity,
        executionStatus: status === 'NOT_APPLICABLE' ? 'SKIPPED' :
          status === 'NOT_VERIFIED' ? 'INCOMPLETE' : 'COMPLETED',
        evidence: [`Checked ${index + 1} authorized files`],
        ...(reason ? { reason } : {}),
      },
    }));
    const report = createAnalysisReport('snapshot.vq', { output: [], trace: [], steps: 0, iterations: 0, variables: {} }, records);
    const store = new LocalReportStore(directory);
    await store.save(report);
    return await callback({ store, report, directory });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

// Compiles a .vq program using the existing AST and executes its native output.
async function withNative(source, callback) {
  const directory = await mkdtemp(join(tmpdir(), 'vq-snapshot-native-'));
  try {
    const result = await service.transpileToFile(parseSource(source, 'snapshot.vq'), join(directory, 'compiled.c'), {
      securityBridge: true, sourceName: 'snapshot.vq', executablePath: join(directory, 'program'),
    });
    assert.deepEqual(result.diagnostics, []);
    const strict = spawnSync('cc', ['-std=c11', '-Wall', '-Wextra', '-pedantic', '-Werror', join(directory, 'compiled.c'), '-o', join(directory, 'program')], { encoding: 'utf8' });
    assert.equal(strict.status, 0, strict.stderr);
    return await callback(join(directory, 'program'));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function checkSource(name) {
  return `check "${name}" { use secrets.hardcoded; source "source/safe.ts"; }`;
}

test('native security policy reads historical status, provenance, findings and references without a scan',
  { skip: !cAvailable }, async () => {
    await withSnapshot([{ name: 'historical', status: 'FAIL', count: 2n, severity: 'HIGH' }], async ({ store, report }) => {
      const source = `let checked = ${checkSource('historical')};
        let risk = checked.findings_count * 2;
        if (checked.status == "FAIL" && risk >= 4) { print("review"); }
        print(checked.origin); print(checked.analysis_id); print(checked.evidence_refs);
        print(checked.severity); print(checked.findings_count);
        print(checked.finding_refs); print(checked.execution_status); print(checked.reason);
        assert(checked.status != "PASS");`;
      const history = await SnapshotSecurityExecutor.load(store, report.analysisId, registry);
      const interpreted = await new Interpreter(analyzer, { securityExecutor: history }).runSource(source);
      await withNative(source, async (executable) => {
        const executor = await SnapshotSecurityExecutor.load(store, report.analysisId, registry);
        const native = await new CSecurityBridgeRunner(executor).run(executable);
        assert.equal(native.exitCode, 0, native.stderr);
        assert.deepEqual(native.output, interpreted.output);
        assert.deepEqual(native.output.slice(0, 3), ['review', 'SNAPSHOT', report.analysisId]);
        assert.deepEqual(JSON.parse(native.output[3]), report.checks[0].evidenceRefs);
        assert.deepEqual(native.output.slice(4), ['HIGH', '2',
          JSON.stringify(report.checks[0].findings.map((finding) => finding.id)), 'COMPLETED', 'null']);
      });
    });
  });

test('incomplete historical statuses cannot be promoted to PASS', { skip: !cAvailable }, async () => {
  await withSnapshot([{ name: 'not-ready', status: 'NOT_VERIFIED', reason: 'INSUFFICIENT_EVIDENCE' }], async ({ store, report }) => {
    const source = `let scanned = ${checkSource('not-ready')};
      print(scanned.status); print(scanned.origin); print(scanned.analysis_id);
      print(scanned.execution_status); print(scanned.reason);
      if (scanned.status == "PASS") { assert(false); }`;
    await withNative(source, async (executable) => {
      const execution = await new CSecurityBridgeRunner(
        await SnapshotSecurityExecutor.load(store, report.analysisId, registry)).run(executable);
      assert.equal(execution.exitCode, 0, execution.stderr);
      assert.deepEqual(execution.output, ['NOT_VERIFIED', 'SNAPSHOT', report.analysisId,
        'INCOMPLETE', 'INSUFFICIENT_EVIDENCE']);
    });
  });
});

test('snapshot requests reject missing names, unknown verifiers and reused checks', async () => {
  await withSnapshot([{ name: 'check A', status: 'WARNING' }], async ({ store, report }) => {
    const executor = await SnapshotSecurityExecutor.load(store, report.analysisId, registry);
    const request = { name: 'check A', verifierId: TEST_CHECK, source: 'source/safe.ts', options: {}, expectations: {} };
    assert.equal((await executor.execute(request)).origin, 'SNAPSHOT');
    await assert.rejects(executor.execute(request), (error) => error.code === 'SNAPSHOT_CHECK_ALREADY_USED');
    await assert.rejects(executor.execute({ ...request, name: 'unknown' }), (error) => error.code === 'SNAPSHOT_CHECK_NOT_FOUND');
    await assert.rejects(executor.execute({ ...request, verifierId: 'invalid.unknown' }), (error) => error.code === 'SNAPSHOT_UNKNOWN_VERIFIER');
  });
});

test('snapshot loading rejects malformed IDs, wrong summary, missing evidence and ambiguous checks', async () => {
  await withSnapshot([{ name: 'original', status: 'PASS' }], async ({ store, report, directory }) => {
    await assert.rejects(() => SnapshotSecurityExecutor.load(store, 'invalid', registry), (error) => error.code === 'INVALID_ID');
    const copied = structuredClone(report);
    copied.summary.statuses.PASS = 0;
    copied.summary.statuses.FAIL = 1;
    await writeFile(join(directory, `${report.analysisId}.json`), JSON.stringify(copied));
    await assert.rejects(() => SnapshotSecurityExecutor.load(store, report.analysisId, registry), (error) => error.code === 'SNAPSHOT_INCONSISTENT_SUMMARY');
    copied.summary.statuses.PASS = 1;
    copied.summary.statuses.FAIL = 0;
    copied.checks[0].evidenceRefs.push('missing:evidence-7');
    await writeFile(join(directory, `${report.analysisId}.json`), JSON.stringify(copied));
    await assert.rejects(() => SnapshotSecurityExecutor.load(store, report.analysisId, registry), (error) =>
      ['SNAPSHOT_MISSING_EVIDENCE', 'REPORT_CORRUPTED'].includes(error.code));
  });
});

test('the bridge refuses absent historical checks without printing a fabricated result', { skip: !cAvailable }, async () => {
  await withSnapshot([{ name: 'other', status: 'FAIL' }], async ({ store, report }) => {
    const source = `let checked = ${checkSource('not-present')}; print(checked.status);`;
    await withNative(source, async (executable) => {
      const execution = await new CSecurityBridgeRunner(
        await SnapshotSecurityExecutor.load(store, report.analysisId, registry)).run(executable);
      assert.equal(execution.exitCode, 2);
      assert.deepEqual(execution.output, []);
      assert.match(execution.stderr, /SECURITY_BRIDGE_ERROR/);
    });
  });
});

test('all eight families use the same verified contract registry and shared AST emitter', () => {
  const families = new Set();
  const failed = [];
  for (const contract of registry.list()) {
    families.add(contract.module);
    // Required fields are taken directly from the existing contract, not hardcoded per module.
    const value = (field) => {
      const scalar = field.allowedValues?.[0] ?? (field.type === 'int' || field.type === 'int_list' ? (field.min ?? 0) :
        field.type === 'bool' || field.type === 'bool_list' ? true : 'fixture');
      const primitive = typeof scalar === 'string' ? JSON.stringify(scalar) : String(scalar);
      return field.type.endsWith('_list') ? `[${primitive}]` : primitive;
    };
    const block = (name, definitions) => {
      const entries = Object.entries(definitions).filter(([, definition]) => definition.required)
        .map(([key, definition]) => `${key}: ${value(definition)};`);
      return entries.length ? `${name} { ${entries.join(' ')} }` : '';
    };
    const source = contract.source !== 'forbidden' ? 'source "source/safe.ts";' : '';
    const target = contract.target !== 'forbidden' && (contract.target === 'required' ||
      (contract.source === 'forbidden' || (!source && contract.requireAnyInput))) ? 'target "http://127.0.0.1:3333/";' : '';
    const input = contract.requireAnyInput && !source && !target ? 'source "source/safe.ts";' : source + target;
    const program = `let result = check "${contract.id}" { use ${contract.id}; ${input}
      ${block('options', contract.options)} ${block('expect', contract.expectations)} }; print(result.status);`;
    try {
      const translated = transpiler.transpile(parseSource(program), 'all-families.vq', { securityBridge: true });
      if (translated.code === null || translated.diagnostics.length > 0 ||
          !translated.code.includes(Buffer.from(contract.id, 'utf8').toString('hex'))) {
        failed.push({ id: contract.id, diagnostics: translated.diagnostics });
      }
    } catch (error) { failed.push({ id: contract.id, error: String(error) }); }
  }
  assert.equal(registry.size, 40);
  assert.equal(families.size, 8);
  assert.deepEqual(failed, []);
});

test('historical WARNING, NOT_APPLICABLE and NOT_VERIFIED stay distinct in C policy logic',
  { skip: !cAvailable }, async () => {
    const records = [
      { name: 'warning', status: 'WARNING', count: 1n, severity: 'MEDIUM' },
      { name: 'skipped', status: 'NOT_APPLICABLE', reason: 'OUT_OF_SCOPE' },
      { name: 'incomplete', status: 'NOT_VERIFIED', reason: 'INSUFFICIENT_EVIDENCE' },
    ];
    await withSnapshot(records, async ({ store, report }) => {
      const source = `let warning = ${checkSource('warning')};
        let skipped = ${checkSource('skipped')};
        let incomplete = ${checkSource('incomplete')};
        let score = warning.findings_count * 3;
        if (warning.status == "WARNING" && score == 3) { print("investigate"); }
        if (skipped.status == "NOT_APPLICABLE") { print("not applicable"); }
        if (incomplete.status == "NOT_VERIFIED") { print("incomplete"); }
        assert(incomplete.status != "PASS");`;
      const interpreted = await new Interpreter(analyzer, { securityExecutor:
        await SnapshotSecurityExecutor.load(store, report.analysisId, registry) }).runSource(source);
      await withNative(source, async (executable) => {
        const execution = await new CSecurityBridgeRunner(
          await SnapshotSecurityExecutor.load(store, report.analysisId, registry)).run(executable);
        assert.equal(execution.exitCode, 0, execution.stderr);
        assert.deepEqual(execution.output, interpreted.output);
        assert.deepEqual(execution.output, ['investigate', 'not applicable', 'incomplete']);
      });
    });
  });

test('the snapshot CLI uses an existing Analysis ID without executing any verifier',
  { skip: !cAvailable }, async () => {
    await withSnapshot([{ name: 'historical', status: 'FAIL', count: 1n }], async ({ report, directory }) => {
      const source = `let result = ${checkSource('historical')}; print(result.origin); print(result.analysis_id);`;
      await withNative(source, async (executable) => {
        const execution = spawnSync(process.execPath, [
          '--experimental-strip-types', 'scripts/run-snapshot-c.mjs', executable, '--report-directory', directory, '--analysis-id', report.analysisId,
        ], { encoding: 'utf8' });
        assert.equal(execution.status, 0, execution.stderr);
        assert.equal(execution.stdout, `SNAPSHOT\n${report.analysisId}\n`);
        assert.match(execution.stderr, /no new security scan is performed/);
        assert.match(execution.stderr, /cannot be compared/);
        const invalid = spawnSync(process.execPath, [
          '--experimental-strip-types', 'scripts/run-snapshot-c.mjs', executable, '--report-directory', directory, '--analysis-id', 'invalid-id',
        ], { encoding: 'utf8' });
        assert.equal(invalid.status, 2);
        assert.match(invalid.stderr, /INVALID_ID/);
      });
    });
  });

test('the bridge forwards verifier-specific lists and expectations without modifying their types',
  { skip: !cAvailable }, async () => {
    const source = `let extension = ".ts"; let allowed = 0;
      let checked = check "configured" {
        use secrets.hardcoded;
        source "source/safe.ts";
        options { include_extensions: [extension, ".tsx"]; detect_credentials: true; }
        expect { exposed_secrets: allowed; }
      };
      print(checked.status); print(checked.origin); print(checked.analysis_id);`;
    const requests = [];
    const executor = { execute(request) {
      requests.push(request);
      return { id: request.verifierId, status: 'NOT_VERIFIED', findings_count: 0n,
        severity: null, evidence: [], reason: 'INSUFFICIENT_EVIDENCE' };
    } };
    await withNative(source, async (executable) => {
      const execution = await new CSecurityBridgeRunner(executor).run(executable);
      assert.equal(execution.exitCode, 0, execution.stderr);
      assert.deepEqual(execution.output, ['NOT_VERIFIED', 'LIVE', 'null']);
      assert.equal(requests.length, 1);
      assert.deepEqual(requests[0].options.include_extensions, ['.ts', '.tsx']);
      assert.equal(requests[0].options.detect_credentials, true);
      assert.equal(requests[0].expectations.exposed_secrets, 0n);
      assert.equal(requests[0].source, 'source/safe.ts');
    });
  });


test('previously generated VQ1 executables still work with the live security bridge',
  { skip: !cAvailable }, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'vq-legacy-native-'));
    try {
      const executable = join(directory, 'legacy');
      const legacySource = await readFile('examples/security-bridge.c', 'utf8');
      assert.match(legacySource, /VQ1\|BEGIN/);
      await writeFile(join(directory, 'legacy.c'), legacySource);
      const compilation = spawnSync('cc', ['-std=c11', '-Wall', '-Wextra', '-pedantic', '-Werror',
        join(directory, 'legacy.c'), '-o', executable], { encoding: 'utf8' });
      assert.equal(compilation.status, 0, compilation.stderr);
      const engine = new SecurityEngine(registry, {}, { projectRoot: 'examples' });
      const result = await new CSecurityBridgeRunner(engine).run(executable);
      assert.equal(result.exitCode, 0, result.stderr);
      assert.ok(result.output.includes('PASS') || result.output.includes('NOT_VERIFIED'));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

test('legacy native programs cannot treat snapshot results as undocumented live results',
  { skip: !cAvailable }, async () => {
    await withSnapshot([{ name: 'historical', status: 'PASS' }], async ({ store, report }) => {
      const directory = await mkdtemp(join(tmpdir(), 'vq-legacy-refuse-'));
      try {
        const binary = join(directory, 'legacy');
        const source = (await readFile('examples/security-bridge.c', 'utf8'));
        await writeFile(join(directory, 'legacy.c'), source);
        const compilation = spawnSync('cc', [join(directory, 'legacy.c'), '-o', binary], { encoding: 'utf8' });
        assert.equal(compilation.status, 0, compilation.stderr);
        const result = await new CSecurityBridgeRunner(
          await SnapshotSecurityExecutor.load(store, report.analysisId, registry)).run(binary);
        assert.equal(result.exitCode, 2);
        assert.match(result.stderr, /SECURITY_BRIDGE_ERROR: VERIFIER_ERROR/);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });
  });

test('redacted report check names are matched only for a unique registered verifier', async () => {
  await withSnapshot([{ name: 'local secrets scan', status: 'PASS' }], async ({ store, report }) => {
    assert.equal(report.checks[0].name, 'unnamed-check');
    const executor = await SnapshotSecurityExecutor.load(store, report.analysisId, registry);
    const result = await executor.execute({ name: 'local secrets scan', verifierId: TEST_CHECK,
      source: 'source/safe.ts', options: {}, expectations: {} });
    assert.equal(result.status, 'PASS');
    assert.equal(result.analysisId, report.analysisId);
  });
  await withSnapshot([
    { name: 'first secrets scan', status: 'FAIL' },
    { name: 'second secrets scan', status: 'WARNING' },
  ], async ({ store, report }) => {
    await assert.rejects(() => SnapshotSecurityExecutor.load(store, report.analysisId, registry),
      (error) => error.code === 'SNAPSHOT_AMBIGUOUS_CHECK');
  });
});
