import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SecurityEngine } from '../../../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { normalizeSecurityResult } from '../../../src/security/engine/ResultPolicy.ts';
import { normalizeStaticFindings } from '../../../src/security/modules/d-code/CodeVerifiers.ts';
import { createAnalysisReport } from '../../../src/reporting/AnalysisReport.ts';
import { LocalReportStore } from '../../../src/reporting/LocalReportStore.ts';

const registry = createDefaultVerifierRegistry();
const req = (verifierId, props = {}) => ({ name: 'security-review', verifierId, source: '.',
  options: verifierId.startsWith('code.') ? { languages: ['typescript'] } : {}, expectations: {}, ...props });
const execution = { output: ['secret fixture'], variables: {}, trace: [], steps: 1, iterations: 0 };
async function fixture(callback) {
  const root = await mkdtemp(join(tmpdir(), 'vq-hardening-'));
  try { await mkdir(join(root, 'src')); return await callback(root, (name, content) => writeFile(join(root, 'src', name), content)); }
  finally { await rm(root, { recursive: true, force: true }); }
}

test('policy: long claims alone cannot create PASS, FAIL or WARNING', () => {
  for (const status of ['PASS', 'FAIL', 'WARNING']) {
    const output = normalizeSecurityResult(req('secrets.hardcoded'), {
      id: 'secrets.hardcoded', status, findings_count: status === 'FAIL' ? 1n : 0n,
      severity: status === 'FAIL' ? 'HIGH' : null,
      evidence: ['Everything is safe and secure; fully verified.'],
      observations: { exposed_secrets: 0n },
    });
    assert.equal(output.status, 'NOT_VERIFIED');
    assert.equal(output.reason, 'INSUFFICIENT_EVIDENCE');
  }
});

test('policy: adapter without actual resource access cannot claim PASS', async () => fixture(async (root) => {
  const runner = new SecurityEngine(registry, {
    'secrets.hardcoded': { execute() { return { id: 'secrets.hardcoded', status: 'PASS',
      findings_count: 0n, severity: null, evidence: ['Everything is safe and secure'],
      observations: { exposed_secrets: 0n } }; } },
  }, { projectRoot: root });
  const response = await runner.execute(req('secrets.hardcoded'));
  assert.equal(response.status, 'NOT_VERIFIED');
}));

test('policy: an authorized scan produces bounded proof, never a universal guarantee', async () => fixture(async (root, write) => {
  await write('safe.ts', 'const item = process.env.SERVICE_TOKEN;');
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(req('secrets.hardcoded'));
  assert.equal(output.status, 'PASS');
  assert.ok(output.evidenceSummary.some((entry) => entry.kind === 'file-scan'));
  assert.ok(output.limitations.some((line) => line.includes('inspected scope')));
}));

test('SAST: a clean pattern scan remains NOT_VERIFIED, not a false PASS', async () => fixture(async (root, write) => {
  await write('safe.ts', 'const name = "safe";');
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(req('code.sql_injection'));
  assert.equal(output.status, 'NOT_VERIFIED');
  assert.equal(output.reason, 'INSUFFICIENT_EVIDENCE');
  assert.ok(output.evidenceSummary.some((item) => item.kind === 'file-scan'));
}));

test('SAST: multiline SQL interpolation is found once, with exact source location', async () => fixture(async (root, write) => {
  await write('unsafe.ts', ['const id = req.query.id;', 'db.query(', '  `SELECT * FROM users WHERE id=${id}`', ');'].join('\n'));
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(req('code.sql_injection'));
  assert.equal(output.status, 'WARNING');
  assert.equal(output.findings_count, 1n);
  assert.ok(output.evidenceSummary.some((item) => item.location === 'src/unsafe.ts:2'));
  assert.equal(output.findings[0].severity, 'MEDIUM');
  assert.equal(output.findings[0].evidenceRefs.length, 1);
}));

test('SAST: source inputs through local variables are still suspicious', async () => fixture(async (root, write) => {
  await write('unsafe.ts', ['const userId = req.query.userId;', 'db.query("SELECT * FROM users WHERE id=" + userId);'].join('\n'));
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(req('code.sql_injection'));
  assert.equal(output.status, 'WARNING');
  assert.ok(output.findings_count > 0n);
}));

test('SAST: parameterized query is not reported as confirmed vulnerability', async () => fixture(async (root, write) => {
  await write('safe.ts', 'db.query("SELECT * FROM users WHERE id=?", [req.query.id]);');
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(req('code.sql_injection'));
  assert.equal(output.status, 'NOT_VERIFIED');
  assert.equal(output.findings_count, 0n);
}));

test('SAST: external analyzer is opt-in, validated and mapped to local files', async () => fixture(async (root, write) => {
  await write('safe.ts', 'const safe = true;');
  const runner = new SecurityEngine(registry, {}, { projectRoot: root, staticAnalyzer: async ({ files }) => {
    assert.equal(files[0].path, 'src/safe.ts');
    return [{ path: 'src/safe.ts', line: 1, rule: 'xss', severity: 'HIGH', confidence: 'confirmed', snippet: 'secret' }];
  } });
  const output = await runner.execute(req('code.static_analysis'));
  assert.equal(output.status, 'WARNING');
  assert.ok(output.findings[0].explanation.includes('Suspected'));
  assert.equal(JSON.stringify(output, (_key, value) => typeof value === "bigint" ? value.toString() : value).includes('snippet'), false);
  assert.equal(normalizeStaticFindings([{ path: 'ok.ts', line: 1, rule: 'xss', severity: 'HIGH', confidence: 'confirmed' }])[0].confidence, 'suspected');
}));

test('SAST: failed, out-of-scope and malformed external results cannot be trusted', async () => fixture(async (root, write) => {
  await write('safe.ts', 'const safe = true;');
  for (const [analyzer, reason] of [
    [async () => { throw Error('fixture-secret'); }, 'ADAPTER_ERROR'],
    [async () => [{ path: '../../escape.js', line: 1, rule: 'xss', severity: 'HIGH', confidence: 'confirmed' }], 'INCOMPLETE_RESULT'],
    [async () => [{ path: 'src/safe.ts', line: 999, rule: 'xss', severity: 'HIGH', confidence: 'confirmed' }], 'INCOMPLETE_RESULT'],
  ]) {
    const output = await new SecurityEngine(registry, {}, { projectRoot: root, staticAnalyzer: analyzer })
      .execute(req('code.static_analysis'));
    assert.equal(output.status, 'NOT_VERIFIED');
    assert.equal(output.reason, reason);
    assert.equal(JSON.stringify(output, (_key, value) => typeof value === "bigint" ? value.toString() : value).includes('fixture-secret'), false);
  }
}));

test('report: safe locations, observed scope and findings survive persistence', async () => fixture(async (root, write) => {
  await write('unsafe.ts', 'db.query(`SELECT * FROM users WHERE id=${req.query.id}`);');
  const request = req('code.sql_injection');
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(request);
  const report = createAnalysisReport('test.vq', execution, [{ request, result: output }]);
  assert.equal(report.checks[0].status, 'WARNING');
  assert.ok(report.evidence.some((item) => item.note.includes('Read ')));
  assert.ok(report.evidence.some((item) => item.location === 'src/unsafe.ts:1'));
  assert.ok(report.checks[0].findings[0].explanation.includes('Suspected sql injection'));
  const store = new LocalReportStore(join(root, 'reports'));
  await store.save(report);
  assert.deepEqual(await store.load(report.analysisId), report);
}));

test('report: malicious free text and forged summaries are not persisted', async () => fixture(async (root) => {
  const secret = 'fixture-top-secret-token-9248077';
  const request = req('secrets.hardcoded');
  const report = createAnalysisReport(`file-${secret}.vq`, execution, [{ request, result: {
    id: 'secrets.hardcoded', status: 'WARNING', findings_count: 1n, severity: 'MEDIUM',
    evidence: [`api_key=${secret}`, `Bearer ${secret}`, secret],
    evidenceSummary: [{ kind: 'summary', note: `important ${secret}` }],
    findings: [{ id: 'x', severity: 'HIGH', explanation: `Bearer ${secret}`, evidenceRefs: [secret] }],
    limitations: [secret], explanation: secret,
  } }]);
  const store = new LocalReportStore(join(root, 'reports'));
  await store.save(report);
  const stored = await readFile(join(root, 'reports', `${report.analysisId}.json`), 'utf8');
  assert.equal(stored.includes(secret), false);
  assert.equal(stored.includes('Bearer '), false);
  assert.ok(report.checks[0].findings[0].explanation.includes('withheld'));
}));

test('policy: a file read plus a generic success slogan still does not prove PASS', async () => fixture(async (root, write) => {
  await write('safe.ts', 'const ready = true;');
  const runner = new SecurityEngine(registry, {
    'secrets.hardcoded': { async execute(_request, _contract, context) {
      await context.projectFiles();
      return { id: 'secrets.hardcoded', status: 'PASS', findings_count: 0n, severity: null,
        evidence: ['Everything is safe and secure'], observations: { exposed_secrets: 0n } };
    } },
  }, { projectRoot: root });
  const output = await runner.execute(req('secrets.hardcoded'));
  assert.equal(output.status, 'NOT_VERIFIED');
}));

test('report: a secret-looking file path is hashed in evidence references', async () => fixture(async (root, write) => {
  const token = 'fixture-dummy-password-987654321';
  await write(`private-secret-${token}.ts`, 'db.query(`SELECT * FROM users WHERE id=${req.query.id}`);');
  const request = req('code.sql_injection');
  const result = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(request);
  const report = createAnalysisReport('program.vq', execution, [{ request, result }]);
  const stored = JSON.stringify(report);
  assert.ok(report.evidence.some((item) => item.location?.startsWith('src/file-')));
  assert.equal(stored.includes(token), false);
}));

test('SAST: block comments with apparent sinks do not create false findings', async () => fixture(async (root, write) => {
  await write('safe.ts', ['const safe = true;', '/*', 'db.query(`SELECT * FROM users WHERE id=${req.query.id}`);', '*/'].join('\n'));
  const output = await new SecurityEngine(registry, {}, { projectRoot: root }).execute(req('code.sql_injection'));
  assert.equal(output.status, 'NOT_VERIFIED');
  assert.equal(output.findings_count, 0n);
}));

test('policy: file-count claims cannot exceed the scoped read count', async () => fixture(async (root, write) => {
  await write('safe.ts', 'const ready = true;');
  const runner = new SecurityEngine(registry, {
    'secrets.hardcoded': { async execute(_request, _contract, context) {
      await context.projectFiles();
      return { id: 'secrets.hardcoded', status: 'PASS', findings_count: 0n, severity: null,
        evidence: ['Scanned 9999 authorized project files'], observations: { exposed_secrets: 0n } };
    } },
  }, { projectRoot: root });
  assert.equal((await runner.execute(req('secrets.hardcoded'))).status, 'NOT_VERIFIED');
}));
