import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile, rm, stat, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LocalReportStore, ReportStoreError } from '../../../src/reporting/LocalReportStore.ts';
import { createAnalysisReport } from '../../../src/reporting/AnalysisReport.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';

async function temporary(fn) {
  const folder = await mkdtemp(join(tmpdir(), 'vq-report-'));
  try { await fn(folder); } finally { await rm(folder, { recursive: true, force: true }); }
}

async function sampleReport() {
  const secret = 'fixture-top-secret-1234';
  const registry = createDefaultVerifierRegistry();
  const execution = await new Interpreter(new SemanticAnalyzer(registry)).runSource(`let password = "${secret}"; print(password);`);
  const checks = [{ request: { name: 'fixture', verifierId: 'secrets.scan', source: '.', options: {}, expectations: {} },
    result: { id: 'secrets.scan', status: 'FAIL', findings_count: 2n, severity: 'HIGH',
      evidence: [`password=${secret}`, `Bearer ${secret}`], explanation: secret, limitations: [secret],
      findings: [{ id: 'secret', severity: 'HIGH', explanation: secret, evidenceRefs: [secret] }] } }];
  return { report: createAnalysisReport('private.vq', execution, checks), secret };
}

test('18: report has unique Analysis ID, check IDs, finding IDs, evidence refs and totals', async () => temporary(async (dir) => {
  const store = new LocalReportStore(dir);
  const { report } = await sampleReport();
  const { report: second } = await sampleReport();
  assert.notEqual(report.analysisId, second.analysisId);
  assert.equal(report.summary.totalChecks, 1);
  assert.equal(report.summary.statuses.FAIL, 1);
  assert.equal(report.checks[0].checkId, 'check-0001');
  assert.equal(report.checks[0].findings[0].id, 'check-0001:finding-1');
  assert.equal(report.checks[0].evidenceRefs[0], 'check-0001:evidence-1');
  await store.save(report);
  assert.deepEqual(JSON.parse(JSON.stringify(await store.load(report.analysisId))), JSON.parse(JSON.stringify(report)));
  assert.equal((await stat(join(dir, `${report.analysisId}.json`))).mode & 0o777, 0o600);
}));

test('18: saved JSON never contains evidence text, printed secrets or raw variables', async () => temporary(async (dir) => {
  const { report, secret } = await sampleReport();
  await new LocalReportStore(dir).save(report);
  const json = await readFile(join(dir, `${report.analysisId}.json`), 'utf8');
  assert.equal(json.includes(secret), false);
  assert.equal(json.includes('Bearer '), false);
  assert.ok(json.includes('[REDACTED:output]'));
  assert.ok(json.includes('[REDACTED:string]'));
}));

test('18: missing, invalid, corrupted and duplicate IDs are reported correctly', async () => temporary(async (dir) => {
  const store = new LocalReportStore(dir);
  const { report } = await sampleReport();
  await assert.rejects(() => store.load('../private'), (error) => error.code === 'INVALID_ID');
  await assert.rejects(() => store.load(report.analysisId), (error) => error.code === 'REPORT_MISSING');
  await store.save(report);
  await assert.rejects(() => store.save(report), (error) => error.code === 'REPORT_IO');
  await writeFile(join(dir, `${report.analysisId}.json`), '{broken');
  await assert.rejects(() => store.load(report.analysisId), (error) => error.code === 'REPORT_CORRUPTED');
  await writeFile(join(dir, `${report.analysisId}.json`), JSON.stringify({ schemaVersion: 1, analysisId: report.analysisId }));
  await assert.rejects(() => store.load(report.analysisId), (error) => error.code === 'REPORT_CORRUPTED');
}));

test('18: report retrieval does not follow symlinks', async () => temporary(async (dir) => {
  const { report } = await sampleReport();
  await symlink('/etc/hosts', join(dir, `${report.analysisId}.json`));
  await assert.rejects(() => new LocalReportStore(dir).load(report.analysisId), (error) => error.code === 'REPORT_IO');
}));
