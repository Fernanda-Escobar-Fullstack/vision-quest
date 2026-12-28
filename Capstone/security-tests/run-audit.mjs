import assert from 'node:assert/strict';
import { mkdir, writeFile, mkdtemp, cp, rm } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import { SecurityEngine } from '../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';
import { createAnalysisReport } from '../src/reporting/AnalysisReport.ts';
import { startFixtureService, testIdentities } from '../tests/helpers/localSecurityService.mjs';

const registry = createDefaultVerifierRegistry();
const projectRoot = await mkdtemp(join(tmpdir(), 'vq-audit-'));
await cp(resolve('security-tests/scenarios/project'), projectRoot, {recursive:true});
const outputRoot = resolve('security-tests/results');
const json = (value) => JSON.stringify(value, (_key, item) => typeof item === 'bigint' ? item.toString() : item, 2);
const EXPECTED = new Map(Object.entries({
  PASS: ["api.authentication_required", "api.object_access", "authentication.brute_force", "authentication.logout", "authentication.rate_limit", "dependencies.install_scripts", "dependencies.integrity", "dependencies.lockfile", "dependencies.third_party", "monitoring.health_check", "monitoring.security_logs", "monitoring.sensitive_logs", "production.debug", "production.environment", "production.external_dependencies", "production.retries", "production.timeouts", "secrets.config_files", "secrets.environment", "secrets.private_keys"],
  FAIL: ["api.excessive_data", "api.sensitive_data", "api.transport_encryption", "authentication.session_cookies", "authentication.token_security", "dependencies.vulnerabilities", "secrets.frontend_exposure", "secrets.hardcoded", "web.debug_mode", "web.error_disclosure", "web.https", "web.public_resources"],
  WARNING: ["code.command_injection", "code.cors", "code.sql_injection", "code.static_analysis", "code.xss", "monitoring.alerts", "monitoring.exception_handling", "web.security_headers"],
}).flatMap(([status, ids]) => ids.map((id) => [id, status])));

function baseRequest(id) {
  return { name: `${id} audit`, verifierId: id, options: {}, expectations: {} };
}

function scenario(id, http, https) {
  const request = baseRequest(id);
  if (id.startsWith('secrets.')) return { request: { ...request, source: '.' }, scenario: 'controlled project files' };
  if (id === 'authentication.session_cookies') return { request: { ...request, target: `${http}/cookie-insecure`, options: { session_cookie: 'sid' }, expectations: { secure: true, http_only: true, same_site: 'Lax' } }, scenario: 'insecure local session cookie' };
  if (['authentication.rate_limit', 'authentication.brute_force'].includes(id)) return { request: { ...request, target: `${http}/login`, options: { method: 'POST', username_field: 'username', password_field: 'password', test_identity: 'owner', max_attempts: 4n, window_seconds: 60n }, expectations: { protection_enabled: true, blocked_after_limit: true } }, scenario: 'controlled local login limit' };
  if (id === 'authentication.logout') return { request: { ...request, target: `${http}/logout`, options: { method: 'POST', test_identity: 'owner' }, expectations: { session_invalidated: true } }, scenario: 'controlled local logout' };
  if (id === 'authentication.token_security') return { request: { ...request, source: '.' }, scenario: 'browser token storage pattern' };

  const apiTargets = {
    'api.authentication_required': ['/protected', { method: 'GET' }, { unauthenticated_denied: true }],
    'api.object_access': ['/objects/owner', { method: 'GET', test_identity: 'guest', resource_owner: 'owner' }, { cross_user_access_denied: true }],
    'api.sensitive_data': ['/response', { sensitive_fields: ['password'] }, {}],
    'api.excessive_data': ['/response', { allowed_fields: ['name'] }, {}],
    'api.transport_encryption': ['/protected', {}, {}],
  };
  if (apiTargets[id]) { const [path, options, expectations] = apiTargets[id]; return { request: { ...request, target: `${http}${path}`, options, expectations }, scenario: `controlled API ${path}` }; }

  if (id.startsWith('code.')) return { request: { ...request, source: '.', options: { languages: ['typescript'] } }, scenario: 'controlled suspicious TypeScript patterns' };
  if (id.startsWith('dependencies.')) {
    const options = id === 'dependencies.lockfile' ? { lockfile: 'package-lock.json' } : id === 'dependencies.vulnerabilities' ? { advisory_source: 'advisories.json' } : id === 'dependencies.install_scripts' ? { package_manager: 'npm' } : {};
    const expectations = id === 'dependencies.lockfile' ? { lockfile_required: true } : id === 'dependencies.integrity' ? { integrity_verified: true } : {};
    return { request: { ...request, source: '.', options, expectations }, scenario: 'controlled npm manifest, lockfile, and advisory data' };
  }

  const webTargets = {
    'web.https': [http, {}, { https_required: true }],
    'web.security_headers': [`${http}/public`, {}, {}],
    'web.public_resources': [`${http}/response`, { sensitive_paths: ['/response'] }, {}],
    'web.debug_mode': [`${http}/error`, {}, { debug_enabled: false }],
    'web.error_disclosure': [`${http}/error`, {}, {}],
  };
  if (webTargets[id]) { const [target, options, expectations] = webTargets[id]; return { request: { ...request, target, options, expectations }, scenario: 'controlled local web service' }; }

  if (id === 'monitoring.health_check') return { request: { ...request, target: `${http}/health`, options: { timeout_ms: 3000n }, expectations: { status_code: 200n } }, scenario: 'local health endpoint' };
  if (id === 'monitoring.alerts') return { request: { ...request, source: '.', options: { evidence_ref: 'alerts.json' }, expectations: { security_alerts_configured: true } }, scenario: 'local alert configuration' };
  if (id.startsWith('monitoring.')) return { request: { ...request, source: '.' }, scenario: 'controlled application logs' };

  const productionExpectations = {
    'production.environment': { production_environment: true },
    'production.debug': { debug_enabled: false },
    'production.timeouts': { timeouts_configured: true },
    'production.retries': { retries_bounded: true },
    'production.external_dependencies': { external_dependencies_configured: true },
  };
  if (id.startsWith('production.')) return { request: { ...request, source: '.', expectations: productionExpectations[id] ?? {} }, scenario: 'controlled production configuration' };
  throw new Error(`No audit scenario for ${id}`);
}

await mkdir(outputRoot, { recursive: true });
await writeFile(resolve(projectRoot, 'advisories.json'), JSON.stringify({ updatedAt: new Date().toISOString(), advisories: [{ id: 'VQ-AUDIT-001', package: 'audit-safe-lib', version: '1.0.0', severity: 'HIGH' }] }) + '\n');

const httpService = await startFixtureService({ headers: true });
const httpsService = await startFixtureService({ https: true, headers: true });
try {
  const auditIdentities = testIdentities;
  const options = { authorized: true, projectRoot, allowHttp: true, allowedOrigins: [httpService.origin, httpsService.origin], testIdentities: auditIdentities, limits: { maxRequests: 24, executionTimeoutMs: 5000 } };
  const engine = new SecurityEngine(registry, {}, options);
  const rows = [];
  const checks = [];
  for (const contract of registry.list()) {
    const item = scenario(contract.id, httpService.origin, httpsService.origin);
    const result = await engine.execute(item.request);
    assert.equal(result.verifierId, contract.id);
    assert.equal(result.status, EXPECTED.get(contract.id), `${contract.id}: unexpected security result`);
    assert.ok(result.explanation?.length > 40, `${contract.id}: missing explanation`);
    assert.ok(result.evidenceRefs?.length > 0, `${contract.id}: missing evidence references`);
    assert.ok(result.limitations?.length > 0, `${contract.id}: missing limitations`);
    if (result.status === 'NOT_VERIFIED') assert.ok(result.reason, `${contract.id}: missing incomplete reason`);
    rows.push({ verifierId: contract.id, module: contract.module, auditStatus: 'PASSED', scenario: item.scenario, status: result.status, reason: result.reason ?? null, findingsCount: result.findings_count.toString(), explanation: result.explanation, evidence: result.evidenceSummary ?? [], limitations: result.limitations ?? [] });
    checks.push({ request: item.request, result });
  }
  assert.equal(rows.length, 40);
  assert.equal(new Set(rows.map((row) => row.verifierId)).size, 40);
  const counts = Object.fromEntries(['PASS', 'FAIL', 'WARNING', 'NOT_VERIFIED', 'NOT_APPLICABLE'].map((status) => [status, rows.filter((row) => row.status === status).length]));
  const execution = { output: [], variables: {}, trace: [], steps: 0, iterations: 0 };
  const report = createAnalysisReport('security-audit.vq', execution, checks);
  await writeFile(resolve(outputRoot, 'verifier-matrix.json'), json({ generatedAt: new Date().toISOString(), counts, rows }) + '\n');
  await writeFile(resolve(outputRoot, 'analysis-report.json'), json(report) + '\n');
  const table = ['# Vision Quest verifier audit', '', `Executed: ${rows.length}; audit PASSED=${rows.length}; ${Object.entries(counts).map(([key, value]) => `${key}=${value}`).join(', ')}`, '', '| Verifier | Audit | Scenario result | Scenario | Reason | Findings |', '|---|---:|---:|---|---|---:|', ...rows.map((row) => `| ${row.verifierId} | ${row.auditStatus} | ${row.status} | ${row.scenario} | ${row.reason ?? ''} | ${row.findingsCount} |`), ''];
  await writeFile(resolve(outputRoot, 'verifier-matrix.md'), table.join('\n'));
  console.log(`Security audit executed ${rows.length} verifiers: ${Object.entries(counts).map(([key, value]) => `${key}=${value}`).join(', ')}`);
} finally {
  await Promise.all([httpService.close(), httpsService.close()]);
  await rm(projectRoot, {recursive:true,force:true});
}
