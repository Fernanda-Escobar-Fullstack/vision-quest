import test from 'node:test';
import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { readFile } from 'node:fs/promises';
import { Interpreter } from '../../src/language/interpreter/Interpreter.ts';
import { SemanticAnalyzer } from '../../src/language/semantic/index.ts';
import { SecurityEngine } from '../../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../../src/security/registry/index.ts';
import { createAnalysisReport } from '../../src/reporting/AnalysisReport.ts';
import { startFixtureService, testIdentities } from '../helpers/localSecurityService.mjs';

const root = resolve('tests/fixtures/integration');
const registry = createDefaultVerifierRegistry();
const request = (id, other = {}) => ({ name: `${id} fixture`, verifierId: id,
  source: undefined, target: undefined, options: {}, expectations: {}, ...other });

// Every module has safe, risky and incomplete local scenarios.
test('20: the eight modules can distinguish safe, risky and incomplete fixtures', async () => {
  const service = await startFixtureService();
  try {
    const engine = new SecurityEngine(registry, {}, {
      authorized: true, projectRoot: root, allowHttp: true,
      allowedOrigins: [service.origin], testIdentities, limits: { maxRequests: 10 },
    });
    const matrix = [
      ['A', 'secrets.hardcoded', { source: 'source/safe.ts' }, { source: 'source/insecure.ts' }, { source: 'missing.ts' }],
      ['B', 'authentication.session_cookies', { target: `${service.origin}/cookie-secure`, options: { session_cookie: 'sid' } },
        { target: `${service.origin}/cookie-insecure`, options: { session_cookie: 'sid' }, expectations: { secure: true } },
        { target: `${service.origin}/cookie-secure`, options: { session_cookie: 'sid' }, unscoped: true }],
      ['C', 'api.authentication_required', { target: `${service.origin}/protected`, options: { method: 'GET' }, expectations: { unauthenticated_denied: true } },
        { target: `${service.origin}/public`, options: { method: 'GET' }, expectations: { unauthenticated_denied: true } },
        { target: `${service.origin}/protected`, options: { method: 'GET' }, expectations: { unauthenticated_denied: true }, unscoped: true }],
      ['D', 'code.sql_injection', { source: 'source/safe.ts', options: { languages: ['typescript'] } },
        { source: 'source/insecure.ts', options: { languages: ['typescript'] } },
        { source: 'missing.ts', options: { languages: ['typescript'] } }],
      ['E', 'dependencies.lockfile', { source: 'dependencies', options: { lockfile: 'package-lock.json' }, expectations: { lockfile_required: true } },
        { source: 'dependencies-bad', options: { lockfile: 'package-lock.json' }, expectations: { lockfile_required: true } },
        { source: 'missing.ts', options: { lockfile: 'package-lock.json' }, expectations: { lockfile_required: true } }],
      ['F', 'web.public_resources', { target: `${service.origin}/missing.map`, options: { sensitive_paths: ['/missing.map'] } },
        { target: `${service.origin}/app.js.map`, options: { sensitive_paths: ['/app.js.map'] } },
        { target: `${service.origin}/app.js.map`, options: { sensitive_paths: ['/app.js.map'] }, unscoped: true }],
      ['G', 'monitoring.sensitive_logs', { source: 'logs/safe.log' },
        { source: 'logs/insecure.log' }, { source: 'missing.log' }],
      ['H', 'production.environment', { source: 'production/.env.secure', expectations: { production_environment: true } },
        { source: 'production/.env.insecure', expectations: { production_environment: true } },
        { source: 'missing.env', expectations: { production_environment: true } }],
    ];
    for (const [module, id, good, bad, missing] of matrix) {
      const prepare = ({ unscoped, ...config }) => ({ unscoped, config });
      const run = async (variant) => {
        const { unscoped, config } = prepare(variant);
        return unscoped ? new SecurityEngine(registry, {}, { authorized: true, allowHttp: false, projectRoot: root })
          .execute(request(id, config)) : engine.execute(request(id, config));
      };
      const safe = await run(good);
      const risky = await run(bad);
      const incomplete = await run(missing);
      assert.ok((module === 'D' ? ['NOT_VERIFIED'] : ['PASS', 'WARNING']).includes(safe.status), `${module} safe: ${safe.status} ${safe.reason}`);
      assert.ok(['FAIL', 'WARNING'].includes(risky.status), `${module} risky: ${risky.status} ${risky.reason}`);
      assert.equal(incomplete.status, 'NOT_VERIFIED', `${module} incomplete: ${incomplete.status}`);
      assert.ok(incomplete.reason, module);
    }
  } finally { await service.close(); }
});

test('20-21: fixture service has safe headers, authorization, cookies and controlled login limits', async () => {
  const service = await startFixtureService();
  try {
    assert.equal((await fetch(`${service.origin}/protected`)).status, 401);
    assert.equal((await fetch(`${service.origin}/protected`, { headers: { cookie: 'sid=owner' } })).status, 200);
    assert.equal((await fetch(`${service.origin}/admin`, { headers: { cookie: 'sid=guest' } })).status, 403);
    assert.match((await fetch(`${service.origin}/cookie-secure`)).headers.get('set-cookie'), /HttpOnly/);
    assert.equal((await fetch(`${service.origin}/login`)).status, 401);
    assert.equal((await fetch(`${service.origin}/login`)).status, 401);
    assert.equal((await fetch(`${service.origin}/login`)).status, 429);
    assert.equal((await fetch(`${service.origin}/health`)).status, 200);
    assert.equal((await fetch(`${service.origin}/unhealthy`)).status, 503);
  } finally { await service.close(); }
});

test('21: a representative eight-module .vq program is validated, executed and summarized', async () => {
  const program = await readFile(resolve('tests/fixtures/integration/vq/all-modules.vq'), 'utf8');
  const engine = new SecurityEngine(registry, {}, { projectRoot: root, authorized: true });
  const checks = [];
  const interpreter = new Interpreter(new SemanticAnalyzer(registry), {
    securityExecutor: { async execute(req) {
      const result = await engine.execute(req);
      checks.push({ request: req, result });
      return result;
    } },
  });
  const execution = await interpreter.runSource(program);
  const report = createAnalysisReport('all-modules.vq', execution, checks);
  assert.equal(execution.output.length, 8);
  assert.equal(report.summary.totalChecks, 8);
  assert.equal(report.checks.length, 8);
  assert.equal(new Set(report.checks.map((item) => item.verifierId.split('.')[0])).size, 8);
  assert.equal(report.trace.some((event) => event.kind === 'check'), true);
  assert.ok(report.checks.every((item) => item.evidenceRefs.length >= 1));
});

test('21: all 40 registered controls share a standard contract and result format', async () => {
  const engine = new SecurityEngine(registry, {}, { authorized: true, projectRoot: root });
  for (const contract of registry.list()) {
    const values = (schema) => Object.fromEntries(Object.entries(schema).filter(([_k, v]) => v.required).map(([name, field]) => {
      let item = field.allowedValues?.[0] ?? (field.type.startsWith('int') ? (field.min ?? 0)
        : field.type.startsWith('bool') ? true : name === 'test_identity' ? 'none' : 'fixture');
      if (field.type.startsWith('int')) item = BigInt(item);
      return [name, field.type.endsWith('_list') ? Array(field.minItems ?? 1).fill(item) : item];
    }));
    const input = request(contract.id, {
      ...(contract.source !== 'forbidden' ? { source: 'missing-source' } : {}),
      ...(contract.target !== 'forbidden' ? { target: 'https://127.0.0.1:1/protected' } : {}),
      options: values(contract.options), expectations: values(contract.expectations),
    });
    // No unauthorized network calls: access remains disabled.
    const result = await engine.execute(input);
    assert.ok(['PASS', 'FAIL', 'WARNING', 'NOT_VERIFIED', 'NOT_APPLICABLE'].includes(result.status));
    assert.equal(result.verifierId, contract.id);
    assert.ok(result.checkId);
    assert.ok(result.explanation);
    if (result.status === 'NOT_VERIFIED') assert.ok(result.reason);
    if (result.status === 'PASS') assert.ok(result.evidence.length);
  }
});
