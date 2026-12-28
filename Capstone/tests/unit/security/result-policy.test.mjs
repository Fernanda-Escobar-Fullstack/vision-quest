import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeSecurityResult } from '../../../src/security/engine/ResultPolicy.ts';
import { SecurityEngine } from '../../../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';

const req = { name: 'test check', verifierId: 'secrets.hardcoded', source: '.', options: {}, expectations: {} };
const result = (status, evidence = []) => ({ id: req.verifierId, status, findings_count: 0n,
  severity: null, evidence });
const scoped = [{ kind: 'file-scan', note: 'Read 1 authorized project file(s), up to 30 bytes.' }];

test('17: normalization includes identifiers, execution status, explanation and evidence references', () => {
  const item = normalizeSecurityResult(req, { ...result('PASS', ['Reviewed 4 authorized files; no exposed credentials']), observations: { exposed_secrets: 0n } }, 'PASS', undefined, scoped);
  assert.equal(item.status, 'PASS');
  assert.equal(item.checkId, 'test check');
  assert.equal(item.verifierId, req.verifierId);
  assert.equal(item.executionStatus, 'COMPLETED');
  assert.match(item.explanation, /completed with sufficient evidence/);
  assert.match(item.explanation, /inspected scope/);
  assert.deepEqual(item.evidenceRefs, ['evidence:1', 'evidence:2']);
  assert.deepEqual(item.findings, []);
  assert.ok(Object.isFrozen(item));
});

test('17: PASS and FAIL cannot rely on empty or generic evidence', () => {
  for (const status of ['PASS', 'FAIL', 'WARNING']) {
    assert.equal(normalizeSecurityResult(req, result(status, [])).status, 'NOT_VERIFIED');
    assert.equal(normalizeSecurityResult(req, result(status, ['success'])).reason, 'INSUFFICIENT_EVIDENCE');
  }
});

test('17: FAIL requires observations; WARNING shows review limitations', () => {
  const failed = normalizeSecurityResult(req, { ...result('FAIL', ['Observed unauthenticated access where denied']),
    findings_count: 2n, severity: 'HIGH', observations: { exposed_secrets: 2n } }, 'FAIL', undefined, scoped);
  assert.equal(failed.status, 'FAIL');
  assert.equal(failed.findings.length, 1); // One summary, not two invented vulnerabilities.
  assert.equal(failed.findings[0].severity, 'HIGH');
  const warned = normalizeSecurityResult(req, result('WARNING', ['Potential unsafe source pattern at file.ts:2']), 'WARNING', undefined, scoped);
  assert.equal(warned.status, 'WARNING');
  assert.ok(warned.limitations.length > 0);
});

test('17: NOT_APPLICABLE needs an explicit justification', () => {
  const unknown = normalizeSecurityResult(req, result('NOT_APPLICABLE', ['Skipped because of configuration']));
  assert.equal(unknown.status, 'NOT_VERIFIED');
  const justified = normalizeSecurityResult(req, { ...result('NOT_APPLICABLE', ['Control only applies to mobile clients']),
    reason: 'CONTROL_NOT_APPLICABLE' }, 'NOT_APPLICABLE', undefined, scoped);
  assert.equal(justified.status, 'NOT_APPLICABLE');
  assert.equal(justified.executionStatus, 'SKIPPED');
});

test('17: a real engine does not turn missing evidence into PASS', async () => {
  const registry = createDefaultVerifierRegistry();
  const engine = new SecurityEngine(registry, {
    'secrets.hardcoded': { execute: () => result('PASS') },
  }, { projectRoot: '.' });
  const item = await engine.execute(req);
  assert.equal(item.status, 'NOT_VERIFIED');
  assert.equal(item.reason, 'INCOMPLETE_RESULT');
  assert.equal(item.executionStatus, 'INCOMPLETE');
});
