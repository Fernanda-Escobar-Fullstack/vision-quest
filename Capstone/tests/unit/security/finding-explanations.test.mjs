import assert from 'node:assert/strict';
import test from 'node:test';
import { explainGeneratedFinding, explainSecurityCheck } from '../../../src/security/engine/FindingExplanations.ts';
import { safeFindingNote } from '../../../src/security/engine/EvidenceNotes.ts';

const verifiers = [
  ['secrets.hardcoded', 'credentials'],
  ['authentication.session_cookies', 'session'],
  ['api.object_access', 'authorization'],
  ['code.sql_injection', 'untrusted input'],
  ['dependencies.vulnerabilities', 'dependencies'],
  ['web.security_headers', 'browser'],
  ['monitoring.security_logs', 'detection'],
  ['production.backup', 'restoration'],
];

test('all eight modules explain a confirmed policy failure and its risk', () => {
  for (const [verifierId, riskWord] of verifiers) {
    const explanation = explainSecurityCheck(verifierId, 'FAIL');
    assert.match(explanation, /confirmed that observed evidence does not satisfy/);
    assert.match(explanation.toLowerCase(), new RegExp(riskWord));
    assert.ok(explanation.length > 120, `${verifierId} explanation should be substantive`);
  }
});

test('warning and incomplete explanations do not claim a confirmed vulnerability', () => {
  const warning = explainSecurityCheck('code.xss', 'WARNING');
  assert.match(warning, /suspicious indicators/);
  assert.match(warning, /does not confirm an exploitable vulnerability/);
  const incomplete = explainSecurityCheck('web.tls', 'NOT_VERIFIED', 'MISSING_TEST_SERVICE');
  assert.match(incomplete, /could not reach a security conclusion/);
  assert.match(incomplete, /does not show that the control passed or failed/);
  assert.match(incomplete, /missing test service/);
});

test('generated JSON finding text distinguishes confirmed and suspected observations', () => {
  const confirmed = explainGeneratedFinding('api.authorization', 'FAIL', 2n);
  const suspected = explainGeneratedFinding('code.sql_injection', 'WARNING', 1n);
  assert.match(confirmed, /control failure is confirmed/);
  assert.match(confirmed, /exploitation is not established/);
  assert.match(suspected, /suspicious observation/);
  assert.match(suspected, /does not confirm exploitation/);
  assert.equal(safeFindingNote(confirmed), confirmed);
  assert.equal(safeFindingNote(suspected), suspected);
});

test('pass explanation remains scoped and makes no universal safety claim', () => {
  const explanation = explainSecurityCheck('secrets.scan', 'PASS');
  assert.match(explanation, /in the inspected scope/);
  assert.doesNotMatch(explanation, /application is secure/i);
});
