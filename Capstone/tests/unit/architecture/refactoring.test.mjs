import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_VERIFIER_CONTRACTS } from '../../../src/security/contracts/defaultVerifierContracts.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { SecurityEngineError as EngineError } from '../../../src/security/engine/SecurityEngine.ts';
import { SecurityEngineError as SharedError } from '../../../src/language/runtime/SecurityCheckError.ts';
import { VerificationContext, VerificationUnavailable } from '../../../src/security/engine/VerificationContext.ts';
import { VerificationUnavailable as SharedUnavailable } from '../../../src/security/engine/VerificationErrors.ts';
import { SecurityRequestValidator } from '../../../src/security/engine/SecurityRequestValidator.ts';
import { ExpectationEvaluator } from '../../../src/security/engine/ExpectationEvaluator.ts';
import { EvidenceRedactor } from '../../../src/security/engine/EvidenceRedactor.ts';
import { argumentsFor, localOrigin } from '../../../src/cli/CliArguments.ts';
import { RuntimeEnvironment } from '../../../src/language/runtime/RuntimeEnvironment.ts';

const request = Object.freeze({
  name: 'example', verifierId: 'secrets.hardcoded', source: '.', options: {}, expectations: {},
});

// Locks down the exact original schema as a regression reference.
test('refactor: all 40 verifier contracts match the consolidated catalogue snapshot', async () => {
  const expected = JSON.parse(await readFile('tests/fixtures/contracts/default-verifier-contracts.json', 'utf8'));
  assert.equal(DEFAULT_VERIFIER_CONTRACTS.length, 40);
  assert.deepEqual(DEFAULT_VERIFIER_CONTRACTS, expected);
  assert.ok(Object.isFrozen(DEFAULT_VERIFIER_CONTRACTS));
  const registry = createDefaultVerifierRegistry();
  for (const contract of DEFAULT_VERIFIER_CONTRACTS) {
    assert.strictEqual(registry.get(contract.module, contract.name), contract);
  }
});

// Public exception exports retain their constructor identity after decoupling.
test('refactor: shared errors preserve the previous public constructor identity', () => {
  assert.strictEqual(EngineError, SharedError);
  assert.strictEqual(VerificationUnavailable, SharedUnavailable);
  const error = new EngineError('UNREGISTERED_VERIFIER', 'Verifier is not registered');
  assert.equal(error.code, 'UNREGISTERED_VERIFIER');
  assert.equal(error.name, 'SecurityEngineError');
});

// Runtime validation rejects the same invalid requests and schema values.
test('refactor: extracted input validator keeps the original failure messages', () => {
  const validator = new SecurityRequestValidator();
  const contract = DEFAULT_VERIFIER_CONTRACTS.find(({ id }) => id === 'secrets.hardcoded');
  assert.ok(contract);
  assert.throws(() => validator.validateRequest({ ...request, name: '   ' }, contract),
    { code: 'INVALID_SECURITY_CONFIGURATION', message: 'A check name is required' });
  assert.throws(() => validator.validateRequest({ ...request, source: '' }, contract),
    { code: 'INVALID_SECURITY_CONFIGURATION', message: 'Missing source' });
  assert.throws(() => validator.validateRequest({ ...request, options: { unsupported: true } }, contract),
    { code: 'INVALID_SECURITY_CONFIGURATION', message: "Invalid options field 'unsupported'" });
});

// Policy comparisons preserve bounded integers, TLS ordering and exact lists.
test('refactor: policy comparison logic remains equivalent', () => {
  const validator = new SecurityRequestValidator();
  const evaluator = new ExpectationEvaluator(validator);
  const schema = {
    maxCount: { type: 'int', description: 'Maximum permitted count', comparison: 'maximum', required: false },
    minCount: { type: 'int', description: 'Minimum required count', comparison: 'minimum', required: false },
    minTls: { type: 'string', description: 'Minimum TLS version', comparison: 'minimum', required: false },
    roles: { type: 'string_list', description: 'Required roles', required: false },
  };
  const contract = { expectations: schema };
  const input = { ...request, expectations: { maxCount: 2n, minCount: 4n, minTls: 'TLSv1.2', roles: ['admin'] } };
  const observation = { maxCount: 3n, minCount: 5n, minTls: 'TLSv1.3', roles: ['admin'] };
  const result = { id: request.verifierId, status: 'PASS', observations: observation,
    findings_count: 0n, severity: null, evidence: ['Real observation'] };
  const evaluated = evaluator.evaluate(input, result, contract);
  assert.equal(evaluated.status, 'FAIL');
  assert.deepEqual(evaluated.policyEvidence, ["Policy field 'maxCount' was not satisfied"]);
  assert.equal(evaluator.evaluate(input, { ...result, status: 'NOT_VERIFIED' }, contract).status, 'NOT_VERIFIED');
});

// Sensitive test identities are removed without modifying the caller's input.
test('refactor: evidence redaction hides configured credentials', () => {
  const redactor = new EvidenceRedactor({ testIdentities: { admin: { username: 'tester', password: 'very_private' } } });
  const input = 'token: hello password=secret login very_private';
  assert.equal(redactor.redactEvidence(input), 'token=[REDACTED] password=[REDACTED] login [REDACTED]');
  assert.ok(input.includes('very_private'));
});

// CLI parsing is independent of business execution while retaining messages.
test('refactor: parsed CLI flags and safe local origins are unchanged', () => {
  const parsed = argumentsFor(['run', 'input.vq', '--allow-origin', 'http://localhost:4000', '--allow-origin', 'http://127.0.0.1:4001']);
  assert.deepEqual(parsed.flags.get('--allow-origin'), ['http://localhost:4000', 'http://127.0.0.1:4001']);
  assert.equal(localOrigin('http://localhost:4000'), 'http://localhost:4000');
  assert.throws(() => localOrigin('http://example.com'), /Only local HTTP\/HTTPS origins are allowed/);
  assert.throws(() => argumentsFor(['report', 'id', '--trace']), /Unknown option: --trace/);
  assert.throws(() => argumentsFor(['run', 'input.vq', '--steps']), /Missing value for --steps/);
});

// The extracted file reader preserves scope, counters, ordering and safe exclusions.
test('refactor: file reader respects project boundaries and reports real observations', async () => {
  const root = await mkdtemp(join(tmpdir(), 'vq-refactor-files-'));
  try {
    await mkdir(join(root, 'src'));
    await writeFile(join(root, 'src', 'a.txt'), 'hello');
    await writeFile(join(root, 'src', 'b.bin'), Buffer.from([0, 1, 2]));
    await symlink(join(root, 'src', 'a.txt'), join(root, 'src', 'linked'));
    const context = new VerificationContext(request, 'files', { projectRoot: root }, new AbortController().signal);
    const files = await context.projectFiles('src');
    assert.deepEqual(files, [{ path: 'src/a.txt', content: 'hello' }]);
    const evidence = context.evidenceSummary();
    assert.equal(evidence.length, 1);
    assert.match(evidence[0].note, /Read 2 authorized project file\(s\)/);
    await assert.rejects(() => context.projectFiles('../'),
      (error) => error instanceof VerificationUnavailable && error.reason === 'OUT_OF_SCOPE');
    const restricted = new VerificationContext(request, 'files', { projectRoot: root, limits: { maxFiles: 1 } }, new AbortController().signal);
    await assert.rejects(() => restricted.projectFiles('src'),
      (error) => error instanceof VerificationUnavailable && error.reason === 'SCAN_LIMIT');
    const networkOnly = new VerificationContext(request, 'http', { projectRoot: root }, new AbortController().signal);
    await assert.rejects(() => networkOnly.projectFiles('src'),
      (error) => error instanceof VerificationUnavailable && error.reason === 'OUT_OF_SCOPE');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

// Separate trace storage still reports redacted values in the correct order.
test('refactor: execution traces keep their sequences and secret redaction', () => {
  const env = new RuntimeEnvironment('test.vq');
  const span = { start: { line: 1, column: 1, offset: 0 }, end: { line: 1, column: 2, offset: 1 } };
  env.declare('secret', 'abc123', span);
  env.assign('secret', 'changed', span);
  const result = env.finish();
  assert.deepEqual(result.trace.map(({ sequence }) => sequence), [1, 2]);
  assert.equal(result.trace[0].variables.secret, '[REDACTED:string]');
  assert.equal(result.trace[1].variables.secret, '[REDACTED:string]');
  assert.ok(Object.isFrozen(result.trace));
});
