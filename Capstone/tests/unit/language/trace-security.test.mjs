import assert from 'node:assert/strict';
import test from 'node:test';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { RuntimeError } from '../../../src/language/runtime/RuntimeEnvironment.ts';
import { SemanticAnalyzer, SemanticAnalysisError } from '../../../src/language/semantic/index.ts';
import { SecurityEngine, SecurityEngineError } from '../../../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';

function interpreter(adapters = {}, engineOptions = {}, limits) {
  const registry = createDefaultVerifierRegistry();
  return new Interpreter(new SemanticAnalyzer(registry), {
    securityExecutor: new SecurityEngine(registry, adapters, engineOptions),
    ...(limits ? { limits } : {}),
  });
}

const codeCheck = `
  let threshold = 0;
  let result = check "code-review" {
    use code.static_analysis;
    source "./src";
    options { languages: ["typescript"]; }
    expect { critical_findings: threshold; }
  };
`;

function report(status, observations, evidence = ['reviewed the requested files']) {
  return { id: 'review-1', status, findings_count: 0n, severity: null, evidence, observations };
}

test('trace records ordered declarations, conditions, iterations, updates, prints and assertions', async () => {
  const result = await interpreter().runSource(`
    let count = 2;
    while (count > 0) {
      if (count == 2) { print(count); }
      count = count - 1;
    }
    assert(count == 0);
  `);
  assert.deepEqual(result.output, ['2']);
  assert.deepEqual(result.trace.map((event) => event.kind), [
    'declare', 'condition', 'iteration', 'condition', 'print', 'assign',
    'condition', 'iteration', 'condition', 'assign', 'condition', 'assert',
  ]);
  assert.deepEqual(result.trace.map((event) => event.sequence), Array.from({ length: 12 }, (_, i) => i + 1));
  assert.equal(result.trace[0].variables.count, '2');
  assert.equal(result.trace[5].variables.count, '1');
  assert.equal(result.trace[9].variables.count, '0');
  assert.equal(result.trace[10].detail, 'while = false');
  assert.ok(Object.isFrozen(result.trace[5].variables));
});

test('trace shows block variable changes but not values after leaving the scope', async () => {
  const result = await interpreter().runSource(`
    let outer = 1;
    if (true) { let inner = 5; outer = inner + 1; }
    print(outer);
  `);
  assert.equal(result.trace.find((item) => item.kind === 'declare' && item.detail.startsWith('inner')).variables.inner, '5');
  assert.equal(result.trace.at(-1).variables.inner, undefined);
  assert.equal(result.trace.at(-1).variables.outer, '6');
});

test('trace redacts string values, printed secrets, list values and result evidence', async () => {
  const secret = 'super-secret-token-0123';
  const results = await interpreter({
    'code.static_analysis': { execute: () => ({
      ...report('PASS', { critical_findings: 0n }, [secret]),
    }) },
  }).runSource(`
    let secret = "${secret}";
    print(secret);
    ${codeCheck}
    print(result.status);
  `);
  assert.equal(results.output[0], secret); // print output follows the language semantics.
  assert.equal(results.variables.secret, secret);
  assert.equal(results.variables.result.status, 'NOT_VERIFIED');
  assert.deepEqual(results.trace.filter((event) => event.kind.startsWith('check')).map((item) => item.kind), [
    'check-start', 'check',
  ]);
  assert.equal(results.trace.find((item) => item.kind === 'declare').variables.secret, '[REDACTED:string]');
  assert.equal(results.trace.find((item) => item.kind === 'declare' && item.detail.startsWith('result')).variables.result, 'SecurityCheckResult(status=NOT_VERIFIED, findings=0)');
  assert.ok(!JSON.stringify(results.trace).includes(secret));
  assert.ok(!JSON.stringify(results.trace).includes('./src'));
  assert.ok(!JSON.stringify(results.trace).includes('typescript'));
});

test('failed assertions are present in the error trace', async () => {
  await assert.rejects(() => interpreter().runSource('let counter = 1; assert(counter == 0);'), (error) => {
    assert.ok(error instanceof RuntimeError);
    assert.equal(error.code, 'ASSERTION_FAILED');
    assert.equal(error.trace.at(-1).kind, 'assert');
    assert.equal(error.trace.at(-1).detail, 'failed');
    assert.equal(error.trace.at(-1).variables.counter, '1');
    return true;
  });
});

test('a real verifier adapter receives use/source/options/expect and the result works in assertions', async () => {
  const calls = [];
  const results = await interpreter({
    'code.static_analysis': { execute: (request, contract) => {
      calls.push([request, contract]);
      return report('PASS', { critical_findings: 0n });
    } },
  }).runSource(`${codeCheck}
    if (result.status == "NOT_VERIFIED") { print(result.findings_count); }
    assert(result.status == "NOT_VERIFIED");
    print(result.id);
  `);
  assert.deepEqual(results.output, ['0', 'review-1']);
  assert.equal(calls[0][0].verifierId, 'code.static_analysis');
  assert.equal(calls[0][0].source, './src');
  assert.deepEqual(calls[0][0].options.languages, ['typescript']);
  assert.equal(calls[0][0].expectations.critical_findings, 0n);
  assert.equal(calls[0][1].id, 'code.static_analysis');
  assert.deepEqual(results.trace.filter((item) => item.kind === 'check-start' || item.kind === 'check').map((item) => item.kind), ['check-start', 'check']);
  assert.equal('observations' in results.variables.result, false);
});

test('missing observations downgrade adapter PASS to NOT_VERIFIED', async () => {
  const result = await interpreter({
    'code.static_analysis': { execute: () => report('PASS') },
  }).runSource(`${codeCheck}
print(result.status);
`);
  assert.deepEqual(result.output, ['NOT_VERIFIED']);
  assert.equal(result.variables.result.status, 'NOT_VERIFIED');
});

test('a policy violation changes the security result to FAIL', async () => {
  const result = await interpreter({
    'code.static_analysis': { execute: () => report('PASS', { critical_findings: 2n }) },
  }).runSource(`${codeCheck}
print(result.status);
`);
  assert.deepEqual(result.output, ['NOT_VERIFIED']);
  assert.equal(result.trace.find((e) => e.kind === 'check').detail, 'code.static_analysis: NOT_VERIFIED');
});

test('security result assertions fail after an unsatisfied policy', async () => {
  await assert.rejects(() => interpreter({
    'code.static_analysis': { execute: () => report('PASS', { critical_findings: 3n }) },
  }).runSource(`${codeCheck}
assert(result.status == "PASS");`), (error) =>
    error.code === 'ASSERTION_FAILED' && error.trace.at(-1).kind === 'assert');
});

test('runtime validates identifier-based option bounds and expectations', async () => {
  let called = false;
  const adapter = { execute() { called = true; return report('PASS', { critical_findings: 0n }); } };
  await assert.rejects(() => interpreter({ 'code.static_analysis': adapter }).runSource(`
    let threshold = -1;
    let result = check "code" {
      use code.static_analysis;
      source "./src";
      options { languages: ["typescript"]; }
      expect { critical_findings: threshold; }
    };
  `), (error) => {
    assert.equal(error.code, 'INVALID_SECURITY_CONFIGURATION');
    assert.equal(error.trace.at(-1).kind, 'check-error');
    return true;
  });
  assert.equal(called, false);
});

test('missing project scope returns NOT_VERIFIED with a supported reason', async () => {
  const result = await interpreter().runSource(codeCheck);
  assert.equal(result.variables.result.status, 'NOT_VERIFIED');
  assert.equal(result.variables.result.reason, 'PROJECT_ROOT_REQUIRED');
  assert.deepEqual(result.trace.filter((event) => event.kind.startsWith('check')).map((event) => event.kind),
    ['check-start', 'check']);
});

test('incomplete verifier results are NOT_VERIFIED, never PASS', async () => {
  const result = await interpreter({
    'code.static_analysis': { execute: () => ({ status: 'PASS', id: 'broken', evidence: [] }) },
  }).runSource(codeCheck);
  assert.equal(result.variables.result.status, 'NOT_VERIFIED');
  assert.equal(result.variables.result.reason, 'INCOMPLETE_RESULT');
});

test('adapter failures stay isolated and never disclose secrets in trace', async () => {
  const secret = 'private-api-key-secret';
  const result = await interpreter({
    'code.static_analysis': { execute() { throw Error(`Unexpected ${secret}`); } },
  }).runSource(codeCheck);
  assert.equal(result.variables.result.status, 'NOT_VERIFIED');
  assert.equal(result.variables.result.reason, 'ADAPTER_ERROR');
  assert.ok(!JSON.stringify(result.trace).includes(secret));
});

test('authorization is required before an endpoint verifier can execute', async () => {
  let called = false;
  const source = `let result = check "https" {
    use web.https;
    target "https://example.test";
    expect { https_required: true; }
  };`;
  const adapter = { execute() { called = true; return report('PASS', { https_required: true }); } };
  await assert.rejects(() => interpreter({ 'web.https': adapter }).runSource(source),
    (error) => error.code === 'AUTHORIZATION_REQUIRED' && error.trace.at(-1).kind === 'check-error');
  assert.equal(called, false);
  const result = await interpreter({ 'web.https': adapter }, { authorized: true }).runSource(source);
  assert.equal(result.variables.result.status, 'NOT_VERIFIED');
  assert.equal(called, true);
});

test('an unknown verifier fails semantic analysis before invoking any adapter', async () => {
  await assert.rejects(() => interpreter().runSource('let result = check "bad" { use unknown.missing; };'),
    (error) => error instanceof SemanticAnalysisError &&
      error.diagnostics.some((diagnostic) => diagnostic.code === 'UNKNOWN_VERIFIER'));
});

test('SecurityEngine independently rejects unknown verifier references', async () => {
  const engine = new SecurityEngine(createDefaultVerifierRegistry(), {});
  await assert.rejects(() => engine.execute({
    name: 'bad', verifierId: 'unknown.missing', options: {}, expectations: {},
  }), (error) => error instanceof SecurityEngineError && error.code === 'UNREGISTERED_VERIFIER');
});

test('numeric minimum expectations use explicit metadata independent of descriptions', async () => {
 const {ExpectationEvaluator}=await import('../../../src/security/engine/ExpectationEvaluator.ts');
 const {SecurityRequestValidator}=await import('../../../src/security/engine/SecurityRequestValidator.ts');
 const field={type:'int',description:'Required evidence age',required:false,min:0,comparison:'minimum'};
 const evaluator=new ExpectationEvaluator(new SecurityRequestValidator());
 const request={expectations:{days:30n}};
 const result={status:'PASS',observations:{days:10n}};
 assert.equal(evaluator.evaluate(request,result,{expectations:{days:field}}).status,'FAIL');
 assert.equal(evaluator.evaluate(request,{...result,observations:{days:40n}},{expectations:{days:field}}).status,'PASS');
});
