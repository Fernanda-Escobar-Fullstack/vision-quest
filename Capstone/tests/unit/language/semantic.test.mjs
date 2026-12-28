import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer, SemanticAnalysisError } from '../../../src/language/semantic/index.ts';
import { Interpreter } from '../../../src/language/interpreter/Interpreter.ts';
import { RuntimeError } from '../../../src/language/runtime/RuntimeEnvironment.ts';
import { createDefaultVerifierRegistry, VerifierRegistry, DEFAULT_VERIFIER_CONTRACTS } from '../../../src/security/registry/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());

function analyze(source, sourceName = 'semantic.vq') {
  return analyzer.analyze(parseSource(source, sourceName), sourceName);
}

function errorCodes(source) {
  return analyze(source).diagnostics.map((diagnostic) => diagnostic.code);
}

test('registers all 40 verifier contracts across the eight security families', () => {
  const registry = createDefaultVerifierRegistry();

  assert.equal(registry.size, 40);
  assert.equal(registry.list().length, 40);
  assert.ok(registry.has('authentication', 'rate_limit'));
  assert.ok(registry.has('secrets', 'hardcoded'));
  assert.ok(registry.has('production', 'environment'));
  assert.equal(registry.get('authentication', 'rate_limit').implementationStatus, 'implemented');

  const profilePaths = {
    secrets: '../../../src/security/modules/a-secrets/secrets.ebnf',
    authentication: '../../../src/security/modules/b-authentication/authentication.ebnf',
    api: '../../../src/security/modules/c-api/api.ebnf',
    code: '../../../src/security/modules/d-code/code.ebnf',
    dependencies: '../../../src/security/modules/e-dependencies/dependencies.ebnf',
    web: '../../../src/security/modules/f-web/web.ebnf',
    monitoring: '../../../src/security/modules/g-monitoring/monitoring.ebnf',
    production: '../../../src/security/modules/h-production/production.ebnf',
  };
  const profiles = Object.fromEntries(
    Object.entries(profilePaths).map(([module, path]) => [
      module,
      readFileSync(new URL(path, import.meta.url), 'utf8'),
    ]),
  );

  for (const contract of DEFAULT_VERIFIER_CONTRACTS) {
    const profile = profiles[contract.module];
    assert.ok(profile.includes(`"${contract.name}"`), `Missing ${contract.id} in EBNF`);
    for (const field of Object.keys(contract.options)) {
      assert.ok(profile.includes(`"${field}"`), `Missing ${contract.id} option ${field} in EBNF`);
    }
    for (const field of Object.keys(contract.expectations)) {
      assert.ok(profile.includes(`"${field}"`), `Missing ${contract.id} expectation ${field} in EBNF`);
    }
  }

  assert.throws(
    () => new VerifierRegistry([DEFAULT_VERIFIER_CONTRACTS[0], DEFAULT_VERIFIER_CONTRACTS[0]]),
    /Duplicate verifier registration/,
  );
});

test('infers primitive and security result variable types', () => {
  const result = analyze(`
    let attempts = 3;
    let enabled = true;
    let label = "login";
    let checkResult = check "secret-scan" {
      use secrets.hardcoded;
      source "./src";
    };
    let count = checkResult.findings_count;
  `);

  assert.equal(result.isValid, true);
  assert.deepEqual(result.variableTypes, {
    attempts: 'int',
    enabled: 'bool',
    label: 'string',
    checkResult: 'SecurityCheckResult',
    count: 'int',
  });
});

test('accepts arithmetic, comparison, logical operators and boolean conditions', () => {
  const result = analyze(`
    let attempts = 3;
    let enabled = true;
    let accepted = enabled && attempts * 2 >= 4;
    if (accepted) {
      print("accepted");
    } else {
      assert(false == true);
    }
  `);

  assert.equal(result.isValid, true);
  assert.deepEqual(result.diagnostics, []);
});

test('reports duplicate declarations in the same scope', () => {
  assert.ok(errorCodes('let item = 1; let item = 2;').includes('DUPLICATE_VARIABLE'));
});

test('allows nested lexical shadowing without leaking block declarations', () => {
  const valid = analyze(`
    let item = 1;
    if (true) {
      let item = "nested";
      print(item);
    }
    print(item);
  `);
  assert.equal(valid.isValid, true);

  const invalid = analyze(`
    if (true) {
      let hidden = 1;
    }
    print(hidden);
  `);
  assert.ok(invalid.diagnostics.some((diagnostic) => diagnostic.code === 'UNDEFINED_IDENTIFIER'));
});

test('reports undefined identifiers in expressions and assignments', () => {
  const result = analyze('let total = missing + 1; other = total;');

  assert.equal(result.diagnostics.filter((diagnostic) => diagnostic.code === 'UNDEFINED_IDENTIFIER').length, 2);
});

test('rejects incompatible assignments and invalid arithmetic operators', () => {
  const result = analyze(`
    let count = 1;
    count = "one";
    let invalid = 1 + "one";
  `);

  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'TYPE_MISMATCH'));
  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_OPERATOR'));
});

test('requires boolean conditions and assertions', () => {
  const result = analyze(`
    if (1) {}
    while ("true") {}
    assert(3);
  `);

  assert.equal(result.diagnostics.filter((diagnostic) => diagnostic.code === 'INVALID_CONDITION').length, 3);
});

test('allows supported result properties only on SecurityCheckResult values', () => {
  const valid = analyze(`
    let result = check "secrets" {
      use secrets.hardcoded;
      source "./src";
    };
    print(result.id);
    print(result.status);
    print(result.findings_count);
    print(result.severity);
    print(result.evidence);
    let severity = result.severity;
    let isHigh = severity == "HIGH";
    let evidence = result.evidence;
  `);
  assert.equal(valid.isValid, true);
  assert.equal(valid.variableTypes.severity, 'nullable_string');
  assert.equal(valid.variableTypes.evidence, 'EvidenceList');

  const invalid = analyze('let count = 3; print(count.status);');
  assert.ok(invalid.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_RESULT_ACCESS'));
});

test('validates registered verifier references and required input clauses', () => {
  const unknown = analyze(`
    let result = check "unknown" {
      use secrets.not_registered;
      source "./src";
    };
  `);
  assert.ok(unknown.diagnostics.some((diagnostic) => diagnostic.code === 'UNKNOWN_VERIFIER'));

  const missingSource = analyze(`
    let result = check "missing-source" {
      use secrets.hardcoded;
    };
  `);
  assert.ok(missingSource.diagnostics.some((diagnostic) => diagnostic.code === 'MISSING_REQUIRED_CLAUSE'));
});

test('still checks referenced variables when the verifier ID is unknown', () => {
  const result = analyze(`
    let checkResult = check "unknown" {
      use unknown.verifier;
      source "./src";
      options {
        unknown_setting: missingValue;
      }
    };
  `);

  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'UNKNOWN_VERIFIER'));
  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'UNDEFINED_IDENTIFIER'));
});

test('requires exactly one use clause and rejects duplicate clauses', () => {
  const result = analyze(`
    let result = check "duplicates" {
      use secrets.hardcoded;
      use secrets.hardcoded;
      source "./src";
      source "./other";
      options {}
      options {}
    };
  `);

  assert.ok(result.diagnostics.filter((diagnostic) => diagnostic.code === 'DUPLICATE_CLAUSE').length >= 3);
});

test('validates required verifier options and expectation fields', () => {
  const result = analyze(`
    let result = check "login" {
      use authentication.rate_limit;
      source "./backend/src/auth";
      target "http://localhost:3000/login";
      options {
        method: "POST";
        username_field: "email";
        password_field: "password";
      }
      expect {
        protection_enabled: true;
      }
    };
  `);

  const missingFields = result.diagnostics
    .filter((diagnostic) => diagnostic.code === 'MISSING_REQUIRED_CONFIG_FIELD')
    .map((diagnostic) => diagnostic.message);

  assert.ok(missingFields.some((message) => message.includes('test_identity')));
  assert.ok(missingFields.some((message) => message.includes('max_attempts')));
  assert.ok(missingFields.some((message) => message.includes('window_seconds')));
  assert.ok(missingFields.some((message) => message.includes('blocked_after_limit')));
});

test('validates option names, expectation names and their types', () => {
  const result = analyze(`
    let result = check "code" {
      use code.static_analysis;
      source "./src";
      options {
        languages: ["typescript"];
        made_up_option: true;
      }
      expect {
        critical_findings: "zero";
      }
    };
  `);

  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'UNKNOWN_CONFIG_FIELD'));
  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_CONFIG_TYPE'));
});

test('validates list element types and referenced configuration variables', () => {
  const valid = analyze(`
    let language = "typescript";
    let result = check "code" {
      use code.static_analysis;
      source "./src";
      options {
        languages: [language, "javascript"];
      }
    };
  `);
  assert.equal(valid.isValid, true);

  const invalid = analyze(`
    let result = check "code" {
      use code.static_analysis;
      source "./src";
      options {
        languages: ["typescript", 5];
      }
    };
  `);
  assert.ok(invalid.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_CONFIG_TYPE'));
});

test('validates enum values, integer bounds and non-empty list constraints', () => {
  const result = analyze(`
    let result = check "login" {
      use authentication.rate_limit;
      source "./backend/src/auth";
      target "http://localhost:3000/login";
      options {
        method: "TRACE";
        username_field: "email";
        password_field: "password";
        test_identity: "test-user";
        max_attempts: 0;
        window_seconds: 60;
      }
      expect {
        protection_enabled: true;
        blocked_after_limit: true;
      }
    };
  `);

  assert.ok(result.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_CONFIG_VALUE'));
});

test('rejects invalid target schemes and embedded target credentials', () => {
  const invalidScheme = analyze(`
    let result = check "web" {
      use web.https;
      target "ftp://example.test";
    };
  `);
  assert.ok(invalidScheme.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_TARGET_URL'));

  const embeddedCredentials = analyze(`
    let result = check "web" {
      use web.https;
      target "https://user:password@example.test";
    };
  `);
  assert.ok(embeddedCredentials.diagnostics.some((diagnostic) => diagnostic.code === 'INVALID_TARGET_URL'));
});

test('retired evidence-only contracts are rejected without adding implicit inputs', () => {
  const result = analyze(`
    let encryption = check "storage-encryption" {
      use api.encryption_at_rest;
      options {
        evidence_ref: "storage-encryption-review";
      }
      expect {
        encrypted_at_rest: true;
      }
    };
  `);

  assert.equal(result.isValid, false);
  assert.ok(result.diagnostics.some(item => item.code === 'UNKNOWN_VERIFIER'));
});

test('validates source-or-target verifier input requirements', () => {
  const missing = analyze(`
    let result = check "token" {
      use authentication.token_security;
    };
  `);
  assert.ok(missing.diagnostics.some((diagnostic) => diagnostic.code === 'MISSING_REQUIRED_CLAUSE'));

  const valid = analyze(`
    let result = check "token" {
      use authentication.token_security;
      source "./src";
    };
  `);
  assert.equal(valid.isValid, true);
});

test('reports diagnostics with source names and precise AST locations', () => {
  const result = analyze('print(notDeclared);', 'example.vq');
  const diagnostic = result.diagnostics[0];

  assert.equal(diagnostic.sourceName, 'example.vq');
  assert.equal(diagnostic.span.start.line, 1);
  assert.equal(diagnostic.span.start.column, 7);
});

test('assertValid throws a structured error when semantic diagnostics exist', () => {
  const program = parseSource('let value = missing;');
  assert.throws(
    () => analyzer.assertValid(program, 'invalid.vq'),
    (error) => {
      assert.ok(error instanceof SemanticAnalysisError);
      assert.equal(error.diagnostics[0].code, 'UNDEFINED_IDENTIFIER');
      assert.match(error.message, /invalid\.vq:1:13/);
      return true;
    },
  );
});

// Functionality 5: run real AST programs and check their output.
function createInterpreter(options = {}) {
  return new Interpreter(new SemanticAnalyzer(createDefaultVerifierRegistry()), options);
}

test('interpreter runs the existing basic .vq fixture and records updates', async () => {
  const source = readFileSync(new URL('../../fixtures/language/valid/basic.vq', import.meta.url), 'utf8');
  const result = await createInterpreter().runSource(source, 'basic.vq');
  assert.deepEqual(result.output, ['3', '2', '1']);
  assert.equal(result.variables.attempts, 0n);
  assert.equal(result.iterations, 3);
  assert.ok(result.trace.some((entry) => entry.kind === 'assign'));
  assert.ok(result.steps > 0);
});

test('interpreter evaluates precedence, grouping, negative numbers and integer division', async () => {
  const result = await createInterpreter().runSource(`
    print(2 + 3 * 4);
    print((2 + 3) * 4);
    print(-7 / 2);
    print(1 + 2 * -3);
    print(10 >= 10);
    print(3 != 4);
    print(!false);
  `);
  assert.deepEqual(result.output, ['14', '20', '-3', '-5', 'true', 'true', 'true']);
});

test('interpreter keeps block variables local and updates outer variables', async () => {
  const result = await createInterpreter().runSource(`
    let value = 1;
    let counter = 0;
    if (false) { print("wrong"); } else {
      let value = 9;
      value = value + 1;
      print(value);
      counter = counter + 1;
    }
    print(value);
    print(counter);
  `);
  assert.deepEqual(result.output, ['10', '1', '1']);
  assert.deepEqual(Object.keys(result.variables).sort(), ['counter', 'value']);
  assert.equal(result.variables.value, 1n);
});

test('interpreter uses short-circuit logic', async () => {
  const result = await createInterpreter().runSource(`
    print(false && (1 / 0 == 1));
    print(true || (1 / 0 == 1));
    print(true && (2 > 1));
  `);
  assert.deepEqual(result.output, ['false', 'true', 'true']);
});

test('interpreter supports exact large integers', async () => {
  const result = await createInterpreter().runSource(`
    let value = 999999999999999999999999999999;
    value = value + 1;
    print(value);
  `);
  assert.equal(result.output[0], '1000000000000000000000000000000');
});

test('interpreter rejects false assertions with source information', async () => {
  await assert.rejects(
    () => createInterpreter().runSource('assert(2 == 3);', 'assertion.vq'),
    (error) => error instanceof RuntimeError && error.code === 'ASSERTION_FAILED' &&
      error.sourceName === 'assertion.vq' && error.span.start.line === 1,
  );
});

test('interpreter reports division by zero', async () => {
  await assert.rejects(
    () => createInterpreter().runSource('print(5 / 0);'),
    (error) => error instanceof RuntimeError && error.code === 'DIVISION_BY_ZERO',
  );
});

test('interpreter applies the total loop iteration limit', async () => {
  await assert.rejects(
    () => createInterpreter({ limits: { maxIterations: 3 } }).runSource('while (true) { print(1); }'),
    (error) => error instanceof RuntimeError && error.code === 'ITERATION_LIMIT',
  );
});

test('interpreter applies the execution step limit', async () => {
  await assert.rejects(
    () => createInterpreter({ limits: { maxSteps: 2 } }).runSource('print(1); print(2);'),
    (error) => error instanceof RuntimeError && error.code === 'STEP_LIMIT',
  );
});

test('interpreter rejects invalid execution limits', async () => {
  await assert.rejects(
    () => createInterpreter({ limits: { maxSteps: 0 } }).runSource('print(1);'),
    RangeError,
  );
});

test('interpreter checks semantics before executing any statement', async () => {
  await assert.rejects(
    () => createInterpreter().runSource('print("before"); print(unknown);'),
    SemanticAnalysisError,
  );
});

test('interpreter does not invent a security result without an executor', async () => {
  const source = readFileSync(new URL('../../fixtures/language/valid/security-check.vq', import.meta.url), 'utf8');
  await assert.rejects(
    () => createInterpreter().runSource(source),
    (error) => error instanceof RuntimeError && error.code === 'UNSUPPORTED_OPERATION',
  );
});

test('interpreter accepts adapter-provided security results and reads properties', async () => {
  const requests = [];
  const interpreter = createInterpreter({
    securityExecutor: {
      async execute(request) {
        requests.push(request);
        return {
          id: 'review-1', status: 'NOT_VERIFIED', findings_count: 0n,
          severity: null, evidence: [],
        };
      },
    },
  });
  const source = readFileSync(new URL('../../fixtures/language/valid/security-check.vq', import.meta.url), 'utf8');
  const result = await interpreter.runSource(source);
  assert.deepEqual(result.output, ['Security review required']);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].verifierId, 'code.static_analysis');
  assert.deepEqual(requests[0].options.languages, ['typescript', 'javascript']);
  assert.equal(requests[0].expectations.critical_findings, 0n);
  assert.equal(result.variables.result.status, 'NOT_VERIFIED');
  assert.ok(result.trace.some((entry) => entry.kind === 'check'));
});

test('interpreter rejects PASS without evidence', async () => {
  const source = readFileSync(new URL('../../fixtures/language/valid/security-check.vq', import.meta.url), 'utf8');
  const interpreter = createInterpreter({
    securityExecutor: {
      execute: () => ({ id: 'fake', status: 'PASS', findings_count: 0n, severity: null, evidence: [] }),
    },
  });
  await assert.rejects(
    () => interpreter.runSource(source),
    (error) => error instanceof RuntimeError && error.code === 'INVALID_SECURITY_RESULT',
  );
});

test('interpreter reports security adapter failures safely', async () => {
  const source = readFileSync(new URL('../../fixtures/language/valid/security-check.vq', import.meta.url), 'utf8');
  const interpreter = createInterpreter({
    securityExecutor: { execute() { throw new Error('secret internal failure'); } },
  });
  await assert.rejects(
    () => interpreter.runSource(source),
    (error) => error instanceof RuntimeError && error.code === 'SECURITY_EXECUTION_FAILED' &&
      !error.message.includes('secret internal failure'),
  );
});
