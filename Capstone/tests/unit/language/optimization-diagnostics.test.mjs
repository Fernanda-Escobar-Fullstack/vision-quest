import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runCli } from '../../../src/cli/visionquest.ts';
import { Optimizer } from '../../../src/language/optimizer/index.ts';
import { parseSource } from '../../../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../../../src/language/semantic/index.ts';
import { createDefaultVerifierRegistry } from '../../../src/security/registry/index.ts';
import { OptimizationEquivalenceHarness } from '../../../src/language/pipeline/index.ts';

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const optimizer = new Optimizer(analyzer);
const harness = new OptimizationEquivalenceHarness(analyzer);

async function cli(args) {
  const output = [], errors = [];
  const code = await runCli(args, { out: line => output.push(line), error: line => errors.push(line) });
  return { code, output, errors };
}

for (const [id, source] of [
  ['redundant-boolean-grouping', 'print((true));'],
  ['constant-propagation', 'let x = 3; print(x);'],
  ['constant-folding', 'print((2 + 3) * 4);'],
  ['arithmetic-simplification', 'let x = 3; print(x + 0);'],
  ['constant-condition', 'print(3 < 4);'],
  ['boolean-simplification', 'let x = true; print(x && true);'],
  ['unreachable-branch', 'if (true) { print(1); } else { print(2); }'],
]) {
  test(`inspection reports ${id} independently`, async () => {
    const program = parseSource(source);
    const result = optimizer.inspect(program, { enabledPasses: [id] });
    assert.equal(result.passes.length, 1);
    assert.equal(result.passes[0].id, id);
    assert.ok(result.passes[0].changes.length > 0);
    assert.ok(result.passes[0].changes.every(change => change.span?.start.line === 1));
    assert.equal((await harness.compare(program, '<source>', { optimization: { enabledPasses: [id] } })).outcome, 'MATCH');
  });
}

test('CLI inspection is reproducible and supports disabling and selecting passes', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'vq-inspection-'));
  try {
    const file = join(folder, 'input.vq');
    await writeFile(file, 'print(2 * 3);\nprint(4 / 0);\nprint(2147483647 + 1);');
    const args = ['optimize', file, '--json', '--pass', 'constant-folding'];
    const first = await cli(args);
    assert.equal(first.code, 0, JSON.stringify(first));
    assert.deepEqual(first, await cli(args));
    const evidence = JSON.parse(first.output[0]);
    assert.equal(evidence.passes.length, 1);
    assert.equal(evidence.optimized.body[0].argument.value, '6');
    assert.deepEqual(evidence.diagnostics.map(item => [item.code, item.span.start.line]), [['DIVISION_BY_ZERO_RETAINED', 2], ['NUMERIC_RANGE_RETAINED', 3]]);
    const disabled = JSON.parse((await cli(['optimize', file, '--json', '--no-optimize'])).output[0]);
    assert.deepEqual(disabled.original, disabled.optimized);
    assert.equal(disabled.passes.length, 0);
    const excluded = JSON.parse((await cli([...args, '--disable-pass', 'constant-folding'])).output[0]);
    assert.deepEqual(excluded.original, excluded.optimized);
    assert.equal((await cli(['optimize', '--list-passes'])).output[0].split('\n').length, 7);
    assert.match((await cli(['optimize', file, '--pass', 'unknown'])).errors[0], /Unknown optimization pass/);
    assert.equal((await cli(['optimize', file, '--optimize', '--no-optimize'])).code, 2);
    await writeFile(file, 'print(missing);');
    assert.match((await cli(['optimize', file])).errors[0], /:1:7/);
  } finally { await rm(folder, { recursive: true, force: true }); }
});

const families = [
  ['secrets.hardcoded', 'source "fixture";'],
  ['authentication.token_security', 'source "fixture";'],
  ['api.authentication_required', 'target "http://localhost:8080"; options { method: "GET"; } expect { unauthenticated_denied: true; }'],
  ['code.static_analysis', 'source "fixture"; options { languages: ["typescript"]; }'],
  ['dependencies.third_party', 'source "package.json";'],
  ['web.https', 'target "https://localhost:8443"; expect { https_required: true; }'],
  ['monitoring.security_logs', 'source "fixture";'],
  ['production.environment', 'source "fixture"; expect { production_environment: true; }'],
];
for (const [id, config] of families) {
  test(`optimization preserves ${id} request and result on both backends`, async () => {
    const source = `let score = (2 + 3) * 4; let result = check "test" { use ${id}; ${config} }; assert(result.status == "PASS"); print(score); print(result.findings_count);`;
    const logs = [];
    const result = await harness.compare(parseSource(source), '<source>', {
      securityExecutorFactory: () => ({ async execute(request) {
        logs.push(structuredClone(request));
        return { id, status: 'PASS', findings_count: 0n, severity: null, executionStatus: 'COMPLETED', evidence: ['Controlled fixture'] };
      } }),
    });
    assert.equal(result.outcome, 'MATCH', JSON.stringify(result));
    assert.equal(logs.length, 4);
    assert.ok(logs.every(request => request.verifierId === id));
    for (const request of logs) assert.deepEqual(request, logs[0]);
  });
}

test('run and transpile accept pass selection and explicit opt-out', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'vq-pass-selection-'));
  try {
    const file = join(folder, 'input.vq');
    await writeFile(file, 'print(2 * 3);');
    for (const flags of [[], ['--pass', 'constant-folding'], ['--no-optimize', '--pass', 'constant-folding']]) {
      const interpreted = await cli(['run', file, '--report-dir', folder, ...flags]);
      assert.equal(interpreted.code, 0, JSON.stringify(interpreted));
      assert.equal(interpreted.output[0], '6');
      const native = await cli(['transpile', file, '--output', join(folder, 'output.c'), '--run', ...flags]);
      assert.equal(native.code, 0, JSON.stringify(native));
      assert.ok(native.output.includes('6'));
    }
    assert.match((await cli(['run', file, '--pass', 'unknown'])).errors[0], /Unknown optimization pass/);
    assert.match((await cli(['transpile', file, '--disable-pass', 'unknown'])).errors[0], /Unknown optimization pass/);
  } finally { await rm(folder, { recursive: true, force: true }); }
});
