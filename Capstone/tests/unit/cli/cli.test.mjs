import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { runCli } from '../../../src/cli/visionquest.ts';

const fixture = resolve('tests/fixtures/integration');
const source = (name) => join(fixture, 'vq', `${name}.vq`);
async function run(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'vq-cli-'));
  const out = [];
  const errors = [];
  const io = { out: (line) => out.push(line), error: (line) => errors.push(line) };
  try { return await fn(dir, out, errors, io); }
  finally { await rm(dir, { recursive: true, force: true }); }
}

test('19: CLI runs .vq, displays output and retrieves report without rerunning', () => run(async (dir, out, errors, io) => {
  assert.equal(await runCli(['run', source('safe-secrets'), '--project-root', fixture, '--report-dir', dir, '--trace'], io), 0);
  assert.equal(out[0], 'PASS');
  assert.ok(out.some((line) => line.startsWith('TRACE ')));
  const id = out.find((line) => line.startsWith('Analysis ID: ')).slice(13);
  out.length = 0;
  assert.equal(await runCli(['report', id, '--report-dir', dir], io), 0);
  const report = JSON.parse(out[0]);
  assert.equal(report.analysisId, id);
  assert.equal(report.checks[0].status, 'PASS');
  assert.equal(report.checks[0].verifierId, 'secrets.hardcoded');
  assert.equal(report.summary.totalChecks, 1);
  assert.deepEqual(errors, []);
}));

test('19: CLI uses nonzero exit codes for FAIL, NOT_VERIFIED and bad input', () => run(async (dir, out, errors, io) => {
  const opts = ['--project-root', fixture, '--report-dir', dir];
  assert.equal(await runCli(['run', source('insecure-secrets'), ...opts], io), 1);
  assert.equal(await runCli(['run', source('incomplete-secrets'), ...opts], io), 3);
  assert.equal(await runCli(['run', join(dir, 'missing.vq'), ...opts], io), 2);
  assert.equal(await runCli(['run', 'some-file.ts'], io), 2);
  assert.equal(await runCli(['report', '../evil', '--report-dir', dir], io), 2);
  assert.ok(out.includes('FAIL'));
  assert.ok(out.includes('NOT_VERIFIED'));
  assert.ok(errors.length > 0);
}));

test('19: CLI rejects unsafe HTTP origins and invalid limits', () => run(async (dir, out, errors, io) => {
  const options = ['run', source('safe-secrets'), '--project-root', fixture, '--report-dir', dir];
  assert.equal(await runCli([...options, '--allow-origin', 'https://example.com'], io), 2);
  assert.equal(await runCli([...options, '--max-requests', '0'], io), 2);
  assert.equal(await runCli([...options, '--timeout-ms', '-5'], io), 2);
  assert.equal(await runCli([...options, '--unrecognized'], io), 2);
}));

test('19: the CLI can run as a standalone Node process', () => run(async (dir) => {
  const entry = `import { runCli } from './src/cli/visionquest.ts'; process.exitCode = await runCli(process.argv.slice(1));`;
  const child = spawnSync(processExec(), ['--no-warnings', '--experimental-strip-types', '--input-type=module', '--eval', entry,
    'run', source('safe-secrets'), '--project-root', fixture, '--report-dir', dir],
    { cwd: process.cwd(), encoding: 'utf8', timeout: 10000 });
  assert.equal(child.status, 0, child.stderr);
  assert.equal((await readdir(dir)).filter((name) => name.endsWith('.json')).length, 1);
}));

function processExec() { return process.execPath; }
