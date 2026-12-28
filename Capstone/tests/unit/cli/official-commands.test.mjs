import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runCli } from '../../../src/cli/visionquest.ts';

const capture = () => {
  const out = [], errors = [];
  return { out, errors, io: { out: (line) => out.push(line), error: (line) => errors.push(line) } };
};

test('official run-all discovers nested .vq policies and creates one report per policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 'vq-run-all-'));
  try {
    const policies = join(root, 'security'), reports = join(root, 'reports');
    await mkdir(join(policies, 'nested'), { recursive: true });
    await writeFile(join(policies, 'one.vq'), 'print("one");');
    await writeFile(join(policies, 'nested', 'two.vq'), 'print("two");');
    const log = capture();
    assert.equal(await runCli(['run-all', policies, '--target', 'interpreter', '--report-dir', reports], log.io), 0);
    assert.equal(log.out.filter((line) => line.startsWith('Analysis ID:')).length, 2);
    const listed = capture();
    assert.equal(await runCli(['report', '--report-dir', reports], listed.io), 0);
    const summary = JSON.parse(listed.out[0]);
    assert.equal(summary.length, 2);
    assert.ok(summary.every((item) => item.analysisId && item.sourceName.endsWith('.vq')));
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('official run-all rejects missing and empty policy directories', async () => {
  const root = await mkdtemp(join(tmpdir(), 'vq-run-all-empty-'));
  try {
    let log = capture();
    assert.equal(await runCli(['run-all', join(root, 'missing')], log.io), 2);
    assert.match(log.errors[0], /DIRECTORY_ERROR/);
    log = capture();
    assert.equal(await runCli(['run-all', root], log.io), 2);
    assert.match(log.errors[0], /RUN_ALL_EMPTY/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
