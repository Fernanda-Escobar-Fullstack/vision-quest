import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { runCli } from '../src/cli/visionquest.ts';

const directory = await mkdtemp(join(tmpdir(), 'visionquest-demo-'));
const reports = join(directory, 'reports');
const io = { out: (line) => console.log(line), error: (line) => console.error(line) };
const step = async (name, args) => {
  console.log(`\n=== ${name} ===`);
  const code = await runCli(args, io);
  if (code !== 0) throw new Error(`${name} failed with exit code ${code}`);
};

try {
  const basic = resolve('examples/basic.vq');
  await step('Optimize AST', ['optimize', basic, '--json']);
  await step('Interpreter and JSON report', ['run', basic, '--target', 'interpreter', '--report-dir', reports]);
  await step('List reports', ['report', '--report-dir', reports]);
  for (const target of ['c', 'x86', 'wasm']) await step(`${target} target`, ['run', basic, '--target', target]);
  console.log('\nVision Quest toolchain demo completed.');
} finally {
  await rm(directory, { recursive: true, force: true });
}
