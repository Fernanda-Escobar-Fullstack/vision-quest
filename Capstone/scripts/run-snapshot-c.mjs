import { resolve } from 'node:path';
import { CSecurityBridgeRunner, SnapshotSecurityExecutor } from '../src/security/bridge/index.ts';
import { LocalReportStore } from '../src/reporting/LocalReportStore.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';

// Executes a native program against historical results without creating a live verifier.
const [executable, ...args] = process.argv.slice(2);
const help = 'Usage: npm run run:snapshot-c -- <executable> --report-directory <directory> --analysis-id <uuid>';
let reportDirectory;
let analysisId;
let invalid = !executable;
for (let index = 0; index < args.length; index++) {
  const flag = args[index];
  if (flag === '--report-directory' && args[index + 1]) reportDirectory = args[++index];
  else if (flag === '--analysis-id' && args[index + 1]) analysisId = args[++index];
  else invalid = true;
}
if (invalid || !reportDirectory || !analysisId) {
  console.error(help);
  process.exitCode = 2;
} else {
  try {
    // The report ID must exist in the trusted local store; no external data is scanned.
    const store = new LocalReportStore(resolve(reportDirectory));
    const executor = await SnapshotSecurityExecutor.load(store, analysisId, createDefaultVerifierRegistry());
    console.error(`SNAPSHOT_MODE: Evaluating recorded results from Analysis ID ${executor.analysisId}; no new security scan is performed.`);
    console.error('SNAPSHOT_LIMITATION: Historical source, target, options and expectations cannot be compared with the current program.');
    const execution = await new CSecurityBridgeRunner(executor).run(resolve(executable));
    for (const line of execution.output) console.log(line);
    if (execution.stderr) process.stderr.write(execution.stderr);
    process.exitCode = execution.exitCode;
  } catch (error) {
    console.error(`Snapshot runtime failed: ${error?.code ?? 'EXECUTION_ERROR'}`);
    process.exitCode = 2;
  }
}
