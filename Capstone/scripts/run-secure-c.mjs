import { resolve } from 'node:path';
import { CSecurityBridgeRunner } from '../src/security/bridge/index.ts';
import { SecurityEngine } from '../src/security/engine/SecurityEngine.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';
import { localOrigin, readIdentities } from '../src/cli/CliArguments.ts';

// Starts the native program with an explicitly configured Node.js security engine.
const [executable, ...args] = process.argv.slice(2);
const help = 'Usage: npm run run:secure-c -- <executable> --project-root <directory> [--authorize] [--allow-http --allow-origin <local-url>] [--test-identities <file>]';
let root;
let authorized = false;
let allowHttp = false;
let identities;
const origins = [];
let invalid = !executable;
for (let index = 0; index < args.length; index++) {
  const flag = args[index];
  if (flag === '--project-root' && args[index + 1]) root = resolve(args[++index]);
  else if (flag === '--authorize') authorized = true;
  else if (flag === '--allow-http') allowHttp = true;
  else if (flag === '--allow-origin' && args[index + 1]) origins.push(args[++index]);
  else if (flag === '--test-identities' && args[index + 1]) identities = args[++index];
  else invalid = true;
}
if (invalid || !root) {
  console.error(help);
  process.exitCode = 2;
} else {
  try {
    const engine = new SecurityEngine(createDefaultVerifierRegistry(), {}, {
      projectRoot: root, authorized, allowHttp, allowedOrigins: origins.map(localOrigin),
      testIdentities: identities ? await readIdentities(identities) : {},
      limits: { maxConcurrent: 1, maxRequests: 10, executionTimeoutMs: 10000, requestTimeoutMs: 3000 },
    });
    const execution = await new CSecurityBridgeRunner(engine).run(resolve(executable));
    for (const line of execution.output) console.log(line);
    if (execution.stderr) process.stderr.write(execution.stderr);
    process.exitCode = execution.exitCode;
  } catch (error) {
    console.error(`Security runtime failed: ${error?.code ?? 'EXECUTION_ERROR'}`);
    process.exitCode = 2;
  }
}
