/** Executes interpreter CLI requests and persists sanitized security reports. */
import { securityPolicyExitCode } from "../language/runtime/SecurityPolicyOutcome.mjs";
import { optimizationOptionsFor } from "./OptimizationOptions.ts";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { parseSource } from "../language/parser/index.ts";
import { Interpreter, type SecurityCheckRequest } from "../language/interpreter/Interpreter.ts";
import { VqProjectResolver } from "../language/project/VqProjectResolver.ts";
import { OptimizedProgramPreparation } from "../language/pipeline/ProgramPreparation.ts";
import { SemanticAnalyzer } from "../language/semantic/index.ts";
import { SecurityEngine } from "../security/engine/SecurityEngine.ts";
import { createDefaultVerifierRegistry } from "../security/registry/index.ts";
import type { LocalReportStore } from "../reporting/LocalReportStore.ts";
import { createAnalysisReport, type RecordedCheck } from "../reporting/AnalysisReport.ts";
import type { SecurityCheckResult } from "../language/runtime/RuntimeEnvironment.ts";
import { localOrigin, positive, readIdentities, type IO, type ParsedCommand } from "./CliArguments.ts";

/**
 * Runs a validated `.vq` file through the interpreter with security checks, then
 * persists a sanitized analysis report.
 *
 * @param input - Parsed command containing the source target and flags.
 * @param reportDir - Directory where the analysis report is stored.
 * @param store - Report store used to persist the report.
 * @param io - Output sinks for program output, traces and diagnostics.
 * @returns The security policy exit code, 1 on assertion failure, or 2 on error.
 */
export async function executeRunCommand(input: ParsedCommand, reportDir: string, store: LocalReportStore, io: IO): Promise<number> {
  const flag = (name: string) => input.flags.get(name)?.[0];
  const sourceFile = resolve(input.target);
  if (!sourceFile.endsWith(".vq")) { io.error("Expected a .vq file"); return 2; }
  try {
    const source = await readFile(sourceFile, "utf8");
    const registry = createDefaultVerifierRegistry();
    const root = resolve(flag("--project-root") ?? dirname(sourceFile));
    const origins = (input.flags.get("--allow-origin") ?? []).map(localOrigin);
    const identities = flag("--test-identities") ? await readIdentities(flag("--test-identities")!) : {};
    const engine = new SecurityEngine(registry, {}, {
      projectRoot: root, authorized: flag("--authorize") === "true",
      allowHttp: flag("--allow-http") === "true", allowedOrigins: origins, testIdentities: identities,
      limits: {
        maxRequests: flag("--max-requests") ? positive(flag("--max-requests")!, "--max-requests") : 10,
        executionTimeoutMs: flag("--timeout-ms") ? positive(flag("--timeout-ms")!, "--timeout-ms") : 10000,
        requestTimeoutMs: 3000, maxConcurrent: 1,
      },
    });
    const checks: RecordedCheck[] = [];
    const analyzer = new SemanticAnalyzer(registry);
    const interpreter = new Interpreter(analyzer, {
      limits: {
        ...(flag("--steps") ? { maxSteps: positive(flag("--steps")!, "--steps") } : {}),
        ...(flag("--iterations") ? { maxIterations: positive(flag("--iterations")!, "--iterations") } : {}),
      },
      securityExecutor: {
        // Keep the interpreter unchanged; capture every completed check.
        async execute(request: SecurityCheckRequest): Promise<SecurityCheckResult> {
          const result = await engine.execute(request);
          checks.push({ request, result });
          return result;
        },
      },
    });
    // Resolve imports only when the approved top-level import syntax is present.
    const parsed = parseSource(source, sourceFile);
    const program = parsed.body.some((statement) => statement.kind === "ImportStatement")
      ? await new VqProjectResolver().resolve(sourceFile, root) : parsed;
    const prepared = optimizationOptionsFor(input).enabled
      ? new OptimizedProgramPreparation(analyzer, optimizationOptionsFor(input)).prepare(program, sourceFile) : program;
    const execution = await interpreter.run(prepared, sourceFile);
    for (const line of execution.output) io.out(line);
    if (flag("--trace") === "true") {
      for (const item of execution.trace) io.out(`TRACE ${item.sequence} ${item.kind} ${item.detail} ${JSON.stringify(item.variables)}`);
    }
    const report = createAnalysisReport(sourceFile, execution, checks);
    await store.save(report);
    io.out(`Analysis ID: ${report.analysisId}`);
    io.out(`Report: ${reportDir}`);
    return securityPolicyExitCode(checks.map(({ result }) => result.status));
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error && typeof error.code === "string"
      ? error.code : "EXECUTION_ERROR";
    // Never show exception text, which can include code or credentials.
    io.error(`Execution failed: ${code}`);
    return code === "ASSERTION_FAILED" ? 1 : 2;
  }
}
