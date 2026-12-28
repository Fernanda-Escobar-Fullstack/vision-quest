/**
 * Verifies that running the optimizer preserves observable program behavior.
 *
 * The harness executes a program on the interpreter and native backends before
 * and after optimization, then compares interpreter results, generated native
 * behavior, and recorded security-check requests/results.
 */
import { isDeepStrictEqual } from "node:util";
import type { Program } from "../ast/index.ts";
import { Optimizer, type OptimizationOptions } from "../optimizer/index.ts";
import type { SemanticAnalyzer } from "../semantic/index.ts";
import type { SecurityCheckExecutor, SecurityCheckRequest } from "../interpreter/Interpreter.ts";
import { RuntimeError, type ExecutionResult, type SecurityCheckResult } from "../runtime/RuntimeEnvironment.ts";
import { CEquivalenceHarness, type CEquivalenceOptions, type CEquivalenceResult } from "../transpiler/CEquivalenceHarness.ts";

/** Options for {@link OptimizationEquivalenceHarness}; extends the C harness options. */
export interface OptimizationEquivalenceOptions extends Omit<CEquivalenceOptions, "observeInterpreter"> {
  readonly optimization?: OptimizationOptions;
}

/** Aggregate comparison outcome for a program before and after optimization. */
export interface OptimizationEquivalenceResult {
  readonly outcome: CEquivalenceResult["outcome"];
  readonly differences: readonly string[];
  readonly original: CEquivalenceResult;
  readonly optimized: CEquivalenceResult;
}

type CheckObservation = { readonly request: SecurityCheckRequest; readonly result?: SecurityCheckResult; readonly errorCode?: string };

interface ExecutionObservation {
  readonly comparison: CEquivalenceResult;
  readonly interpreter?: unknown;
  readonly checks: readonly (readonly CheckObservation[])[];
}

// Runs the same program on both backends before and after optimization.
export class OptimizationEquivalenceHarness {
  private readonly optimizer: Optimizer;
  private readonly harness: CEquivalenceHarness;

  /**
   * @param analyzer Semantic analyzer shared by the optimizer and C harness.
   * @param optimizer Optimizer under test; defaults to one bound to `analyzer`.
   * @param harness Backend comparison harness; defaults to one bound to `analyzer`.
   */
  constructor(analyzer: SemanticAnalyzer, optimizer = new Optimizer(analyzer), harness = new CEquivalenceHarness(analyzer)) {
    this.optimizer = optimizer;
    this.harness = harness;
  }

  /**
   * Optimizes the program and compares both versions on the interpreter and
   * native backends, including the security-check interaction stream.
   *
   * @param program The program to optimize and compare.
   * @param sourceName Source name used in diagnostics and spans.
   * @param options Optimization and backend-comparison options.
   * @returns The comparison outcome, differences, and both backend results.
   */
  async compare(program: Program, sourceName = "<source>", options: OptimizationEquivalenceOptions = {}): Promise<OptimizationEquivalenceResult> {
    const optimized = this.optimizer.optimize(program, options.optimization, sourceName);
    const used = new Set<SecurityCheckExecutor>();
    const originalRun = await this.observe(program, sourceName, options, used);
    const optimizedRun = await this.observe(optimized, sourceName, options, used);
    const original = originalRun.comparison;
    const candidate = optimizedRun.comparison;
    const differences: string[] = [];
    if (original.outcome !== "MATCH") differences.push(...original.differences.map((item) => `Original: ${item}`));
    if (candidate.outcome !== "MATCH") differences.push(...candidate.differences.map((item) => `Optimized: ${item}`));
    if (!isDeepStrictEqual(originalRun.interpreter, optimizedRun.interpreter) || !isDeepStrictEqual(original.interpreted, candidate.interpreted)) {
      differences.push("Interpreter behavior changed after optimization");
    }
    if (!isDeepStrictEqual(original.generated, candidate.generated)) differences.push("Native behavior changed after optimization");
    if (!isDeepStrictEqual(originalRun.checks, optimizedRun.checks)) differences.push("Security requests or results changed after optimization");
    if ([originalRun, optimizedRun].some((run) => run.checks.length === 2 && !isDeepStrictEqual(run.checks[0], run.checks[1]))) {
      differences.push("Security requests or results differ between backends");
    }
    const unsupported = [original, candidate].some((run) => run.outcome === "UNSUPPORTED");
    return { outcome: unsupported ? "UNSUPPORTED" : differences.length ? "DIFFERENCE" : "MATCH", differences, original, optimized: candidate };
  }

  private async observe(program: Program, sourceName: string, options: OptimizationEquivalenceOptions,
    used: Set<SecurityCheckExecutor>): Promise<ExecutionObservation> {
    const checks: CheckObservation[][] = [];
    let interpreter: unknown;
    const factory = options.securityExecutorFactory;
    const comparison = await this.harness.compare(program, sourceName, {
      ...options,
      observeInterpreter: (value) => { interpreter = observeInterpreter(value); },
      ...(factory ? { securityExecutorFactory: async () => {
        const executor = await factory();
        // Snapshot executors consume their recorded checks and must never be reused.
        if (used.has(executor)) throw new Error("Equivalence requires a fresh security executor for each run");
        used.add(executor);
        const log: CheckObservation[] = [];
        checks.push(log);
        return recordChecks(executor, log);
      } } : {}),
    });
    return { comparison, interpreter, checks };
  }
}

function observeInterpreter(value: ExecutionResult | RuntimeError): unknown {
  if (value instanceof RuntimeError) {
    return { code: value.code, sourceName: value.sourceName, span: value.span, trace: value.trace, output: value.output };
  }
  return structuredClone(value);
}

// Record request and result values without changing the security executor contract.
function recordChecks(executor: SecurityCheckExecutor, log: CheckObservation[]): SecurityCheckExecutor {
  return { async execute(request) {
    const recorded = structuredClone(request);
    try {
      const result = await executor.execute(request);
      log.push({ request: recorded, result: structuredClone(result) });
      return result;
    } catch (error) {
      const errorCode = error && typeof error === "object" && "code" in error && typeof error.code === "string" ? error.code : "EXECUTION_ERROR";
      log.push({ request: recorded, errorCode });
      throw error;
    }
  } };
}
