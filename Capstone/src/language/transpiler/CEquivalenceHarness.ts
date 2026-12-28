/**
 * Compares interpreter execution with a compiled native C executable produced
 * from the same validated AST.
 *
 * The harness interprets the program, transpiles and compiles it, runs both
 * sides, and reports whether output, runtime error codes, and final scalar
 * variables agree.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Program } from "../ast/index.ts";
import { Interpreter, type SecurityCheckExecutor } from "../interpreter/Interpreter.ts";
import { RuntimeError, type RuntimeValue, type ExecutionResult } from "../runtime/RuntimeEnvironment.ts";
import { SemanticAnalyzer } from "../semantic/index.ts";
import { CSecurityBridgeRunner } from "../../security/bridge/index.ts";
import { CTranspiler, type CTranspilerOptions } from "./CTranspiler.ts";
import { CTranspilationService } from "./CTranspilationService.ts";
import { CExecutableRunner } from "./CExecutableRunner.ts";
import type { CFinalValue } from "../runtime/CFinalVariableRecords.ts";
import type { CTranspilerDiagnostic } from "./CTranspilerDiagnostic.ts";

/**
 * Options controlling an equivalence comparison.
 */
export interface CEquivalenceOptions extends CTranspilerOptions {
  readonly timeoutMs?: number;
  readonly observeInterpreter?: (observation: ExecutionResult | RuntimeError) => void;
  // A new executor is required per run because snapshots consume recorded results.
  readonly securityExecutorFactory?: () => SecurityCheckExecutor | Promise<SecurityCheckExecutor>;
}

/**
 * Outcome and observations gathered from an equivalence comparison.
 */
export interface CEquivalenceResult {
  readonly outcome: "MATCH" | "DIFFERENCE" | "UNSUPPORTED";
  readonly differences: readonly string[];
  readonly diagnostics: readonly CTranspilerDiagnostic[];
  readonly interpreted: Readonly<{ output: readonly string[]; errorCode: string | null; variables: Readonly<Record<string, CFinalValue>> }>;
  readonly generated: Readonly<{ output: readonly string[]; errorCode: string | null; variables: Readonly<Record<string, CFinalValue>>; exitCode: number; errorDetail?: string }>;
}

/**
 * Compares the interpreter and a compiled C executable using the same validated AST.
 */
export class CEquivalenceHarness {
  private readonly analyzer: SemanticAnalyzer;

  /**
   * Receives the existing analyzer through dependency injection.
   *
   * @param analyzer Semantic analyzer shared with the interpreter and transpiler.
   */
  constructor(analyzer: SemanticAnalyzer) {
    this.analyzer = analyzer;
  }

  /**
   * Uses separate security executors with equivalent recorded inputs when supplied.
   *
   * @param program Validated AST program to execute and transpile.
   * @param sourceName Source name used in diagnostics and interpreter runs.
   * @param options Comparison, limit, and instrumentation options.
   * @returns The comparison outcome with interpreted and generated observations.
   */
  async compare(program: Program, sourceName = "<source>", options: CEquivalenceOptions = {}): Promise<CEquivalenceResult> {
    const folder = await mkdtemp(join(tmpdir(), "vq-equivalence-"));
    let interpretedOutput: readonly string[] = [];
    let interpretedVars: Readonly<Record<string, CFinalValue>> = {};
    let interpretedError: string | null = null;
    let nativeOutput: readonly string[] = [];
    let nativeVars: Readonly<Record<string, CFinalValue>> = {};
    let nativeError: string | null = null;
    let exitCode = 2;
    let nativeErrorDetail = "";
    let observation: ExecutionResult | RuntimeError | undefined;
    const differences: string[] = [];

    try {
      const interpreter = new Interpreter(this.analyzer, {
        ...(options.limits ? { limits: options.limits } : {}),
        ...(options.securityExecutorFactory ? { securityExecutor: await options.securityExecutorFactory() } : {}),
      });
      try {
        const execution = await interpreter.run(program, sourceName);
        observation = execution;
        interpretedOutput = execution.output;
        interpretedVars = scalarVariables(execution.variables);
      } catch (error) {
        interpretedError = errorCode(error);
        if (error instanceof RuntimeError) {
          observation = error;
          interpretedOutput = error.output;
        }
      }

      if (observation) options.observeInterpreter?.(observation);

      const service = new CTranspilationService(new CTranspiler(this.analyzer));
      const result = await service.transpileToFile(program, join(folder, "program.c"), {
        ...options, securityBridge: Boolean(options.securityExecutorFactory), captureFinalVariables: true,
        executablePath: join(folder, "program"), sourceName,
      });
      if (result.diagnostics.length || !result.executablePath) {
        return {
          outcome: "UNSUPPORTED", differences: ["The C backend could not generate and compile this program"],
          diagnostics: result.diagnostics,
          interpreted: { output: interpretedOutput, errorCode: interpretedError, variables: interpretedVars },
          generated: { output: [], errorCode: null, variables: {}, exitCode: 2 },
        };
      }

      if (options.securityExecutorFactory) {
        const executor = await options.securityExecutorFactory();
        const native = await new CSecurityBridgeRunner(executor, options.timeoutMs ?? 10000).run(result.executablePath);
        nativeOutput = native.output;
        nativeVars = native.variables ?? {};
        exitCode = native.exitCode;
        nativeError = nativeErrorCode(native.stderr, exitCode);
        nativeErrorDetail = nativeError === null ? "" : native.stderr;
      } else {
        const native = await new CExecutableRunner().run(result.executablePath, { timeoutMs: options.timeoutMs ?? 10000 });
        nativeOutput = outputLines(native.stdout);
        nativeVars = native.variables;
        exitCode = native.exitCode;
        nativeError = nativeErrorCode(native.stderr, exitCode);
        nativeErrorDetail = nativeError === null ? "" : native.stderr;
      }

      // Unknown failures do not establish equivalent runtime behavior.
      if (!observation || ["EXECUTION_ERROR", "EXECUTION_TIMEOUT", "EXECUTION_OUTPUT_LIMIT", "SECURITY_BRIDGE_ERROR"].includes(nativeError ?? "")) {
        differences.push("Runtime behavior could not be fully observed");
      }
      // Compare output even when execution fails; only successful runs have final variables.
      if (JSON.stringify(outputLines(interpretedOutput.map((line) => `${line}\n`).join(""))) !== JSON.stringify(nativeOutput)) differences.push("Printed output differs");
      if (interpretedError !== null || nativeError !== null) {
        if (interpretedError !== nativeError) differences.push(`Runtime error differs: ${interpretedError ?? "none"} / ${nativeError ?? "none"}`);
      } else {
        if (JSON.stringify(sorted(interpretedVars)) !== JSON.stringify(sorted(nativeVars))) differences.push("Final scalar variables differ");
      }
      // The interpreter uses arbitrary-precision BigInt; bounded C overflow is unsupported.
      if (interpretedError === null && nativeError === "INTEGER_OVERFLOW") {
        differences.push("The interpreter supports integers outside the selected C width");
      }
      return {
        outcome: differences.length === 0 ? "MATCH" : nativeError === "INTEGER_OVERFLOW" && interpretedError === null
          ? "UNSUPPORTED" : "DIFFERENCE", differences, diagnostics: [],
        interpreted: { output: interpretedOutput, errorCode: interpretedError, variables: interpretedVars },
        generated: { output: nativeOutput, errorCode: nativeError, variables: nativeVars, exitCode, ...(nativeErrorDetail ? { errorDetail: nativeErrorDetail } : {}) },
      };
    } finally {
      await rm(folder, { recursive: true, force: true });
    }
  }
}

// Canonical scalar values allow cross-runtime comparisons without BigInt JSON loss.
function scalarVariables(variables: Readonly<Record<string, RuntimeValue>>): Readonly<Record<string, CFinalValue>> {
  const result: Record<string, CFinalValue> = {};
  for (const [name, value] of Object.entries(variables)) {
    if (typeof value === "bigint") result[name] = { type: "int", value: value.toString() };
    else if (typeof value === "boolean") result[name] = { type: "bool", value: String(value) };
    else if (typeof value === "string") result[name] = { type: "string", value };
  }
  return result;
}

// Normalizes runtime failures without asserting that all possible errors are equivalent.
function errorCode(error: unknown): string {
  if (error && typeof error === "object" && "code" in error && typeof error.code === "string") return error.code;
  return "EXECUTION_ERROR";
}

function nativeErrorCode(stderr: string, exitCode: number): string | null {
  if (exitCode === 0) return null;
  const match = /(?:^|\n)([A-Z][A-Z_]+):/.exec(stderr);
  return match?.[1] ?? "EXECUTION_ERROR";
}

function outputLines(stdout: string): readonly string[] {
  if (stdout === "") return [];
  const lines = stdout.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

function sorted(values: Readonly<Record<string, CFinalValue>>): Readonly<Record<string, CFinalValue>> {
  return Object.fromEntries(Object.entries(values).sort(([left], [right]) => left.localeCompare(right)));
}
