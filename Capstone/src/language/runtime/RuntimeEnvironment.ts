/**
 * Runtime state and value model for the Vision Quest interpreter.
 *
 * Defines the runtime value types, security result shape, execution errors and
 * trace records, and implements a scoped variable environment that tracks
 * output, trace events, and step/iteration limits.
 */

import type { SourceSpan } from "../lexer/tokens.ts";
import { ExecutionTraceRecorder } from "./ExecutionTraceRecorder.ts";
import { formatValue, traceValue } from "./RuntimeValueFormatter.ts";

/** Final status of a security check. */
export type SecurityStatus = "PASS" | "FAIL" | "WARNING" | "NOT_VERIFIED" | "NOT_APPLICABLE";

/** A configuration value resolved at runtime, including immutable lists. */
export type ConfigRuntimeValue = bigint | boolean | string | readonly (bigint | boolean | string)[];

/** A finding produced by a security verifier. */
export interface SecurityFinding {
  readonly id: string;
  readonly severity: string;
  readonly explanation: string;
  readonly evidenceRefs: readonly string[];
}

/**
 * Report-safe evidence generated from measured checks; never raw source text.
 */
export interface SecurityEvidenceSummary {
  readonly kind: "file-scan" | "http" | "tls" | "tool" | "target" | "source-location" | "policy" | "summary";
  readonly note: string;
  readonly location?: string;
}

/** Result of executing a security check, including optional engine metadata. */
export interface SecurityCheckResult {
  readonly id: string;
  readonly origin?: "LIVE" | "SNAPSHOT";
  readonly analysisId?: string;
  readonly status: SecurityStatus;
  readonly findings_count: bigint;
  readonly severity: string | null;
  readonly evidence: readonly string[];
  readonly reason?: string; // Why a check was not verified.
  // Added metadata is supplied by the Security Engine.
  readonly checkId?: string;
  readonly verifierId?: string;
  readonly executionStatus?: "COMPLETED" | "INCOMPLETE" | "SKIPPED";
  readonly findings?: readonly SecurityFinding[];
  readonly evidenceRefs?: readonly string[];
  readonly evidenceSummary?: readonly SecurityEvidenceSummary[];
  readonly explanation?: string;
  readonly limitations?: readonly string[];
  // Only the engine reads observations; they are not printed in traces.
  readonly observations?: Readonly<Record<string, ConfigRuntimeValue>>;
}

/** Values that can flow through the runtime. */
export type RuntimeValue = bigint | boolean | string | null | readonly string[] | SecurityCheckResult;

/** Optional bounds on execution steps and loop iterations. */
export interface RuntimeLimits {
  readonly maxSteps?: number;
  readonly maxIterations?: number;
}

/** Stable identifier for each category of runtime failure. */
export type RuntimeErrorCode =
  | "UNDEFINED_VARIABLE" | "DUPLICATE_VARIABLE" | "TYPE_ERROR"
  | "DIVISION_BY_ZERO" | "ASSERTION_FAILED" | "STEP_LIMIT"
  | "ITERATION_LIMIT" | "UNSUPPORTED_OPERATION" | "INVALID_SECURITY_RESULT"
  | "SECURITY_EXECUTION_FAILED" | "UNREGISTERED_VERIFIER"
  | "MISSING_VERIFIER_IMPLEMENTATION" | "INVALID_SECURITY_CONFIGURATION"
  | "AUTHORIZATION_REQUIRED";

/**
 * Error raised when a program fails at runtime, carrying its code, source
 * location, trace, and any output produced before the failure.
 */
export class RuntimeError extends Error {
  /** Machine-readable failure category. */
  readonly code: RuntimeErrorCode;
  /** Name of the source that failed. */
  readonly sourceName: string;
  /** Location of the failure. */
  readonly span: SourceSpan;
  /** Trace captured before the failure. */
  readonly trace: readonly ExecutionTrace[];
  /** Output produced before the failure. */
  declare readonly output: readonly string[];

  /**
   * @param code Machine-readable failure category.
   * @param message Human-readable failure message.
   * @param sourceName Name of the source that failed.
   * @param span Location of the failure.
   * @param trace Trace captured before the failure.
   * @param output Output produced before the failure.
   */
  constructor(code: RuntimeErrorCode, message: string, sourceName: string, span: SourceSpan,
    trace: readonly ExecutionTrace[] = [], output: readonly string[] = []) {
    super(`${sourceName}:${span.start.line}:${span.start.column}: ${message}`);
    this.name = "RuntimeError";
    this.code = code;
    this.sourceName = sourceName;
    this.span = span;
    this.trace = Object.freeze([...trace]);
    // Keep failure output available to the equivalence harness without printing it.
    Object.defineProperty(this, "output", { value: Object.freeze([...output]), enumerable: false });
  }
}

/** One recorded runtime event with the visible variable state after it. */
export interface ExecutionTrace {
  readonly kind: "declare" | "assign" | "condition" | "iteration" | "print" | "assert"
    | "check-start" | "check" | "check-error";
  readonly detail: string;
  readonly span: SourceSpan;
  readonly sequence: number;
  readonly variables: Readonly<Record<string, string>>;
}

/** Complete result of a successful execution. */
export interface ExecutionResult {
  readonly output: readonly string[];
  readonly variables: Readonly<Record<string, RuntimeValue>>;
  readonly trace: readonly ExecutionTrace[];
  readonly steps: number;
  readonly iterations: number;
}

/**
 * Store variables in separate scopes and track execution limits.
 */
export class RuntimeEnvironment {
  private readonly scopes: Map<string, RuntimeValue>[] = [new Map()];
  private readonly output: string[] = [];
  private readonly traceRecorder = new ExecutionTraceRecorder();
  private readonly maxSteps: number;
  private readonly maxIterations: number;
  private steps = 0;
  private iterations = 0;

  readonly sourceName: string;

  /**
   * Creates an environment with an initial global scope.
   * @param sourceName Name used in runtime errors.
   * @param limits Optional step and iteration limits.
   * @throws {RangeError} When a limit is not a positive safe integer.
   */
  constructor(sourceName: string, limits: RuntimeLimits = {}) {
    this.sourceName = sourceName;
    this.maxSteps = this.positiveLimit(limits.maxSteps ?? 10000, "maxSteps");
    this.maxIterations = this.positiveLimit(limits.maxIterations ?? 1000, "maxIterations");
  }

  private positiveLimit(value: number, name: string): number {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new RangeError(`${name} must be a positive safe integer`);
    }
    return value;
  }

  /**
   * Raises a runtime error using the current trace and output.
   * @param code Machine-readable failure category.
   * @param message Human-readable failure message.
   * @param span Location of the failure.
   * @returns Never returns; always throws.
   */
  fail(code: RuntimeErrorCode, message: string, span: SourceSpan): never {
    throw new RuntimeError(code, message, span.sourceName ?? this.sourceName, span, this.traceRecorder.entries, this.output);
  }

  /**
   * Counts one execution step and fails when the step limit is exceeded.
   * @param span Location associated with the step.
   */
  step(span: SourceSpan): void {
    if (++this.steps > this.maxSteps) {
      this.fail("STEP_LIMIT", `Execution exceeded ${this.maxSteps} steps`, span);
    }
  }

  /**
   * Counts one loop iteration and records a trace event.
   * @param span Location of the loop.
   */
  iteration(span: SourceSpan): void {
    if (++this.iterations > this.maxIterations) {
      this.fail("ITERATION_LIMIT", `Execution exceeded ${this.maxIterations} iterations`, span);
    }
    this.record("iteration", `iteration ${this.iterations}`, span);
  }

  /** Pushes a new nested scope. */
  enterScope(): void {
    this.scopes.push(new Map());
  }

  /**
   * Pops the current nested scope.
   * @throws {Error} When attempting to exit the global scope.
   */
  exitScope(): void {
    if (this.scopes.length <= 1) throw new Error("Cannot exit the global scope");
    this.scopes.pop();
  }

  declare(name: string, value: RuntimeValue, span: SourceSpan): void {
    const scope = this.scopes[this.scopes.length - 1]!;
    if (scope.has(name)) this.fail("DUPLICATE_VARIABLE", `Variable '${name}' already exists`, span);
    scope.set(name, value);
    this.record("declare", `${name} = ${traceValue(value)}`, span);
  }

  // Update the nearest variable, even when it belongs to an outer block.
  assign(name: string, value: RuntimeValue, span: SourceSpan): void {
    for (let index = this.scopes.length - 1; index >= 0; index--) {
      const scope = this.scopes[index]!;
      if (scope.has(name)) {
        scope.set(name, value);
        this.record("assign", `${name} = ${traceValue(value)}`, span);
        return;
      }
    }
    this.fail("UNDEFINED_VARIABLE", `Variable '${name}' is not defined`, span);
  }

  read(name: string, span: SourceSpan): RuntimeValue {
    for (let index = this.scopes.length - 1; index >= 0; index--) {
      const scope = this.scopes[index]!;
      if (scope.has(name)) return scope.get(name)!;
    }
    return this.fail("UNDEFINED_VARIABLE", `Variable '${name}' is not defined`, span);
  }

  print(value: RuntimeValue, span: SourceSpan): void {
    const text = formatValue(value);
    this.output.push(text);
    this.record("print", traceValue(value), span);
  }

  // Captures an execution event through the trace recorder.
  record(kind: ExecutionTrace["kind"], detail: string, span: SourceSpan): void {
    this.traceRecorder.record(kind, detail, span, this.scopes);
  }

  finish(): ExecutionResult {
    return Object.freeze({
      output: Object.freeze([...this.output]),
      variables: Object.freeze(Object.fromEntries(this.scopes[0]!)),
      trace: this.traceRecorder.snapshot(),
      steps: this.steps,
      iterations: this.iterations,
    });
  }
}

export { formatValue, traceValue } from "./RuntimeValueFormatter.ts";
