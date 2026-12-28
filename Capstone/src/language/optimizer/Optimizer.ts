/**
 * Optimization pipeline that applies a fixed, ordered set of verified passes.
 *
 * After each pass the optimizer re-validates the AST shape, re-runs semantic
 * analysis, and enforces the security guard, so a pass that breaks structure,
 * semantics, or security ordering is rejected rather than silently accepted.
 */
import { describeChanges, inspectRetainedArithmetic, type OptimizationChange, type OptimizationDiagnostic } from "./OptimizationDiagnostics.ts";
import type { Program } from "../ast/index.ts";
import type { SemanticAnalysisResult } from "../semantic/index.ts";
import { SecurityOptimizationGuard } from "./SecurityOptimizationGuard.ts";
import { AstValidator } from "./AstValidator.ts";
import { AstValidationError } from "./AstValidationError.ts";
import type { OptimizationOptions, OptimizationPass } from "./OptimizationPass.ts";
import { RedundantBooleanGroupingPass } from "./passes/RedundantBooleanGroupingPass.ts";
import { ConstantPropagationPass } from "./passes/ConstantPropagationPass.ts";
import { ConstantFoldingPass } from "./passes/ConstantFoldingPass.ts";
import { ArithmeticSimplificationPass } from "./passes/ArithmeticSimplificationPass.ts";
import { ConstantConditionPass } from "./passes/ConstantConditionPass.ts";
import { BooleanSimplificationPass } from "./passes/BooleanSimplificationPass.ts";
import { UnreachableBranchPass } from "./passes/UnreachableBranchPass.ts";

/** Minimal semantic-analyzer contract used to validate programs between passes. */
export interface OptimizationSemanticValidator {
  /**
   * Analyzes a program.
   *
   * @param program The program to analyze.
   * @param sourceName Optional source name for diagnostics.
   * @returns Whether the program is valid, plus any diagnostics.
   */
  analyze(program: Program, sourceName?: string): SemanticAnalysisResult;
}

const verifiedPasses = [RedundantBooleanGroupingPass, ConstantPropagationPass, ConstantFoldingPass,
  ArithmeticSimplificationPass, ConstantConditionPass, BooleanSimplificationPass, UnreachableBranchPass];

function isVerified(pass: OptimizationPass): boolean {
  return verifiedPasses.some((type) => Object.getPrototypeOf(pass) === type.prototype && pass.transform === type.prototype.transform);
}

// Registration order defines execution order; selection never reorders passes.
/** Applies an ordered set of optimization passes to a program. */
export class Optimizer {
  private readonly validator = new AstValidator();
  private readonly securityGuard = new SecurityOptimizationGuard();
  private readonly semantic: OptimizationSemanticValidator;
  private readonly passes: readonly OptimizationPass[];

  /**
   * @param semantic Semantic analyzer used to validate programs between passes.
   * @param passes Passes to run, in execution order; defaults to the verified
   *   built-in passes.
   * @throws {Error} When any pass has an empty or duplicate `id`.
   */
  constructor(
    semantic: OptimizationSemanticValidator,
    passes: readonly OptimizationPass[] = verifiedPasses.map((Pass) => new Pass()),
  ) {
    this.semantic = semantic;
    this.passes = [...passes];
    const ids = this.passes.map((pass) => pass.id);
    if (ids.some((id) => !id.trim()) || new Set(ids).size !== ids.length) throw new Error("Optimization pass IDs must be nonempty and unique");
  }

  /** Returns the IDs of the registered passes in execution order. */
  availablePasses(): readonly string[] { return this.passes.map((pass) => pass.id); }

  /**
   * Optimizes a program and reports per-pass changes and retained-arithmetic
   * diagnostics.
   *
   * @param program The program to optimize.
   * @param options Optimization options selecting and disabling passes.
   * @param sourceName Source name used in diagnostics and spans.
   * @returns The optimized program, the changes applied by each pass, and
   *   diagnostics for retained constant arithmetic.
   */
  inspect(program: Program, options: OptimizationOptions = {}, sourceName = "<source>"): {
    readonly program: Program;
    readonly passes: readonly { id: string; changes: readonly OptimizationChange[] }[];
    readonly diagnostics: readonly OptimizationDiagnostic[];
  } {
    const passes: { id: string; changes: readonly OptimizationChange[] }[] = [];
    const optimized = this.optimize(program, options, sourceName, (id, before, after) => {
      passes.push({ id, changes: describeChanges(before, after) });
    });
    return { program: optimized, passes, diagnostics: inspectRetainedArithmetic(optimized) };
  }

  /**
   * Runs the selected passes in order, validating and guarding each result.
   *
   * @param program The program to optimize.
   * @param options Options selecting/disabling passes; `enabled: false` returns
   *   a validated clone unchanged.
   * @param sourceName Source name used in diagnostics and spans.
   * @param observe Optional callback invoked after each pass with the pass ID
   *   and the before/after programs.
   * @returns The optimized program.
   * @throws {Error} When a selected or disabled pass ID is unknown.
   * @throws {AstValidationError} When a pass produces an invalid AST, fails
   *   semantic analysis, or violates the security guard.
   */
  optimize(program: Program, options: OptimizationOptions = {}, sourceName = "<source>",
    observe?: (id: string, before: Program, after: Program) => void): Program {
    const known = new Set(this.passes.map((pass) => pass.id));
    const selected = new Set(options.enabledPasses ?? known);
    const disabled = new Set(options.disabledPasses ?? []);
    for (const id of [...selected, ...disabled]) {
      if (!known.has(id)) throw new Error(`Unknown optimization pass: ${id}`);
    }
    const spans = this.validator.validate(program, "input");
    let current = structuredClone(program);
    this.validateSemantics(current, "input", sourceName);
    if (options.enabled === false) return current;
    for (const pass of this.passes) {
      if (!selected.has(pass.id) || disabled.has(pass.id)) continue;
      // Isolate each pass from both the caller and the last validated program.
      const candidate = pass.transform(structuredClone(current));
      this.validator.validate(candidate, pass.id, spans);
      this.validateSemantics(candidate, pass.id, sourceName);
      this.securityGuard.validate(current, candidate, pass.id, isVerified(pass));
      if (observe) observe(pass.id, structuredClone(current), structuredClone(candidate));
      current = structuredClone(candidate);
    }
    return current;
  }

  private validateSemantics(program: Program, stage: string, sourceName: string): void {
    const result = this.semantic.analyze(program, sourceName);
    if (!result.isValid) {
      const details = result.diagnostics.map((item) => `${item.sourceName}:${item.span.start.line}:${item.span.start.column} ${item.code}: ${item.message}`);
      throw new AstValidationError(stage, details.join("; "));
    }
  }
}
