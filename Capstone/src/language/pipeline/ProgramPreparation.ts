/**
 * Bridges semantic analysis and the execution backends by preparing a resolved
 * AST for execution, optionally applying optimization.
 *
 * Keeping this step separate lets both backends share the same preparation
 * policy without depending on the optimizer directly.
 */
import type { Program } from "../ast/index.ts";
import { Optimizer, type OptimizationOptions, type OptimizationSemanticValidator } from "../optimizer/index.ts";

/** Strategy for turning a resolved program into the program a backend will run. */
export interface ProgramPreparation {
  /**
   * Prepares a resolved program for execution.
   *
   * @param program The resolved, semantically-checked AST.
   * @param sourceName The source name used in diagnostics and spans.
   * @returns The program to execute (optimized when applicable).
   */
  prepare(program: Program, sourceName: string): Program;
}

/**
 * Default {@link ProgramPreparation} that runs the optimizer.
 *
 * Optimization is skipped when it is disabled or when the program does not pass
 * semantic analysis, so the backend can report its normal diagnostics.
 */
export class OptimizedProgramPreparation implements ProgramPreparation {
  private readonly optimizer: Optimizer;
  private readonly semantic: OptimizationSemanticValidator;
  private readonly options: OptimizationOptions;

  /**
   * @param semantic Semantic validator used to gate optimization on validity.
   * @param options Optimization options shared by every prepared program.
   * @param optimizer Optimizer instance; defaults to one bound to `semantic`.
   */
  constructor(semantic: OptimizationSemanticValidator,
    options: OptimizationOptions = {}, optimizer = new Optimizer(semantic)) {
    this.semantic = semantic;
    this.options = options;
    this.optimizer = optimizer;
  }

  prepare(program: Program, sourceName: string): Program {
    // Let the backend report its normal diagnostics for invalid source programs.
    if (this.options.enabled === false || !this.semantic.analyze(program, sourceName).isValid) return program;
    return this.optimizer.optimize(program, this.options, sourceName);
  }
}
