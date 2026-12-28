/**
 * Contracts for optimization passes and the options that select them.
 *
 * A pass receives an isolated AST copy and returns a compatible program; the
 * optimizer validates every result before accepting it.
 */
import type { Program } from "../ast/index.ts";

// Passes receive an isolated AST and return a compatible program.
/** A single, named AST-to-AST optimization. */
export interface OptimizationPass {
  /** Stable identifier used to select, disable, and report the pass. */
  readonly id: string;
  /**
   * Transforms a program.
   *
   * @param program An isolated AST that the pass may modify or replace.
   * @returns The transformed, structurally compatible program.
   */
  transform(program: Program): Program;
}

/** Options controlling whether and which optimization passes run. */
export interface OptimizationOptions {
  /** When `false`, optimization is skipped and a validated clone is returned. */
  readonly enabled?: boolean;
  /** Pass IDs to run; defaults to all registered passes when omitted. */
  readonly enabledPasses?: readonly string[];
  /** Pass IDs to skip even if selected. */
  readonly disabledPasses?: readonly string[];
}
