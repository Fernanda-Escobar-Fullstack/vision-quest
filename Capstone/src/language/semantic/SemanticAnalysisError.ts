/**
 * Error raised when a caller requires a semantically valid program but the
 * analyzer produced one or more diagnostics.
 */

import type { SemanticDiagnostic } from "./SemanticAnalyzer.ts";

/**
 * Aggregates semantic diagnostics when a caller requires a valid program.
 * The error message summarizes the first diagnostic and the total count.
 */
export class SemanticAnalysisError extends Error {
  /** Diagnostics that caused the analysis to fail. */
  readonly diagnostics: readonly SemanticDiagnostic[];

  /**
   * @param diagnostics Diagnostics collected by the failed analysis.
   */
  constructor(diagnostics: readonly SemanticDiagnostic[]) {
    const first = diagnostics[0];
    const summary = first === undefined
      ? "Semantic analysis failed"
      : `${first.sourceName}:${first.span.start.line}:${first.span.start.column}: ${first.message}`;

    super(diagnostics.length > 1 ? `${summary} (${diagnostics.length} errors)` : summary);
    this.name = "SemanticAnalysisError";
    this.diagnostics = diagnostics;
  }
}
