/**
 * Diagnostic types for C transpilation and generation failures.
 */
import type { SourceSpan } from "../lexer/tokens.ts";

/**
 * Categories of problems reported while generating or compiling C code.
 */
export type CTranspilerDiagnosticCode =
  | "IMPORT_ERROR"
  | "SEMANTIC_ERROR"
  | "UNSUPPORTED_NODE"
  | "UNSUPPORTED_TYPE"
  | "INTEGER_OUT_OF_RANGE"
  | "UNSUPPORTED_STRING"
  | "C_COMPILER_ERROR"
  | "C_COMPILER_NOT_FOUND"
  | "C_COMPILER_TIMEOUT"
  | "C_FILE_ERROR";

/**
 * Represents a generation or compilation problem without losing source context.
 */
export interface CTranspilerDiagnostic {
  readonly code: CTranspilerDiagnosticCode;
  readonly message: string;
  readonly sourceName: string;
  readonly span?: SourceSpan;
}

/**
 * Keeps internal generator failures separate from ordinary compiler errors.
 */
export class CGenerationError extends Error {
  readonly diagnostic: CTranspilerDiagnostic;

  /**
   * @param diagnostic Structured diagnostic carried by the error.
   */
  constructor(diagnostic: CTranspilerDiagnostic) {
    super(diagnostic.message);
    this.diagnostic = diagnostic;
    this.name = "CGenerationError";
  }
}
