/**
 * Shared contract for code generators that consume the validated AST.
 */
import type { Program } from "../ast/index.ts";

/**
 * Code generators depend on the validated shared AST, not the CLI or the Security Engine.
 */
export interface AstBackend<Result, Options extends readonly unknown[]> {
  generate(program: Program, ...options: Options): Result;
}
