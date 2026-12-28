/**
 * Core AST contracts shared by all `.vq` language stages.
 *
 * Defines the base node shape carrying a kind and source span, the expression
 * node shape with optional evaluation metadata, and the program root node.
 */

import type { SourceSpan } from "../lexer/tokens.ts";
import type { ExpressionEvaluation } from "./ExpressionEvaluation.ts";
import type { Statement } from "./statements.ts";

/**
 * Base shape for every AST node: a discriminant `kind` and a source `span`.
 *
 * @typeParam Kind The literal kind string identifying the concrete node.
 */
export interface AstNode<Kind extends string> {
  readonly kind: Kind;
  readonly span: SourceSpan;
}

/**
 * AST node that represents an expression and may carry evaluation metadata
 * produced by optimization passes to preserve runtime accounting.
 *
 * @typeParam Kind The literal kind string identifying the concrete node.
 */
export interface ExpressionNode<Kind extends string> extends AstNode<Kind> {
  readonly evaluation?: ExpressionEvaluation;
}

/**
 * Root node of a parsed program, holding its top-level statements in order.
 */
export interface Program extends AstNode<"Program"> {
  readonly body: readonly Statement[];
}
