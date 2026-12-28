/**
 * Evaluation-metadata contracts and accessors for expression AST nodes.
 *
 * Optimization passes annotate expressions with source spans whose evaluation
 * must be preserved; runtimes use these helpers to retain source locations and
 * execution budgets after AST rewriting.
 */

import type { SourceSpan } from "../lexer/tokens.ts";
import type { Expression } from "./expressions.ts";

/**
 * A trailing evaluation step paired with the condition under which it ran.
 *
 * `spans` are the source spans visited, and `when` optionally records the
 * branch condition that enabled them.
 */
export interface TrailingSteps {
  readonly spans: readonly SourceSpan[];
  readonly when?: boolean;
}

/**
 * Evaluation metadata attached to an expression by optimization passes.
 *
 * `before` holds spans evaluated ahead of the expression and `after` holds
 * trailing steps, preserving execution detail beyond the node's own span. This
 * keeps the original execution budget when an expression uses fewer AST nodes.
 */
export interface ExpressionEvaluation {
  readonly sourceSpan: SourceSpan;
  readonly before: readonly SourceSpan[];
  readonly after: readonly TrailingSteps[];
}

/**
 * Returns the span representing an expression's evaluation source.
 *
 * @param node Expression to inspect.
 * @returns The evaluation span when present, otherwise the node's own span.
 */
export function expressionSourceSpan(node: Expression): SourceSpan {
  return node.evaluation?.sourceSpan ?? node.span;
}

/**
 * Returns the spans evaluated before an expression.
 *
 * @param node Expression to inspect.
 * @returns The recorded leading spans, or the node's own span when there is no
 * evaluation metadata.
 */
export function leadingSteps(node: Expression): readonly SourceSpan[] {
  return node.evaluation?.before ?? [node.span];
}

/**
 * Returns the trailing evaluation steps for an expression.
 *
 * @param node Expression to inspect.
 * @returns The recorded trailing steps, or an empty array when there is no
 * evaluation metadata.
 */
export function trailingSteps(node: Expression): readonly TrailingSteps[] {
  return node.evaluation?.after ?? [];
}
