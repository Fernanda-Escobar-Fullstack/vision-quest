/**
 * Redundant boolean grouping pass.
 *
 * Removes parentheses around boolean literals. Restricting removal to literals
 * avoids moving runtime failure locations for other expressions.
 */
import type { Program } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { accountConstant } from "../ExpressionAccounting.ts";
import { rewriteExpressions } from "../AstExpressionRewriter.ts";

// Restrict removal to boolean literals to avoid moving runtime failure locations.
/** Removes redundant grouping around boolean literals. */
export class RedundantBooleanGroupingPass implements OptimizationPass {
  readonly id = "redundant-boolean-grouping";

  /**
   * @param program The isolated program to transform.
   * @returns The program with boolean-literal groupings removed.
   */
  transform(program: Program): Program {
    return rewriteExpressions(program, (node) => node.kind === "GroupingExpression" && node.expression.kind === "BooleanLiteral"
      ? accountConstant(node, { ...node.expression, span: node.span }) : node);
  }
}
