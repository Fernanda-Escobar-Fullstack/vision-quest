/**
 * Constant condition pass.
 *
 * Replaces binary, unary, and logical expressions that evaluate to a fixed
 * boolean constant with a boolean literal, when discarding their operands is
 * safe.
 */
import type { Program } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { accountConstant } from "../ExpressionAccounting.ts";
import { rewriteExpressions } from "../AstExpressionRewriter.ts";
import { booleanConstant } from "../BooleanConstants.ts";
import { canDiscardExpression } from "../DiscardSafety.ts";

/** Folds expressions with a proven constant boolean result. */
export class ConstantConditionPass implements OptimizationPass {
  readonly id = "constant-condition";

  /**
   * @param program The isolated program to transform.
   * @returns The program with constant boolean conditions replaced.
   */
  transform(program: Program): Program {
    return rewriteExpressions(program, (node) => {
      if (node.kind !== "BinaryExpression" && node.kind !== "UnaryExpression" && node.kind !== "LogicalExpression") return node;
      if (!canDiscardExpression(node)) return node;
      const value = booleanConstant(node);
      return value === undefined ? node : accountConstant(node, { kind: "BooleanLiteral", value, span: node.span });
    });
  }
}
