/**
 * Arithmetic identity simplification pass.
 *
 * Removes neutral `0` and `1` operands from `+`, `-`, `*`, and `/` only when the
 * nonconstant operand is still evaluated and no wide integer literal is
 * involved.
 */
import type { Program } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { accountOperand } from "../ExpressionAccounting.ts";
import { hasWideIntegerLiteral } from "../DiscardSafety.ts";
import { rewriteExpressions } from "../AstExpressionRewriter.ts";

// Remove only identities that retain evaluation of the nonconstant operand.
/** Removes identity arithmetic (`x + 0`, `x * 1`, etc.). */
export class ArithmeticSimplificationPass implements OptimizationPass {
  readonly id = "arithmetic-simplification";

  /**
   * @param program The isolated program to transform.
   * @returns The program with identity arithmetic simplified.
   */
  transform(program: Program): Program {
    return rewriteExpressions(program, (node) => {
      if (node.kind !== "BinaryExpression") return node;
      const { left, right, operator } = node;
      const identity = operator === "+" || operator === "-" ? "0" : operator === "*" || operator === "/" ? "1" : null;
      if (identity === null || hasWideIntegerLiteral(node)) return node;
      // Retain the operand's source span so failures still point to the original expression.
      if (right.kind === "IntegerLiteral" && BigInt(right.value).toString() === identity) return accountOperand(node, left, undefined, right);
      if ((operator === "+" || operator === "*") && left.kind === "IntegerLiteral" && BigInt(left.value).toString() === identity) return accountOperand(node, right, left);
      return node;
    });
  }
}
