/**
 * Boolean simplification pass.
 *
 * Applies identity rules for `&&` and `||` with literal operands while
 * preserving evaluation of any operand that must still run and keeping the
 * original step locations.
 */
import type { Program } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { accountConstant, accountOperand } from "../ExpressionAccounting.ts";
import { rewriteExpressions } from "../AstExpressionRewriter.ts";
import { canDiscardExpression } from "../DiscardSafety.ts";

/** Simplifies logical expressions with boolean literal operands. */
export class BooleanSimplificationPass implements OptimizationPass {
  readonly id = "boolean-simplification";

  /**
   * @param program The isolated program to transform.
   * @returns The program with simplifiable logical expressions rewritten.
   */
  transform(program: Program): Program {
    return rewriteExpressions(program, (node) => {
      if (node.kind !== "LogicalExpression") return node;
      const { left, right, operator } = node;
      if (left.kind === "BooleanLiteral") {
        const skipsRight = operator === "&&" ? !left.value : left.value;
        if (!skipsRight) return accountOperand(node, right, left);
        if (canDiscardExpression(right)) return accountConstant(node, { ...left, span: node.span });
      }
      // Keep the left operand when it must be evaluated before the result is known.
      if (right.kind === "BooleanLiteral" && (operator === "&&" ? right.value : !right.value)) return accountOperand(node, left, undefined, right, operator === "&&");
      return node;
    });
  }
}
