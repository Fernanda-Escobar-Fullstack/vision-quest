/**
 * Constant folding pass for safe integer arithmetic.
 *
 * Folds integer literals, groupings, negation, and `+`, `-`, `*`, `/` when the
 * result stays within the range shared by both execution backends.
 */
import type { Program } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { accountConstant } from "../ExpressionAccounting.ts";
import { rewriteExpressions } from "../AstExpressionRewriter.ts";
import { integerConstant, integerExpression } from "../IntegerConstants.ts";

/** Folds safe constant integer expressions into literals. */
export class ConstantFoldingPass implements OptimizationPass {
  readonly id = "constant-folding";

  /**
   * @param program The isolated program to transform.
   * @returns The program with foldable integer expressions replaced.
   */
  transform(program: Program): Program {
    return rewriteExpressions(program, (node) => {
      if (node.kind !== "BinaryExpression" && node.kind !== "GroupingExpression") return node;
      const value = integerConstant(node);
      return value === undefined ? node : accountConstant(node, integerExpression(value, node.span));
    });
  }
}
