/**
 * Safe compile-time evaluation of boolean constants.
 *
 * Evaluates only literals, groupings, negation, short-circuit logic, and
 * constant comparisons whose result is identical on both execution backends;
 * anything else returns `undefined` (unknown).
 */
import type { Expression } from "../ast/index.ts";
import { integerConstant } from "./IntegerConstants.ts";

// Evaluate only constants that are safe in both execution backends.
/**
 * Attempts to evaluate an expression as a constant boolean.
 *
 * @param node The expression to evaluate.
 * @returns The constant value, or `undefined` when it is not a safe constant.
 */
export function booleanConstant(node: Expression): boolean | undefined {
  switch (node.kind) {
    case "BooleanLiteral": return node.value;
    case "GroupingExpression": return booleanConstant(node.expression);
    case "UnaryExpression": {
      if (node.operator !== "!") return undefined;
      const value = booleanConstant(node.argument);
      return value === undefined ? undefined : !value;
    }
    case "LogicalExpression": {
      const left = booleanConstant(node.left);
      if (left === undefined) return undefined;
      if (node.operator === "&&" && !left) return false;
      if (node.operator === "||" && left) return true;
      return booleanConstant(node.right);
    }
    case "BinaryExpression": {
      const left = integerConstant(node.left);
      const right = integerConstant(node.right);
      if (left !== undefined && right !== undefined) {
        switch (node.operator) {
          case "==": return left === right;
          case "!=": return left !== right;
          case ">": return left > right;
          case "<": return left < right;
          case ">=": return left >= right;
          case "<=": return left <= right;
        }
      }
      if (node.operator !== "==" && node.operator !== "!=") return undefined;
      const a = booleanConstant(node.left);
      const b = booleanConstant(node.right);
      if (a === undefined || b === undefined) return undefined;
      return node.operator === "==" ? a === b : a !== b;
    }
    default: return undefined;
  }
}
