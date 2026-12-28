/**
 * Safe compile-time evaluation of integer constants.
 *
 * Values are constrained to the range shared by the default C backend and the
 * BigInt interpreter, so folded results behave identically on both. The
 * asymmetric minimum is excluded so negative literals need no special encoding.
 */
import type { Expression } from "../ast/index.ts";

// Use the common safe range of the default C backend and the BigInt interpreter.
// Exclude the asymmetric minimum so generated negative literals need no special encoding.
const maximum = 2147483647n;
const minimum = -maximum;

function bounded(value: bigint): bigint | undefined {
  return value >= minimum && value <= maximum ? value : undefined;
}

/**
 * @param node The expression to evaluate.
 * @returns The constant value within the safe range, or `undefined` when the
 *   expression is not a safe constant (including division by zero or overflow).
 */
export function integerConstant(node: Expression): bigint | undefined {
  switch (node.kind) {
    case "IntegerLiteral": return bounded(BigInt(node.value));
    case "GroupingExpression": return integerConstant(node.expression);
    case "UnaryExpression": {
      if (node.operator !== "-") return undefined;
      const value = integerConstant(node.argument);
      return value === undefined ? undefined : bounded(-value);
    }
    case "BinaryExpression": {
      const left = integerConstant(node.left);
      const right = integerConstant(node.right);
      if (left === undefined || right === undefined) return undefined;
      switch (node.operator) {
        case "+": return bounded(left + right);
        case "-": return bounded(left - right);
        case "*": return bounded(left * right);
        case "/": return right === 0n ? undefined : bounded(left / right);
        default: return undefined;
      }
    }
    default: return undefined;
  }
}

/**
 * Builds an AST expression for an integer value.
 *
 * Negative values are emitted as a unary minus over a non-negative literal.
 *
 * @param value The integer value to represent.
 * @param span The source span to attach to the produced nodes.
 * @returns A literal expression, wrapped in a negation when negative.
 */
export function integerExpression(value: bigint, span: Expression["span"]): Expression {
  const literal = { kind: "IntegerLiteral" as const, value: (value < 0n ? -value : value).toString(), span };
  return value < 0n ? { kind: "UnaryExpression", operator: "-", argument: literal, span } : literal;
}
