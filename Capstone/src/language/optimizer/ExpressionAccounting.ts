/**
 * Preserves original evaluation-step locations when folding expressions.
 *
 * Optimization replaces expressions with simpler ones but must keep the source
 * spans of the steps the original expression would have executed, so runtime
 * failures and traces still point at the original code.
 */
import type { Expression, TrailingSteps } from "../ast/index.ts";
import { expressionSourceSpan, leadingSteps, trailingSteps } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import { booleanConstant } from "./BooleanConstants.ts";

// Collect only the steps that the original expression would execute.
function fixedSteps(node: Expression): SourceSpan[] | undefined {
  const steps = [...leadingSteps(node)];
  const add = (child: Expression): boolean => {
    const nested = fixedSteps(child);
    if (nested === undefined) return false;
    steps.push(...nested);
    return true;
  };
  switch (node.kind) {
    case "SecurityCheckExpression":
    case "ResultPropertyAccess": return undefined;
    case "UnaryExpression": if (!add(node.argument)) return undefined; break;
    case "GroupingExpression": if (!add(node.expression)) return undefined; break;
    case "BinaryExpression": if (!add(node.left) || !add(node.right)) return undefined; break;
    case "LogicalExpression": {
      if (!add(node.left)) return undefined;
      const left = booleanConstant(node.left);
      if (left === undefined) return undefined;
      if ((node.operator === "&&" ? left : !left) && !add(node.right)) return undefined;
      break;
    }
  }
  for (const group of trailingSteps(node)) {
    if (group.when !== undefined) {
      const value = booleanConstant(node);
      if (value === undefined) return undefined;
      if (value !== group.when) continue;
    }
    steps.push(...group.spans);
  }
  return steps;
}

function sameSpan(left: SourceSpan, right: SourceSpan): boolean {
  return left.sourceName === right.sourceName && left.start.offset === right.start.offset &&
    left.end.offset === right.end.offset && left.start.line === right.start.line &&
    left.end.line === right.end.line && left.start.column === right.start.column && left.end.column === right.end.column;
}

function withSteps(node: Expression, sourceSpan: SourceSpan, before: readonly SourceSpan[], after: readonly TrailingSteps[]): Expression {
  const { evaluation: _previous, ...expression } = node;
  if (before.length === 1 && sameSpan(before[0], node.span) && sameSpan(sourceSpan, node.span) && after.length === 0) return expression;
  return { ...expression, evaluation: { sourceSpan, before, after } };
}

// Fold a proven constant without losing the original step locations.
/**
 * Wraps a constant replacement so it retains the original expression's
 * executed steps.
 *
 * @param original The expression being replaced.
 * @param replacement The folded constant expression.
 * @returns The replacement with carried-over evaluation metadata, or the
 *   original when its steps cannot be determined safely.
 */
export function accountConstant(original: Expression, replacement: Expression): Expression {
  const before = fixedSteps(original);
  if (before === undefined) return original;
  if (replacement.kind === "UnaryExpression" && replacement.operator === "-" && replacement.argument.kind === "IntegerLiteral") {
    // The synthetic literal does not add a step to the original expression.
    replacement = { ...replacement, argument: withSteps(replacement.argument, replacement.argument.span, [], []) };
  }
  return withSteps(replacement, expressionSourceSpan(original), before, []);
}

// Preserve the order of removed steps around an operand that still runs.
/**
 * Wraps a retained operand so removed steps keep their original order.
 *
 * @param original The original expression being simplified.
 * @param operand The surviving operand.
 * @param beforeOperand An operand whose steps ran before the survivor, if any.
 * @param afterOperand An operand whose steps ran after the survivor, if any.
 * @param when Optional condition controlling whether the removed steps ran.
 * @returns The operand with ordered evaluation metadata, or the original when
 *   the removed steps cannot be determined safely.
 */
export function accountOperand(original: Expression, operand: Expression, beforeOperand?: Expression, afterOperand?: Expression, when?: boolean): Expression {
  const before = beforeOperand === undefined ? [] : fixedSteps(beforeOperand);
  const after = afterOperand === undefined ? [] : fixedSteps(afterOperand);
  if (before === undefined || after === undefined) return original;
  const removed: TrailingSteps[] = after.length === 0 ? [] : [{ spans: after, ...(when === undefined ? {} : { when }) }];
  return withSteps(operand, expressionSourceSpan(original), [...leadingSteps(original), ...before, ...leadingSteps(operand)],
    [...trailingSteps(operand), ...removed, ...trailingSteps(original)]);
}
