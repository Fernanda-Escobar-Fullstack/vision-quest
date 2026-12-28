/**
 * Safety predicates for discarding otherwise-unreachable code.
 *
 * Expressions and statements may only be removed when evaluating them has no
 * backend-sensitive effect or observable runtime failure, and wide integer
 * literals are retained so C range diagnostics cannot be hidden.
 */
import type { Expression, Statement } from "../ast/index.ts";

// Keep backend-sensitive expressions even when they cannot run.
/**
 * Reports whether an expression is safe to discard entirely.
 *
 * Security results and property access are never discardable, and values whose
 * literal encoding differs across backends are treated as unsafe.
 *
 * @param node The expression to check.
 * @returns `true` when removing the expression cannot change observable behavior.
 */
export function canDiscardExpression(node: Expression): boolean {
  switch (node.kind) {
    case "IntegerLiteral": return BigInt(node.value) <= 2147483647n;
    case "BooleanLiteral":
    case "Identifier": return true;
    case "StringLiteral": return !node.value.includes("\0") && Buffer.from(node.value, "utf8").toString("utf8") === node.value;
    case "GroupingExpression": return canDiscardExpression(node.expression);
    case "UnaryExpression": return canDiscardExpression(node.argument);
    case "BinaryExpression":
    case "LogicalExpression": return canDiscardExpression(node.left) && canDiscardExpression(node.right);
    case "ResultPropertyAccess":
    case "SecurityCheckExpression": return false;
  }
}

function hasKnownPrintType(node: Expression): boolean {
  if (node.kind === "GroupingExpression") return hasKnownPrintType(node.expression);
  return node.kind !== "Identifier";
}

/**
 * Reports whether a statement is safe to discard entirely.
 *
 * Prints of identifiers are excluded because an identifier may hold a complete
 * security result, and imports are never discardable.
 *
 * @param node The statement to check.
 * @returns `true` when removing the statement cannot change observable behavior.
 */
export function canDiscardStatement(node: Statement): boolean {
  switch (node.kind) {
    case "VariableDeclaration": return canDiscardExpression(node.initializer);
    case "AssignmentExpression": return canDiscardExpression(node.value);
    case "AssertStatement": return canDiscardExpression(node.argument);
    case "PrintStatement":
      // An identifier may hold a complete security result, which C cannot print.
      return hasKnownPrintType(node.argument) && canDiscardExpression(node.argument);
    case "IfStatement": return canDiscardExpression(node.test) && node.consequent.body.every(canDiscardStatement) && (node.alternate?.body.every(canDiscardStatement) ?? true);
    case "WhileStatement": return canDiscardExpression(node.test) && node.body.body.every(canDiscardStatement);
    case "ImportStatement": return false;
  }
}

// Keep wide literals in place so C range diagnostics cannot be hidden.
/**
 * Reports whether an expression contains an integer literal above the safe range.
 *
 * @param node The expression to inspect.
 * @returns `true` when a wide integer literal is present.
 */
export function hasWideIntegerLiteral(node: Expression): boolean {
  switch (node.kind) {
    case "IntegerLiteral": return BigInt(node.value) > 2147483647n;
    case "GroupingExpression": return hasWideIntegerLiteral(node.expression);
    case "UnaryExpression": return hasWideIntegerLiteral(node.argument);
    case "BinaryExpression":
    case "LogicalExpression": return hasWideIntegerLiteral(node.left) || hasWideIntegerLiteral(node.right);
    default: return false;
  }
}
