/**
 * Expression AST node contracts for the `.vq` language.
 *
 * Defines literal, identifier, unary, binary, logical, grouping, and
 * result-property access nodes, their operator unions, and the closed
 * `Expression` union used by parsers, interpreters, and code generators.
 */

import type { ExpressionNode } from "./core.ts";
import type { SecurityCheckExpression } from "./security.ts";

/**
 * Integer literal node.
 *
 * The digits are kept as an exact string; the interpreter decides how to
 * evaluate them.
 */
export interface IntegerLiteral extends ExpressionNode<"IntegerLiteral"> {
  readonly value: string;
}

/**
 * Boolean literal node holding `true` or `false`.
 */
export interface BooleanLiteral extends ExpressionNode<"BooleanLiteral"> {
  readonly value: boolean;
}

/**
 * String literal node holding its already-decoded text value.
 */
export interface StringLiteral extends ExpressionNode<"StringLiteral"> {
  readonly value: string;
}

/**
 * Reference to a named variable.
 */
export interface Identifier extends ExpressionNode<"Identifier"> {
  readonly name: string;
}

/**
 * Operators accepted by {@link UnaryExpression}.
 */
export type UnaryOperator = "!" | "-";
/**
 * Operators accepted by {@link BinaryExpression}.
 */
export type BinaryOperator = "+" | "-" | "*" | "/" | "==" | "!=" | ">" | "<" | ">=" | "<=";
/**
 * Operators accepted by {@link LogicalExpression}.
 */
export type LogicalOperator = "&&" | "||";

/**
 * Unary operation applying one operator to a single argument.
 */
export interface UnaryExpression extends ExpressionNode<"UnaryExpression"> {
  readonly operator: UnaryOperator;
  readonly argument: Expression;
}

/**
 * Binary operation applying one operator to two operands.
 */
export interface BinaryExpression extends ExpressionNode<"BinaryExpression"> {
  readonly operator: BinaryOperator;
  readonly left: Expression;
  readonly right: Expression;
}

/**
 * Logical operation kept separate from other binary expressions so
 * interpreters can implement short-circuit evaluation.
 */
export interface LogicalExpression extends ExpressionNode<"LogicalExpression"> {
  readonly operator: LogicalOperator;
  readonly left: Expression;
  readonly right: Expression;
}

/**
 * Parenthesized expression that retains its grouping location without
 * changing precedence.
 */
export interface GroupingExpression extends ExpressionNode<"GroupingExpression"> {
  readonly expression: Expression;
}

/**
 * Names of the properties that may be read from a security-check result.
 */
export const RESULT_PROPERTIES = ["id", "status", "findings_count", "severity", "evidence", "evidence_refs", "finding_refs", "origin", "analysis_id", "reason", "execution_status"] as const;
/**
 * Union of the supported result property names.
 */
export type ResultProperty = (typeof RESULT_PROPERTIES)[number];

/**
 * Access to a supported property on a security-check result identifier.
 */
export interface ResultPropertyAccess extends ExpressionNode<"ResultPropertyAccess"> {
  readonly object: Identifier;
  readonly property: ResultProperty;
}

/**
 * Closed union of every expression node, enabling exhaustive visitors and
 * future backends.
 */
export type Expression =
  | IntegerLiteral
  | BooleanLiteral
  | StringLiteral
  | Identifier
  | UnaryExpression
  | BinaryExpression
  | LogicalExpression
  | GroupingExpression
  | ResultPropertyAccess
  | SecurityCheckExpression;
