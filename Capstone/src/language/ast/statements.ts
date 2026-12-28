/**
 * Statement AST node contracts for the `.vq` language.
 *
 * Defines imports, variable declarations, assignments, blocks, conditionals,
 * loops, and output/assertion statements, plus the closed `Statement` union.
 */

import type { AstNode } from "./core.ts";
import type { Expression, Identifier, StringLiteral } from "./expressions.ts";

/**
 * Top-level import statement whose dependency is resolved before semantic
 * validation and execution.
 */
export interface ImportStatement extends AstNode<"ImportStatement"> {
  readonly path: StringLiteral;
}

/**
 * `let` declaration binding an identifier to an initializer expression.
 */
export interface VariableDeclaration extends AstNode<"VariableDeclaration"> {
  readonly identifier: Identifier;
  readonly initializer: Expression;
}

/**
 * Assignment to an existing identifier.
 *
 * Named to match the project documentation; grammatically it is only a
 * statement.
 */
export interface AssignmentExpression extends AstNode<"AssignmentExpression"> {
  readonly target: Identifier;
  readonly value: Expression;
}

/**
 * Sequence of statements enclosed in braces, used as a control-flow body.
 */
export interface BlockStatement extends AstNode<"BlockStatement"> {
  readonly body: readonly Statement[];
}

/**
 * Conditional statement with a required consequent block and an optional
 * alternate block.
 */
export interface IfStatement extends AstNode<"IfStatement"> {
  readonly test: Expression;
  readonly consequent: BlockStatement;
  readonly alternate: BlockStatement | null;
}

/**
 * Loop statement executing its body while the test expression holds.
 */
export interface WhileStatement extends AstNode<"WhileStatement"> {
  readonly test: Expression;
  readonly body: BlockStatement;
}

/**
 * Statement that prints the value of its argument expression.
 */
export interface PrintStatement extends AstNode<"PrintStatement"> {
  readonly argument: Expression;
}

/**
 * Statement that asserts its argument expression holds.
 */
export interface AssertStatement extends AstNode<"AssertStatement"> {
  readonly argument: Expression;
}

/**
 * Closed union of every statement node. Free-standing blocks are not
 * statements in the approved grammar.
 */
export type Statement =
  | ImportStatement
  | VariableDeclaration
  | AssignmentExpression
  | IfStatement
  | WhileStatement
  | PrintStatement
  | AssertStatement;
