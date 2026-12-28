/**
 * Public, dependency-free AST surface for the `.vq` language.
 *
 * Re-exports the core, expression, statement, security, and evaluation
 * contracts so interpreters and code generators can import them from a single
 * module.
 */

export type { AstNode, ExpressionNode, Program } from "./core.ts";
export type {
  Expression, IntegerLiteral, BooleanLiteral, StringLiteral, Identifier,
  UnaryOperator, BinaryOperator, LogicalOperator, UnaryExpression, BinaryExpression,
  LogicalExpression, GroupingExpression, ResultProperty, ResultPropertyAccess,
} from "./expressions.ts";
export { RESULT_PROPERTIES } from "./expressions.ts";
export type {
  Statement, ImportStatement, VariableDeclaration, AssignmentExpression, BlockStatement,
  IfStatement, WhileStatement, PrintStatement, AssertStatement,
} from "./statements.ts";
export type {
  SecurityCheckExpression, VerifierReference, UseClause, SourceClause,
  TargetClause, OptionsBlock, ExpectBlock, ConfigEntry, ConfigValue, ConfigScalar,
  ConfigList, CheckItem, NegativeConfigInteger,
} from "./security.ts";
export type { ExpressionEvaluation, TrailingSteps } from "./ExpressionEvaluation.ts";
export { expressionSourceSpan, leadingSteps, trailingSteps } from "./ExpressionEvaluation.ts";
