/**
 * Bottom-up expression rewriting over an execution AST.
 *
 * Traverses executable expressions and returns a new program where each
 * expression is replaced by the callback's result. Security-check configuration
 * grammar is treated as non-executable and left untouched.
 */
import type { BlockStatement, Expression, Program, Statement } from "../ast/index.ts";

// Rewrites executable expressions bottom-up without changing security configuration grammar.
/**
 * Rewrites every executable expression in a program bottom-up.
 *
 * Children are rewritten before the callback sees their parent, and
 * `SecurityCheckExpression` configuration is preserved as-is.
 *
 * @param program The program to rewrite.
 * @param rewrite Callback applied to each executable expression.
 * @returns A new program with rewritten expressions.
 */
export function rewriteExpressions(program: Program, rewrite: (expression: Expression) => Expression): Program {
  function expression(node: Expression): Expression {
    switch (node.kind) {
      case "UnaryExpression": return rewrite({ ...node, argument: expression(node.argument) });
      case "BinaryExpression":
      case "LogicalExpression": return rewrite({ ...node, left: expression(node.left), right: expression(node.right) });
      case "GroupingExpression": return rewrite({ ...node, expression: expression(node.expression) });
      case "SecurityCheckExpression": return node;
      default: return rewrite(node);
    }
  }
  function block(node: BlockStatement): BlockStatement {
    return { ...node, body: node.body.map(statement) };
  }
  function statement(node: Statement): Statement {
    switch (node.kind) {
      case "VariableDeclaration": return { ...node, initializer: expression(node.initializer) };
      case "AssignmentExpression": return { ...node, value: expression(node.value) };
      case "PrintStatement":
      case "AssertStatement": return { ...node, argument: expression(node.argument) };
      case "IfStatement": return { ...node, test: expression(node.test), consequent: block(node.consequent), alternate: node.alternate ? block(node.alternate) : null };
      case "WhileStatement": return { ...node, test: expression(node.test), body: block(node.body) };
      case "ImportStatement": return node;
    }
  }
  return { ...program, body: program.body.map(statement) };
}
