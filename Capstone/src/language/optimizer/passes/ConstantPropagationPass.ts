/**
 * Constant propagation pass.
 *
 * Replaces identifiers with proven integer literals in straight-line code.
 * Facts are dropped at control-flow joins, loop back edges, and imports rather
 * than guessing which assignments execute.
 */
import type { Expression, Program, Statement } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { accountConstant } from "../ExpressionAccounting.ts";
import { integerConstant, integerExpression } from "../IntegerConstants.ts";

// Track only proven integer values in straight-line code. Control-flow joins and
// loop back edges discard facts rather than guessing which assignments execute.
export class ConstantPropagationPass implements OptimizationPass {
  readonly id = "constant-propagation";

  /**
   * @param program The isolated program to transform.
   * @returns The program with proven constant identifiers replaced.
   */
  transform(program: Program): Program {
    return { ...program, body: this.rewriteStatements(program.body) };
  }

  private rewriteExpression(node: Expression, known: ReadonlyMap<string, bigint>): Expression {
    switch (node.kind) {
      case "Identifier": {
        const value = known.get(node.name);
        return value === undefined ? node : accountConstant(node, integerExpression(value, node.span));
      }
      case "UnaryExpression": return { ...node, argument: this.rewriteExpression(node.argument, known) };
      case "GroupingExpression": return { ...node, expression: this.rewriteExpression(node.expression, known) };
      case "BinaryExpression":
      case "LogicalExpression": return { ...node, left: this.rewriteExpression(node.left, known), right: this.rewriteExpression(node.right, known) };
      default: return node;
    }
  }

  private rewriteStatements(statements: readonly Statement[]): Statement[] {
    const known = new Map<string, bigint>();
    const remember = (name: string, expression: Expression): void => {
      const value = integerConstant(expression);
      if (value === undefined) known.delete(name);
      else known.set(name, value);
    };
    return statements.map((statement): Statement => {
      const rewrite = (node: Expression): Expression => this.rewriteExpression(node, known);
      switch (statement.kind) {
        case "VariableDeclaration": {
          const initializer = rewrite(statement.initializer);
          remember(statement.identifier.name, initializer);
          return { ...statement, initializer };
        }
        case "AssignmentExpression": {
          const value = rewrite(statement.value);
          remember(statement.target.name, value);
          return { ...statement, value };
        }
        case "PrintStatement":
        case "AssertStatement": return { ...statement, argument: rewrite(statement.argument) };
        case "IfStatement": {
          const test = rewrite(statement.test);
          known.clear();
          return { ...statement, test, consequent: { ...statement.consequent, body: this.rewriteStatements(statement.consequent.body) }, alternate: statement.alternate ? { ...statement.alternate, body: this.rewriteStatements(statement.alternate.body) } : null };
        }
        case "WhileStatement": {
          known.clear();
          return { ...statement, body: { ...statement.body, body: this.rewriteStatements(statement.body.body) } };
        }
        case "ImportStatement": known.clear(); return statement;
      }
    });
  }
}
