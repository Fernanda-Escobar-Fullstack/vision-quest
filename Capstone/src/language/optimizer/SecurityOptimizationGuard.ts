/**
 * Guards security-relevant program structure across optimizations.
 *
 * It verifies that security checks, result reads, and status comparisons are
 * preserved in the same order, and that unverified passes cannot change
 * programs containing security operations, assertions, or loops.
 */
import { isDeepStrictEqual } from "node:util";
import type { Expression, Program, Statement } from "../ast/index.ts";
import { AstValidationError } from "./AstValidationError.ts";

type SecurityOperation = Extract<Expression, { kind: "SecurityCheckExpression" | "ResultPropertyAccess" }>;

interface ProtectedOperations {
  readonly security: readonly SecurityOperation[];
  readonly statusComparisons: readonly Expression[];
  readonly guarded: boolean;
}

function readsStatus(node: Expression): boolean {
  return node.kind === "GroupingExpression" ? readsStatus(node.expression) :
    node.kind === "ResultPropertyAccess" && node.property === "status";
}

// Collect security operations in source order, including unreachable branches.
function collect(program: Program): ProtectedOperations {
  const security: SecurityOperation[] = [];
  const statusComparisons: Expression[] = [];
  let guarded = false;
  const expression = (node: Expression): void => {
    switch (node.kind) {
      case "SecurityCheckExpression":
      case "ResultPropertyAccess": {
        guarded = true;
        const { evaluation: _steps, ...operation } = node;
        security.push(operation);
        break;
      }
      case "UnaryExpression": expression(node.argument); break;
      case "GroupingExpression": expression(node.expression); break;
      case "BinaryExpression": {
        if ((node.operator === "==" || node.operator === "!=") && (readsStatus(node.left) || readsStatus(node.right))) {
          const { evaluation: _steps, ...comparison } = node;
          statusComparisons.push(comparison);
        }
        expression(node.left); expression(node.right);
        break;
      }
      case "LogicalExpression": expression(node.left); expression(node.right); break;
    }
  };
  const statement = (node: Statement): void => {
    switch (node.kind) {
      case "VariableDeclaration": expression(node.initializer); break;
      case "AssignmentExpression": expression(node.value); break;
      case "AssertStatement": guarded = true; expression(node.argument); break;
      case "PrintStatement": expression(node.argument); break;
      case "IfStatement":
        expression(node.test);
        node.consequent.body.forEach(statement);
        node.alternate?.body.forEach(statement);
        break;
      case "WhileStatement":
        guarded = true;
        expression(node.test);
        node.body.body.forEach(statement);
        break;
    }
  };
  program.body.forEach(statement);
  return { security, statusComparisons, guarded };
}

export class SecurityOptimizationGuard {
  /**
   * Checks that an optimization preserved security-relevant structure.
   *
   * @param before The program before the pass.
   * @param after The program after the pass.
   * @param stage The pass or phase name used in any validation error.
   * @param trusted Whether the pass is one of the verified built-in passes.
   * @throws {AstValidationError} When security operations or status
   *   comparisons changed, or an unverified pass changed a guarded program.
   */
  validate(before: Program, after: Program, stage: string, trusted: boolean): void {
    const original = collect(before);
    const candidate = collect(after);
    if (!isDeepStrictEqual(original.security, candidate.security) || !isDeepStrictEqual(original.statusComparisons, candidate.statusComparisons)) {
      throw new AstValidationError(stage, "Optimization changed security operations, status comparisons or their order");
    }
    // An arbitrary pass cannot prove that a changed guard preserves security or limits.
    if (!trusted && (original.guarded || candidate.guarded) && !isDeepStrictEqual(before, after)) {
      throw new AstValidationError(stage, "Unverified pass cannot change a program with security operations, assertions or loops");
    }
  }
}
