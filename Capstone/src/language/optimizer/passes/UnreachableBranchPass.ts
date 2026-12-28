/**
 * Unreachable branch pass.
 *
 * Empties `if`/`while` blocks whose condition is a proven boolean constant and
 * selects the unreachable block, but only when the removed statements are safe
 * to discard. Loop guards and iteration counters are retained.
 */
import type { BlockStatement, Expression, Program, Statement } from "../../ast/index.ts";
import type { OptimizationPass } from "../OptimizationPass.ts";
import { booleanConstant } from "../BooleanConstants.ts";
import { canDiscardExpression, canDiscardStatement } from "../DiscardSafety.ts";

/** Empties provably unreachable `if`/`while` blocks. */
export class UnreachableBranchPass implements OptimizationPass {
  readonly id = "unreachable-branch";

  /**
   * @param program The isolated program to transform.
   * @returns The program with unreachable blocks emptied where safe.
   */
  transform(program: Program): Program {
    return { ...program, body: program.body.map((node) => this.rewriteStatement(node)) };
  }

  private condition(node: Expression): boolean | undefined {
    return canDiscardExpression(node) ? booleanConstant(node) : undefined;
  }

  private rewriteBlock(block: BlockStatement): BlockStatement {
    return { ...block, body: block.body.map((node) => this.rewriteStatement(node)) };
  }

  private unreachable(block: BlockStatement): BlockStatement {
    return block.body.every(canDiscardStatement) ? { ...block, body: [] } : block;
  }

  private rewriteStatement(node: Statement): Statement {
    switch (node.kind) {
      case "IfStatement": {
        const value = this.condition(node.test);
        // Keep the selected block in its original scope and retain the condition trace.
        return { ...node,
          consequent: value === false ? this.unreachable(node.consequent) : this.rewriteBlock(node.consequent),
          alternate: node.alternate === null ? null : value === true
            ? this.unreachable(node.alternate) : this.rewriteBlock(node.alternate),
        };
      }
      case "WhileStatement":
        // Keep the loop guard and iteration counter; never unroll a loop.
        return { ...node, body: this.condition(node.test) === false ? this.unreachable(node.body) : this.rewriteBlock(node.body) };
      default: return node;
    }
  }
}
