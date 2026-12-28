/**
 * Generates C11 conditional and iterative blocks from validated statements.
 *
 * Statement dispatch stays with the statement emitter; this module only owns
 * if/while lowering and lexical block management.
 */
import type { BlockStatement, IfStatement, Statement, WhileStatement } from "../ast/statements.ts";
import type { CExpressionEmitter } from "./CExpressionEmitter.ts";
import type { CGenerationContext } from "./CGenerationContext.ts";

/**
 * Generates conditional and iterative C blocks without owning statement dispatch.
 */
export class CControlFlowEmitter {
  private readonly context: CGenerationContext;
  private readonly expressions: CExpressionEmitter;
  private readonly emitStatements: (statements: readonly Statement[]) => void;

  /**
   * Receives AST emission collaborators without creating circular dependencies.
   *
   * @param context Shared C generation context.
   * @param expressions Expression emitter used for conditions.
   * @param emitStatements Callback that emits the body of a block.
   */
  constructor(
    context: CGenerationContext,
    expressions: CExpressionEmitter,
    emitStatements: (statements: readonly Statement[]) => void,
  ) {
    this.context = context;
    this.expressions = expressions;
    this.emitStatements = emitStatements;
  }

  /**
   * Creates an independent lexical scope for each conditional branch.
   *
   * @param statement Validated if statement to lower.
   */
  emitIf(statement: IfStatement): void {
    this.context.write("// Evaluates the condition and executes the matching branch.");
    const condition = this.expressions.emit(statement.test);
    this.emitBlock(statement.consequent, `if (${condition.name})`);
    if (statement.alternate !== null) {
      this.emitBlock(statement.alternate, "else");
    }
  }

  /**
   * Re-evaluates the condition and applies the global iteration guard per iteration.
   *
   * @param statement Validated while statement to lower.
   */
  emitWhile(statement: WhileStatement): void {
    this.context.write("// Rechecks the condition and counts each executed iteration.");
    this.context.open("while (true)");
    const condition = this.expressions.emit(statement.test);
    this.context.write(`if (!${condition.name}) break;`);
    this.context.write("vq_iteration();");
    this.emitBlock(statement.body, "");
    this.context.close();
  }

  // Enters and leaves matching C and Vision Quest lexical scopes.
  private emitBlock(block: BlockStatement, header: string): void {
    this.context.open(header);
    this.emitStatements(block.body);
    this.context.close();
  }
}
