/**
 * Emits C11 statements from validated AST nodes.
 *
 * It delegates conditions, loops, and expressions to dedicated emitters while
 * preserving source order and step counting.
 */
import type { Statement } from "../ast/index.ts";
import type { CGenerationContext } from "./CGenerationContext.ts";
import { cStringLiteral } from "./CStringLiteral.ts";
import { CExpressionEmitter } from "./CExpressionEmitter.ts";
import { CControlFlowEmitter } from "./CControlFlowEmitter.ts";

/**
 * Emits statements separately from expression lowering and semantic analysis.
 */
export class CStatementEmitter {
  private readonly expressions: CExpressionEmitter;
  private readonly controlFlow: CControlFlowEmitter;
  private readonly context: CGenerationContext;

  /**
   * Delegates conditionals, loops, and expressions to their dedicated emitters.
   *
   * @param context Shared C generation context.
   */
  constructor(context: CGenerationContext) {
    this.context = context;
    this.expressions = new CExpressionEmitter(context);
    this.controlFlow = new CControlFlowEmitter(context, this.expressions, (body) => this.emitStatements(body));
  }

  /**
   * Emits a sequence of statements in their original order.
   *
   * @param statements Validated statements to lower.
   */
  emitStatements(statements: readonly Statement[]): void {
    // Preserve original statement order and the interpreter's step count.
    for (const statement of statements) this.emit(statement);
  }

  // Preserves the statement step count before lowering an AST statement.
  private emit(statement: Statement): void {
    const context = this.context;
    context.write(`// Vision Quest line ${statement.span.start.line}`);
    context.write("vq_step();");

    switch (statement.kind) {
      case "ImportStatement":
        return context.fail("UNSUPPORTED_NODE", "Unresolved project import", statement.span);
      case "VariableDeclaration": {
        const declaredType = context.requireValueType(context.infer(statement.initializer), statement.initializer.span);
        const initial = this.expressions.emit(statement.initializer);
        context.declare(statement.identifier.name, declaredType, statement.identifier.span);
        context.write(`${context.cType(declaredType)} ${context.cName(statement.identifier.name)} = ${initial.name};`);
        // C compilers with strict unused-variable warnings still accept valid VQ declarations.
        context.write(`(void)${context.cName(statement.identifier.name)};`);
        return;
      }
      case "AssignmentExpression": {
        const result = this.expressions.emit(statement.value);
        context.write(`${context.cName(statement.target.name)} = ${result.name};`);
        return;
      }
      case "PrintStatement": {
        const value = this.expressions.emit(statement.argument);
        if (value.type === "SecurityCheckResult") {
          return context.fail("UNSUPPORTED_TYPE", "Printing a complete security result is not supported; print individual properties", statement.span);
        }
        context.write(`vq_print_${value.type}(${value.name});`);
        return;
      }
      case "AssertStatement": {
        const condition = this.expressions.emit(statement.argument);
        const source = cStringLiteral(statement.span.sourceName ?? context.sourceName);
        if (source === null) return context.fail("UNSUPPORTED_STRING", "Invalid assertion source name", statement.span);
        context.write(`vq_assert(${condition.name}, ${source}, ${statement.span.start.line}, ${statement.span.start.column});`);
        return;
      }
      case "IfStatement":
        this.controlFlow.emitIf(statement);
        return;
      case "WhileStatement":
        this.controlFlow.emitWhile(statement);
        return;
      default:
        return context.fail("UNSUPPORTED_NODE", "Unsupported statement node", (statement as Statement).span);
    }
  }
}
