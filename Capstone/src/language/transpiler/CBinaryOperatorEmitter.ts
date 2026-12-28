/**
 * Emits C11 expressions for validated arithmetic and comparison operators.
 *
 * Arithmetic is delegated to checked runtime helpers, and string equality is
 * compared by value instead of by pointer identity.
 */
import type { BinaryOperator } from "../ast/expressions.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import type { CExpressionValue } from "./CExpressionEmitter.ts";
import type { CGenerationContext } from "./CGenerationContext.ts";

/**
 * Converts validated arithmetic and comparison operators into C11 expressions.
 */
export class CBinaryOperatorEmitter {
  private readonly context: CGenerationContext;

  /**
   * Uses the shared generation context for source-aware diagnostics.
   *
   * @param context Generation context used to report unsupported operators.
   */
  constructor(context: CGenerationContext) {
    this.context = context;
  }

  /**
   * Preserves checked arithmetic and compares string contents rather than pointers.
   *
   * @param operator Validated binary operator from the AST.
   * @param left Emitted left operand.
   * @param right Emitted right operand.
   * @param span Source location used for diagnostics.
   * @returns A C11 expression implementing the operator.
   * @throws {CGenerationError} When the operator is not supported.
   */
  emit(operator: BinaryOperator, left: CExpressionValue, right: CExpressionValue, span: SourceSpan): string {
    switch (operator) {
      case "+": return `vq_add(${left.name}, ${right.name})`;
      case "-": return `vq_sub(${left.name}, ${right.name})`;
      case "*": return `vq_mul(${left.name}, ${right.name})`;
      case "/": return `vq_div(${left.name}, ${right.name})`;
      case "==":
      case "!=":
        // strcmp returns zero for equal UTF-8 strings, regardless of storage addresses.
        return left.type === "string" || left.type === "nullable_string"
          ? `(vq_eq_nullable_string(${left.name}, ${right.name}) ${operator} true)`
          : `(${left.name} ${operator} ${right.name})`;
      case ">":
      case "<":
      case ">=":
      case "<=":
        return `(${left.name} ${operator} ${right.name})`;
      default:
        return this.context.fail("UNSUPPORTED_NODE", `Unsupported binary operator '${operator}'`, span);
    }
  }
}
