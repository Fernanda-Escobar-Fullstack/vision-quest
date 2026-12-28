/**
 * Lowers validated AST expressions into ordered C11 statements and temporary
 * values.
 *
 * Each expression is emitted exactly once, preserving evaluation order,
 * precedence, short-circuit behavior, and step counting.
 */
import type { Expression } from "../ast/index.ts";
import { leadingSteps, trailingSteps } from "../ast/index.ts";
import type { CGenerationContext, CValueType } from "./CGenerationContext.ts";
import { cStringLiteral } from "./CStringLiteral.ts";
import { CSecurityCheckEmitter } from "./CSecurityCheckEmitter.ts";
import { CBinaryOperatorEmitter } from "./CBinaryOperatorEmitter.ts";

/**
 * Emitted expression value represented by a C temporary name and its type.
 */
export interface CExpressionValue {
  readonly name: string;
  readonly type: CValueType;
}

/**
 * Lowers typed AST expressions into ordered C statements and temporary values.
 */
export class CExpressionEmitter {
  private readonly context: CGenerationContext;
  private readonly binaryOperators: CBinaryOperatorEmitter;

  /**
   * Receives the shared emission context without duplicating parsing or type checks.
   *
   * @param context Shared C generation context.
   */
  constructor(context: CGenerationContext) {
    this.context = context;
    this.binaryOperators = new CBinaryOperatorEmitter(context);
  }

  // Counts grouping nodes around a positive literal before applying a unary minus.
  private groupedLiteral(expression: Expression): { value: bigint; steps: number } | null {
    let current = expression;
    let steps = 0;
    while (current.kind === "GroupingExpression") {
      steps += leadingSteps(current).length + trailingSteps(current).reduce((total, group) => total + group.spans.length, 0);
      current = current.expression;
    }
    return current.kind === "IntegerLiteral" ? { value: BigInt(current.value), steps: steps + leadingSteps(current).length + trailingSteps(current).reduce((total, group) => total + group.spans.length, 0) } : null;
  }

  /**
   * Emits each expression exactly once while preserving AST precedence and source order.
   *
   * @param expression Validated AST expression to lower.
   * @returns The emitted temporary value and its C value type.
   */
  emit(expression: Expression): CExpressionValue {
    const context = this.context;
    const type = context.requireValueType(context.infer(expression), expression.span);
    for (const _span of leadingSteps(expression)) context.write("vq_step();");
    const value = this.emitValue(expression, type);
    // Charge removed operands only on the path that originally evaluated them.
    for (const group of trailingSteps(expression)) {
      if (group.when !== undefined) {
        if (value.type !== "bool") return context.fail("UNSUPPORTED_NODE", "Conditional execution steps require a boolean value", expression.span);
        context.open(group.when ? `if (${value.name})` : `if (!${value.name})`);
      }
      for (const _span of group.spans) context.write("vq_step();");
      if (group.when !== undefined) context.close();
    }
    return value;
  }

  private emitValue(expression: Expression, type: CValueType): CExpressionValue {
    const context = this.context;
    switch (expression.kind) {
      case "IntegerLiteral": {
        const value = BigInt(expression.value);
        if (value > context.types.maximumInteger) {
          return context.fail("INTEGER_OUT_OF_RANGE",
            `Integer literal is outside the supported signed ${context.types.integerWidth}-bit range`, expression.span);
        }
        return { type, name: context.temporary("int", context.types.literal(value)) };
      }
      case "BooleanLiteral":
        return { type, name: context.temporary("bool", expression.value ? "true" : "false") };

      case "StringLiteral": {
        const literal = cStringLiteral(expression.value);
        if (literal === null) {
          return context.fail("UNSUPPORTED_STRING", "String contains a NUL or an unpaired surrogate", expression.span);
        }
        return { type, name: context.temporary("string", literal) };
      }
      case "Identifier":
        return { type, name: context.temporary(type, context.cName(expression.name)) };

      case "GroupingExpression": {
        const nested = this.emit(expression.expression);
        return { type, name: context.temporary(type, nested.name) };
      }
      case "UnaryExpression": {
        // The negative minimum remains valid through parentheses and preserves step counting.
        const literal = expression.operator === "-" ? this.groupedLiteral(expression.argument) : null;
        if (literal !== null && context.types.isMinimumMagnitude(literal.value)) {
          for (let index = 0; index < literal.steps; index += 1) context.write("vq_step();");
          return { type, name: context.temporary("int", `INT${context.types.integerWidth}_MIN`) };
        }
        const argument = this.emit(expression.argument);
        const value = expression.operator === "!" ? `!${argument.name}` : `vq_neg(${argument.name})`;
        return { type, name: context.temporary(type, value) };
      }
      case "BinaryExpression": {
        const left = this.emit(expression.left);
        const right = this.emit(expression.right);
        // Evaluate both operands before performing the checked operation.
        const value = this.binaryOperators.emit(expression.operator, left, right, expression.span);
        return { type, name: context.temporary(type, value) };
      }
      case "LogicalExpression": {
        const left = this.emit(expression.left);
        const result = context.temporary("bool", left.name);
        // Evaluate the right operand only when short-circuit rules require it.
        context.write("// Skips the right operand when the left operand decides the result.");
        context.open(expression.operator === "&&" ? `if (${result})` : `if (!${result})`);
        const right = this.emit(expression.right);
        context.write(`${result} = ${right.name};`);
        context.close();
        return { type, name: result };
      }
      case "SecurityCheckExpression":
        return new CSecurityCheckEmitter(context, (entry) => this.emit(entry)).emit(expression);
      case "ResultPropertyAccess": {
        const owner = context.cName(expression.object.name);
        const property = expression.property;
        const value = property === "status" ? `vq_status_name(${owner}.status)` :
          property === "evidence" ? `${owner}.evidence` :
          property === "evidence_refs" ? `${owner}.evidence_refs` :
          property === "finding_refs" ? `${owner}.finding_refs` :
          property === "origin" ? `vq_origin_name(${owner}.origin)` :
          property === "analysis_id" ? `${owner}.analysis_id` :
          property === "execution_status" ? `${owner}.execution_status` : `${owner}.${property}`;
        return { type, name: context.temporary(type, value) };
      }
      default:
        return context.fail("UNSUPPORTED_NODE", "Unsupported expression node", (expression as Expression).span);
    }
  }
}
