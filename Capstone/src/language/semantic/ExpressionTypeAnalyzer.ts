/**
 * Expression type inference for the semantic analysis stage.
 *
 * Resolves the static type of each expression kind (literals, identifiers,
 * operators, result property access, and security checks). Name resolution and
 * diagnostics are supplied by the owning analyzer so that this module does not
 * own scope state.
 */

import { RESULT_PROPERTIES } from "../ast/expressions.ts";
import type { Expression } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import type { InferredType, SemanticErrorCode, SemanticType } from "./SemanticAnalyzer.ts";

/** Maps each supported result property to its static semantic type. */
const RESULT_PROPERTY_TYPES: Readonly<Record<string, SemanticType>> = Object.freeze({
  id: "string", status: "string", findings_count: "int",
  severity: "nullable_string", evidence: "EvidenceList",
  evidence_refs: "EvidenceList", finding_refs: "EvidenceList", origin: "string",
  analysis_id: "nullable_string", reason: "nullable_string", execution_status: "string",
});

/**
 * Resolves expression types without owning the surrounding semantic scope,
 * relying on callbacks for identifier resolution and diagnostic reporting.
 */
export class ExpressionTypeAnalyzer {
  private readonly resolveIdentifier: (name: string) => InferredType | undefined;
  private readonly reportDiagnostic: (code: SemanticErrorCode, message: string, span: SourceSpan) => void;
  private readonly validateSecurityCheck: (expression: Extract<Expression, { kind: "SecurityCheckExpression" }>) => void;

  /**
   * Creates an expression analyzer using the supplied callbacks.
   * @param resolveIdentifier Resolves a variable name to its current type.
   * @param reportDiagnostic Reports a semantic diagnostic.
   * @param validateSecurityCheck Validates a security check expression.
   */
  constructor(
    resolveIdentifier: (name: string) => InferredType | undefined,
    reportDiagnostic: (code: SemanticErrorCode, message: string, span: SourceSpan) => void,
    validateSecurityCheck: (expression: Extract<Expression, { kind: "SecurityCheckExpression" }>) => void,
  ) {
    this.resolveIdentifier = resolveIdentifier;
    this.reportDiagnostic = reportDiagnostic;
    this.validateSecurityCheck = validateSecurityCheck;
  }

  private resolve(name: string): InferredType | undefined { return this.resolveIdentifier(name); }
  private report(code: SemanticErrorCode, message: string, span: SourceSpan): void {
    this.reportDiagnostic(code, message, span);
  }

  /**
   * Infers the type of one language expression and records invalid operations.
   * @param expression Expression to infer.
   * @returns The inferred type, or `"unknown"` when it cannot be determined.
   */
  infer(expression: Expression): InferredType {
    switch (expression.kind) {
      case "IntegerLiteral":
        return "int";

      case "BooleanLiteral":
        return "bool";

      case "StringLiteral":
        return "string";

      case "Identifier": {
        const type = this.resolve(expression.name);

        if (type === undefined) {
          this.report("UNDEFINED_IDENTIFIER", `Variable '${expression.name}' is not declared`, expression.span);
          return "unknown";
        }

        return type;
      }

      case "UnaryExpression": {
        const argumentType = this.infer(expression.argument);
        const expected = expression.operator === "!" ? "bool" : "int";

        if (argumentType === "unknown") return "unknown";

        if (argumentType !== expected) {
          this.report(
            "INVALID_OPERATOR",
            `Operator '${expression.operator}' requires ${expected}, but received ${argumentType}`,
            expression.span,
          );
          return "unknown";
        }

        return expected;
      }

      case "BinaryExpression":
        return this.inferBinaryExpression(expression);

      case "LogicalExpression": {
        const leftType = this.infer(expression.left);
        const rightType = this.infer(expression.right);

        if (leftType === "unknown" || rightType === "unknown") return "unknown";

        if (leftType !== "bool" || rightType !== "bool") {
          this.report(
            "INVALID_OPERATOR",
            `Operator '${expression.operator}' requires two bool operands, but received ${leftType} and ${rightType}`,
            expression.span,
          );
          return "unknown";
        }

        return "bool";
      }

      case "GroupingExpression":
        return this.infer(expression.expression);

      case "ResultPropertyAccess": {
        const objectType = this.resolve(expression.object.name);

        if (objectType === undefined) {
          this.report(
            "UNDEFINED_IDENTIFIER",
            `Variable '${expression.object.name}' is not declared`,
            expression.object.span,
          );
          return "unknown";
        }

        if (objectType === "unknown") {
          return "unknown";
        }

        if (objectType !== "SecurityCheckResult") {
          this.report(
            "INVALID_RESULT_ACCESS",
            `Properties can only be accessed on SecurityCheckResult values; '${expression.object.name}' has type ${objectType}`,
            expression.span,
          );
          return "unknown";
        }

        if (!RESULT_PROPERTIES.some((property) => property === expression.property)) {
          this.report(
            "INVALID_RESULT_ACCESS",
            `Unsupported result property '${expression.property}'`,
            expression.span,
          );
          return "unknown";
        }

        return RESULT_PROPERTY_TYPES[expression.property] ?? "unknown";
      }

      case "SecurityCheckExpression":
        this.validateSecurityCheck(expression);
        return "SecurityCheckResult";

    }

    return "unknown";
  }

  private inferBinaryExpression(expression: Extract<Expression, { kind: "BinaryExpression" }>): InferredType {
    const leftType = this.infer(expression.left);
    const rightType = this.infer(expression.right);

    if (leftType === "unknown" || rightType === "unknown") return "unknown";

    if (["+", "-", "*", "/"].includes(expression.operator)) {
      if (leftType !== "int" || rightType !== "int") {
        this.report(
          "INVALID_OPERATOR",
          `Arithmetic operator '${expression.operator}' requires two int operands, but received ${leftType} and ${rightType}`,
          expression.span,
        );
        return "unknown";
      }
      return "int";
    }

    if ([">", "<", ">=", "<="].includes(expression.operator)) {
      if (leftType !== "int" || rightType !== "int") {
        this.report(
          "INVALID_OPERATOR",
          `Comparison operator '${expression.operator}' requires two int operands, but received ${leftType} and ${rightType}`,
          expression.span,
        );
        return "unknown";
      }
      return "bool";
    }

    if (expression.operator === "==" || expression.operator === "!=") {
      const comparableTypes: readonly SemanticType[] = ["int", "bool", "string", "nullable_string"];
      const compatibleStrings = ["string", "nullable_string"].includes(leftType) &&
        ["string", "nullable_string"].includes(rightType);

      if ((leftType !== rightType && !compatibleStrings) ||
          !comparableTypes.includes(leftType) || !comparableTypes.includes(rightType)) {
        this.report(
          "INVALID_OPERATOR",
          `Operator '${expression.operator}' requires compatible scalar values, but received ${leftType} and ${rightType}`,
          expression.span,
        );
        return "unknown";
      }
      return "bool";
    }

    this.report("UNSUPPORTED_OPERATION", `Unsupported binary operator '${expression.operator}'`, expression.span);
    return "unknown";
  }

}
