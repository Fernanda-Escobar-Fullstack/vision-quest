/**
 * Static analysis stage for Vision Quest programs.
 *
 * Resolves names across nested scopes, infers expression types, and reports
 * semantic diagnostics (duplicate variables, undefined identifiers, type
 * mismatches, invalid operators, and verifier configuration errors) before a
 * program is executed. The analyzer never mutates the AST.
 */

import type {
  BlockStatement,
  Expression,
  Program,
  Statement,
} from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import { SemanticAnalysisError } from "./SemanticAnalysisError.ts";
import type { VerifierContractLookup } from "./VerifierContractLookup.ts";
import { SecurityCheckValidator } from "./SecurityCheckValidator.ts";
import { ExpressionTypeAnalyzer } from "./ExpressionTypeAnalyzer.ts";

/** Types that can be fully resolved by semantic analysis. */
export type SemanticType =
  | "int"
  | "bool"
  | "string"
  | "nullable_string"
  | "SecurityCheckResult"
  | "EvidenceList";

/** A fully resolved type, or `"unknown"` when inference failed. */
export type InferredType = SemanticType | "unknown";
type Scope = Map<string, InferredType>;

/** Stable identifier for each category of semantic diagnostic. */
export type SemanticErrorCode =
  | "DUPLICATE_VARIABLE"
  | "UNDEFINED_IDENTIFIER"
  | "TYPE_MISMATCH"
  | "INVALID_OPERATOR"
  | "INVALID_CONDITION"
  | "INVALID_RESULT_ACCESS"
  | "UNSUPPORTED_OPERATION"
  | "EMPTY_CHECK_NAME"
  | "MISSING_USE_CLAUSE"
  | "DUPLICATE_CLAUSE"
  | "MISSING_REQUIRED_CLAUSE"
  | "UNEXPECTED_CLAUSE"
  | "UNKNOWN_VERIFIER"
  | "INVALID_SOURCE_PATH"
  | "INVALID_TARGET_URL"
  | "DUPLICATE_CONFIG_FIELD"
  | "UNKNOWN_CONFIG_FIELD"
  | "MISSING_REQUIRED_CONFIG_FIELD"
  | "INVALID_CONFIG_TYPE"
  | "INVALID_CONFIG_VALUE"
  | "UNRESOLVED_IMPORT";

/** A single semantic problem with its machine code, message, and source location. */
export interface SemanticDiagnostic {
  readonly code: SemanticErrorCode;
  readonly message: string;
  readonly sourceName: string;
  readonly span: SourceSpan;
}

/**
 * Outcome of analyzing a program: whether it is valid, the diagnostics found,
 * and the inferred types of top-level variables.
 */
export interface SemanticAnalysisResult {
  readonly isValid: boolean;
  readonly diagnostics: readonly SemanticDiagnostic[];
  readonly variableTypes: Readonly<Record<string, SemanticType>>;
}

// Maps result properties to their static types.
function isKnownType(type: InferredType): type is SemanticType {
  return type !== "unknown";
}

/**
 * Performs name resolution and type validation over the parsed AST, delegating
 * expression inference and verifier clause checking to helper analyzers.
 */
export class SemanticAnalyzer {
  private readonly securityValidator: SecurityCheckValidator;
  private readonly expressionAnalyzer: ExpressionTypeAnalyzer;
  private diagnostics: SemanticDiagnostic[] = [];
  private scopes: Scope[] = [];
  private topLevelTypes = new Map<string, SemanticType>();
  private sourceName = "<source>";

  /**
   * Creates an analyzer bound to a verifier registry.
   * @param registry Lookup used to resolve verifier contracts.
   */
  constructor(registry: VerifierContractLookup) {
    this.securityValidator = new SecurityCheckValidator(registry,
      (code, message, span) => this.report(code, message, span),
      (name) => this.resolve(name));
    this.expressionAnalyzer = new ExpressionTypeAnalyzer(
      (name) => this.resolve(name),
      (code, message, span) => this.report(code, message, span),
      (expression) => this.securityValidator.validate(expression));
  }

  /**
   * Analyzes a program and returns diagnostics without throwing.
   * @param program Parsed program to inspect.
   * @param sourceName Name used in diagnostics when a span has no source name.
   * @returns The frozen analysis result.
   */
  analyze(program: Program, sourceName = "<source>"): SemanticAnalysisResult {
    this.diagnostics = [];
    this.scopes = [new Map()];
    this.topLevelTypes = new Map();
    this.sourceName = sourceName;

    this.visitStatements(program.body);

    const variableTypes = Object.freeze(Object.fromEntries(this.topLevelTypes));
    const diagnostics = Object.freeze([...this.diagnostics]);

    return Object.freeze({
      isValid: diagnostics.length === 0,
      diagnostics,
      variableTypes,
    });
  }

  /**
   * Analyzes a program and throws when any diagnostic is reported.
   * @param program Parsed program to inspect.
   * @param sourceName Name used in diagnostics when a span has no source name.
   * @returns The valid analysis result.
   * @throws {SemanticAnalysisError} When the program has semantic diagnostics.
   */
  assertValid(program: Program, sourceName = "<source>"): SemanticAnalysisResult {
    const result = this.analyze(program, sourceName);

    if (!result.isValid) {
      throw new SemanticAnalysisError(result.diagnostics);
    }

    return result;
  }

  private visitStatements(statements: readonly Statement[]): void {
    for (const statement of statements) {
      this.visitStatement(statement);
    }
  }

  private visitStatement(statement: Statement): void {
    switch (statement.kind) {
      case "ImportStatement":
        this.report("UNRESOLVED_IMPORT", "Imports require project resolution before semantic analysis", statement.span);
        return;
      case "VariableDeclaration": {
        const name = statement.identifier.name;
        const currentScope = this.currentScope();

        if (currentScope.has(name)) {
          this.report("DUPLICATE_VARIABLE", `Variable '${name}' is already declared in this scope`, statement.identifier.span);
          this.inferExpression(statement.initializer);
          return;
        }

        const inferred = this.inferExpression(statement.initializer);
        currentScope.set(name, inferred);

        if (this.scopes.length === 1 && isKnownType(inferred)) {
          this.topLevelTypes.set(name, inferred);
        }
        return;
      }

      case "AssignmentExpression": {
        const declaredType = this.resolve(statement.target.name);

        if (declaredType === undefined) {
          this.report("UNDEFINED_IDENTIFIER", `Variable '${statement.target.name}' is not declared`, statement.target.span);
          this.inferExpression(statement.value);
          return;
        }

        const valueType = this.inferExpression(statement.value);
        this.requireCompatible(valueType, declaredType, statement.value.span,
          `Cannot assign ${valueType} to '${statement.target.name}' of type ${declaredType}`);
        return;
      }

      case "IfStatement": {
        const testType = this.inferExpression(statement.test);
        this.requireType(testType, "bool", statement.test.span, "An if condition must have type bool");
        this.visitBlock(statement.consequent);

        if (statement.alternate !== null) {
          this.visitBlock(statement.alternate);
        }
        return;
      }

      case "WhileStatement": {
        const testType = this.inferExpression(statement.test);
        this.requireType(testType, "bool", statement.test.span, "A while condition must have type bool");
        this.visitBlock(statement.body);
        return;
      }

      case "PrintStatement":
        this.inferExpression(statement.argument);
        return;

      case "AssertStatement": {
        const argumentType = this.inferExpression(statement.argument);
        this.requireType(argumentType, "bool", statement.argument.span, "An assert argument must have type bool");
        return;
      }

    }
  }

  private visitBlock(block: BlockStatement): void {
    this.scopes.push(new Map());

    try {
      this.visitStatements(block.body);
    } finally {
      this.scopes.pop();
    }
  }

  // Delegates expression inference without leaking the semantic analysis state.
  private inferExpression(expression: Expression): InferredType {
    return this.expressionAnalyzer.infer(expression);
  }

  private requireType(
    actual: InferredType,
    expected: SemanticType,
    span: SourceSpan,
    message: string,
  ): void {
    if (actual !== "unknown" && actual !== expected) {
      this.report("INVALID_CONDITION", `${message}; received ${actual}`, span);
    }
  }

  private requireCompatible(
    actual: InferredType,
    expected: InferredType,
    span: SourceSpan,
    message: string,
  ): void {
    if (actual === "string" && expected === "nullable_string") return;

    if (actual !== "unknown" && expected !== "unknown" && actual !== expected) {
      this.report("TYPE_MISMATCH", message, span);
    }
  }

  private currentScope(): Scope {
    return this.scopes[this.scopes.length - 1];
  }

  private resolve(name: string): InferredType | undefined {
    for (let index = this.scopes.length - 1; index >= 0; index -= 1) {
      const value = this.scopes[index].get(name);
      if (value !== undefined) return value;
    }
    return undefined;
  }

  private report(code: SemanticErrorCode, message: string, span: SourceSpan): void {
    this.diagnostics.push(Object.freeze({
      code,
      message,
      sourceName: span.sourceName ?? this.sourceName,
      span,
    }));
  }
}
