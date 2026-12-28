/**
 * Coordinates scoped name resolution, expression type inference, and C code
 * generation for a single program.
 *
 * It also enforces that the generated brace depth stays aligned with the
 * lexical scope stack.
 */
import type { Expression } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import { ExpressionTypeAnalyzer } from "../semantic/ExpressionTypeAnalyzer.ts";
import type { InferredType } from "../semantic/SemanticAnalyzer.ts";
import { CCodeWriter } from "./CCodeWriter.ts";
import { CGenerationError, type CTranspilerDiagnosticCode } from "./CTranspilerDiagnostic.ts";
import { CTypeMapper, type CValueType } from "./CTypeMapper.ts";
import { CVariableScopes } from "./CVariableScopes.ts";

export type { CScalarType, CValueType } from "./CTypeMapper.ts";

/**
 * Coordinates scoped name resolution, type inference and C code generation.
 */
export class CGenerationContext {
  private readonly writer = new CCodeWriter();
  private readonly scopes = new CVariableScopes();
  private readonly typeAnalyzer: ExpressionTypeAnalyzer;
  private temporaryId = 0;

  readonly sourceName: string;
  readonly types: CTypeMapper;
  readonly securityBridge: boolean;

  /**
   * @param sourceName Source name attached to diagnostics.
   * @param types C type mapper controlling integer width and representations.
   * @param securityBridge Whether security check expressions are supported.
   */
  constructor(sourceName: string, types: CTypeMapper = new CTypeMapper(), securityBridge = false) {
    this.sourceName = sourceName;
    this.types = types;
    this.securityBridge = securityBridge;
    this.typeAnalyzer = new ExpressionTypeAnalyzer(
      (name) => this.scopes.resolve(name),
      (_code, message, span) => this.fail("SEMANTIC_ERROR", message, span),
      (expression) => {
        if (!this.securityBridge) this.fail("UNSUPPORTED_NODE", "Security checks require an explicitly enabled C security bridge", expression.span);
      },
    );
  }

  /**
   * Delegates source formatting to the dedicated code writer.
   *
   * @param line Text to write at the current indentation depth.
   */
  write(line = ""): void {
    this.writer.write(line);
  }

  /**
   * Keeps the generated brace depth and lexical scope depth aligned.
   *
   * @param header Optional statement placed before the opening brace.
   */
  open(header = ""): void {
    this.writer.open(header);
    this.scopes.enter();
  }

  /**
   * Restores both C indentation and visible variables at the end of a block.
   */
  close(): void {
    this.scopes.exit();
    this.writer.close();
  }

  /**
   * Uses the same expression type inference as the semantic analyzer.
   *
   * @param expression Expression whose type is inferred.
   * @returns The inferred semantic type.
   */
  infer(expression: Expression): InferredType {
    return this.typeAnalyzer.infer(expression);
  }

  /**
   * Rejects types whose values cannot yet be generated as executable C.
   *
   * @param type Inferred semantic type to validate.
   * @param span Source location used for diagnostics.
   * @returns The same type narrowed to a C value type.
   * @throws {CGenerationError} When the type has no C representation.
   */
  requireValueType(type: InferredType, span: SourceSpan): CValueType {
    if (this.types.isValueType(type)) return type;
    return this.fail("UNSUPPORTED_TYPE", `C generation does not support type '${type}'`, span);
  }

  /**
   * Checks scope uniqueness after an initializer has been evaluated.
   *
   * @param name Declared variable name.
   * @param type C value type of the variable.
   * @param span Source location used for diagnostics.
   * @throws {CGenerationError} When the name already exists in the current scope.
   */
  declare(name: string, type: CValueType, span: SourceSpan): void {
    if (!this.scopes.declare(name, type)) {
      this.fail("SEMANTIC_ERROR", `Variable '${name}' is already declared in this scope`, span);
    }
  }

  /**
   * Prefixes AST-validated identifiers to avoid C keywords and runtime names.
   *
   * @param name Vision Quest identifier.
   * @returns The corresponding generated C identifier.
   */
  cName(name: string): string {
    return `vq_user_${name}`;
  }

  /**
   * @param type C value type to map.
   * @returns The C declaration spelling for the type.
   */
  cType(type: CValueType): string {
    return this.types.cType(type);
  }

  /**
   * Ensures that every expression is evaluated once, in source order.
   *
   * @param type C value type of the temporary.
   * @param value C expression assigned to the temporary.
   * @returns The generated temporary variable name.
   */
  temporary(type: CValueType, value: string): string {
    const name = `vq_temp_${++this.temporaryId}`;
    this.write(`${this.cType(type)} ${name} = ${value};`);
    return name;
  }

  /**
   * Exposes only the current lexical scope for opt-in test instrumentation.
   *
   * @returns A copy of the variables declared in the current block.
   */
  currentVariables(): ReadonlyMap<string, InferredType> {
    return this.scopes.current();
  }

  /**
   * @returns The complete generated C source text.
   */
  text(): string {
    return this.writer.text();
  }

  /**
   * Reports a generation failure by throwing a structured error.
   *
   * @param code Diagnostic code describing the failure category.
   * @param message Human-readable diagnostic message.
   * @param span Optional source location for the failure.
   * @throws {CGenerationError} Always.
   */
  fail(code: CTranspilerDiagnosticCode, message: string, span?: SourceSpan): never {
    throw new CGenerationError({ code, message, sourceName: span?.sourceName ?? this.sourceName, ...(span ? { span } : {}) });
  }
}
