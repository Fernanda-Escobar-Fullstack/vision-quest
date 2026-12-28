/**
 * Validates a program and lowers it to C11 source.
 *
 * The transpiler consumes an already parsed AST and never re-parses source
 * text; native compilation is a separate service.
 */
import type { AstBackend } from "../backends/AstBackend.ts";
import type { Program } from "../ast/index.ts";
import type { RuntimeLimits } from "../runtime/RuntimeEnvironment.ts";
import type { SemanticAnalysisResult } from "../semantic/index.ts";
import { SemanticAnalyzer } from "../semantic/index.ts";
import { CGenerationContext } from "./CGenerationContext.ts";
import { cFinalVariableRuntimeSource } from "./CFinalVariableCapture.ts";
import { cStringLiteral } from "./CStringLiteral.ts";
import { CStatementEmitter } from "./CStatementEmitter.ts";
import { CGenerationError, type CTranspilerDiagnostic } from "./CTranspilerDiagnostic.ts";
import { cRuntimeSource, resolveCLimits } from "./CRuntimeSource.ts";
import { CTypeMapper, type CIntegerWidth } from "./CTypeMapper.ts";

/**
 * Generated C source together with semantic analysis and diagnostics.
 */
export interface CTranspilationResult {
  readonly code: string | null;
  readonly diagnostics: readonly CTranspilerDiagnostic[];
  readonly semanticAnalysis: SemanticAnalysisResult;
}

/**
 * Options controlling C generation.
 */
export interface CTranspilerOptions {
  readonly limits?: RuntimeLimits;
  readonly integerWidth?: CIntegerWidth;
  readonly securityBridge?: boolean;
  // Opt-in comparison instrumentation; never changes standard program output.
  readonly captureFinalVariables?: boolean;
}

/**
 * Coordinates semantic validation and AST-to-C generation without parsing source text.
 */
export class CTranspiler implements AstBackend<CTranspilationResult, [sourceName?: string, options?: CTranspilerOptions]> {
  private readonly semanticAnalyzer: SemanticAnalyzer;

  /**
   * @param semanticAnalyzer Analyzer used to validate programs before generation.
   */
  constructor(semanticAnalyzer: SemanticAnalyzer) {
    this.semanticAnalyzer = semanticAnalyzer;
  }

  /**
   * Generates C source from a validated program.
   *
   * @param program AST program to transpile.
   * @param sourceName Source name attached to diagnostics.
   * @param options Generation options.
   * @returns Generated source, semantic analysis, and diagnostics.
   */
  generate(program: Program, sourceName = "<source>", options: CTranspilerOptions = {}): CTranspilationResult {
    return this.transpile(program, sourceName, options);
  }

  /**
   * Validates and transpiles the program into C11 source.
   *
   * @param program AST program to transpile.
   * @param sourceName Source name attached to diagnostics.
   * @param options Generation options.
   * @returns Generated source, semantic analysis, and diagnostics.
   */
  transpile(program: Program, sourceName = "<source>", options: CTranspilerOptions = {}): CTranspilationResult {
    const semanticAnalysis = this.semanticAnalyzer.analyze(program, sourceName);
    if (!semanticAnalysis.isValid) {
      return {
        code: null, semanticAnalysis,
        diagnostics: semanticAnalysis.diagnostics.map((diagnostic) => ({
          code: "SEMANTIC_ERROR" as const,
          message: `${diagnostic.code}: ${diagnostic.message}`,
          sourceName: diagnostic.sourceName,
          span: diagnostic.span,
        })),
      };
    }

    // A valid AST is the only input to code generation; the parser is never duplicated.
    const types = new CTypeMapper(options.integerWidth ?? 32);
    const context = new CGenerationContext(sourceName, types, options.securityBridge ?? false);
    try {
      const limits = resolveCLimits(options.limits);
      const emitter = new CStatementEmitter(context);
      context.open("int main(void)");
      emitter.emitStatements(program.body);
      if (options.captureFinalVariables) {
        // Only top-level scalar variables survive after nested C scopes close.
        for (const [name, type] of context.currentVariables()) {
          if (type !== "int" && type !== "bool" && type !== "string") continue;
          const literal = cStringLiteral(name);
          if (literal === null) context.fail("UNSUPPORTED_STRING", "Invalid variable identifier");
          context.write(`vq_capture_${type}(${literal}, ${context.cName(name)});`);
        }
      }
      context.write("return 0;");
      context.close();
      return {
        code: `${cRuntimeSource(limits, types, options.securityBridge ?? false)}\n${options.captureFinalVariables ? cFinalVariableRuntimeSource(types) : ""}\n${context.text()}\n`,
        semanticAnalysis,
        diagnostics: [],
      };
    } catch (error) {
      if (!(error instanceof CGenerationError)) throw error;
      return { code: null, semanticAnalysis, diagnostics: [error.diagnostic] };
    }
  }
}
