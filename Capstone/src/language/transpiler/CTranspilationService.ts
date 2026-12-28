/**
 * Coordinates project resolution, AST-to-C transpilation, source file writing,
 * and optional native compilation.
 *
 * File I/O and compiler invocation stay outside the pure generator.
 */
import { writeFile } from "node:fs/promises";
import type { ProgramPreparation } from "../pipeline/ProgramPreparation.ts";
import type { Program } from "../ast/index.ts";
import { VqProjectResolver, VqProjectError } from "../project/VqProjectResolver.ts";
import { ParserError } from "../parser/ParserError.ts";
import { LexerError } from "../lexer/index.ts";
import { type CCompiler, NativeCCompiler } from "./CCompiler.ts";
import type { AstBackend } from "../backends/AstBackend.ts";
import type { CTranspilerOptions, CTranspilationResult } from "./CTranspiler.ts";
import type { CTranspilerDiagnostic } from "./CTranspilerDiagnostic.ts";

/**
 * Transpilation result extended with generated source and executable paths.
 */
export interface CFileResult extends CTranspilationResult {
  readonly sourcePath: string | null;
  readonly executablePath: string | null;
}

/**
 * File-level transpilation options.
 */
export interface CFileOptions extends CTranspilerOptions {
  readonly sourceName?: string;
  readonly executablePath?: string;
}

/**
 * Keeps file I/O and native compilation outside the pure AST-to-C generator.
 */
export class CTranspilationService {
  private readonly transpiler: AstBackend<CTranspilationResult, [sourceName?: string, options?: CTranspilerOptions]>;
  private readonly compiler: CCompiler;
  private readonly preparation?: ProgramPreparation;

  /**
   * @param transpiler Pure AST-to-C generator.
   * @param compiler Native compiler, replaceable for testing.
   * @param preparation Optional program preparation step applied before generation.
   */
  constructor(transpiler: AstBackend<CTranspilationResult, [sourceName?: string, options?: CTranspilerOptions]>, compiler: CCompiler = new NativeCCompiler(), preparation?: ProgramPreparation) {
    this.transpiler = transpiler;
    this.compiler = compiler;
    this.preparation = preparation;
  }

  /**
   * Resolves entry-point imports before AST validation and C generation.
   *
   * @param entryPath Path to the project entry source file.
   * @param sourcePath Destination path for the generated C file.
   * @param options File options plus an optional project root.
   * @returns The transpilation result, or an import/parse diagnostic result.
   */
  async transpileProjectToFile(entryPath: string, sourcePath: string, options: CFileOptions & { projectRoot?: string } = {}): Promise<CFileResult> {
    try {
      const program = await new VqProjectResolver().resolve(entryPath, options.projectRoot);
      return this.transpileToFile(program, sourcePath, { ...options, sourceName: entryPath });
    } catch (error) {
      if (!(error instanceof VqProjectError) && !(error instanceof ParserError) && !(error instanceof LexerError)) throw error;
      const span = error instanceof VqProjectError ? error.span : {
        start: error.location, end: error.location, sourceName: error.sourceName,
      };
      const diagnostic: CTranspilerDiagnostic = {
        code: error instanceof VqProjectError ? "IMPORT_ERROR" : "SEMANTIC_ERROR",
        message: `${error.code}: ${error.message}`, sourceName: error.sourceName,
        ...(span ? { span } : {}),
      };
      return {
        code: null, diagnostics: [diagnostic],
        semanticAnalysis: { isValid: false, diagnostics: [], variableTypes: {} },
        sourcePath: null, executablePath: null,
      };
    }
  }

  /**
   * Generates C source, writes it to disk, and optionally compiles an executable.
   *
   * @param program Validated AST program to transpile.
   * @param sourcePath Destination path for the generated C file.
   * @param options File and transpilation options.
   * @returns The result with written source and executable paths when available.
   */
  async transpileToFile(program: Program, sourcePath: string, options: CFileOptions = {}): Promise<CFileResult> {
    const sourceName = options.sourceName ?? "<source>";
    const prepared = this.preparation?.prepare(program, sourceName) ?? program;
    const result = this.transpiler.generate(prepared, sourceName, options);
    if (result.code === null) return { ...result, sourcePath: null, executablePath: null };

    try {
      await writeFile(sourcePath, result.code, "utf8");
    } catch {
      const diagnostic: CTranspilerDiagnostic = {
        code: "C_FILE_ERROR", message: "Unable to write generated C source file", sourceName,
      };
      return { ...result, sourcePath: null, executablePath: null, diagnostics: [diagnostic] };
    }

    if (options.executablePath === undefined) {
      return { ...result, sourcePath, executablePath: null };
    }
    const compilation = await this.compiler.compile(sourcePath, options.executablePath, sourceName);
    return {
      ...result, sourcePath,
      executablePath: compilation.executablePath,
      diagnostics: [...result.diagnostics, ...compilation.diagnostics],
    };
  }
}
