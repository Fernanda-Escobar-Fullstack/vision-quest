/**
 * C compiler backend that emits GNU assembler with Intel syntax from the
 * generated checked C runtime, and optionally links an executable.
 *
 * It requires a Linux x86-64 host and a GCC-compatible compiler.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { CCompiler, CCompilationResult } from "../../transpiler/CCompiler.ts";

const execute = promisify(execFile);

/**
 * Lowers the existing checked C runtime to GNU assembler with Intel syntax.
 */
export class X86Compiler implements CCompiler {
  private readonly compiler: string;
  private readonly timeout: number;
  private readonly assemblyPath: string;
  private readonly link: boolean;

  /**
   * @param assemblyPath Destination path for the generated assembly file.
   * @param link Whether to assemble and link an executable after generation.
   * @param compiler C compiler executable used for assembly and linking.
   * @param timeout Maximum time per compiler invocation in milliseconds.
   */
  constructor(assemblyPath: string, link: boolean, compiler = "cc", timeout = 15000) {
    this.assemblyPath = assemblyPath;
    this.link = link;
    this.compiler = compiler;
    this.timeout = timeout;
  }

  /**
   * Compiles the generated C source to assembly and optionally links it.
   *
   * @param sourcePath Path to the generated C source file.
   * @param executablePath Destination path for the linked executable.
   * @param sourceName Source name attached to diagnostics.
   * @returns The executable path when linking succeeds, or diagnostics.
   */
  async compile(sourcePath: string, executablePath: string, sourceName: string): Promise<CCompilationResult> {
    try {
      if (process.platform !== "linux" || process.arch !== "x64") throw new Error("UNSUPPORTED_X86_HOST");
      const options = { timeout: this.timeout, maxBuffer: 1024 * 1024 };
      await execute(this.compiler, ["-std=c11", "-O0", "-S", "-masm=intel", sourcePath, "-o", this.assemblyPath], options);
      if (!this.link) return { executablePath: null, diagnostics: [] };
      await execute(this.compiler, ["-x", "assembler", this.assemblyPath, "-o", executablePath], options);
      return { executablePath, diagnostics: [] };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      return { executablePath: null, diagnostics: [{ code: "C_COMPILER_ERROR", sourceName,
        message: code === "ENOENT" ? "x86 compiler not found" : "x86 generation or linking failed (requires Linux x86-64 and GCC-compatible compiler)" }] };
    }
  }
}
