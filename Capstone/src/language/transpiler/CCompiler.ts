/**
 * Invokes a native C compiler on generated source and reports compilation
 * failures as structured diagnostics.
 *
 * Compilation runs without a shell and never executes the produced program.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { CTranspilerDiagnostic } from "./CTranspilerDiagnostic.ts";

const execFileAsync = promisify(execFile);

/**
 * Result of compiling a generated C file.
 */
export interface CCompilationResult {
  readonly executablePath: string | null;
  readonly diagnostics: readonly CTranspilerDiagnostic[];
}

/**
 * Abstraction over the native compiler.
 *
 * Allows the compiler to be replaced by a fake in isolated service tests.
 */
export interface CCompiler {
  compile(sourcePath: string, executablePath: string, sourceName: string): Promise<CCompilationResult>;
}

/**
 * Compiles a generated C file with the system C compiler.
 */
export class NativeCCompiler implements CCompiler {
  private readonly executable: string;
  private readonly timeoutMs: number;

  /**
   * @param executable C compiler executable name or path.
   * @param timeoutMs Maximum compilation time in milliseconds.
   */
  constructor(executable = "cc", timeoutMs = 15000) {
    this.executable = executable;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Compiles the source file into an executable.
   *
   * @param sourcePath Path to the generated C source file.
   * @param executablePath Destination path for the executable.
   * @param sourceName Source name attached to diagnostics.
   * @returns The executable path on success, or diagnostics on failure.
   */
  async compile(sourcePath: string, executablePath: string, sourceName: string): Promise<CCompilationResult> {
    try {
      await execFileAsync(this.executable, ["-std=c11", "-Wall", "-Wextra", "-pedantic", sourcePath, "-o", executablePath], {
        timeout: this.timeoutMs,
        maxBuffer: 1024 * 1024,
        windowsHide: true,
      });
      return { executablePath, diagnostics: [] };
    } catch (error) {
      const compilerError = error as NodeJS.ErrnoException & { killed?: boolean; signal?: string; stderr?: string };
      const code = compilerError.code === "ENOENT" ? "C_COMPILER_NOT_FOUND"
        : compilerError.killed || compilerError.signal === "SIGTERM" ? "C_COMPILER_TIMEOUT"
        : "C_COMPILER_ERROR";
      // Keep diagnostic headers, not compiler excerpts that might reveal string literals.
      const errorHeaders = (compilerError.stderr ?? "").split("\n")
        .filter((line) => /: (?:fatal )?error:/.test(line)).slice(0, 3)
        .map((line) => line.trim().slice(0, 512));
      const message = code === "C_COMPILER_ERROR"
        ? `C compiler failed${errorHeaders.length ? `: ${errorHeaders.join("; ")}` : ""}`
        : code === "C_COMPILER_TIMEOUT" ? "C compiler exceeded the execution timeout" : "C compiler executable was not found";
      return { executablePath: null, diagnostics: [{ code, message, sourceName }] };
    }
  }
}
