/**
 * Executes a compiled native C program while enforcing time and output limits.
 *
 * Captured stderr is also scanned for opt-in final variable records so callers
 * can compare native state with the interpreter.
 */
import { spawn } from "node:child_process";
import { extractFinalVariables, type CFinalValue } from "../runtime/CFinalVariableRecords.ts";

/**
 * Captured result of running a native executable.
 */
export interface CExecutionResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
  readonly signal: NodeJS.Signals | null;
  readonly timedOut: boolean;
  readonly variables: Readonly<Record<string, CFinalValue>>;
}

/**
 * Limits and arguments applied to a native execution.
 */
export interface CExecutionOptions {
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
  readonly args?: readonly string[];
}

/**
 * Captures native execution separately from code generation and compilation.
 */
export class CExecutableRunner {
  /**
   * Runs the executable with bounded time and output capture.
   *
   * @param executablePath Path to the compiled program.
   * @param options Timeout, output limit, and command-line arguments.
   * @returns Captured output, exit status, and final variable records.
   * @throws {RangeError} When a limit is not a positive safe integer.
   */
  async run(executablePath: string, options: CExecutionOptions = {}): Promise<CExecutionResult> {
    const timeoutMs = options.timeoutMs ?? 10000;
    const maxOutputBytes = options.maxOutputBytes ?? 1024 * 1024;
    if (![timeoutMs, maxOutputBytes].every((value) => Number.isSafeInteger(value) && value > 0)) {
      throw new RangeError("Execution limits must be positive safe integers");
    }

    return new Promise((resolve, reject) => {
      const child = spawn(executablePath, [...(options.args ?? [])], {
        shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"],
        // Native programs should not inherit permission to invoke the security bridge.
        env: { ...process.env, VQ_SECURITY_BRIDGE: "disabled" },
      });
      let stdout = "";
      let stderr = "";
      let timedOut = false;
      let exceededOutput = false;
      let completed = false;
      const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, timeoutMs);

      // Bounds captured data, stopping a program that prints indefinitely.
      const append = (stream: "stdout" | "stderr", chunk: Buffer): void => {
        const value = chunk.toString("utf8");
        if (stream === "stdout") stdout += value;
        else stderr += value;
        if (!exceededOutput && Buffer.byteLength(stdout) + Buffer.byteLength(stderr) > maxOutputBytes) {
          exceededOutput = true;
          child.kill("SIGKILL");
        }
      };
      child.stdout.on("data", (chunk: Buffer) => append("stdout", chunk));
      child.stderr.on("data", (chunk: Buffer) => append("stderr", chunk));
      child.once("error", (error) => {
        if (completed) return;
        completed = true;
        clearTimeout(timer);
        reject(error);
      });
      child.once("close", (code, signal) => {
        if (completed) return;
        completed = true;
        clearTimeout(timer);
        const captured = extractFinalVariables(stderr);
        resolve({
          stdout: exceededOutput ? stdout.slice(0, maxOutputBytes) : stdout,
          stderr: `${captured.stderr}${timedOut ? "EXECUTION_TIMEOUT: Native execution exceeded the timeout\n" : ""}${exceededOutput ? "EXECUTION_OUTPUT_LIMIT: Native output exceeded the limit\n" : ""}`,
          exitCode: timedOut || exceededOutput ? 2 : (code ?? 2),
          signal, timedOut, variables: captured.variables,
        });
      });
    });
  }
}
