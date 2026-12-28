/**
 * Spawns native programs, relays the security bridge protocol over stdio, and
 * reports their output, variables, stderr, and exit code.
 */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import type { SecurityCheckExecutor } from "../../language/interpreter/Interpreter.ts";
import { CBridgeProtocol } from "./CBridgeProtocol.ts";
import { extractFinalVariables, type CFinalValue } from "../../language/runtime/CFinalVariableRecords.ts";

/** Captured outcome of a bridged native program run. */
export interface CBridgeExecution {
  readonly output: readonly string[];
  readonly stderr: string;
  readonly exitCode: number;
  readonly variables?: Readonly<Record<string, CFinalValue>>;
}

/**
 * Owns process execution and bridges native security requests to an injected
 * trusted executor.
 */
export class CSecurityBridgeRunner {
  private readonly executor: SecurityCheckExecutor;
  private readonly timeoutMs: number;

  /**
   * @param executor The trusted executor that answers bridged requests.
   * @param timeoutMs Maximum process runtime in milliseconds.
   * @throws {RangeError} When the timeout is not a safe integer between 1 and 300000.
   */
  constructor(executor: SecurityCheckExecutor, timeoutMs = 30000) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000) throw new RangeError("Invalid timeout");
    this.executor = executor;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Runs a native program without a shell and enables the bridge only for the
   * child process.
   *
   * @param executable Executable to spawn.
   * @param args Command-line arguments.
   * @returns The captured execution outcome.
   */
  async run(executable: string, args: readonly string[] = []): Promise<CBridgeExecution> {
    const child = spawn(executable, [...args], {
      shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, VQ_SECURITY_BRIDGE: "stdio" },
    });
    const output: string[] = [];
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, this.timeoutMs);
    const protocol = new CBridgeProtocol();
    const stdout = createInterface({ input: child.stdout, crlfDelay: Infinity });
    let pending = Promise.resolve();
    stdout.on("line", (line) => {
      pending = pending.then(async () => {
        if (!line.startsWith("\u001eVQ1|") && !line.startsWith("\u001eVQ2|")) { output.push(line); return; }
        const response = await protocol.accept(line.slice(1), this.executor);
        if (response && !child.stdin.destroyed) child.stdin.write(response);
      });
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => { stderr = (stderr + chunk).slice(0, 65536); });
    return new Promise((resolve, reject) => {
      child.once("error", (error) => { clearTimeout(timer); reject(error); });
      child.once("close", (code) => {
        clearTimeout(timer);
        void pending.then(() => {
          const captured = extractFinalVariables(stderr);
          resolve({
            output, variables: captured.variables,
            stderr: timedOut ? `${captured.stderr}\nSECURITY_BRIDGE_ERROR: TIMEOUT\n` : captured.stderr,
            exitCode: timedOut ? 2 : (code ?? 2),
          });
        }, reject);
      });
    });
  }
}
