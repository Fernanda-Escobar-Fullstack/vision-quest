/**
 * Wraps a security check executor to record result statuses and derive the
 * process exit code from the security policy outcome.
 */
import type { SecurityCheckExecutor, SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult, SecurityStatus } from "../../language/runtime/RuntimeEnvironment.ts";
import { securityPolicyExitCode } from "../../language/runtime/SecurityPolicyOutcome.mjs";

/**
 * Records completed statuses without modifying requests, results, or verifier
 * ordering.
 */
export class PolicyTrackingExecutor implements SecurityCheckExecutor {
  private readonly delegate: SecurityCheckExecutor;
  private readonly statuses: SecurityStatus[] = [];
  /** @param delegate The executor whose results are tracked. */
  constructor(delegate: SecurityCheckExecutor) { this.delegate = delegate; }

  /**
   * Executes a request through the delegate and records its status.
   *
   * @param request The security check request.
   * @returns The delegate's result.
   */
  async execute(request: SecurityCheckRequest): Promise<SecurityCheckResult> {
    const result = await this.delegate.execute(request);
    this.statuses.push(result.status);
    return result;
  }

  /**
   * Combines the program exit code with the recorded security policy outcome.
   *
   * @param programExitCode The program's own exit code.
   * @returns The policy-derived code when the program exited cleanly, otherwise
   * the original program exit code.
   */
  exitCode(programExitCode: number): number {
    return programExitCode === 0 ? securityPolicyExitCode(this.statuses) : programExitCode;
  }
}
