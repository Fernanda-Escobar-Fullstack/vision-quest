/**
 * Defines the adapter contract implemented by every security verifier: it
 * performs the real check and returns evidence for the engine to evaluate.
 */
import type { SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../language/runtime/RuntimeEnvironment.ts";
import type { VerifierContract } from "../contracts/VerifierContract.ts";
import type { VerificationContext } from "./VerificationContext.ts";

/**
 * A verifier adapter performs the actual security check and supplies evidence.
 */
export interface SecurityVerifier {
  /**
   * Executes the verifier for a request.
   *
   * @param request The security check request.
   * @param contract The verifier contract describing accepted inputs and expectations.
   * @param context The restricted context providing file, HTTP, TLS, and identity access.
   * @returns The verifier result, synchronously or as a promise.
   */
  execute(request: SecurityCheckRequest, contract: VerifierContract, context: VerificationContext):
    SecurityCheckResult | Promise<SecurityCheckResult>;
}

