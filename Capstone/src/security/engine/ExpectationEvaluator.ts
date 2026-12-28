/**
 * Compares observed verifier results with the security policy declared by the
 * request and produces the final status plus any policy-failure evidence.
 */
import type { SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { ConfigRuntimeValue, SecurityCheckResult, SecurityStatus } from "../../language/runtime/RuntimeEnvironment.ts";
import type { ConfigFieldDefinition, VerifierContract } from "../contracts/VerifierContract.ts";
import type { SecurityRequestValidator } from "./SecurityRequestValidator.ts";

/**
 * Evaluates declared policy expectations against observed verifier results.
 */
export class ExpectationEvaluator {
  private readonly validator: Pick<SecurityRequestValidator, "matchesDefinition">;

  /**
   * Depends only on runtime value validation, not on the security engine.
   *
   * @param validator Component that checks runtime values against field schemas.
   */
  constructor(validator: Pick<SecurityRequestValidator, "matchesDefinition">) {
    this.validator = validator;
  }

  /**
   * Evaluates each declared expectation in order while preserving fail-closed
   * behavior: missing observations cannot satisfy a policy and unknown evidence
   * yields `NOT_VERIFIED` rather than a pass or fail.
   *
   * @param request The security check request with declared expectations.
   * @param result The verifier result containing observations.
   * @param contract The verifier contract defining the expected field schemas.
   * @returns The decided status and any policy-failure evidence messages.
   */
  evaluate(request: SecurityCheckRequest, result: SecurityCheckResult, contract: VerifierContract): {
    status: SecurityStatus;
    policyEvidence: string[];
  } {
    // Missing observations never satisfy a declared security policy.
    let status = result.status;
    const policyEvidence: string[] = [];
    for (const [field, expected] of Object.entries(request.expectations)) {
      if (status === "NOT_VERIFIED") break; // Unknown evidence cannot prove a failed policy.
      const observed = result.observations?.[field];
      if (observed === undefined || !this.validator.matchesDefinition(observed, contract.expectations[field]!)) {
        if (status !== "FAIL") status = "NOT_VERIFIED";
      } else if (!this.meetsPolicy(observed, expected, contract.expectations[field]!)) {
        status = "FAIL";
        policyEvidence.push(`Policy field '${field}' was not satisfied`);
      }
    }

    return { status, policyEvidence };
  }

  private meetsPolicy(actual: ConfigRuntimeValue, expected: ConfigRuntimeValue, definition: ConfigFieldDefinition): boolean {
    // Comparison is explicit metadata; wording and translations cannot change policy.
    if (typeof actual === "bigint" && typeof expected === "bigint") {
      if (definition.comparison === "maximum") return actual <= expected;
      if (definition.comparison === "minimum") return actual >= expected;
    }
    if (typeof actual === "string" && typeof expected === "string" &&
      definition.comparison === "minimum" && actual.startsWith("TLSv") && expected.startsWith("TLSv")) {
      const versions: Record<string, number> = { TLSv1: 10, "TLSv1.1": 11, "TLSv1.2": 12, "TLSv1.3": 13 };
      return (versions[actual] ?? 0) >= (versions[expected] ?? 99);
    }
    if (Array.isArray(actual) && Array.isArray(expected)) {
      return actual.length === expected.length && actual.every((value, index) => value === expected[index]);
    }
    return actual === expected;
  }

}
