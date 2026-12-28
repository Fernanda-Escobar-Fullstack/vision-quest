/**
 * Defines the failure reasons adapters and the verification context may report
 * without exposing sensitive details.
 */
export type VerificationReason = "NO_IMPLEMENTATION" | "PROJECT_ROOT_REQUIRED" | "OUT_OF_SCOPE"
  | "UNREADABLE_SOURCE" | "SCAN_LIMIT" | "NETWORK_DISABLED" | "AUTHORIZATION_REQUIRED"
  | "MISSING_TEST_IDENTITY" | "UNSUPPORTED_FLOW" | "INSUFFICIENT_EVIDENCE"
  | "REQUEST_LIMIT" | "TIMEOUT" | "ADAPTER_ERROR" | "INCOMPLETE_RESULT" | "ENGINE_BUSY";

/**
 * Signals that a check could not be performed, carrying a safe reason code.
 */
export class VerificationUnavailable extends Error {
  readonly reason: VerificationReason;
  /**
   * @param reason The failure reason reported to the engine.
   */
  constructor(reason: VerificationReason) {
    super(reason);
    this.reason = reason;
    this.name = "VerificationUnavailable";
  }
}

