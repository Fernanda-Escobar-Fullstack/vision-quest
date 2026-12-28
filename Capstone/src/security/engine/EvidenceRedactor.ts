/**
 * Redacts sensitive values from evidence emitted by third-party adapter code.
 */
import type { VerificationSettings } from "./VerificationContext.ts";

/**
 * Removes credential-like assignments and configured test secrets from evidence
 * so adapter output can be stored safely.
 */
export class EvidenceRedactor {
  private readonly options: VerificationSettings;

  /**
   * Retains the configured test identities so their secrets can be redacted.
   *
   * @param options Verification settings that may contain test identities.
   */
  constructor(options: VerificationSettings) {
    this.options = options;
  }

  /**
   * Replaces common secret assignments and every configured test secret with a
   * redaction marker.
   *
   * @param value Evidence text to sanitize.
   * @returns The redacted evidence text.
   */
  redactEvidence(value: string): string {
    // Remove common secret assignments in third-party adapter evidence.
    let safe = value.replace(/(password|api[_-]?key|secret|token|authorization|cookie)\s*[:=]\s*[^\s,;]+/gi,
      "$1=[REDACTED]");
    for (const identity of Object.values(this.options.testIdentities ?? {})) {
      for (const secret of [identity.password, identity.invalidPassword, identity.sessionCookie,
        identity.mfaPendingCookie, identity.mfaCompleteCookie, identity.recoveryToken]) {
        if (secret) safe = safe.replaceAll(secret, "[REDACTED]");
      }
    }
    return safe;
  }

}
