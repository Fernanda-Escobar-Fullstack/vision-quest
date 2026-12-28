/**
 * Coordinates security checks: validates requests, resolves and runs verifier
 * adapters within time and concurrency limits, and normalizes their results.
 */
import { normalizeSecurityResult } from "./ResultPolicy.ts";
import { SecurityEngineError } from "../../language/runtime/SecurityCheckError.ts";
export { SecurityEngineError } from "../../language/runtime/SecurityCheckError.ts";
export type { SecurityEngineErrorCode } from "../../language/runtime/SecurityCheckError.ts";
import type { SecurityCheckExecutor, SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../language/runtime/RuntimeEnvironment.ts";
import type { VerifierContractLookup } from "../../language/semantic/VerifierContractLookup.ts";
import type { VerifierContract } from "../contracts/VerifierContract.ts";
import { VerificationContext, VerificationUnavailable, type VerificationMode,
  type VerificationReason, type VerificationSettings } from "./VerificationContext.ts";
import { createBuiltinVerifiers } from "./BuiltinVerifierFactory.ts";
import { SecurityRequestValidator } from "./SecurityRequestValidator.ts";
import { ExpectationEvaluator } from "./ExpectationEvaluator.ts";
import { EvidenceRedactor } from "./EvidenceRedactor.ts";
import type { SecurityVerifier } from "./SecurityVerifier.ts";
export type { SecurityVerifier } from "./SecurityVerifier.ts";

/** Options for the security engine, extending verification settings with consent. */
export interface SecurityEngineOptions extends VerificationSettings {
  /** Explicit authorization required by verifiers that contact endpoints. */
  readonly authorized?: boolean;
}

/**
 * Executes registered security checks against the built-in or injected adapters.
 * It never fabricates a passing result and reports non-executed checks as
 * `NOT_VERIFIED` with a precise reason.
 */
export class SecurityEngine implements SecurityCheckExecutor {
  private readonly adapters: ReadonlyMap<string, SecurityVerifier>;
  private readonly requestValidator = new SecurityRequestValidator();
  private readonly expectationEvaluator = new ExpectationEvaluator(this.requestValidator);
  private readonly registry: VerifierContractLookup;
  private readonly options: SecurityEngineOptions;
  private readonly evidenceRedactor: EvidenceRedactor;
  private activeChecks = 0;

  /**
   * Creates an engine backed by a verifier contract registry.
   *
   * @param registry Lookup providing the registered verifier contracts.
   * @param adapters Optional adapter overrides keyed by verifier ID.
   * @param options Engine and verification settings.
   */
  constructor(
    registry: VerifierContractLookup,
    adapters: Readonly<Record<string, SecurityVerifier>> = {},
    options: SecurityEngineOptions = {},
  ) {
    this.registry = registry;
    this.options = options;
    this.evidenceRedactor = new EvidenceRedactor(options);
    // Built-in verifiers and user adapters share the same interface.
    this.adapters = createBuiltinVerifiers(adapters);
  }

  /**
   * Validates and executes a single security check.
   *
   * @param request The security check request to execute.
   * @returns The normalized security result, including inconclusive outcomes.
   * @throws {SecurityEngineError} When the verifier is unregistered, the request
   * is invalid, or the verifier requires explicit authorization that is absent.
   * @throws {RangeError} When the configured execution timeout is invalid.
   */
  async execute(request: SecurityCheckRequest): Promise<SecurityCheckResult> {
    const [module, verifier, extra] = request.verifierId.split(".");
    const contract = extra === undefined && module && verifier
      ? this.registry.get(module, verifier) : undefined;
    if (!contract || contract.id !== request.verifierId) {
      throw new SecurityEngineError("UNREGISTERED_VERIFIER", "Verifier is not registered");
    }

    this.requestValidator.validateRequest(request, contract);
    const adapter = this.adapters.get(contract.id);
    if (!adapter) return this.unverified(request, "NO_IMPLEMENTATION");

    // Never run an endpoint verifier without an explicit authorization.
    if (contract.authorizationRequired && this.options.authorized !== true) {
      throw new SecurityEngineError("AUTHORIZATION_REQUIRED", "This verifier needs explicit authorization");
    }
    if (this.activeChecks >= (this.options.limits?.maxConcurrent ?? 1)) {
      return this.unverified(request, "ENGINE_BUSY");
    }
    const controller = new AbortController();
    const mode = this.mode(contract);
    const context = new VerificationContext(request, mode, this.options, controller.signal);
    const timeoutMs = this.options.limits?.executionTimeoutMs ?? 10000;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) throw new RangeError("Invalid execution timeout");
    let timer: ReturnType<typeof setTimeout> | undefined;
    let result: SecurityCheckResult;
    this.activeChecks++;
    try {
      // An adapter failure must not stop the next verifier.
      result = await Promise.race([
        Promise.resolve().then(() => adapter.execute(request, contract, context)),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => { controller.abort(); reject(new VerificationUnavailable("TIMEOUT")); }, timeoutMs);
        }),
      ]);
    } catch (error) {
      if (error instanceof VerificationUnavailable) return this.unverified(request, error.reason);
      return this.unverified(request, "ADAPTER_ERROR");
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      controller.abort();
      this.activeChecks--;
    }
    if (!this.validResult(result)) return this.unverified(request, "INCOMPLETE_RESULT");

    const { status, policyEvidence } = this.expectationEvaluator.evaluate(request, result, contract);

    // The context records real file/HTTP/TLS activity, not verifier claims.
    const verifiedEvidence = [...context.evidenceSummary()];
    if (!verifiedEvidence.length && status === "FAIL" && request.target?.startsWith("http:") &&
      ["web.https", "web.insecure_transport", "api.transport_encryption"].includes(request.verifierId)) {
      verifiedEvidence.push({ kind: "target", note: "Configured target uses HTTP without TLS." });
    }
    // Return a normalized result with redacted evidence and a supported reason.
    const reason = status === "NOT_VERIFIED"
      ? (result.reason && this.supportedReason(result.reason) ? result.reason : "INSUFFICIENT_EVIDENCE")
      : undefined;
    return normalizeSecurityResult(request, {
      id: result.id, status, findings_count: result.findings_count,
      severity: result.severity,
      evidence: [...result.evidence.map((item) => this.evidenceRedactor.redactEvidence(item)), ...policyEvidence],
      ...(result.observations ? { observations: result.observations } : {}),
      ...(result.findings ? { findings: result.findings } : {}),
      ...(reason ? { reason } : {}),
    }, status, reason, verifiedEvidence);
  }


  // Execution mode follows the registered input contract.
  private mode(contract: VerifierContract): VerificationMode {
    if (contract.target === "forbidden") return "files";
    if (contract.source === "forbidden" || contract.target === "required") return "http";
    return "files-and-http";
  }

  private supportedReason(reason: string): reason is VerificationReason {
    return ["NO_IMPLEMENTATION", "PROJECT_ROOT_REQUIRED", "OUT_OF_SCOPE", "UNREADABLE_SOURCE",
      "SCAN_LIMIT", "NETWORK_DISABLED", "AUTHORIZATION_REQUIRED", "MISSING_TEST_IDENTITY",
      "UNSUPPORTED_FLOW", "INSUFFICIENT_EVIDENCE", "REQUEST_LIMIT", "TIMEOUT",
      "ADAPTER_ERROR", "INCOMPLETE_RESULT", "ENGINE_BUSY"].includes(reason);
  }

  private unverified(request: SecurityCheckRequest, reason: VerificationReason): SecurityCheckResult {
    return normalizeSecurityResult(request, {
      id: request.verifierId, status: "NOT_VERIFIED", reason, findings_count: 0n, severity: null,
      evidence: [`Verification not completed: ${reason}`],
    });
  }

  private validResult(value: unknown): value is SecurityCheckResult {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
    const result = value as Record<string, unknown>;
    return typeof result.id === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(result.id) &&
      ["PASS", "FAIL", "WARNING", "NOT_VERIFIED", "NOT_APPLICABLE"].includes(result.status as string) &&
      typeof result.findings_count === "bigint" && result.findings_count >= 0n &&
      (result.severity === null || typeof result.severity === "string") &&
      Array.isArray(result.evidence) && result.evidence.every((item: unknown) => typeof item === "string") &&
      (result.status !== "PASS" || result.evidence.length > 0);
  }

}
