/**
 * Replays security check results from a validated local analysis report without
 * performing any scans or network access.
 */
import type { SecurityCheckExecutor, SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult, SecurityStatus } from "../../language/runtime/RuntimeEnvironment.ts";
import type { VerifierContractLookup } from "../../language/semantic/VerifierContractLookup.ts";
import type { AnalysisReport, ReportCheck } from "../../reporting/LocalReportStore.ts";
import { LocalReportStore } from "../../reporting/LocalReportStore.ts";

const STATUSES: readonly SecurityStatus[] = ["PASS", "FAIL", "WARNING", "NOT_VERIFIED", "NOT_APPLICABLE"];

/**
 * Identifies an invalid or unavailable historical verification without executing
 * a scan.
 */
export class SnapshotSecurityError extends Error {
  readonly code: string;

  /** @param code Machine-readable snapshot error code. */
  constructor(code: string) {
    super(code);
    this.name = "SnapshotSecurityError";
    this.code = code;
  }
}

/**
 * Replays only report-backed results; it never uses the network, filesystem, or
 * verifier adapters.
 */
export class SnapshotSecurityExecutor implements SecurityCheckExecutor {
  readonly analysisId: string;
  private readonly report: AnalysisReport;
  private readonly registry: VerifierContractLookup;
  private readonly checks: ReadonlyMap<string, ReportCheck>;
  private readonly consumed = new Set<string>();
  private readonly redactedChecks: ReadonlyMap<string, ReportCheck>;
  private readonly evidence: ReadonlyMap<string, string>;

  private constructor(report: AnalysisReport, registry: VerifierContractLookup) {
    this.report = report;
    this.registry = registry;
    this.analysisId = report.analysisId;
    const evidence = new Map<string, string>();
    for (const entry of report.evidence) {
      if (evidence.has(entry.ref)) throw new SnapshotSecurityError("SNAPSHOT_DUPLICATE_EVIDENCE");
      evidence.set(entry.ref, entry.note);
    }
    this.evidence = evidence;
    const checks = new Map<string, ReportCheck>();
    const redactedChecks = new Map<string, ReportCheck>();
    const occurrences = new Map<string, number>();
    const checkIds = new Set<string>();
    const statuses = new Map<string, number>(STATUSES.map((status) => [status, 0]));
    for (const check of report.checks) {
      const [module, verifier, ...extras] = check.verifierId.split(".");
      if (!module || !verifier || extras.length || !registry.get(module, verifier)) {
        throw new SnapshotSecurityError("SNAPSHOT_UNKNOWN_VERIFIER");
      }
      if (checkIds.has(check.checkId)) throw new SnapshotSecurityError("SNAPSHOT_DUPLICATE_CHECK_ID");
      checkIds.add(check.checkId);
      const key = this.key(check.name, check.verifierId);
      if (checks.has(key)) throw new SnapshotSecurityError("SNAPSHOT_AMBIGUOUS_CHECK");
      if (!STATUSES.includes(check.status as SecurityStatus)) throw new SnapshotSecurityError("SNAPSHOT_INVALID_STATUS");
      if (!this.validExecutionStatus(check)) throw new SnapshotSecurityError("SNAPSHOT_INCONSISTENT_STATUS");
      if (!check.evidenceRefs.every((ref) => evidence.has(ref))) {
        throw new SnapshotSecurityError("SNAPSHOT_MISSING_EVIDENCE");
      }
      if (check.findings.some((finding) => finding.evidenceRefs.some((ref) => !check.evidenceRefs.includes(ref)))) {
        throw new SnapshotSecurityError("SNAPSHOT_INVALID_FINDINGS");
      }
      if (check.status === "PASS" && check.evidenceRefs.length === 0) {
        throw new SnapshotSecurityError("SNAPSHOT_UNSUPPORTED_PASS");
      }
      // Native runtimes cannot represent arbitrary-sized finding counts.
      if (check.findingsCount.length > 19 || BigInt(check.findingsCount) > 9223372036854775807n) {
        throw new SnapshotSecurityError("SNAPSHOT_FINDINGS_OUT_OF_RANGE");
      }
      statuses.set(check.status, (statuses.get(check.status) ?? 0) + 1);
      checks.set(key, check);
      occurrences.set(check.verifierId, (occurrences.get(check.verifierId) ?? 0) + 1);
      if (check.name === "unnamed-check") redactedChecks.set(check.verifierId, check);
    }
    for (const status of STATUSES) {
      if (statuses.get(status) !== report.summary.statuses[status]) {
        throw new SnapshotSecurityError("SNAPSHOT_INCONSISTENT_SUMMARY");
      }
    }
    this.checks = checks;
    // Redacted check names can be resolved only when the report has a unique verifier.
    this.redactedChecks = new Map([...redactedChecks].filter(([id]) => occurrences.get(id) === 1));
  }

  /**
   * Loads a validated local report by analysis ID; arbitrary external JSON is
   * not trusted.
   *
   * @param store Store used to load the local report.
   * @param analysisId Identifier of the analysis to replay.
   * @param registry Verifier registry used to validate replayed verifier IDs.
   * @returns A snapshot executor bound to the loaded report.
   */
  static async load(store: LocalReportStore, analysisId: string, registry: VerifierContractLookup): Promise<SnapshotSecurityExecutor> {
    const report = await store.load(analysisId);
    return new SnapshotSecurityExecutor(report, registry);
  }

  /**
   * Matches a single named historical check and refuses duplicate consumption.
   *
   * @param request The security check request identifying the historical check.
   * @returns The replayed, frozen security result.
   * @throws {SnapshotSecurityError} When the verifier is unknown, the check is
   * missing, or the check was already consumed.
   */
  async execute(request: SecurityCheckRequest): Promise<SecurityCheckResult> {
    const [module, verifier, ...extras] = request.verifierId.split(".");
    if (!module || !verifier || extras.length || !this.registry.get(module, verifier)) {
      throw new SnapshotSecurityError("SNAPSHOT_UNKNOWN_VERIFIER");
    }
    const key = this.key(request.name, request.verifierId);
    const check = this.checks.get(key) ?? this.redactedChecks.get(request.verifierId);
    if (!check) throw new SnapshotSecurityError("SNAPSHOT_CHECK_NOT_FOUND");
    if (this.consumed.has(check.checkId)) throw new SnapshotSecurityError("SNAPSHOT_CHECK_ALREADY_USED");
    this.consumed.add(check.checkId);
    const findings = check.findings.map((finding) => Object.freeze({
      id: finding.id, severity: finding.severity, explanation: finding.explanation,
      evidenceRefs: Object.freeze([...finding.evidenceRefs]),
    }));
    const references = Object.freeze([...check.evidenceRefs]);
    return Object.freeze({
      id: check.checkId,
      checkId: check.checkId,
      verifierId: check.verifierId,
      analysisId: this.analysisId,
      origin: "SNAPSHOT" as const,
      status: check.status as SecurityStatus,
      executionStatus: check.executionStatus as "COMPLETED" | "INCOMPLETE" | "SKIPPED",
      findings_count: BigInt(check.findingsCount),
      severity: check.severity,
      evidence: Object.freeze(references.map((ref) => this.evidence.get(ref)!)),
      evidenceRefs: references,
      findings: Object.freeze(findings),
      ...(check.reason ? { reason: check.reason } : {}),
      explanation: check.explanation,
      limitations: Object.freeze([...check.limitations]),
    });
  }

  // Historical statuses and execution states must remain consistent.
  private validExecutionStatus(check: ReportCheck): boolean {
    if (check.status === "NOT_VERIFIED") return check.executionStatus === "INCOMPLETE" && !!check.reason;
    if (check.status === "NOT_APPLICABLE") return check.executionStatus === "SKIPPED";
    return check.executionStatus === "COMPLETED";
  }

  // Uses both human-readable name and canonical verifier ID as the replay identity.
  private key(name: string, verifierId: string): string {
    return JSON.stringify([name, verifierId]);
  }
}
