/**
 * Builds sanitized, structured analysis reports from interpreter execution results
 * and recorded security checks. Evidence, findings, source names and trace/output
 * details are reduced to bounded, non-sensitive representations before persistence.
 */
import { randomUUID, createHash } from "node:crypto";
import { basename } from "node:path";
import type { ExecutionResult, SecurityCheckResult } from "../language/runtime/RuntimeEnvironment.ts";
import type { SecurityCheckRequest } from "../language/interpreter/Interpreter.ts";
import { safeEvidenceNote, safeFindingNote } from "../security/engine/EvidenceNotes.ts";
import { explainGeneratedFinding, explainSecurityCheck } from "../security/engine/FindingExplanations.ts";
import { reportEvidence } from "./SafeReportText.ts";
import type { AnalysisReport, ReportCheck, ReportFinding } from "./LocalReportStore.ts";

/** A security check request paired with the result produced by the security engine. */
export interface RecordedCheck {
  readonly request: SecurityCheckRequest;
  readonly result: SecurityCheckResult;
}

function safeReason(value: string | undefined): string {
  return value && /^[A-Z][A-Z0-9_]{2,79}$/.test(value) ? value : "INSUFFICIENT_EVIDENCE";
}

/**
 * Assembles a sanitized {@link AnalysisReport} from an execution result and the
 * security checks recorded during that execution.
 *
 * @param sourceName - Path or name of the analyzed source; unsafe names are hashed.
 * @param execution - Interpreter execution details used for the summary and trace.
 * @param checks - Completed security checks to convert into report entries.
 * @returns The report with redacted output, trace details and bounded evidence.
 */
export function createAnalysisReport(sourceName: string, execution: ExecutionResult, checks: readonly RecordedCheck[]): AnalysisReport {
  const analysisId = randomUUID();
  const statuses: Record<string, number> = { PASS: 0, FAIL: 0, WARNING: 0, NOT_VERIFIED: 0, NOT_APPLICABLE: 0 };
  const evidence: { ref: string; note: string; location?: string }[] = [];
  const entries: ReportCheck[] = checks.map(({ request, result }, index) => {
    const checkId = `check-${String(index + 1).padStart(4, "0")}`;
    statuses[result.status] = (statuses[result.status] ?? 0) + 1;
    const summaries = result.evidenceSummary?.map(reportEvidence) ?? result.evidence.map(safeEvidenceNote);
    const refs = summaries.map((_item, number) => `${checkId}:evidence-${number + 1}`);
    for (const [number, item] of summaries.entries()) evidence.push({
      ref: refs[number]!, note: item.note, ...(item.location ? { location: item.location } : {}),
    });
    const findings: ReportFinding[] = result.findings?.map((item, number) => {
      const linked = item.evidenceRefs.map((ref) => {
        const match = ref.match(/^evidence:(\d+)$/);
        return match && Number(match[1]) > 0 && Number(match[1]) <= refs.length ? refs[Number(match[1]) - 1]! : undefined;
      }).filter((ref): ref is string => ref !== undefined);
      return {
        id: `${checkId}:finding-${number + 1}`, severity: /^[A-Z]{2,12}$/.test(item.severity) ? item.severity : "UNKNOWN",
        explanation: safeFindingNote(item.explanation), evidenceRefs: linked.length ? linked : refs.slice(0, 4),
      };
    }) ?? (result.findings_count > 0n ? [{
      id: `${checkId}:finding-1`, severity: result.severity ?? "UNKNOWN",
      explanation: explainGeneratedFinding(request.verifierId, result.status, result.findings_count),
      evidenceRefs: refs.slice(0, 4),
    }] : []);
    const reason = safeReason(result.reason);
    return {
      checkId, name: /^[a-zA-Z0-9 _.-]{1,80}$/.test(request.name) &&
        !/(?:secret|token|password|credential|api[_-]?key|bearer|private[_-]?key)/i.test(request.name) &&
        !/[a-zA-Z0-9]{22,}/.test(request.name) ? request.name : "unnamed-check",
      verifierId: request.verifierId, status: result.status,
      executionStatus: result.executionStatus ?? (result.status === "NOT_VERIFIED" ? "INCOMPLETE" : "COMPLETED"),
      findingsCount: result.findings_count.toString(), severity: result.severity,
      findings, evidenceRefs: refs,
      explanation: explainSecurityCheck(request.verifierId, result.status, result.reason),
      limitations: result.status === "PASS" ? ["Only the inspected scope and supported controls were evaluated."] :
        result.status === "WARNING" ? ["Heuristic findings are not confirmed exploits."] :
          result.status === "NOT_VERIFIED" ? [`Verification incomplete: ${reason}`] : [],
      ...(result.status === "NOT_VERIFIED" || result.status === "NOT_APPLICABLE" ? { reason } : {}),
    };
  });
  const safeSource = basename(sourceName);
  const nameIsSafe = /^[a-zA-Z][a-zA-Z0-9_.-]{0,55}\.vq$/.test(safeSource) &&
    !/(?:secret|token|password|credential|api[_-]?key|bearer|private[_-]?key)/i.test(safeSource) &&
    !/[a-zA-Z0-9]{22,}/.test(safeSource);
  // Hash unusual file names instead of storing possibly sensitive path fragments.
  const reportSource = nameIsSafe ? safeSource : `source-${createHash("sha256").update(sourceName).digest("hex").slice(0, 12)}.vq`;
  return {
    schemaVersion: 1, analysisId, createdAt: new Date().toISOString(),
    sourceName: reportSource,
    summary: {
      totalChecks: checks.length, statuses, steps: execution.steps, iterations: execution.iterations,
      outputLines: execution.output.length, traceEvents: execution.trace.length,
    },
    checks: entries,
    trace: execution.trace.map(({ sequence, kind, variables }) => ({
      sequence, kind, detail: "[REDACTED:trace-detail]", variables,
    })),
    evidence,
    output: execution.output.map(() => "[REDACTED:output]"),
  };
}
