/**
 * Local, filesystem-backed storage for analysis reports. Reports are validated
 * against a strict structure, written with private permissions and never
 * overwritten, and loaded defensively so corrupted or unrelated files are rejected.
 */
import { constants } from "node:fs";
import { mkdir, open, readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { isSafeReportNote } from "./SafeReportText.ts";

/** Error raised by {@link LocalReportStore} with a machine-readable failure code. */
export class ReportStoreError extends Error {
  readonly code: "INVALID_ID" | "REPORT_MISSING" | "REPORT_CORRUPTED" | "REPORT_IO";
  /**
   * @param code - Category of the storage failure.
   * @param message - Human-readable description.
   */
  constructor(code: "INVALID_ID" | "REPORT_MISSING" | "REPORT_CORRUPTED" | "REPORT_IO", message: string) {
    super(message);
    this.name = "ReportStoreError";
    this.code = code;
  }
}

/** A single finding associated with a report check. */
export interface ReportFinding {
  readonly id: string;
  readonly severity: string;
  readonly explanation: string;
  readonly evidenceRefs: readonly string[];
}

/** A security check entry in an analysis report. */
export interface ReportCheck {
  readonly checkId: string;
  readonly name: string;
  readonly verifierId: string;
  readonly status: string;
  readonly executionStatus: string;
  readonly findingsCount: string;
  readonly severity: string | null;
  readonly findings: readonly ReportFinding[];
  readonly evidenceRefs: readonly string[];
  readonly explanation: string;
  readonly limitations: readonly string[];
  readonly reason?: string;
}

/** Complete, persisted structure of an analysis report. */
export interface AnalysisReport {
  readonly schemaVersion: 1;
  readonly analysisId: string;
  readonly createdAt: string;
  readonly sourceName: string;
  readonly summary: {
    readonly totalChecks: number;
    readonly statuses: Readonly<Record<string, number>>;
    readonly steps: number;
    readonly iterations: number;
    readonly outputLines: number;
    readonly traceEvents: number;
  };
  readonly checks: readonly ReportCheck[];
  readonly trace: readonly {
    readonly sequence: number;
    readonly kind: string;
    readonly detail: string;
    readonly variables: Readonly<Record<string, string>>;
  }[];
  readonly evidence: readonly { readonly ref: string; readonly note: string; readonly location?: string }[];
  readonly output: readonly string[];
}

function validId(id: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id);
}

// Only load reports with the expected structure.
function validReport(value: unknown, id: string): value is AnalysisReport {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  if (item.schemaVersion !== 1 || item.analysisId !== id || typeof item.createdAt !== "string" ||
    !Number.isFinite(Date.parse(item.createdAt)) || typeof item.sourceName !== "string" ||
    !Array.isArray(item.checks) || !Array.isArray(item.trace) ||
    !Array.isArray(item.evidence) || !Array.isArray(item.output)) return false;
  const summary = item.summary as Record<string, unknown> | undefined;
  if (!summary || !Number.isSafeInteger(summary.totalChecks) || summary.totalChecks !== item.checks.length ||
    !summary.statuses || typeof summary.statuses !== "object" || Array.isArray(summary.statuses) ||
    !Number.isSafeInteger(summary.steps) || !Number.isSafeInteger(summary.iterations) ||
    !Number.isSafeInteger(summary.outputLines) || !Number.isSafeInteger(summary.traceEvents) ||
    summary.outputLines !== item.output.length || summary.traceEvents !== item.trace.length) return false;
  const validStatuses = ["PASS", "FAIL", "WARNING", "NOT_VERIFIED", "NOT_APPLICABLE"];
  const counts = summary.statuses as Record<string, unknown>;
  if (!validStatuses.every((status) => Number.isSafeInteger(counts[status]) && (counts[status] as number) >= 0) ||
    validStatuses.reduce((total, status) => total + (counts[status] as number), 0) !== item.checks.length) return false;
  if (!item.output.every((line: unknown) => line === "[REDACTED:output]")) return false;
  if (!item.evidence.every((entry: unknown) => !!entry && typeof entry === "object" &&
    typeof (entry as Record<string, unknown>).ref === "string" &&
    isSafeReportNote((entry as Record<string, unknown>).note) &&
    ((entry as Record<string, unknown>).location === undefined ||
      (typeof (entry as Record<string, unknown>).location === "string" &&
        /^[a-zA-Z0-9_.\/-]{1,160}:\d{1,7}$/.test((entry as Record<string, unknown>).location as string))))) return false;
  if (!item.trace.every((entry: unknown) => !!entry && typeof entry === "object" &&
    Number.isSafeInteger((entry as Record<string, unknown>).sequence) &&
    typeof (entry as Record<string, unknown>).kind === "string" &&
    (entry as Record<string, unknown>).detail === "[REDACTED:trace-detail]" &&
    !!(entry as Record<string, unknown>).variables && typeof (entry as Record<string, unknown>).variables === "object")) return false;
  return item.checks.every((entry: unknown) => {
    if (!entry || typeof entry !== "object") return false;
    const check = entry as Record<string, unknown>;
    return typeof check.checkId === "string" && /^check-\d{4,}$/.test(check.checkId) &&
      typeof check.name === "string" && typeof check.verifierId === "string" &&
      validStatuses.includes(check.status as string) &&
      ["COMPLETED", "INCOMPLETE", "SKIPPED"].includes(check.executionStatus as string) &&
      typeof check.findingsCount === "string" && /^\d+$/.test(check.findingsCount) &&
      (check.severity === null || typeof check.severity === "string") &&
      typeof check.explanation === "string" && Array.isArray(check.limitations) &&
      check.limitations.every((text: unknown) => typeof text === "string") &&
      Array.isArray(check.evidenceRefs) && check.evidenceRefs.every((ref: unknown) =>
        typeof ref === "string" && ref.startsWith(`${check.checkId}:evidence-`)) &&
      Array.isArray(check.findings) && check.findings.every((finding: unknown) =>
        !!finding && typeof finding === "object" && typeof (finding as Record<string, unknown>).id === "string" &&
        typeof (finding as Record<string, unknown>).severity === "string" &&
        Array.isArray((finding as Record<string, unknown>).evidenceRefs)) &&
      (check.status !== "NOT_VERIFIED" || typeof check.reason === "string");
  });
}

// Reports are saved with private permissions and never overwritten.
export class LocalReportStore {
  private readonly directory: string;
  /** @param directory - Directory in which reports are stored as `<analysisId>.json`. */
  constructor(directory: string) { this.directory = directory; }

  /**
   * Validates and writes a report to disk without overwriting an existing file.
   *
   * @param report - Report to persist.
   * @throws {ReportStoreError} `REPORT_CORRUPTED` when the report is structurally invalid,
   * or `REPORT_IO` when the report exceeds the size limit or cannot be written
   * (including when the ID already exists).
   */
  async save(report: AnalysisReport): Promise<void> {
    if (!validId(report.analysisId) || !validReport(report, report.analysisId)) {
      throw new ReportStoreError("REPORT_CORRUPTED", "Invalid report structure");
    }
    try {
      await mkdir(this.directory, { recursive: true, mode: 0o700 });
      const file = join(this.directory, `${report.analysisId}.json`);
      const content = JSON.stringify(report, null, 2) + "\n";
      if (Buffer.byteLength(content, "utf8") > 2_000_000) {
        throw new ReportStoreError("REPORT_IO", "Report exceeds the size limit");
      }
      const handle = await open(file, "wx", 0o600);
      try { await handle.writeFile(content, "utf8"); }
      catch (error) { throw error; }
      finally { await handle.close(); }
    } catch {
      throw new ReportStoreError("REPORT_IO", "Unable to save report (or ID already exists)");
    }
  }

  /**
   * Loads and validates a stored report by analysis ID.
   *
   * @param id - Analysis ID (UUID) of the report.
   * @returns The validated report.
   * @throws {ReportStoreError} `INVALID_ID`, `REPORT_MISSING`, `REPORT_CORRUPTED` or `REPORT_IO`.
   */
  async load(id: string): Promise<AnalysisReport> {
    if (!validId(id)) throw new ReportStoreError("INVALID_ID", "Invalid Analysis ID");
    const file = join(this.directory, `${id}.json`);
    let content: string;
    try {
      const info = await stat(file);
      if (info.size > 2_000_000 || !info.isFile()) {
        throw new ReportStoreError("REPORT_CORRUPTED", "Invalid report file");
      }
      const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      try { content = await handle.readFile("utf8"); }
      finally { await handle.close(); }
    } catch (error) {
      if (error instanceof ReportStoreError) throw error;
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") throw new ReportStoreError("REPORT_MISSING", "Report not found");
      throw new ReportStoreError("REPORT_IO", "Unable to read report");
    }
    let parsed: unknown;
    try { parsed = JSON.parse(content); }
    catch { throw new ReportStoreError("REPORT_CORRUPTED", "Report is not valid JSON"); }
    if (!validReport(parsed, id)) throw new ReportStoreError("REPORT_CORRUPTED", "Report has invalid fields");
    return parsed;
  }

  /**
   * Lists report summaries, newest first, skipping unrelated or corrupted files.
   *
   * @returns A read-only array of report summaries; empty if the directory is missing.
   * @throws {ReportStoreError} `REPORT_IO` when the directory cannot be read.
   */
  async list(): Promise<readonly Pick<AnalysisReport, "analysisId" | "createdAt" | "sourceName" | "summary">[]> {
    let names: string[];
    try { names = await readdir(this.directory); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw new ReportStoreError("REPORT_IO", "Unable to list reports");
    }
    const reports: Pick<AnalysisReport, "analysisId" | "createdAt" | "sourceName" | "summary">[] = [];
    for (const name of names.filter((item) => /^[0-9a-f-]{36}\.json$/i.test(item)).sort()) {
      try {
        const report = await this.load(name.slice(0, -5));
        reports.push({ analysisId: report.analysisId, createdAt: report.createdAt, sourceName: report.sourceName, summary: report.summary });
      } catch {
        // Ignore unrelated or corrupted files; direct retrieval still reports the error.
      }
    }
    return reports.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
}
