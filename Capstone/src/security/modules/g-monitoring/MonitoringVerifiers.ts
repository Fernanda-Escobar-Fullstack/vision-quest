/**
 * Monitoring module verifiers: security-event logging, sensitive log data,
 * exception exposure, alert configuration, and health endpoint checks.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";
import { flag, isObject, listOption, location, result, stringOption } from "../../engine/VerifierHelpers.ts";

const IDS = ["security_logs", "sensitive_logs", "exception_handling", "alerts", "health_check"] as const;

async function monitor(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const kind = request.verifierId.split(".")[1];
  if (kind === "health_check") {
    const method = (stringOption(request, "method") ?? "GET").toUpperCase();
    if (!["GET", "HEAD"].includes(method)) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
    const timeout = request.options.timeout_ms;
    if (typeof timeout !== "bigint" || timeout < 1n) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
    const response = await context.http(request.target, { method, timeoutMs: Number(timeout) });
    return result(request, response.status >= 200 && response.status < 300 ? "PASS" : "FAIL",
      [`Health endpoint returned HTTP ${response.status}; body not saved`], { status_code: BigInt(response.status) },
      Number(response.status < 200 || response.status >= 300));
  }
  if (kind === "alerts") {
    const ref = stringOption(request, "evidence_ref");
    if (!ref) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const files = await context.projectFiles(ref);
    if (files.length !== 1) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    let data: unknown;
    try { data = JSON.parse(files[0]!.content); } catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
    if (!isObject(data) || typeof data.enabled !== "boolean" || (!Array.isArray(data.channels) || !data.channels.every((channel) => typeof channel === "string" && channel.trim().length > 0 && channel.length <= 200))) {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    const configured = data.enabled && data.channels.length > 0;
    // A configuration file cannot prove alert delivery.
    return result(request, configured ? "WARNING" : "FAIL",
      [`Alert configuration present: ${configured}; alert delivery not independently tested`],
      { security_alerts_configured: configured }, Number(!configured));
  }
  let files = await context.projectFiles();
  if (kind === "security_logs") {
    const paths = listOption(request, "log_paths");
    if (paths?.length) files = files.filter((file) => paths.some((path) => file.path === path || file.path.startsWith(`${path}/`)));
    if (!files.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const count = files.reduce((n, file) => n + file.content.split(/\r?\n/).filter((line) =>
      /(?:authentication[ _-]?failed|auth[ _-]?failed|failed login|invalid credentials|access denied|unauthori[sz]ed|security.event)/i.test(line)).length, 0);
    if (!count) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    return result(request, "PASS", [`Found ${count} sampled security log events in ${files.length} authorized files; log text redacted`],
      { security_events_logged: true });
  }
  if (kind === "sensitive_logs") {
    files = files.filter((file) => /(?:\.log(?:\.|$)|\/logs\/|\.txt$)/i.test(file.path));
    if (!files.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const findings: string[] = [];
    const secret = /\b(?:api[_-]?key|password|passwd|bearer|access[_-]?token|authorization)\b\s*[:= ]+\s*(?!\[REDACTED\]|\*{3,})["']?[A-Za-z0-9._\/+-]{8,}/i;
    const personal = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
    for (const file of files) {
      file.content.split(/\r?\n/).forEach((line, i) => {
        if ((flag(request, "detect_passwords") || flag(request, "detect_tokens")) && secret.test(line) ||
          flag(request, "detect_personal_data") && personal.test(line)) {
          findings.push(location(file, i + 1, "Potential sensitive log data"));
        }
      });
    }
    return result(request, findings.length ? "FAIL" : "PASS", [
      `Inspected ${files.length} log files; sensitive lines: ${findings.length}`,
      ...findings.slice(0, 25),
    ], { sensitive_data_exposed: findings.length > 0 }, findings.length);
  }
  if (kind === "exception_handling") {
    files = files.filter((file) => /\.(?:log|txt|js|ts|py|java|php)$/i.test(file.path));
    if (!files.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const evidence: string[] = [];
    for (const file of files) file.content.split(/\r?\n/).forEach((line, index) => {
      if (/(?:Traceback \(most recent call last\)|UnhandledPromiseRejection|Exception in thread|\bat\s+\S+\([^\n]+:\d+:\d+\))/.test(line) ||
        /\b(?:res|response)\.(?:send|json)\s*\(\s*(?:err\.stack|error\.stack)/.test(line)) {
        evidence.push(location(file, index + 1, "Potential exposed exception details"));
      }
    });
    return result(request, evidence.length ? "WARNING" : "PASS", [
      `Reviewed ${files.length} files for exception exposure`, ...evidence.slice(0, 25),
    ], { sensitive_errors_exposed: evidence.length > 0 }, evidence.length);
  }
  throw new VerificationUnavailable("UNSUPPORTED_FLOW");
}

/**
 * Creates the five monitoring verifier adapters keyed by canonical verifier ID.
 *
 * @returns A read-only record mapping `monitoring.*` IDs to verifier adapters.
 */
export function createMonitoringVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  return Object.fromEntries(IDS.map((name) => [`monitoring.${name}`, {
    execute: (r: SecurityCheckRequest, _contract: unknown, c: VerificationContext) => monitor(r, c),
  }]));
}
