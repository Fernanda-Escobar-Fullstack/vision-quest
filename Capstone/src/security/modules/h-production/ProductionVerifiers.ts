/**
 * Production module verifiers: environment and debug settings, timeouts,
 * retries, backup and restore evidence, external dependencies, deployment
 * policy, and aggregate configuration.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";
import { flag, isObject, listOption, result, stringOption, type Observations } from "../../engine/VerifierHelpers.ts";

const IDS = ["environment", "debug", "timeouts", "retries", "external_dependencies"] as const;

function normalize(text: string): Record<string, string> {
  const values: Record<string, string> = Object.create(null);
  try {
    const parsed: unknown = JSON.parse(text);
    if (isObject(parsed)) {
      for (const [key, value] of Object.entries(parsed)) {
        if (["string", "number", "boolean"].includes(typeof value)) values[key.toUpperCase()] = String(value);
      }
    }
  } catch {
    for (const line of text.split(/\r?\n/)) {
      const found = line.match(/^\s*(?:export\s+)?([A-Z][A-Z0-9_.-]+)\s*[:=]\s*["']?([^\s#"']+)/i);
      if (found) values[found[1]!.toUpperCase()] = found[2]!;
    }
  }
  return values;
}

async function config(context: VerificationContext, source?: string): Promise<Record<string, string>> {
  const files = await context.projectFiles(source);
  const supported = files.filter((file) => /(?:^|\/)(?:\.env[^/]*|[^/]+\.(?:json|ya?ml|config|ini|properties))$/i.test(file.path));
  if (!supported.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  return Object.assign(Object.create(null), ...supported.map((file) => normalize(file.content)));
}

function knownBool(values: Record<string, string>, names: readonly string[]): boolean | undefined {
  for (const name of names) {
    const value = values[name]?.toLowerCase();
    if (value !== undefined && ["true", "1", "yes", "on"].includes(value)) return true;
    if (value !== undefined && ["false", "0", "no", "off"].includes(value)) return false;
  }
  return undefined;
}

function numberValue(values: Record<string, string>, names: readonly string[]): number | undefined {
  for (const name of names) if (values[name] !== undefined) {
    const number = Number(values[name]);
    if (Number.isFinite(number)) return number;
  }
  return undefined;
}

function evaluate(kind: string, values: Record<string, string>): { status: "PASS" | "FAIL"; evidence: string; observations: Observations } {
  if (kind === "environment" || kind === "debug") {
    const env = values.NODE_ENV ?? values.APP_ENV ?? values.ENVIRONMENT;
    const debug = knownBool(values, ["DEBUG", "APP_DEBUG", "DEBUG_MODE"]);
    if (kind === "environment" && (!env || debug === undefined) || kind === "debug" && debug === undefined) {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    const production = env?.toLowerCase() === "production";
    const safe = kind === "debug" ? debug === false : production && debug === false;
    return { status: safe ? "PASS" : "FAIL", evidence: `Configured environment is production: ${production}; debug enabled: ${debug}`,
      observations: { ...(env ? { production_environment: production } : {}), ...(debug === undefined ? {} : { debug_enabled: debug }) } };
  }
  if (kind === "timeouts") {
    const ms = numberValue(values, ["REQUEST_TIMEOUT_MS", "HTTP_TIMEOUT_MS", "TIMEOUT_MS", "REQUEST_TIMEOUT"]);
    if (ms === undefined) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const safe = Number.isSafeInteger(ms) && ms > 0 && ms <= 120000;
    return { status: safe ? "PASS" : "FAIL", evidence: `Positive bounded timeout configured: ${safe}`,
      observations: { timeouts_configured: safe } };
  }
  if (kind === "retries") {
    const count = numberValue(values, ["MAX_RETRIES", "RETRY_COUNT", "RETRIES"]);
    if (count === undefined) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const backoff = numberValue(values, ["RETRY_BACKOFF_MS", "BACKOFF_MS"]);
    const bounded = Number.isSafeInteger(count) && count >= 0 && count <= 5 && (count === 0 || backoff !== undefined && backoff > 0);
    return { status: bounded ? "PASS" : "FAIL", evidence: `Retry limit is bounded: ${bounded}; backoff set: ${backoff !== undefined}`,
      observations: { retries_bounded: bounded } };
  }
  if (kind === "backup") {
    const backups = knownBool(values, ["BACKUP_ENABLED", "BACKUPS_ENABLED"]);
    if (backups === undefined) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    return { status: backups ? "PASS" : "FAIL", evidence: `Backup configuration enabled: ${backups}; restore success not proven`,
      observations: { backups_configured: backups } };
  }
  if (kind === "external_dependencies") {
    const entries = Object.entries(values).filter(([name]) => /(?:SERVICE|API|DATABASE|REDIS|BROKER)_URL$/.test(name));
    if (!entries.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const unsafe = entries.filter(([_name, value]) => /^http:\/\//i.test(value) || /:\/\/[^/@]+:[^/@]+@/.test(value));
    return { status: unsafe.length ? "FAIL" : "PASS", evidence: `External service settings: ${entries.length}; insecure URL or embedded credential: ${unsafe.length}; values redacted`,
      observations: { external_dependencies_configured: unsafe.length === 0 } };
  }
  throw new VerificationUnavailable("UNSUPPORTED_FLOW");
}

async function run(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const kind = request.verifierId.split(".")[1] ?? "";
  if (kind === "restore") {
    const ref = stringOption(request, "evidence_ref");
    if (!ref) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const files = await context.projectFiles(ref);
    if (files.length !== 1) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    let parsed: unknown;
    try { parsed = JSON.parse(files[0]!.content); } catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
    if (!isObject(parsed) || typeof parsed.restoration_tested !== "boolean" || typeof parsed.tested_at !== "string") {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    const age = Date.now() - Date.parse(parsed.tested_at);
    if (!Number.isFinite(age) || age < 0 || age > 90 * 86400000) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    return result(request, parsed.restoration_tested ? "WARNING" : "FAIL", [
      `Supplied restore evidence dated ${parsed.tested_at}; reported success: ${parsed.restoration_tested}; not independently replayed`,
    ], { restoration_tested: parsed.restoration_tested }, Number(!parsed.restoration_tested));
  }
  if (kind === "debug" && !request.source && request.target) {
    const response = await context.http();
    const enabled = /(?:traceback \(most recent|debug toolbar|stack trace)/i.test(response.body);
    return result(request, enabled ? "FAIL" : "WARNING", [
      `Observable debug leakage: ${enabled}; response body not stored`,
    ], { debug_enabled: enabled }, Number(enabled));
  }
  if (kind === "backup" && stringOption(request, "evidence_ref")) {
    const path = stringOption(request, "evidence_ref")!;
    const refs = await context.projectFiles(path);
    if (refs.length !== 1) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  }
  const values = await config(context, request.source);
  if (kind === "deployment_policy") {
    const controls = listOption(request, "required_controls") ?? [];
    if (!controls.length || !controls.every((name) => ["environment", "debug", "timeouts", "retries", "backup", "external_dependencies"].includes(name))) {
      throw new VerificationUnavailable("UNSUPPORTED_FLOW");
    }
    const checks = controls.map((name) => evaluate(name, values));
    const ok = checks.every((item) => item.status === "PASS");
    return result(request, ok ? "PASS" : "FAIL", [`Checked ${controls.length} explicit deployment policies; all passed: ${ok}`],
      { policy_compliant: ok }, checks.filter((item) => item.status === "FAIL").length);
  }
  if (kind === "configuration") {
    const checks = [["environment", "check_environment"], ["debug", "check_debug"], ["timeouts", "check_timeouts"],
      ["retries", "check_retries"], ["external_dependencies", "check_external_dependencies"]] as const;
    const enabled = checks.filter(([_name, option]) => flag(request, option));
    if (!enabled.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const status = enabled.map(([name]) => evaluate(name, values));
    const passed = status.every((item) => item.status === "PASS");
    const environment = status.find((item) => Object.hasOwn(item.observations, "production_environment"));
    const debug = status.find((item) => Object.hasOwn(item.observations, "debug_enabled"));
    return result(request, passed ? "PASS" : "FAIL", [`Evaluated ${enabled.length} configured controls; passed: ${passed}`],
      { ...(environment?.observations ?? {}), ...(debug?.observations ?? {}) }, Number(!passed));
  }
  const evaluated = evaluate(kind, values);
  return result(request, evaluated.status, [evaluated.evidence], evaluated.observations,
    Number(evaluated.status === "FAIL"));
}

/**
 * Creates the five production verifier adapters keyed by canonical verifier ID.
 *
 * @returns A read-only record mapping `production.*` IDs to verifier adapters.
 */
export function createProductionVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  return Object.fromEntries(IDS.map((name) => [`production.${name}`, {
    execute: (r: SecurityCheckRequest, _contract: unknown, c: VerificationContext) => run(r, c),
  }]));
}
