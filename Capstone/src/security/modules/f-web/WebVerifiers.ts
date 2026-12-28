/**
 * Web module verifiers: HTTPS and TLS configuration, certificate validity,
 * security headers, insecure transport, public resources, source maps, debug
 * disclosure, error disclosure, and CSRF markers.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type VerificationContext, type TlsDetails } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";
import { listOption, result, type Observations } from "../../engine/VerifierHelpers.ts";

const IDS = ["https", "security_headers", "public_resources", "debug_mode", "error_disclosure"] as const;

function urlFor(request: SecurityCheckRequest, path: string): string {
  if (!request.target) throw new VerificationUnavailable("OUT_OF_SCOPE");
  try { return new URL(path, request.target).href; }
  catch { throw new VerificationUnavailable("OUT_OF_SCOPE"); }
}

/**
 * Maps a TLS protocol name to a comparable numeric version.
 *
 * @param protocol Protocol name such as `TLSv1.2`.
 * @returns The numeric version, or `0` for an unknown protocol.
 */
export function tlsVersion(protocol: string): number {
  return ({ TLSv1: 10, "TLSv1.1": 11, "TLSv1.2": 12, "TLSv1.3": 13 } as Record<string, number>)[protocol] ?? 0;
}

/**
 * Evaluates certificate trust and validity dates.
 *
 * @param details Observed TLS details.
 * @param now Current time in milliseconds.
 * @returns Whether the certificate is currently valid and its remaining days.
 * @throws {VerificationUnavailable} When the validity dates cannot be parsed.
 */
export function certificateStatus(details: TlsDetails, now = Date.now()): { valid: boolean; daysToExpiry: number } {
  const until = Date.parse(details.validTo);
  const from = Date.parse(details.validFrom);
  if (!Number.isFinite(until) || !Number.isFinite(from)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  return { valid: details.authorized && now >= from && now < until,
    daysToExpiry: Math.floor((until - now) / 86400000) };
}

async function run(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const kind = request.verifierId.split(".")[1];
  const url = request.target ? new URL(request.target) : undefined;
  if (kind === "https") {
    if (!url) throw new VerificationUnavailable("OUT_OF_SCOPE");
    if (url.protocol === "http:") return result(request, "FAIL", ["Target uses HTTP instead of HTTPS"], { https_required: false }, 1);
    const tls = await context.tlsDetails();
    return result(request, tls.authorized ? "PASS" : "FAIL",
      [`HTTPS handshake: ${tls.protocol}; certificate trusted: ${tls.authorized}`], { https_required: true }, Number(!tls.authorized));
  }
  if (kind === "tls" || kind === "certificates") {
    const details = await context.tlsDetails();
    if (kind === "tls") return result(request, tlsVersion(details.protocol) >= 12 && details.authorized ? "PASS" : "FAIL",
      [`Negotiated ${details.protocol}; certificate trusted: ${details.authorized}`],
      { tls_min_version: details.protocol }, Number(tlsVersion(details.protocol) < 12 || !details.authorized));
    const cert = certificateStatus(details);
    return result(request, cert.valid ? "PASS" : "FAIL",
      [`Certificate trusted and within dates: ${cert.valid}; days to expiry: ${cert.daysToExpiry}`],
      { certificate_valid: cert.valid, minimum_days_to_expiry: BigInt(cert.daysToExpiry) }, Number(!cert.valid));
  }
  if (kind === "debug_mode") {
    if (request.source) {
      const files = await context.projectFiles(request.source);
      const settings = files.filter((file) => /(?:^|\/)(?:\.env[^/]*|[^/]+\.(?:json|ya?ml|config))$/i.test(file.path));
      const off = settings.some((file) => /(?:^|\n)\s*(?:DEBUG|APP_DEBUG)\s*[:=]\s*(?:false|0|off)\b/i.test(file.content));
      const on = settings.some((file) => /(?:^|\n)\s*(?:DEBUG|APP_DEBUG)\s*[:=]\s*(?:true|1|on)\b/i.test(file.content));
      if (!on && !off) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      return result(request, on ? "FAIL" : "PASS", [`Debug configuration: ${on ? "enabled" : "disabled"}`], { debug_enabled: on }, Number(on));
    }
    if (!request.target) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const response = await context.http();
    const exposed = /(?:traceback \(most recent|stack trace|debug toolbar|webpack-dev-server)/i.test(response.body);
    return result(request, exposed ? "FAIL" : "WARNING",
      [`Observable debug details: ${exposed}; lack of a debug page does not prove debug is disabled`],
      { debug_enabled: exposed }, Number(exposed));
  }
  if (kind === "insecure_transport") {
    const paths = listOption(request, "sensitive_paths");
    if (!paths?.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    if (!url) throw new VerificationUnavailable("OUT_OF_SCOPE");
    const observed = [];
    for (const path of paths) {
      const response = await context.http(urlFor(request, path));
      if (response.status >= 500) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      if (url.protocol === "http:" && response.status >= 200 && response.status < 300) observed.push(path);
    }
    return result(request, observed.length ? "FAIL" : "PASS", [
      `Checked ${paths.length} configured sensitive paths; accessible over HTTP: ${observed.length}`,
      ...observed.slice(0, 10).map((_path) => "Accessible sensitive path [REDACTED]"),
    ], { sensitive_data_over_http: observed.length > 0 }, observed.length);
  }
  if (kind === "public_resources" || kind === "source_maps") {
    const paths = listOption(request, kind === "public_resources" ? "sensitive_paths" : "source_map_paths");
    if (!paths?.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    let exposed = 0;
    for (const path of paths) {
      const response = await context.http(urlFor(request, path));
      if (response.status >= 500) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      if (response.status === 200 && response.body.trim()) exposed++;
    }
    return result(request, exposed ? "FAIL" : "PASS",
      [`Probed ${paths.length} authorized paths; publicly readable resources: ${exposed}; response bodies discarded`],
      kind === "public_resources" ? { exposed_resources: BigInt(exposed) } : { source_maps_exposed: exposed > 0 }, exposed);
  }
  if (kind === "security_headers") {
    const response = await context.http();
    const headers = response.headers;
    const hsts = Boolean(headers["strict-transport-security"]);
    const csp = Boolean(headers["content-security-policy"]);
    const nosniff = (headers["x-content-type-options"] ?? "").toLowerCase() === "nosniff";
    const encrypted = url?.protocol === "https:";
    const observations: Observations = { https_required: encrypted, hsts_required: hsts, csp_required: csp,
      x_content_type_options: headers["x-content-type-options"] ?? "" };
    const missing = Number(!hsts) + Number(!csp) + Number(!nosniff);
    return result(request, missing ? "FAIL" : encrypted ? "PASS" : "WARNING", [
      `HSTS=${hsts}; CSP=${csp}; X-Content-Type-Options=nosniff: ${nosniff}; HTTPS=${encrypted}`,
      ...(!encrypted ? ["Headers observed over HTTP; HSTS enforcement not proven"] : []),
    ], observations, missing);
  }
  if (kind === "error_disclosure") {
    const response = await context.http();
    const exposed = /(?:traceback \(most recent|\bat\s+\w+\s+\([^\n]+:\d+:\d+\)|\bSQL syntax error\b|Exception in thread|stack trace:)/i.test(response.body);
    return result(request, exposed ? "FAIL" : "PASS", [
      `Response code ${response.status}; error details visible: ${exposed}; body redacted`,
    ], { error_details_exposed: exposed }, Number(exposed));
  }
  if (kind === "csrf") {
    const formPaths = listOption(request, "form_paths");
    if (!formPaths?.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    let missing = 0;
    let present = 0;
    for (const path of formPaths) {
      const response = await context.http(urlFor(request, path));
      if (response.status !== 200 || !/<form\b/i.test(response.body)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      if (/(?:name\s*=\s*["'](?:_csrf|csrf_token|csrfmiddlewaretoken)["']|<meta[^>]+name=["']csrf-token)/i.test(response.body)) present++;
      else missing++;
    }
    // A token in HTML is not proof that the server enforces CSRF checks.
    return result(request, missing ? "WARNING" : "WARNING",
      [`Inspected ${formPaths.length} forms; CSRF tokens present: ${present}; absent: ${missing}; server enforcement not tested`],
      { csrf_protection_enabled: missing === 0 }, missing);
  }
  throw new VerificationUnavailable("UNSUPPORTED_FLOW");
}

/**
 * Creates the five web verifier adapters keyed by canonical verifier ID.
 * Endpoint checks contact only approved local targets and redact response bodies.
 *
 * @returns A read-only record mapping `web.*` IDs to verifier adapters.
 */
export function createWebVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  return Object.fromEntries(IDS.map((name) => [`web.${name}`, {
    execute: (r: SecurityCheckRequest, _contract: unknown, c: VerificationContext) => run(r, c),
  }]));
}
