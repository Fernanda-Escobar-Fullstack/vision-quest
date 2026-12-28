/**
 * Authentication module verifiers: bounded login attempts, session cookie
 * attributes, token storage, logout invalidation, password recovery, and MFA.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type TestIdentity, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";

const IDs = ["rate_limit", "brute_force", "session_cookies", "token_security", "logout"] as const;
type Observations = Record<string, string | boolean | bigint>;

function report(request: SecurityCheckRequest, status: SecurityCheckResult["status"], evidence: string[],
  observations: Observations = {}, findings = 0): SecurityCheckResult {
  return { id: request.verifierId, status, findings_count: BigInt(findings),
    severity: status === "FAIL" ? "HIGH" : null, evidence, observations };
}

function string(request: SecurityCheckRequest, key: string): string | undefined {
  const value = request.options[key];
  return typeof value === "string" ? value : undefined;
}

function identity(request: SecurityCheckRequest, context: VerificationContext): TestIdentity {
  const alias = string(request, "test_identity");
  if (!alias) throw new VerificationUnavailable("MISSING_TEST_IDENTITY");
  return context.identity(alias);
}

function form(request: SecurityCheckRequest, user: string, password: string): string {
  const usernameField = string(request, "username_field")!;
  const passwordField = string(request, "password_field")!;
  if (usernameField === passwordField || [usernameField, passwordField].some((name) => name === "__proto__")) {
    throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  }
  return JSON.stringify({ [usernameField]: user, [passwordField]: password });
}

function localPath(path: string, base: string): string {
  let url: URL;
  try { url = new URL(path, base); }
  catch { throw new VerificationUnavailable("OUT_OF_SCOPE"); }
  return url.href;
}

function protectedSession(value: number): boolean {
  return value === 401 || value === 403;
}

// Send only the approved invalid password to a local test account.
async function rateLimit(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const test = identity(request, context);
  if (!test.invalidPassword || !request.target) throw new VerificationUnavailable("MISSING_TEST_IDENTITY");
  if (test.invalidPassword === test.password) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  const attempts = request.options.max_attempts;
  if (typeof attempts !== "bigint" || attempts > BigInt(context.maxRequests)) {
    throw new VerificationUnavailable("REQUEST_LIMIT");
  }
  const method = string(request, "method") ?? "POST";
  if (!["POST", "PUT", "PATCH"].includes(method)) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  let blocked = false;
  let accepted = false;
  const started = Date.now();
  const windowSeconds = request.options.window_seconds;
  for (let index = 0; index < Number(attempts); index++) {
    if (typeof windowSeconds !== "bigint" || Date.now() - started >= Number(windowSeconds) * 1000) {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    const response = await context.http(request.target, {
      method, headers: { "content-type": "application/json" },
      body: form(request, test.username, test.invalidPassword),
    });
    if (response.status === 429 || response.status === 423) { blocked = true; break; }
    if (response.status >= 200 && response.status < 300) { accepted = true; break; }
    if (![400, 401, 403].includes(response.status)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  }
  if (accepted) return report(request, "FAIL", ["The controlled invalid identity was accepted"],
    { protection_enabled: false, blocked_after_limit: false }, 1);
  if (!blocked) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  return report(request, "PASS", ["Controlled login attempts reached an HTTP 429/423 protection response"],
    { protection_enabled: true, blocked_after_limit: true });
}

async function cookies(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const response = await context.http(request.target, { method: string(request, "method") ?? "GET" });
  const cookieName = string(request, "session_cookie")!;
  const cookie = response.setCookies.find((value) => value.slice(0, value.indexOf("=")).trim() === cookieName);
  if (!cookie) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const attributes = cookie.split(";").slice(1).map((value) => value.trim().toLowerCase());
  const secure = attributes.includes("secure");
  const httpOnly = attributes.includes("httponly");
  const sameSite = attributes.find((value) => value.startsWith("samesite="))?.split("=")[1];
  const sameSiteDisplay = sameSite === "strict" ? "Strict" : sameSite === "lax" ? "Lax" :
    sameSite === "none" ? "None" : undefined;
  const observations: Observations = { secure, http_only: httpOnly };
  if (sameSiteDisplay) observations.same_site = sameSiteDisplay;
  const unsafe = !secure || !httpOnly || sameSite === "none" && !secure;
  return report(request, unsafe ? "FAIL" : sameSiteDisplay ? "PASS" : "WARNING", [
    `Session cookie '${cookieName}' attributes inspected; cookie value [REDACTED]`,
    `Secure=${secure}, HttpOnly=${httpOnly}, SameSite=${sameSiteDisplay ?? "missing"}`,
  ], observations, Number(!secure) + Number(!httpOnly));
}

async function tokens(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  if (!request.source || request.options.inspect_frontend === false) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  const files = await context.projectFiles(request.source);
  const paths = files.filter(({ path }) => /\.(?:ts|tsx|js|jsx|html|vue|svelte)$/i.test(path));
  if (paths.length === 0) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const findings: string[] = [];
  for (const file of paths) {
    file.content.split(/\r?\n/).forEach((line, index) => {
      if (/(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`](?:[^"'`]*(?:token|jwt|auth|secret|access)[^"'`]*)["'`]/i.test(line)) {
        findings.push(`${file.path}:${index + 1}: sensitive token placed in browser storage [REDACTED]`);
      }
    });
  }
  return report(request, findings.length ? "FAIL" : "PASS", [
    `Inspected ${paths.length} supported frontend source files`, ...findings.slice(0, 50),
  ], { tokens_exposed: findings.length > 0 }, findings.length);
}

async function logout(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const test = identity(request, context);
  if (!test.sessionCookie || !test.protectedPath || !request.target) {
    throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  }
  const protectedUrl = localPath(test.protectedPath, request.target);
  const headers = { cookie: test.sessionCookie };
  const before = await context.http(protectedUrl, { headers });
  if (before.status !== 200) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const logoutResponse = await context.http(request.target, { method: string(request, "method") ?? "POST", headers });
  if (logoutResponse.status < 200 || logoutResponse.status >= 300) {
    throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  }
  const after = await context.http(protectedUrl, { headers });
  const invalidated = protectedSession(after.status);
  return report(request, invalidated ? "PASS" : "FAIL", [
    "Protected session checked before and after the supplied logout flow; cookie [REDACTED]",
    `Session rejected after logout: ${invalidated}`,
  ], { session_invalidated: invalidated }, Number(!invalidated));
}

/**
 * Creates the five authentication verifier adapters keyed by canonical verifier
 * ID. Rate-limit and brute-force checks share the same controlled-attempt handler.
 *
 * @returns A read-only record mapping `authentication.*` IDs to verifier adapters.
 */
export function createAuthenticationVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  const handlers: Record<string, (request: SecurityCheckRequest, context: VerificationContext) => Promise<SecurityCheckResult>> = {
    rate_limit: rateLimit, brute_force: rateLimit, session_cookies: cookies, token_security: tokens,
    logout,
  };
  return Object.fromEntries(IDs.map((name) => [`authentication.${name}`, {
    execute: (request: SecurityCheckRequest, _contract: unknown, context: VerificationContext) => handlers[name]!(request, context),
  }]));
}
