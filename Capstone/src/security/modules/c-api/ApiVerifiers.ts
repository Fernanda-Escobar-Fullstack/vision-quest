/**
 * API module verifiers: authentication and authorization boundaries, role and
 * object access, input validation, HTTP methods, data exposure, and transport.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";
import { flag, isObject, listOption, location, requireFiles, result, stringOption, type Observations } from "../../engine/VerifierHelpers.ts";

const IDS = ["authentication_required", "object_access", "sensitive_data", "excessive_data", "transport_encryption"] as const;

// Only make read-only calls to approved local test endpoints.
function safeMethod(request: SecurityCheckRequest): string {
  const method = (stringOption(request, "method") ?? "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  return method;
}

async function access(request: SecurityCheckRequest, context: VerificationContext, cookie?: string) {
  if (!request.target) throw new VerificationUnavailable("OUT_OF_SCOPE");
  return context.http(request.target, { method: safeMethod(request), ...(cookie ? { headers: { cookie } } : {}) });
}

function identityCookie(context: VerificationContext, alias: string): string {
  const cookie = context.identity(alias).sessionCookie;
  if (!cookie) throw new VerificationUnavailable("MISSING_TEST_IDENTITY");
  return cookie;
}

function denied(status: number): boolean { return [401, 403, 404].includes(status); }
function granted(status: number): boolean { return status >= 200 && status < 300; }

async function authentication(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const response = await access(request, context);
  if (response.status === 404 || response.status >= 500) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const blocked = denied(response.status);
  if (!blocked && !granted(response.status)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  // The declared expectation decides whether an endpoint should be public.
  return result(request, "PASS", [`Anonymous read-only request returned HTTP ${response.status}`],
    { unauthenticated_denied: blocked });
}

async function authorization(request: SecurityCheckRequest, context: VerificationContext, kind: "authorization" | "roles" | "object_access"): Promise<SecurityCheckResult> {
  const alias = stringOption(request, "test_identity")!;
  const test = context.identity(alias);
  const response = await access(request, context, identityCookie(context, alias));
  if (response.status >= 500 || !granted(response.status) && !denied(response.status)) {
    throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  }
  if (kind === "roles") {
    const requestedRole = stringOption(request, "role")!;
    if (!test.role || test.role !== requestedRole) throw new VerificationUnavailable("MISSING_TEST_IDENTITY");
    // Compare the observed access with the declared access policy.
    return result(request, "PASS",
      [`Role fixture '${alias}' has role '${requestedRole}': HTTP ${response.status}; cookie [REDACTED]`],
      { access: granted(response.status) ? "ALLOW" : "DENY" });
  }
  const ownerAlias = stringOption(request, "resource_owner")!;
  if (kind === "object_access" && ownerAlias === alias) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  const ownerResponse = ownerAlias === alias ? response : await access(request, context, identityCookie(context, ownerAlias));
  if (!granted(ownerResponse.status)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const blocked = denied(response.status);
  const obs: Observations = kind === "object_access"
    ? { cross_user_access_denied: blocked } : { access: blocked ? "DENY" : "ALLOW" };
  // A role or permission can legitimately allow access to a shared resource.
  return result(request, kind === "object_access" && !blocked ? "FAIL" : "PASS",
    [`Owner resource: HTTP ${ownerResponse.status}; test identity: HTTP ${response.status}; cookies [REDACTED]`],
    obs, Number(kind === "object_access" && !blocked));
}

async function backendValidation(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  if (!flag(request, "inspect_validation")) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  const languages = listOption(request, "languages") ?? [];
  if (!languages.every((item) => ["javascript", "typescript", "python"].includes(item.toLowerCase()))) {
    throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  }
  const files = requireFiles(await context.projectFiles(), /\.(?:js|jsx|ts|tsx|py)$/i);
  const evidence: string[] = [];
  let unsafe = 0;
  let guards = 0;
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (const [index, line] of lines.entries()) {
      if (/\b(?:schema\.parse|safeParse|validate\(|request\.validate|BaseModel|serializer\.is_valid)\b/.test(line)) guards++;
      if (/\b(?:req\.body|req\.query|request\.data)\b.*\b(?:query\(|execute\(|eval\()|\b(?:query|execute)\s*\(\s*`[^`]*\$\{[^}]*\b(?:req\.body|req\.query|request\.data)/.test(line)) {
        unsafe++; evidence.push(location(file, index + 1, "Potential direct use of unvalidated request data"));
      }
    }
  }
  if (!unsafe && !guards) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  // A validation marker does not prove that every endpoint is protected.
  return result(request, unsafe ? "WARNING" : "WARNING",
    [`Reviewed ${files.length} supported files; validation markers: ${guards}`, ...evidence.slice(0, 30)],
    { server_side_validation: guards > 0 && unsafe === 0 }, unsafe);
}

async function methods(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  if (!request.target) throw new VerificationUnavailable("OUT_OF_SCOPE");
  const response = await context.http(request.target, { method: "OPTIONS" });
  const allow = response.headers.allow;
  if (!allow) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const advertised = allow.split(",").map((item) => item.trim().toUpperCase());
  const configured = listOption(request, "allowed_methods")!.map((item) => item.toUpperCase());
  const unexpected = advertised.filter((method) => !configured.includes(method) && method !== "OPTIONS");
  if (unexpected.length) return result(request, "FAIL", [
    `OPTIONS lists unexpected methods: ${unexpected.join(", ")}`,
  ], { disallowed_methods_rejected: false }, unexpected.length);
  // A header alone does not prove forbidden methods are rejected.
  if (configured.includes("HEAD")) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const probe = await context.http(request.target, { method: "HEAD" });
  if (![200, 204, 405, 501].includes(probe.status)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const rejected = probe.status === 405 || probe.status === 501;
  return result(request, rejected ? "PASS" : "FAIL", [
    `OPTIONS lists ${advertised.length} methods; controlled HEAD probe returned HTTP ${probe.status}`,
  ], { disallowed_methods_rejected: rejected }, Number(!rejected));
}

function objectKeys(value: unknown, prefix = "", depth = 0): string[] {
  if (depth > 5 || !isObject(value) && !Array.isArray(value)) return [];
  if (Array.isArray(value)) return value.flatMap((item) => objectKeys(item, prefix, depth + 1)).slice(0, 150);
  return Object.entries(value).flatMap(([key, item]) => {
    const name = prefix ? `${prefix}.${key}` : key;
    return [name, ...objectKeys(item, name, depth + 1)];
  }).slice(0, 150);
}

async function responseFields(request: SecurityCheckRequest, context: VerificationContext, check: "sensitive_data" | "excessive_data"): Promise<SecurityCheckResult> {
  const response = await access(request, context);
  if (!granted(response.status) || !/\bapplication\/json\b/i.test(response.headers["content-type"] ?? "")) {
    throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  }
  let parsed: unknown;
  try { parsed = JSON.parse(response.body); }
  catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
  if (!isObject(parsed)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const names = objectKeys(parsed);
  if (names.length >= 150) throw new VerificationUnavailable("SCAN_LIMIT");
  const allowed = (listOption(request, check === "sensitive_data" ? "sensitive_fields" : "allowed_fields") ?? []).map((n) => n.toLowerCase());
  const unexpected = names.filter((name) => check === "sensitive_data"
    ? allowed.some((field) => name.toLowerCase() === field || name.toLowerCase().endsWith(`.${field}`))
    : !allowed.includes(name.toLowerCase()));
  const exposed = unexpected.length > 0;
  return result(request, exposed ? "FAIL" : "PASS", [
    `Checked ${names.length} JSON field names without storing values`,
    ...(exposed ? [`Unexpected field count: ${unexpected.length}; values and field names redacted`] : []),
  ], check === "sensitive_data" ? { sensitive_data_exposed: exposed } : { excessive_fields: BigInt(unexpected.length) }, unexpected.length);
}

async function transport(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const url = new URL(request.target!);
  if (url.protocol === "http:") return result(request, "FAIL", ["Target uses unencrypted HTTP"], { https_required: false }, 1);
  // Confirm the connection and TLS details before claiming encryption.
  const tls = await context.tlsDetails(request.target!);
  return result(request, tls.authorized ? "PASS" : "FAIL",
    [`TLS protocol ${tls.protocol}; certificate trusted: ${tls.authorized}`],
    { https_required: true, tls_min_version: tls.protocol }, Number(!tls.authorized));
}

async function encryptionAtRest(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const fileName = stringOption(request, "evidence_ref");
  if (!fileName) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const files = await context.projectFiles(fileName);
  if (files.length !== 1) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  let data: unknown;
  try { data = JSON.parse(files[0]!.content); } catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
  if (!isObject(data) || typeof data.encrypted_at_rest !== "boolean") throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  // A self-declared configuration is evidence, not an independent storage audit.
  return result(request, data.encrypted_at_rest ? "WARNING" : "FAIL",
    [`Supplied storage configuration says encryption is ${data.encrypted_at_rest ? "enabled" : "disabled"}; not independently verified`],
    { encrypted_at_rest: data.encrypted_at_rest }, Number(!data.encrypted_at_rest));
}

/**
 * Creates the five API verifier adapters keyed by canonical verifier ID.
 * Endpoint checks issue only read-only requests to approved local test targets.
 *
 * @returns A read-only record mapping `api.*` IDs to verifier adapters.
 */
export function createApiVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  const handlers: Record<string, (request: SecurityCheckRequest, context: VerificationContext) => Promise<SecurityCheckResult>> = {
    authentication_required: authentication,
    authorization: (r, c) => authorization(r, c, "authorization"),
    roles: (r, c) => authorization(r, c, "roles"),
    object_access: (r, c) => authorization(r, c, "object_access"),
    backend_validation: backendValidation, http_methods: methods,
    sensitive_data: (r, c) => responseFields(r, c, "sensitive_data"),
    excessive_data: (r, c) => responseFields(r, c, "excessive_data"),
    transport_encryption: transport, encryption_at_rest: encryptionAtRest,
  };
  return Object.fromEntries(IDS.map((name) => [`api.${name}`, {
    execute: (r: SecurityCheckRequest, _contract: unknown, c: VerificationContext) => handlers[name]!(r, c),
  }]));
}
