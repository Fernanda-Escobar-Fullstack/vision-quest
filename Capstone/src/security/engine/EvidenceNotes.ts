/**
 * Converts raw verifier evidence into sanitized, human-readable notes.
 * Evidence may contain secrets or source content, so only recognized formats are
 * translated and everything else is withheld behind a generic summary.
 */
import { createHash } from "node:crypto";
import type { SecurityEvidenceSummary } from "../../language/runtime/RuntimeEnvironment.ts";

/**
 * Converts a raw evidence string into a safe summary.
 * Recognized formats (source locations, scan counts, policy failures, HTTP/TLS
 * observations, cookie flags, dependency metadata) are rendered without exposing
 * sensitive values; unusual path segments are hashed and unknown text is withheld.
 *
 * @param value Raw evidence supplied by a verifier or the verification context.
 * @returns A sanitized evidence summary suitable for reports.
 */
export function safeEvidenceNote(value: string): SecurityEvidenceSummary {
  const text = value.trim();
  const source = text.match(/^([a-zA-Z0-9_.\/-]{1,160}):(\d{1,7}):\s*(?:possible|potential)\s+(credential|private_key|[a-z_]+)\b/i);
  if (source && !source[1]!.split("/").includes("..")) {
    const kind = source[3]!.replaceAll("_", " ").toLowerCase();
    // File names may themselves contain tokens; hash unusual path segments.
    const safePath = source[1]!.split("/").map((part) =>
      /(?:password|secret|token|credential|bearer|api[_-]?key)/i.test(part) || /[a-zA-Z0-9]{22,}/.test(part)
        ? `file-${createHash("sha256").update(part).digest("hex").slice(0, 12)}` : part).join("/");
    return { kind: "source-location", location: `${safePath}:${source[2]}`,
      note: `Potential ${kind} at ${safePath}:${source[2]}; source content withheld.` };
  }
  const count = text.match(/^(Scanned|Searched|Inspected|Reviewed|Checked|Evaluated|Found)\s+(\d{1,8})\b/i);
  if (count) return { kind: "summary", note: `${count[1]} ${count[2]} item(s) in the authorized scope; raw details withheld.` };
  const policy = text.match(/^Policy field '([a-z][a-z0-9_]{0,63})' was not satisfied$/);
  if (policy) return { kind: "policy", note: `Declared expectation '${policy[1]}' was not met.` };
  if (/^(Target uses (?:unencrypted )?HTTP|Target uses HTTP instead of HTTPS)$/i.test(text)) {
    return { kind: "target", note: "Configured target uses HTTP without TLS." };
  }
  const http = text.match(/\b(?:returned|response|status)\s+HTTP\s+(\d{3})\b/i);
  if (http) return { kind: "http", note: `Observed HTTP status ${http[1]}; response content withheld.` };
  const tls = text.match(/^TLS protocol (TLSv1(?:\.\d)?); certificate trusted: (true|false)$/i);
  if (tls) return { kind: "tls", note: `TLS ${tls[1]}, peer trust verified: ${tls[2]!.toLowerCase()}.` };
  const production = text.match(/^Configured environment is production: (true|false); debug enabled: (true|false)$/);
  if (production) return { kind: "summary", note: `Production setting: ${production[1]}; debug enabled: ${production[2]}.` };
  const config = text.match(/^(Positive bounded timeout configured|Retry limit is bounded|Backup configuration enabled): (true|false)\b/);
  if (config) return { kind: "summary", note: `${config[1]}: ${config[2]}.` };
  if (text === "Controlled login attempts reached an HTTP 429/423 protection response") {
    return { kind: "http", note: "Controlled login was rate-limited by the local test service." };
  }
  if (/^Session cookie '[^']{1,80}' attributes inspected; cookie value \[REDACTED\]$/.test(text)) {
    return { kind: "summary", note: "Session cookie attributes inspected; cookie name and value withheld." };
  }
  const flags = text.match(/^Secure=(true|false), HttpOnly=(true|false), SameSite=(Strict|Lax|None|missing)$/);
  if (flags) return { kind: "summary", note: `Cookie Secure=${flags[1]}, HttpOnly=${flags[2]}, SameSite=${flags[3]}.` };
  const session = text.match(/^Session rejected after logout: (true|false)$/);
  if (session) return { kind: "http", note: `Session rejected after logout: ${session[1]}.` };
  if (text === "Controlled recovery responses compared without retaining response bodies") {
    return { kind: "http", note: "Controlled recovery responses compared; content withheld." };
  }
  const recovery = text.match(/^Responses uniform: (true|false)$/);
  if (recovery) return { kind: "http", note: `Recovery responses uniform: ${recovery[1]}.` };
  const mfa = text.match(/^Pre-MFA session denied: (true|false); post-MFA session accepted: true; cookies \[REDACTED\]$/);
  if (mfa) return { kind: "http", note: `Pre-MFA session blocked: ${mfa[1]}; post-MFA session accepted.` };
  const role = text.match(/^Role fixture '[^']{1,80}' has role '[^']{1,80}': HTTP (\d{3}); cookie \[REDACTED\]$/);
  if (role) return { kind: "http", note: `Role-based request returned HTTP ${role[1]}; identity withheld.` };
  const owner = text.match(/^Owner resource: HTTP (\d{3}); test identity: HTTP (\d{3}); cookies \[REDACTED\]$/);
  if (owner) return { kind: "http", note: `Owner HTTP ${owner[1]}; non-owner HTTP ${owner[2]}; cookies withheld.` };
  const lock = text.match(/^npm lockfile present: (true|false); exact manifest dependency ranges agree: (true|false|unknown)$/);
  if (lock) return { kind: "summary", note: `Lockfile present: ${lock[1]}; manifest ranges consistent: ${lock[2]}.` };
  const dep = text.match(/^External service settings: (\d{1,6}); insecure URL or embedded credential: (\d{1,6}); values redacted$/);
  if (dep) return { kind: "summary", note: `External service settings reviewed: ${dep[1]}; unsafe declarations: ${dep[2]}.` };
  const probe = text.match(/^Probed (\d{1,6}) authorized paths; publicly readable resources: (\d{1,6}); response bodies discarded$/);
  if (probe) return { kind: "http", note: `Probed ${probe[1]} authorized paths; public resources: ${probe[2]}.` };
  const integrity = text.match(/^Checked integrity hashes on (\d{1,8}) resolved npm packages; missing\/unsupported: (\d{1,8})$/);
  if (integrity) return { kind: "summary", note: `Checked ${integrity[1]} npm packages; missing integrity metadata: ${integrity[2]}.` };
  const dependencyReview = text.match(/^(Limited offline npm review; lockfile present: (?:true|false); suspicious lifecycle script: (?:true|false)|Compared \d+ locked packages with supplied latest-version metadata; outdated: \d+|Reviewed (?:support|provenance) metadata for \d+ locked packages; (?:unsupported|missing): \d+)$/);
  if (dependencyReview) return { kind: "summary", note: `${dependencyReview[1]}.` };
  const policies = text.match(/^(?:Debug configuration: (enabled|disabled)|Health endpoint returned HTTP (\d{3})\b)/);
  if (policies) return { kind: "summary", note: policies[1] ? `Debug mode: ${policies[1]}.` : `Health endpoint HTTP ${policies[2]}.` };
  return { kind: "summary", note: "Raw evidence withheld; see check status and verified activity summary." };
}

/**
 * Sanitizes a verifier-supplied finding explanation before it is stored.
 * Engine-generated explanations with a known verifier label and bounded length are
 * preserved; recognized suspected-pattern messages are normalized; all other text
 * is replaced with a generic note so sensitive data cannot leak into a report.
 *
 * @param value Candidate finding explanation.
 * @returns A safe explanation string.
 */
export function safeFindingNote(value: string): string {
  const summary = safeEvidenceNote(value);
  if (summary.kind !== "summary" || !summary.note.startsWith("Raw evidence")) return summary.note;
  // Engine-generated explanations contain only a verifier label, count, and fixed risk text.
  if (/^The (?:secrets|authentication|api|code|dependencies|web|monitoring|production) [a-z ]+ check recorded \d+ (?:observation|suspicious observation)\(s\)(?: that violate the declared policy)?\./.test(value) && value.length <= 700) return value;
  const suspected = value.match(/^Suspected (SQL injection|XSS|command injection|input validation|CORS|error disclosure|file upload) pattern\b/i);
  return suspected ? `Suspected ${suspected[1]} pattern. Exploitability not established.` :
    "Verifier reported a finding; original text withheld to protect sensitive data.";
}
