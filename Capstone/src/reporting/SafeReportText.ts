/**
 * Allow-list validation for text that may be persisted in JSON reports. Only
 * bounded, structured evidence notes and source locations are accepted; anything
 * else is replaced with a safe placeholder. This keeps sensitive content out of
 * stored reports even when supplied by a verifier.
 */
import type { SecurityEvidenceSummary } from "../language/runtime/RuntimeEnvironment.ts";
import { safeEvidenceNote } from "../security/engine/EvidenceNotes.ts";

// Only these bounded, structured notes may be persisted in a JSON report.
const fileScan = /^Read (\d{1,6}) authorized project file\(s\), up to (\d{1,12}) bytes\.$/;
const httpStatus = /^Observed (\d{1,4}) local HTTP response\(s\); status codes: ([1-5]\d\d(?:, [1-5]\d\d){0,99})\.$/;
const tlsStatus = /^Observed (\d{1,4}) local TLS handshake\(s\); protocols: (TLSv1(?:\.\d)?(?:, TLSv1(?:\.\d)?){0,99})\.$/;
const toolRun = /^Received (\d{1,3}) external static analyzer result set\(s\); claims need independent confirmation\.$/;
const safeLocation = /^[a-zA-Z0-9_.\/-]{1,160}:\d{1,7}$/;
const safeNotes = [
  /^Potential (?:[a-z ]{2,40}) at [a-zA-Z0-9_.\/-]{1,160}:\d{1,7}; source content withheld\.$/,
  /^(?:Scanned|Searched|Inspected|Reviewed|Checked|Evaluated|Found) \d{1,8} item\(s\) in the authorized scope; raw details withheld\.$/,
  /^Declared expectation '[a-z][a-z0-9_]{0,63}' was not met\.$/,
  /^Configured target uses HTTP without TLS\.$/,
  /^Observed HTTP status [1-5]\d\d; response content withheld\.$/,
  /^TLS TLSv1(?:\.\d)?, peer trust verified: (?:true|false)\.$/,
  /^Production setting: (?:true|false); debug enabled: (?:true|false)\.$/,
  /^(?:Positive bounded timeout configured|Retry limit is bounded|Backup configuration enabled): (?:true|false)\.$/,
  /^Controlled login was rate-limited by the local test service\.$/,
  /^Probed \d{1,6} authorized paths; public resources: \d{1,6}\.$/,
  /^Checked \d{1,8} npm packages; missing integrity metadata: \d{1,8}\.$/,
  /^Session cookie attributes inspected; cookie name and value withheld\.$/,
  /^Cookie Secure=(?:true|false), HttpOnly=(?:true|false), SameSite=(?:Strict|Lax|None|missing)\.$/,
  /^Session rejected after logout: (?:true|false)\.$/,
  /^Controlled recovery responses compared; content withheld\.$/,
  /^Recovery responses uniform: (?:true|false)\.$/,
  /^Pre-MFA session blocked: (?:true|false); post-MFA session accepted\.$/,
  /^Role-based request returned HTTP \d{3}; identity withheld\.$/,
  /^Owner HTTP \d{3}; non-owner HTTP \d{3}; cookies withheld\.$/,
  /^Lockfile present: (?:true|false); manifest ranges consistent: (?:true|false|unknown)\.$/,
  /^External service settings reviewed: \d{1,6}; unsafe declarations: \d{1,6}\.$/,
  /^Debug mode: (?:enabled|disabled)\.$/,
  /^Health endpoint HTTP \d{3}\.$/,
  /^Raw evidence withheld; see check status and verified activity summary\.$/,
  /^Raw evidence withheld to protect sensitive data\.$/,
  /^Evidence collected; raw text withheld for privacy\.$/,
  /^Details withheld; see check status and diagnostic code\.$/,
];

/**
 * Determines whether a value is a safe, bounded evidence note permitted in a report.
 *
 * @param note - Value to check.
 * @returns `true` if `note` is a string matching one of the accepted structured forms.
 */
export function isSafeReportNote(note: unknown): note is string {
  return typeof note === "string" && note.length <= 240 &&
    (fileScan.test(note) || httpStatus.test(note) || tlsStatus.test(note) || toolRun.test(note) ||
      safeNotes.some((pattern) => pattern.test(note)) ||
      note === "Evidence text withheld to protect sensitive data.");
}

/**
 * Sanitizes a verifier-supplied evidence summary so it can be stored in a report.
 * Unsafe notes and unsafe or traversing source locations are replaced with a
 * safe placeholder.
 *
 * @param entry - Evidence summary to sanitize.
 * @returns A safe evidence summary, with `location` retained only when valid.
 */
export function reportEvidence(entry: SecurityEvidenceSummary): SecurityEvidenceSummary {
  if (!isSafeReportNote(entry.note)) return safeEvidenceNote("");
  if (entry.kind === "source-location") {
    const location = entry.location;
    if (!location || !safeLocation.test(location) || location.split("/").includes("..")) {
      return safeEvidenceNote("");
    }
    return { kind: entry.kind, note: entry.note, location };
  }
  return { kind: entry.kind, note: entry.note };
}
