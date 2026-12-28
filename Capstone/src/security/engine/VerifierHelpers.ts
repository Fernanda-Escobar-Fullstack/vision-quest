/**
 * Shared helpers used by verifier adapters to build results, read request
 * options, and inspect project files consistently.
 */
import type { SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult, ConfigRuntimeValue } from "../../language/runtime/RuntimeEnvironment.ts";
import type { ProjectTextFile } from "./VerificationContext.ts";
import { VerificationUnavailable } from "./VerificationContext.ts";

/** Observations keyed by contract field name. */
export type Observations = Record<string, ConfigRuntimeValue>;

/**
 * Builds a verifier result in the format expected by the engine.
 *
 * @param request The originating security check request.
 * @param status The result status.
 * @param evidence Evidence strings describing what was observed.
 * @param observations Structured observations keyed by contract field.
 * @param findings Number of findings to report.
 * @param severity Severity override; defaults from the status when omitted.
 * @returns The constructed security check result.
 */
export function result(request: SecurityCheckRequest, status: SecurityCheckResult["status"],
  evidence: readonly string[], observations: Observations = {}, findings = 0,
  severity: string | null = status === "FAIL" ? "HIGH" : status === "WARNING" ? "MEDIUM" : null): SecurityCheckResult {
  return { id: request.verifierId, status, findings_count: BigInt(findings), severity,
    evidence: [...evidence], observations };
}

/**
 * Reads a string-valued option.
 *
 * @param request The security check request.
 * @param key Option name.
 * @returns The string value, or `undefined` when absent or not a string.
 */
export function stringOption(request: SecurityCheckRequest, key: string): string | undefined {
  const value = request.options[key];
  return typeof value === "string" ? value : undefined;
}

/**
 * Reads a list-of-strings option.
 *
 * @param request The security check request.
 * @param key Option name.
 * @returns The string list, or `undefined` when absent or not entirely strings.
 */
export function listOption(request: SecurityCheckRequest, key: string): readonly string[] | undefined {
  const value = request.options[key];
  return Array.isArray(value) && value.every((item) => typeof item === "string") ? value : undefined;
}

/**
 * Reads a boolean option.
 *
 * @param request The security check request.
 * @param key Option name.
 * @param fallback Value used when the option is absent or not a boolean.
 * @returns The boolean option value or the fallback.
 */
export function flag(request: SecurityCheckRequest, key: string, fallback = true): boolean {
  const value = request.options[key];
  return typeof value === "boolean" ? value : fallback;
}

/**
 * Filters files whose path matches a pattern.
 *
 * @param files Files to filter.
 * @param pattern Path pattern to test.
 * @returns The matching files.
 */
export function included(files: readonly ProjectTextFile[], pattern: RegExp): readonly ProjectTextFile[] {
  return files.filter((file) => pattern.test(file.path));
}

/**
 * Requires at least one file matching a pattern.
 *
 * @param files Files to search.
 * @param pattern Path pattern to test.
 * @returns The matching files.
 * @throws {VerificationUnavailable} When no file matches.
 */
export function requireFiles(files: readonly ProjectTextFile[], pattern: RegExp): readonly ProjectTextFile[] {
  const matches = included(files, pattern);
  if (matches.length === 0) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  return matches;
}

/**
 * Parses a project file as JSON.
 *
 * @param file File whose content is parsed.
 * @returns The parsed value.
 * @throws {VerificationUnavailable} When the content is not valid JSON.
 */
export function safelyParseJson(file: ProjectTextFile): unknown {
  try { return JSON.parse(file.content); }
  catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
}

/**
 * Formats a source location for evidence without including source text.
 *
 * @param file The file containing the location.
 * @param line One-based line number.
 * @param label Description of what was found.
 * @returns A redacted location string.
 */
export function location(file: ProjectTextFile, line: number, label: string): string {
  return `${file.path}:${line}: ${label} [source redacted]`;
}

/**
 * Splits file content into lines.
 *
 * @param file File to split.
 * @returns The file's lines.
 */
export function lines(file: ProjectTextFile): readonly string[] {
  return file.content.split(/\r?\n/);
}

/**
 * Narrows a value to a non-null, non-array object.
 *
 * @param value Value to test.
 * @returns `true` when the value is a plain record-like object.
 */
export function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Checks whether an object has an own property.
 *
 * @param value Object to inspect.
 * @param key Property name.
 * @returns `true` when the property is defined directly on the object.
 */
export function hasOwn(value: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(value, key);
}
