import type { RuntimeValue, SecurityCheckResult } from "./RuntimeEnvironment.ts";

// Turn runtime values into readable print output.
export function formatValue(value: RuntimeValue): string {
  if (typeof value === "bigint") return value.toString();
  if (value === null) return "null";
  if (Array.isArray(value)) return JSON.stringify(value);
  if (typeof value === "object") {
    return JSON.stringify(value, (_key, item: unknown) => typeof item === "bigint" ? item.toString() : item);
  }
  return String(value);
}

// Hide strings, lists and evidence from execution traces.
export function traceValue(value: RuntimeValue): string {
  if (typeof value === "string") return "[REDACTED:string]";
  if (Array.isArray(value)) return `[REDACTED:list:${value.length}]`;
  if (value !== null && typeof value === "object") {
    const result = value as SecurityCheckResult;
    return `SecurityCheckResult(status=${result.status}, findings=${result.findings_count})`;
  }
  return formatValue(value);
}
