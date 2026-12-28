/**
 * Declares the stable monitoring-module verifier contracts and their input
 * schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Monitoring verifier contracts covering logs, exception handling, alerts, and health checks. */
export const MONITORING_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "monitoring.security_logs",
    "Reviews available evidence of security-event logging.",
    "required",
    "forbidden",
    false,
    false,
    {
      "log_paths": f("string_list", "Log paths included in the review.", false, {"minItems": 1})
    },
    {
      "security_events_logged": f("bool", "Whether required security events must be logged.", false)
    },
  ),

  implementedContract(
    "monitoring.sensitive_logs",
    "Detects potentially sensitive values in accessible application logs.",
    "required",
    "forbidden",
    false,
    false,
    {
      "detect_tokens": f("bool", "Detect token-like values.", false),
      "detect_passwords": f("bool", "Detect password-like values.", false),
      "detect_personal_data": f("bool", "Detect configured personal-data patterns.", false)
    },
    {
      "sensitive_data_exposed": f("bool", "Whether sensitive data exposure in logs is acceptable.", false)
    },
  ),

  implementedContract(
    "monitoring.exception_handling",
    "Reviews exception handling and error logging patterns.",
    "required",
    "forbidden",
    false,
    false,
    {
      "languages": f("string_list", "Source languages included in the review.", false, {"minItems": 1})
    },
    {
      "sensitive_errors_exposed": f("bool", "Whether sensitive exception details may be exposed.", false)
    },
  ),

  implementedContract(
    "monitoring.alerts",
    "Reviews supplied monitoring and alert configuration evidence.",
    "optional",
    "optional",
    true,
    false,
    {
      "evidence_ref": f("string", "Reference to registered alerting configuration or evidence.", true)
    },
    {
      "security_alerts_configured": f("bool", "Whether required security alerts must be configured.", true)
    },
  ),

  implementedContract(
    "monitoring.health_check",
    "Checks the configured health endpoint and expected response.",
    "optional",
    "required",
    false,
    true,
    {
      "method": f("string", "HTTP method used for the health check.", false, {"allowedValues": ["GET", "HEAD"]}),
      "timeout_ms": f("int", "Maximum request duration in milliseconds.", true, {"min": 1, "max": 30000, "comparison": "maximum"})
    },
    {
      "status_code": f("int", "Expected HTTP response status code.", true, {"min": 100, "max": 599})
    },
  ),
]);
