/**
 * Declares the stable code-module verifier contracts and their input schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Code verifier contracts for static analysis and common injection or disclosure patterns. */
export const CODE_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "code.static_analysis",
    "Coordinates the selected static application security rules.",
    "required",
    "forbidden",
    false,
    false,
    {
      "languages": f("string_list", "Source languages to analyze.", true, {"minItems": 1}),
      "sql_injection": f("bool", "Enable SQL injection pattern checks.", false),
      "xss": f("bool", "Enable cross-site scripting pattern checks.", false),
      "command_injection": f("bool", "Enable command-injection pattern checks.", false),
      "cors": f("bool", "Enable CORS configuration checks.", false),
      "file_uploads": f("bool", "Enable file-upload handling checks.", false),
      "error_disclosure": f("bool", "Enable error-disclosure pattern checks.", false),
      "input_validation": f("bool", "Enable input-validation pattern checks.", false),
    },
    {
      "critical_findings": f("int", "Maximum permitted critical findings.", false, {"min": 0, "comparison": "maximum"}),
      "high_findings": f("int", "Maximum permitted high findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "code.sql_injection",
    "Detects potentially unsafe SQL query construction.",
    "required",
    "forbidden",
    false,
    false,
    {
      "languages": f("string_list", "Source languages to analyze.", true, {"minItems": 1})
    },
    {
      "critical_findings": f("int", "Maximum permitted critical findings.", false, {"min": 0, "comparison": "maximum"}),
      "high_findings": f("int", "Maximum permitted high findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "code.xss",
    "Detects potentially unsafe handling of untrusted web content.",
    "required",
    "forbidden",
    false,
    false,
    {
      "languages": f("string_list", "Source languages to analyze.", true, {"minItems": 1})
    },
    {
      "critical_findings": f("int", "Maximum permitted critical findings.", false, {"min": 0, "comparison": "maximum"}),
      "high_findings": f("int", "Maximum permitted high findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "code.command_injection",
    "Detects untrusted data reaching command execution.",
    "required",
    "forbidden",
    false,
    false,
    {
      "languages": f("string_list", "Source languages to analyze.", true, {"minItems": 1})
    },
    {
      "critical_findings": f("int", "Maximum permitted critical findings.", false, {"min": 0, "comparison": "maximum"}),
      "high_findings": f("int", "Maximum permitted high findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "code.cors",
    "Reviews potentially unsafe CORS configuration patterns.",
    "required",
    "forbidden",
    false,
    false,
    {
      "languages": f("string_list", "Source languages to analyze.", true, {"minItems": 1})
    },
    {
      "critical_findings": f("int", "Maximum permitted critical findings.", false, {"min": 0, "comparison": "maximum"}),
      "high_findings": f("int", "Maximum permitted high findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

]);
