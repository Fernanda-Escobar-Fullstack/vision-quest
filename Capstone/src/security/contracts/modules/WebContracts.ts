/**
 * Declares the stable web-module verifier contracts and their input schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Web verifier contracts covering transport, TLS, headers, exposure, and CSRF. */
export const WEB_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "web.https",
    "Checks whether the configured website uses HTTPS as required.",
    "optional",
    "required",
    false,
    true,
    {},
    {
      "https_required": f("bool", "Whether HTTPS is required.", true)
    },
  ),

  implementedContract(
    "web.security_headers",
    "Inspects HTTP security headers against the declared policy.",
    "optional",
    "required",
    false,
    true,
    {},
    {
      "https_required": f("bool", "Whether HTTPS is required.", false),
      "hsts_required": f("bool", "Whether HSTS is required.", false),
      "csp_required": f("bool", "Whether Content Security Policy is required.", false),
      "x_content_type_options": f("string", "Required X-Content-Type-Options value.", false, {"allowedValues": ["nosniff"]})
    },
  ),

  implementedContract(
    "web.public_resources",
    "Checks configured resource paths for unintended public exposure.",
    "optional",
    "required",
    false,
    true,
    {
      "sensitive_paths": f("string_list", "Resource paths that must not be publicly exposed.", true, {"minItems": 1})
    },
    {
      "exposed_resources": f("int", "Maximum permitted exposed resource count.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "web.debug_mode",
    "Reviews available source or runtime evidence for enabled debug behavior.",
    "optional",
    "optional",
    true,
    true,
    {},
    {
      "debug_enabled": f("bool", "Whether debug mode may be enabled.", true)
    },
  ),

  implementedContract(
    "web.error_disclosure",
    "Checks web responses for internal error details.",
    "optional",
    "required",
    false,
    true,
    {},
    {
      "error_details_exposed": f("bool", "Whether internal error details may be exposed.", false)
    },
  ),

]);
