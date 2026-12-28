/**
 * Declares the stable API-module verifier contracts and their input schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** API verifier contracts covering access control, validation, data exposure, and transport. */
export const API_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "api.authentication_required",
    "Checks that a protected endpoint rejects unauthenticated requests.",
    "optional",
    "required",
    false,
    true,
    {
      "method": f("string", "HTTP method used by the controlled test.", true, {"allowedValues": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]})
    },
    {
      "unauthenticated_denied": f("bool", "Whether unauthenticated access must be denied.", true)
    },
  ),

  implementedContract(
    "api.object_access",
    "Checks object-level access boundaries between distinct test identities.",
    "optional",
    "required",
    false,
    true,
    {
      "method": f("string", "HTTP method used by the controlled test.", true, {"allowedValues": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]}),
      "test_identity": f("string", "Reference to a securely configured, authorized test identity.", true),
      "resource_owner": f("string", "Reference to the resource owner's test identity.", true)
    },
    {
      "cross_user_access_denied": f("bool", "Whether cross-user access must be denied.", true)
    },
  ),

  implementedContract(
    "api.sensitive_data",
    "Checks API responses for configured sensitive fields.",
    "optional",
    "required",
    false,
    true,
    {
      "sensitive_fields": f("string_list", "Response field names treated as sensitive.", true, {"minItems": 1})
    },
    {
      "sensitive_data_exposed": f("bool", "Whether exposure of configured sensitive fields is acceptable.", false)
    },
  ),

  implementedContract(
    "api.excessive_data",
    "Compares API response fields with an explicit allowlist.",
    "optional",
    "required",
    false,
    true,
    {
      "allowed_fields": f("string_list", "Response fields allowed by the data-access policy.", true, {"minItems": 1})
    },
    {
      "excessive_fields": f("int", "Maximum permitted count of fields outside the allowlist.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "api.transport_encryption",
    "Reviews transport encryption evidence for an API endpoint.",
    "optional",
    "required",
    false,
    true,
    {},
    {
      "https_required": f("bool", "Whether HTTPS is required.", false),
      "tls_min_version": f("string", "Minimum acceptable TLS version.", false, {"allowedValues": ["TLSv1.2", "TLSv1.3"], "comparison": "minimum"})
    },
  ),

]);
