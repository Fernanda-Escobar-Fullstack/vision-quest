/**
 * Declares the stable authentication-module verifier contracts and their input
 * schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Authentication verifier contracts covering bounded attempts, sessions, token storage, and logout. */
export const AUTHENTICATION_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "authentication.rate_limit",
    "Checks bounded login request rate limiting.",
    "optional",
    "required",
    false,
    true,
    {
      "method": f("string", "HTTP method used by the controlled test.", true, {"allowedValues": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]}),
      "username_field": f("string", "Request field containing the test username.", true),
      "password_field": f("string", "Request field containing the test password.", true),
      "test_identity": f("string", "Reference to a securely configured, authorized test identity.", true),
      "max_attempts": f("int", "Maximum number of controlled authentication attempts.", true, {"min": 1, "max": 100, "comparison": "maximum"}),
      "window_seconds": f("int", "Time window for the bounded test in seconds.", true, {"min": 1, "max": 3600})
    },
    {
      "protection_enabled": f("bool", "Whether rate limiting must be enabled.", true),
      "blocked_after_limit": f("bool", "Whether requests beyond the configured limit must be blocked.", true)
    },
  ),

  implementedContract(
    "authentication.brute_force",
    "Checks resistance to repeated authentication attempts using a dedicated test identity.",
    "optional",
    "required",
    false,
    true,
    {
      "method": f("string", "HTTP method used by the controlled test.", true, {"allowedValues": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]}),
      "username_field": f("string", "Request field containing the test username.", true),
      "password_field": f("string", "Request field containing the test password.", true),
      "test_identity": f("string", "Reference to a securely configured, authorized test identity.", true),
      "max_attempts": f("int", "Maximum number of controlled authentication attempts.", true, {"min": 1, "max": 100, "comparison": "maximum"}),
      "window_seconds": f("int", "Time window for the bounded test in seconds.", true, {"min": 1, "max": 3600})
    },
    {
      "protection_enabled": f("bool", "Whether brute-force protection must be enabled.", true),
      "blocked_after_limit": f("bool", "Whether attempts beyond the configured limit must be blocked.", true)
    },
  ),

  implementedContract(
    "authentication.session_cookies",
    "Inspects session-cookie security attributes.",
    "optional",
    "required",
    false,
    true,
    {
      "session_cookie": f("string", "Name of the session cookie to inspect.", true),
      "method": f("string", "HTTP method used to reach the session endpoint.", false, {"allowedValues": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]})
    },
    {
      "secure": f("bool", "Whether the Secure attribute is required.", false),
      "http_only": f("bool", "Whether the HttpOnly attribute is required.", false),
      "same_site": f("string", "Required SameSite policy.", false, {"allowedValues": ["Strict", "Lax", "None"]})
    },
  ),

  implementedContract(
    "authentication.token_security",
    "Reviews supported token storage and exposure patterns.",
    "optional",
    "optional",
    true,
    true,
    {
      "token_storage_locations": f("string_list", "Known token storage locations or configuration keys.", false, {"minItems": 1}),
      "inspect_frontend": f("bool", "Inspect browser-facing token storage patterns.", false)
    },
    {
      "tokens_exposed": f("bool", "Whether exposed tokens are acceptable.", false)
    },
  ),

  implementedContract(
    "authentication.logout",
    "Checks session invalidation after an authorized logout flow.",
    "optional",
    "required",
    false,
    true,
    {
      "method": f("string", "HTTP method used for logout.", true, {"allowedValues": ["GET", "POST", "PUT", "PATCH", "DELETE"]}),
      "test_identity": f("string", "Reference to a securely configured, authorized test identity.", true)
    },
    {
      "session_invalidated": f("bool", "Whether the session must be invalidated after logout.", true)
    },
  ),

]);
