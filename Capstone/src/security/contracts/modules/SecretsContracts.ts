/**
 * Declares the stable secrets-module verifier contracts and their input schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Secrets verifier contracts, including scan, hardcoded, environment, key, and config checks. */
export const SECRETS_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "secrets.hardcoded",
    "Finds credential-like values embedded in local source files.",
    "required",
    "forbidden",
    false,
    false,
    {
      "include_extensions": f("string_list", "File extensions to inspect.", false, {"minItems": 1}),
      "exclude_paths": f("string_list", "Relative paths excluded from scanning.", false, {"minItems": 1}),
      "detect_credentials": f("bool", "Enable credential-pattern detection.", false)
    },
    {
      "exposed_secrets": f("int", "Maximum permitted count of exposed-secret findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "secrets.environment",
    "Reviews environment files and their exposure controls.",
    "required",
    "forbidden",
    false,
    false,
    {
      "env_files": f("string_list", "Environment-file paths to inspect.", false, {"minItems": 1}),
      "inspect_env_files": f("bool", "Inspect environment files.", false),
      "inspect_gitignore": f("bool", "Review ignore rules for environment files.", false)
    },
    {
      "sensitive_env_public": f("bool", "Whether public exposure of sensitive environment files is acceptable.", false),
      "exposed_secrets": f("int", "Maximum permitted count of exposed-secret findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "secrets.frontend_exposure",
    "Finds credentials embedded in browser-facing source or build artifacts.",
    "required",
    "forbidden",
    false,
    false,
    {
      "build_paths": f("string_list", "Build output paths to inspect.", false, {"minItems": 1}),
      "inspect_frontend": f("bool", "Inspect browser-facing assets.", false)
    },
    {
      "exposed_secrets": f("int", "Maximum permitted count of exposed-secret findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "secrets.private_keys",
    "Detects private-key material in local project files.",
    "required",
    "forbidden",
    false,
    false,
    {
      "include_extensions": f("string_list", "File extensions to inspect.", false, {"minItems": 1}),
      "detect_private_keys": f("bool", "Enable private-key detection.", false)
    },
    {
      "private_keys_exposed": f("bool", "Whether any private key exposure is acceptable.", false),
      "exposed_secrets": f("int", "Maximum permitted count of exposed-secret findings.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "secrets.config_files",
    "Inspects configuration files for sensitive values and unsafe exposure.",
    "required",
    "forbidden",
    false,
    false,
    {
      "include_paths": f("string_list", "Configuration paths to inspect.", false, {"minItems": 1}),
      "inspect_config_files": f("bool", "Inspect supported configuration files.", false)
    },
    {
      "exposed_secrets": f("int", "Maximum permitted count of exposed-secret findings.", false, {"min": 0, "comparison": "maximum"}),
      "sensitive_env_public": f("bool", "Whether public exposure of sensitive configuration is acceptable.", false)
    },
  ),
]);
