/**
 * Declares the stable production-module verifier contracts and their input
 * schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Production verifier contracts covering environment, timers, backups, and deployment policy. */
export const PRODUCTION_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "production.environment",
    "Checks deployment environment settings against production policy.",
    "required",
    "forbidden",
    false,
    false,
    {},
    {
      "production_environment": f("bool", "Whether production environment configuration is required.", true),
      "debug_enabled": f("bool", "Whether debug mode may be enabled.", false)
    },
  ),

  implementedContract(
    "production.debug",
    "Checks debug configuration using local or authorized runtime evidence.",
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
    "production.timeouts",
    "Reviews configured request, service, and process timeouts.",
    "required",
    "forbidden",
    false,
    false,
    {},
    {
      "timeouts_configured": f("bool", "Whether bounded timeouts must be configured.", true)
    },
  ),

  implementedContract(
    "production.retries",
    "Reviews retry policies for bounded and safe behavior.",
    "required",
    "forbidden",
    false,
    false,
    {},
    {
      "retries_bounded": f("bool", "Whether retry behavior must be bounded.", true)
    },
  ),

  implementedContract(
    "production.external_dependencies",
    "Reviews configuration and resilience controls for external services.",
    "required",
    "forbidden",
    false,
    false,
    {},
    {
      "external_dependencies_configured": f("bool", "Whether external dependencies must be explicitly configured.", true)
    },
  ),

]);
