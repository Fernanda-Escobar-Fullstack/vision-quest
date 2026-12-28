/**
 * Combines the eight module contract catalogues into the default verifier
 * catalogue exposed by the registry.
 */
import type { VerifierContract } from "./VerifierContract.ts";
import { SECRETS_CONTRACTS } from "./modules/SecretsContracts.ts";
import { AUTHENTICATION_CONTRACTS } from "./modules/AuthenticationContracts.ts";
import { API_CONTRACTS } from "./modules/ApiContracts.ts";
import { CODE_CONTRACTS } from "./modules/CodeContracts.ts";
import { DEPENDENCIES_CONTRACTS } from "./modules/DependenciesContracts.ts";
import { WEB_CONTRACTS } from "./modules/WebContracts.ts";
import { MONITORING_CONTRACTS } from "./modules/MonitoringContracts.ts";
import { PRODUCTION_CONTRACTS } from "./modules/ProductionContracts.ts";

/**
 * Default verifier contract catalogue, preserving the original A–H module order.
 */
export const DEFAULT_VERIFIER_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  ...SECRETS_CONTRACTS,
  ...AUTHENTICATION_CONTRACTS,
  ...API_CONTRACTS,
  ...CODE_CONTRACTS,
  ...DEPENDENCIES_CONTRACTS,
  ...WEB_CONTRACTS,
  ...MONITORING_CONTRACTS,
  ...PRODUCTION_CONTRACTS,
]);
