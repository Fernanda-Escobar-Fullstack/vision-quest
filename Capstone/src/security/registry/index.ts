/**
 * Public entry point for the verifier registry, the default contract catalogue,
 * and the contract types used by semantic analysis.
 */
export { VerifierRegistry } from "./VerifierRegistry.ts";
export { DEFAULT_VERIFIER_CONTRACTS } from "../contracts/defaultVerifierContracts.ts";
export type {
  ConfigFieldDefinition,
  ConfigFieldType,
  InputRequirement,
  VerifierContract,
} from "../contracts/VerifierContract.ts";

import { DEFAULT_VERIFIER_CONTRACTS } from "../contracts/defaultVerifierContracts.ts";
import { VerifierRegistry } from "./VerifierRegistry.ts";

/**
 * Creates an isolated registry populated with the complete v1 contract catalogue.
 *
 * @returns A new verifier registry.
 */
export function createDefaultVerifierRegistry(): VerifierRegistry {
  return new VerifierRegistry(DEFAULT_VERIFIER_CONTRACTS);
}
