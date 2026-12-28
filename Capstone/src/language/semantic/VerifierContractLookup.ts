/**
 * Port through which semantic analysis resolves verifier contracts without
 * depending on a concrete registry implementation.
 */

import type { VerifierContract } from "../../security/contracts/VerifierContract.ts";

/**
 * Port used by semantic analysis to resolve verifier contracts without depending
 * on the registry implementation.
 */
export interface VerifierContractLookup {
  /**
   * Looks up a verifier contract by module and verifier name.
   * @param module Verifier module name.
   * @param verifier Verifier name within the module.
   * @returns The matching contract, or `undefined` when not registered.
   */
  get(module: string, verifier: string): VerifierContract | undefined;
}
