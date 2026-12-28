/**
 * Provides immutable lookup access to the verifier contracts used by semantic
 * analysis and the security engine.
 */
import type { VerifierContract } from "../contracts/VerifierContract.ts";

/**
 * Stores verifier contracts indexed by their canonical `module.verifier` ID.
 */
export class VerifierRegistry {
  private readonly contracts: ReadonlyMap<string, VerifierContract>;

  /**
   * Validates and indexes the supplied contracts.
   *
   * @param contracts Verifier contracts to register.
   * @throws {Error} When a contract ID is malformed, does not match its module
   * and name, or duplicates another registration.
   */
  constructor(contracts: readonly VerifierContract[]) {
    const indexed = new Map<string, VerifierContract>();

    for (const contract of contracts) {
      if (!/^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/.test(contract.id)) {
        throw new Error(`Invalid verifier ID: ${contract.id}`);
      }

      if (contract.id !== `${contract.module}.${contract.name}`) {
        throw new Error(`Verifier ID does not match its module and name: ${contract.id}`);
      }

      if (indexed.has(contract.id)) {
        throw new Error(`Duplicate verifier registration: ${contract.id}`);
      }

      indexed.set(contract.id, contract);
    }

    this.contracts = indexed;
  }

  /**
   * Looks up a contract by module and verifier name.
   *
   * @param module Module segment of the verifier ID.
   * @param verifier Verifier name segment.
   * @returns The matching contract, or `undefined`.
   */
  get(module: string, verifier: string): VerifierContract | undefined {
    return this.contracts.get(`${module}.${verifier}`);
  }

  /**
   * Looks up a contract by its full verifier ID.
   *
   * @param id Canonical `module.verifier` identifier.
   * @returns The matching contract, or `undefined`.
   */
  getById(id: string): VerifierContract | undefined {
    return this.contracts.get(id);
  }

  /**
   * Reports whether a contract exists for a module and verifier name.
   *
   * @param module Module segment of the verifier ID.
   * @param verifier Verifier name segment.
   * @returns `true` when the contract is registered.
   */
  has(module: string, verifier: string): boolean {
    return this.contracts.has(`${module}.${verifier}`);
  }

  /**
   * Lists all registered contracts sorted by ID.
   *
   * @returns A frozen array of contracts.
   */
  list(): readonly VerifierContract[] {
    return Object.freeze(
      [...this.contracts.values()].sort((left, right) => left.id.localeCompare(right.id)),
    );
  }

  /** Number of registered contracts. */
  get size(): number {
    return this.contracts.size;
  }
}
