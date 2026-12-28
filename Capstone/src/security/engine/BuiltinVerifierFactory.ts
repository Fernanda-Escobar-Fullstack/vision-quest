/**
 * Assembles the built-in verifier adapters for the eight security modules so the
 * engine can resolve a verifier ID to its implementation in a single lookup.
 */
import type { SecurityVerifier } from "./SecurityVerifier.ts";
import { createSecretsVerifiers } from "../modules/a-secrets/SecretsVerifiers.ts";
import { createAuthenticationVerifiers } from "../modules/b-authentication/AuthenticationVerifiers.ts";
import { createApiVerifiers } from "../modules/c-api/ApiVerifiers.ts";
import { createCodeVerifiers } from "../modules/d-code/CodeVerifiers.ts";
import { createDependencyVerifiers } from "../modules/e-dependencies/DependencyVerifiers.ts";
import { createWebVerifiers } from "../modules/f-web/WebVerifiers.ts";
import { createMonitoringVerifiers } from "../modules/g-monitoring/MonitoringVerifiers.ts";
import { createProductionVerifiers } from "../modules/h-production/ProductionVerifiers.ts";


/**
 * Composes the eight built-in verifier families into a single immutable map.
 * Caller-provided overrides are merged last and therefore take precedence over
 * a built-in adapter registered under the same verifier ID.
 *
 * @param overrides Additional or replacement verifier adapters keyed by verifier ID.
 * @returns A read-only map from verifier ID to its adapter.
 */
export function createBuiltinVerifiers(
  overrides: Readonly<Record<string, SecurityVerifier>> = {},
): ReadonlyMap<string, SecurityVerifier> {
  return new Map(Object.entries({ ...createSecretsVerifiers(), ...createAuthenticationVerifiers(), ...createApiVerifiers(),
    ...createCodeVerifiers(), ...createDependencyVerifiers(), ...createWebVerifiers(),
    ...createMonitoringVerifiers(), ...createProductionVerifiers(), ...overrides }));
}
