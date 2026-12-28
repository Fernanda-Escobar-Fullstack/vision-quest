/**
 * Helpers for declaring immutable verifier field definitions and contracts.
 */
import type { ConfigFieldDefinition, ConfigFieldType, VerifierContract } from "./VerifierContract.ts";

/**
 * Creates a frozen field definition for use in a verifier contract.
 *
 * @param type Declared field type.
 * @param description Human-readable description of the field.
 * @param required Whether the field must be supplied.
 * @param constraints Additional bounds, item limits, or allowed values.
 * @returns An immutable field definition.
 */
export function f(
  type: ConfigFieldType,
  description: string,
  required = false,
  constraints: Omit<ConfigFieldDefinition, "type" | "description" | "required"> = {},
): ConfigFieldDefinition {
  const allowedValues = constraints.allowedValues === undefined
    ? undefined
    : Object.freeze([...constraints.allowedValues]);

  return Object.freeze({
    type,
    description,
    required,
    ...constraints,
    ...(allowedValues === undefined ? {} : { allowedValues }),
  });
}

// Builds one immutable contract and derives its module and verifier names from its ID.
function defineContract(
  id: string,
  description: string,
  source: VerifierContract["source"],
  target: VerifierContract["target"],
  requireAnyInput: boolean,
  authorizationRequired: boolean,
  options: Readonly<Record<string, ConfigFieldDefinition>>,
  expectations: Readonly<Record<string, ConfigFieldDefinition>>,
): VerifierContract {
  const [module, name] = id.split(".");

  return Object.freeze({
    id,
    module,
    name,
    description,
    source,
    target,
    requireAnyInput,
    authorizationRequired,
    options: Object.freeze({ ...options }),
    expectations: Object.freeze({ ...expectations }),
    implementationStatus: "contract-only",
  });
}

/**
 * Marks a contract as having an implemented adapter or an explicit
 * `NOT_VERIFIED` execution path, then freezes it.
 *
 * @param args Arguments forwarded to the internal contract builder.
 * @returns The implemented, immutable verifier contract.
 */
export function implementedContract(...args: Parameters<typeof defineContract>): VerifierContract {
  return Object.freeze({ ...defineContract(...args), implementationStatus: "implemented" });
}

