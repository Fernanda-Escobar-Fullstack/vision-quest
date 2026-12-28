/**
 * Enforces the registered input contract for a security check independently of
 * adapter execution, including source, target, option, and expectation fields.
 */
import type { SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { ConfigRuntimeValue } from "../../language/runtime/RuntimeEnvironment.ts";
import { SecurityEngineError } from "../../language/runtime/SecurityCheckError.ts";
import type { ConfigFieldDefinition, VerifierContract } from "../contracts/VerifierContract.ts";

/**
 * Validates security check requests against their verifier contract.
 */
export class SecurityRequestValidator {
  /**
   * Validates the request name, source and target requirements, target URL, and
   * runtime option and expectation values.
   *
   * @param request The security check request to validate.
   * @param contract The contract describing the accepted inputs.
   * @throws {SecurityEngineError} When any part of the request violates the contract.
   */
  validateRequest(request: SecurityCheckRequest, contract: VerifierContract): void {
    if (!request.name.trim()) this.invalid("A check name is required");
    for (const [label, requirement, value] of [
      ["source", contract.source, request.source],
      ["target", contract.target, request.target],
    ] as const) {
      if (requirement === "required" && (!value || !value.trim())) this.invalid(`Missing ${label}`);
      if (requirement === "forbidden" && value !== undefined) this.invalid(`Unexpected ${label}`);
      if (value !== undefined && !value.trim()) this.invalid(`Invalid ${label}`);
    }
    if (contract.requireAnyInput && request.source === undefined && request.target === undefined) {
      this.invalid("A source or target is required");
    }
    if (request.target !== undefined) {
      try {
        const url = new URL(request.target);
        if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) this.invalid("Invalid target URL");
      } catch { this.invalid("Invalid target URL"); }
    }
    this.validateFields(request.options, contract.options, "options");
    this.validateFields(request.expectations, contract.expectations, "expect");
  }

  // Recheck values at runtime because variables can hide invalid bounds.
  private validateFields(
    values: Readonly<Record<string, ConfigRuntimeValue>>,
    definitions: Readonly<Record<string, ConfigFieldDefinition>>,
    label: string,
  ): void {
    for (const [name, definition] of Object.entries(definitions)) {
      if (definition.required && !Object.hasOwn(values, name)) this.invalid(`Missing ${label} field '${name}'`);
    }
    for (const [name, value] of Object.entries(values)) {
      const definition = Object.hasOwn(definitions, name) ? definitions[name] : undefined;
      if (!definition || !this.matchesDefinition(value, definition)) {
        this.invalid(`Invalid ${label} field '${name}'`);
      }
    }
  }

  /**
   * Checks whether a runtime value conforms to a verifier field definition.
   *
   * @param value The runtime value to check.
   * @param definition The field schema to validate against.
   * @returns `true` when the value matches the declared type and constraints.
   */
  matchesDefinition(value: ConfigRuntimeValue, definition: ConfigFieldDefinition): boolean {
    const isList = definition.type.endsWith("_list");
    if (Array.isArray(value) !== isList) return false;
    const items = isList ? value as readonly (bigint | boolean | string)[] : [value];
    if (isList && ((definition.minItems !== undefined && items.length < definition.minItems) ||
      (definition.maxItems !== undefined && items.length > definition.maxItems))) return false;
    const scalarType = isList ? definition.type.slice(0, -5) : definition.type;
    return items.every((item) => {
      if (typeof item !== (scalarType === "int" ? "bigint" : scalarType === "bool" ? "boolean" : "string")) return false;
      if (typeof item === "bigint") {
        if (definition.min !== undefined && item < BigInt(definition.min)) return false;
        if (definition.max !== undefined && item > BigInt(definition.max)) return false;
      }
      return definition.allowedValues === undefined || definition.allowedValues.some((allowed) =>
        typeof item === "bigint" && typeof allowed === "number" && Number.isSafeInteger(allowed)
          ? item === BigInt(allowed) : item === allowed);
    });
  }

  private invalid(message: string): never {
    throw new SecurityEngineError("INVALID_SECURITY_CONFIGURATION", message);
  }
}
