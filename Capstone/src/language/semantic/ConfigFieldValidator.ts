/**
 * Semantic validation for verifier configuration fields.
 *
 * Checks that options and expect entries are known, non-duplicated, correctly
 * typed, and satisfy the numeric and allowed-value constraints declared by a
 * verifier contract. Identifier resolution is delegated to the owning analyzer.
 */

import type { ConfigEntry, ConfigScalar, ConfigValue } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import type { ConfigFieldDefinition, ConfigFieldType } from "../../security/contracts/VerifierContract.ts";
import type { InferredType, SemanticErrorCode, SemanticType } from "./SemanticAnalyzer.ts";

/** Maps contract field types to their semantic scalar types. */
const CONFIG_SCALAR_TYPES: Readonly<Record<string, SemanticType>> = Object.freeze({
  int: "int", bool: "bool", string: "string",
});

/**
 * Validates verifier configuration fields against their types and constraints.
 */
export class ConfigFieldValidator {
  private readonly reportDiagnostic: (code: SemanticErrorCode, message: string, span: SourceSpan) => void;
  private readonly resolveIdentifier: (name: string) => InferredType | undefined;

  /**
   * Creates a validator using callbacks into the current semantic analysis.
   * @param reportDiagnostic Reports a semantic diagnostic.
   * @param resolveIdentifier Resolves a variable name to its current type.
   */
  constructor(
    reportDiagnostic: (code: SemanticErrorCode, message: string, span: SourceSpan) => void,
    resolveIdentifier: (name: string) => InferredType | undefined,
  ) {
    this.reportDiagnostic = reportDiagnostic;
    this.resolveIdentifier = resolveIdentifier;
  }

  private report(code: SemanticErrorCode, message: string, span: SourceSpan): void {
    this.reportDiagnostic(code, message, span);
  }

  private resolve(name: string): InferredType | undefined {
    return this.resolveIdentifier(name);
  }

  /**
   * Analyzes configuration values even when the verifier cannot be resolved.
   * @param optionsBlocks Options blocks whose entries should be inferred.
   * @param expectBlocks Expect blocks whose entries should be inferred.
   */
  inferUnboundConfigValues(
    optionsBlocks: readonly { readonly entries: readonly ConfigEntry[] }[],
    expectBlocks: readonly { readonly entries: readonly ConfigEntry[] }[],
  ): void {
    for (const block of [...optionsBlocks, ...expectBlocks]) {
      for (const entry of block.entries) {
        this.inferConfigValue(entry.value);
      }
    }
  }

  /**
   * Validates each configured field in registry order.
   * @param entries Configuration entries to validate.
   * @param fields Contract definitions for the relevant block.
   * @param blockName Which block the entries belong to.
   */
  validateConfigEntries(
    entries: readonly ConfigEntry[],
    fields: Readonly<Record<string, ConfigFieldDefinition>>,
    blockName: "options" | "expect",
  ): void {
    const seen = new Set<string>();

    for (const entry of entries) {
      const key = entry.key.name;

      if (seen.has(key)) {
        this.report("DUPLICATE_CONFIG_FIELD", `Configuration field '${key}' is repeated in '${blockName}'`, entry.key.span);
        this.inferConfigValue(entry.value);
        continue;
      }

      seen.add(key);
      const definition = fields[key];

      if (definition === undefined) {
        this.report("UNKNOWN_CONFIG_FIELD", `Field '${key}' is not supported in '${blockName}'`, entry.key.span);
        this.inferConfigValue(entry.value);
        continue;
      }

      this.validateConfigValue(entry.value, definition, key, blockName);
    }
  }

  /**
   * Reports required fields omitted from the configuration.
   * @param definitions Contract definitions for the relevant block.
   * @param entries Configuration entries that are present.
   * @param blockName Which block the entries belong to.
   * @param span Source span used for the missing-field diagnostic.
   */
  validateRequiredFields(
    definitions: Readonly<Record<string, ConfigFieldDefinition>>,
    entries: readonly ConfigEntry[],
    blockName: "options" | "expect",
    span: SourceSpan,
  ): void {
    const present = new Set(entries.map((entry) => entry.key.name));

    for (const [name, definition] of Object.entries(definitions)) {
      if (definition.required && !present.has(name)) {
        this.report(
          "MISSING_REQUIRED_CONFIG_FIELD",
          `Verifier requires '${name}' in its '${blockName}' block`,
          span,
        );
      }
    }
  }

  private validateConfigValue(
    value: ConfigValue,
    definition: ConfigFieldDefinition,
    fieldName: string,
    blockName: "options" | "expect",
  ): void {
    const expectedListType = definition.type.endsWith("_list");
    const expectedScalarType = expectedListType
      ? definition.type.slice(0, -5) as ConfigFieldType
      : definition.type;

    if (value.kind === "ConfigList") {
      if (!expectedListType) {
        this.report(
          "INVALID_CONFIG_TYPE",
          `Field '${fieldName}' in '${blockName}' expects ${definition.type}, not a list`,
          value.span,
        );
        for (const element of value.elements) this.inferConfigScalar(element);
        return;
      }

      if (definition.minItems !== undefined && value.elements.length < definition.minItems) {
        this.report(
          "INVALID_CONFIG_VALUE",
          `Field '${fieldName}' must contain at least ${definition.minItems} list item(s)`,
          value.span,
        );
      }

      if (definition.maxItems !== undefined && value.elements.length > definition.maxItems) {
        this.report(
          "INVALID_CONFIG_VALUE",
          `Field '${fieldName}' cannot contain more than ${definition.maxItems} list item(s)`,
          value.span,
        );
      }

      for (const element of value.elements) {
        const actualType = this.inferConfigScalar(element);
        this.requireConfigType(actualType, expectedScalarType, element.span, fieldName, blockName);
        this.validateFieldConstraints(element, actualType, definition, fieldName);
      }
      return;
    }

    if (expectedListType) {
      this.report(
        "INVALID_CONFIG_TYPE",
        `Field '${fieldName}' in '${blockName}' expects a ${definition.type} value`,
        value.span,
      );
      this.inferConfigScalar(value);
      return;
    }

    const actualType = this.inferConfigScalar(value);
    this.requireConfigType(actualType, expectedScalarType, value.span, fieldName, blockName);
    this.validateFieldConstraints(value, actualType, definition, fieldName);
  }

  private requireConfigType(
    actual: InferredType,
    expected: ConfigFieldType,
    span: SourceSpan,
    fieldName: string,
    blockName: "options" | "expect",
  ): void {
    const expectedType = CONFIG_SCALAR_TYPES[expected];

    if (actual !== "unknown" && expectedType !== actual) {
      this.report(
        "INVALID_CONFIG_TYPE",
        `Field '${fieldName}' in '${blockName}' expects ${expectedType}, but received ${actual}`,
        span,
      );
    }
  }

  private validateFieldConstraints(
    value: ConfigScalar,
    actualType: InferredType,
    definition: ConfigFieldDefinition,
    fieldName: string,
  ): void {
    if (actualType === "unknown" || value.kind === "Identifier") return;

    if (actualType === "int") {
      const integerValue = this.integerValue(value);

      if (integerValue !== undefined) {
        if (definition.min !== undefined && integerValue < BigInt(definition.min)) {
          this.report("INVALID_CONFIG_VALUE", `Field '${fieldName}' must be at least ${definition.min}`, value.span);
        }

        if (definition.max !== undefined && integerValue > BigInt(definition.max)) {
          this.report("INVALID_CONFIG_VALUE", `Field '${fieldName}' cannot exceed ${definition.max}`, value.span);
        }
      }
    }

    if (definition.allowedValues !== undefined) {
      const constant = this.constantValue(value);

      if (constant !== undefined && !definition.allowedValues.some((allowed) => allowed === constant)) {
        this.report(
          "INVALID_CONFIG_VALUE",
          `Field '${fieldName}' must be one of: ${definition.allowedValues.join(", ")}`,
          value.span,
        );
      }
    }
  }

  private inferConfigValue(value: ConfigValue): InferredType {
    if (value.kind === "ConfigList") {
      for (const element of value.elements) this.inferConfigScalar(element);
      return "unknown";
    }

    return this.inferConfigScalar(value);
  }

  private inferConfigScalar(value: ConfigScalar): InferredType {
    switch (value.kind) {
      case "IntegerLiteral":
        return "int";
      case "BooleanLiteral":
        return "bool";
      case "StringLiteral":
        return "string";
      case "Identifier": {
        const type = this.resolve(value.name);

        if (type === undefined) {
          this.report("UNDEFINED_IDENTIFIER", `Variable '${value.name}' is not declared`, value.span);
          return "unknown";
        }
        return type;
      }
      case "UnaryExpression": {
        if (value.operator !== "-" || value.argument.kind !== "IntegerLiteral") {
          this.report("INVALID_CONFIG_VALUE", "Configuration integers may only use unary minus before an integer literal", value.span);
          return "unknown";
        }
        return "int";
      }
    }

    return "unknown";
  }

  private integerValue(value: ConfigScalar): bigint | undefined {
    if (value.kind === "IntegerLiteral") return BigInt(value.value);
    if (value.kind === "UnaryExpression" && value.operator === "-" && value.argument.kind === "IntegerLiteral") {
      return -BigInt(value.argument.value);
    }
    return undefined;
  }

  private constantValue(value: ConfigScalar): string | number | boolean | undefined {
    if (value.kind === "StringLiteral" || value.kind === "BooleanLiteral") return value.value;
    if (value.kind === "IntegerLiteral") return Number(value.value);
    if (value.kind === "UnaryExpression" && value.operator === "-" && value.argument.kind === "IntegerLiteral") {
      return -Number(value.argument.value);
    }
    return undefined;
  }

}
