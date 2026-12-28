/**
 * Defines the static contract used to validate one security verifier and its
 * accepted options and expectations.
 */
/** Supported scalar and list types for contract fields. */
export type ConfigFieldType =
  | "int"
  | "bool"
  | "string"
  | "int_list"
  | "bool_list"
  | "string_list";

/** Whether an input is required, optional, or forbidden. */
export type InputRequirement = "required" | "optional" | "forbidden";

/** Schema and constraints for a single verifier option or expectation field. */
export interface ConfigFieldDefinition {
  readonly type: ConfigFieldType;
  readonly description: string;
  readonly required: boolean;
  readonly comparison?: "equal" | "maximum" | "minimum";
  readonly min?: number;
  readonly max?: number;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly allowedValues?: readonly (string | number | boolean)[];
}

/** Complete static description of a security verifier. */
export interface VerifierContract {
  readonly id: string;
  readonly module: string;
  readonly name: string;
  readonly description: string;
  readonly source: InputRequirement;
  readonly target: InputRequirement;
  readonly requireAnyInput: boolean;
  readonly authorizationRequired: boolean;
  readonly options: Readonly<Record<string, ConfigFieldDefinition>>;
  readonly expectations: Readonly<Record<string, ConfigFieldDefinition>>;
  readonly implementationStatus: "contract-only" | "implemented";
}
