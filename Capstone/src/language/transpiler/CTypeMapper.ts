/**
 * Maps validated Vision Quest types to their C11 representations.
 *
 * It owns the selectable 32-bit or 64-bit integer width and the corresponding
 * constant and range helpers.
 */

/**
 * Selects the C integer width without altering the Vision Quest language types.
 */
export type CIntegerWidth = 32 | 64;
/**
 * Scalar types that the C emitter can lower directly.
 */
export type CScalarType = "int" | "bool" | "string";
/**
 * All types representable in generated C, including bridged structured values.
 */
export type CValueType = CScalarType | "nullable_string" | "EvidenceList" | "SecurityCheckResult";
/**
 * Alias for the complete set of representable C value types.
 */
export type CRepresentableType = CValueType;

const C_TYPES: Readonly<Record<Exclude<CRepresentableType, "int">, string>> = Object.freeze({
  bool: "bool",
  nullable_string: "const char *",
  EvidenceList: "vq_evidence_list",
  string: "const char *",
  SecurityCheckResult: "vq_security_check_result",
});

/**
 * Owns the mapping between validated Vision Quest types and C11 representations.
 */
export class CTypeMapper {
  readonly integerWidth: CIntegerWidth;
  readonly minimumInteger: bigint;
  readonly maximumInteger: bigint;

  /**
   * @param integerWidth Selected signed integer width, either 32 or 64 bits.
   * @throws {RangeError} When the width is not 32 or 64.
   */
  constructor(integerWidth: CIntegerWidth = 32) {
    if (integerWidth !== 32 && integerWidth !== 64) {
      throw new RangeError("C integer width must be 32 or 64 bits");
    }
    this.integerWidth = integerWidth;
    this.minimumInteger = -(1n << BigInt(integerWidth - 1));
    this.maximumInteger = (1n << BigInt(integerWidth - 1)) - 1n;
  }

  /**
   * Resolves scalar C types and the reserved security-result runtime type.
   *
   * @param type Representable type to map.
   * @returns The C declaration spelling for the type.
   */
  cType(type: CRepresentableType): string {
    return type === "int" ? `int${this.integerWidth}_t` : C_TYPES[type];
  }

  /**
   * Identifies scalar types whose values the current C emitter can generate.
   *
   * @param type Type name to test.
   * @returns `true` when the type is `int`, `bool`, or `string`.
   */
  isScalar(type: string): type is CScalarType {
    return type === "int" || type === "bool" || type === "string";
  }

  /**
   * Accepts scoped scalar and structured values when a bridge is available.
   *
   * @param type Type name to test.
   * @returns `true` when the type has a C representation.
   */
  isValueType(type: string): type is CValueType {
    return this.isScalar(type) || type === "nullable_string" ||
      type === "EvidenceList" || type === "SecurityCheckResult";
  }

  /**
   * Creates a portable constant expression for a positive or zero integer.
   *
   * @param value Non-negative integer value.
   * @returns A C integer constant expression for the selected width.
   */
  literal(value: bigint): string {
    return `INT${this.integerWidth}_C(${value.toString()})`;
  }

  /**
   * Identifies the signed minimum, which needs special handling in unary expressions.
   *
   * @param value Integer magnitude to test.
   * @returns `true` when the magnitude equals the supported signed minimum.
   */
  isMinimumMagnitude(value: bigint): boolean {
    return value === -this.minimumInteger;
  }
}
