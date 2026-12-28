/**
 * Escaping helpers for embedding UTF-8 text safely in generated C source and
 * in the security bridge protocol.
 */

/**
 * Escapes UTF-8 bytes to prevent source injection and preserve C string literals.
 *
 * @param value Text to encode as a C string literal.
 * @returns A C literal whose bytes match the UTF-8 encoding, or `null` when the
 * text contains a NUL or an unpaired surrogate.
 */
export function cStringLiteral(value: string): string | null {
  if (value.includes("\0")) return null;
  // A lone surrogate cannot be encoded into UTF-8 without changing the value.
  if (/([\uD800-\uDBFF](?![\uDC00-\uDFFF]))|((?<![\uD800-\uDBFF])[\uDC00-\uDFFF])/.test(value)) return null;
  return `"${Array.from(Buffer.from(value, "utf8"), (byte) => `\\x${byte.toString(16).padStart(2, "0")}`).join("")}"`;
}

/**
 * Hex encodes identifiers and literal check metadata for the bridge protocol.
 *
 * @param value Text to encode as hexadecimal bytes.
 * @returns A C literal containing the hex encoding, or `null` when the text is
 * not representable as a valid C string literal.
 */
export function cHexLiteral(value: string): string | null {
  if (cStringLiteral(value) === null) return null;
  return `"${Buffer.from(value, "utf8").toString("hex")}"`;
}
