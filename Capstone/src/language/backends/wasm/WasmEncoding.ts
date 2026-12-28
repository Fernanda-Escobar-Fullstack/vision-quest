/**
 * Low-level encoders for the WebAssembly binary format.
 *
 * Provides LEB128 integers, vectors, names, sections, and value type codes.
 */

/**
 * Binary WebAssembly encodes sizes and indices using unsigned LEB128.
 *
 * @param value Non-negative safe integer.
 * @returns The encoded bytes.
 * @throws {Error} When the value is not a non-negative safe integer.
 */
export function unsigned(value: number): number[] {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error("Invalid unsigned integer");
  let n = BigInt(value);
  const bytes: number[] = [];
  do { const byte = Number(n & 127n); n >>= 7n; bytes.push(byte | (n ? 128 : 0)); } while (n);
  return bytes;
}

/**
 * Encodes a signed integer using signed LEB128.
 *
 * @param value Integer value to encode.
 * @returns The encoded bytes.
 */
export function signed(value: bigint): number[] {
  const bytes: number[] = [];
  let n = value;
  while (true) {
    const byte = Number(n & 127n); n >>= 7n;
    const done = (n === 0n && !(byte & 64)) || (n === -1n && !!(byte & 64));
    bytes.push(byte | (done ? 0 : 128));
    if (done) return bytes;
  }
}

/**
 * Encodes a length-prefixed vector of byte arrays.
 *
 * @param entries Vector elements.
 * @returns The encoded vector bytes.
 */
export const vector = (entries: readonly number[][]): number[] => [...unsigned(entries.length), ...entries.flat()];
/**
 * Encodes a length-prefixed UTF-8 name.
 *
 * @param value Name text.
 * @returns The encoded name bytes.
 */
export const name = (value: string): number[] => { const bytes = [...new TextEncoder().encode(value)]; return [...unsigned(bytes.length), ...bytes]; };
/**
 * Encodes a WebAssembly section with its identifier and payload length.
 *
 * @param id Section identifier.
 * @param payload Encoded section payload.
 * @returns The complete section bytes.
 */
export const section = (id: number, payload: number[]): number[] => [id, ...unsigned(payload.length), ...payload];
/**
 * Maps a supported WAT value type to its binary type code.
 *
 * @param type Value type name.
 * @returns The WebAssembly value type byte.
 * @throws {Error} When the type is not supported.
 */
export function valueType(type: string): number {
  if (type === "i32") return 0x7f;
  if (type === "i64") return 0x7e;
  throw new Error(`UNSUPPORTED_WASM_TYPE: ${type}`);
}
