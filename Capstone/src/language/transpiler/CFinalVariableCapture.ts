/**
 * Generates optional C runtime helpers that emit final scalar variable records
 * on stderr for equivalence testing.
 *
 * The instrumentation is opt-in and does not change standard program output.
 */
import type { CTypeMapper } from "./CTypeMapper.ts";

/**
 * Adds an opt-in diagnostic channel for comparing final variables with the interpreter.
 *
 * @param types Type mapper used to select the C integer width.
 * @returns C11 source for integer, boolean, and string capture helpers.
 */
export function cFinalVariableRuntimeSource(types: CTypeMapper): string {
  const width = types.integerWidth;
  return String.raw`// These records are emitted only when a test explicitly requests final variables.
static inline void vq_capture_int(const char *name, ${types.cType("int")} value) {
  fprintf(stderr, "\036VQ_VAR|%s|int|%" PRId${width} "\n", name, value);
}
static inline void vq_capture_bool(const char *name, bool value) {
  fprintf(stderr, "\036VQ_VAR|%s|bool|%s\n", name, value ? "true" : "false");
}
static inline void vq_capture_string(const char *name, const char *value) {
  fprintf(stderr, "\036VQ_VAR|%s|string|", name);
  for (const unsigned char *cursor = (const unsigned char *)value; *cursor; cursor++) {
    fprintf(stderr, "%02x", (unsigned int)*cursor);
  }
  fputc('\n', stderr);
}
`;
}

