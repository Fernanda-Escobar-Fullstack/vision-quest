/**
 * Generates checked C integer helpers for 32-bit or 64-bit mode.
 *
 * Operations fail with a diagnostic on overflow or division by zero instead of
 * relying on undefined signed arithmetic.
 */
import type { CTypeMapper } from "./CTypeMapper.ts";

/**
 * Implements checked integer operations without undefined signed arithmetic.
 *
 * @param types Type mapper selecting the supported integer width.
 * @returns C11 helper functions for arithmetic, negation, and printing.
 */
export function cIntegerRuntimeSource(types: CTypeMapper): string {
  if (types.integerWidth === 32) {
    return `// Checks 32-bit arithmetic in a wider signed type before narrowing.
static inline void vq_overflow(void) {
  fputs("INTEGER_OVERFLOW: Signed 32-bit range exceeded\\n", stderr);
  exit(2);
}

static inline int32_t vq_checked_int(int64_t value) {
  if (value < INT32_MIN || value > INT32_MAX) vq_overflow();
  return (int32_t)value;
}

static inline int32_t vq_add(int32_t a, int32_t b) { return vq_checked_int((int64_t)a + (int64_t)b); }
static inline int32_t vq_sub(int32_t a, int32_t b) { return vq_checked_int((int64_t)a - (int64_t)b); }
static inline int32_t vq_mul(int32_t a, int32_t b) { return vq_checked_int((int64_t)a * (int64_t)b); }

static inline int32_t vq_div(int32_t a, int32_t b) {
  if (b == 0) {
    fputs("DIVISION_BY_ZERO: Division by zero\\n", stderr);
    exit(2);
  }
  return vq_checked_int((int64_t)a / (int64_t)b);
}

static inline int32_t vq_neg(int32_t value) { return vq_checked_int(-(int64_t)value); }
static inline void vq_print_int(int32_t value) { printf("%" PRId32 "\\n", value); }
`;
  }

  // Preserves signed 64-bit arithmetic for programs using the optional wider integer mode.
  return `// Stops out-of-range arithmetic before signed overflow can occur.
static inline void vq_overflow(void) {
  fputs("INTEGER_OVERFLOW: Signed 64-bit range exceeded\\n", stderr);
  exit(2);
}

static inline int64_t vq_add(int64_t a, int64_t b) {
  if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) vq_overflow();
  return a + b;
}

static inline int64_t vq_sub(int64_t a, int64_t b) {
  if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) vq_overflow();
  return a - b;
}

static inline int64_t vq_mul(int64_t a, int64_t b) {
  if (a != 0 && b != 0) {
    if (a > 0 && ((b > 0 && a > INT64_MAX / b) || (b < 0 && b < INT64_MIN / a))) vq_overflow();
    if (a < 0 && ((b > 0 && a < INT64_MIN / b) || (b < 0 && a < INT64_MAX / b))) vq_overflow();
  }
  return a * b;
}

static inline int64_t vq_div(int64_t a, int64_t b) {
  if (b == 0) {
    fputs("DIVISION_BY_ZERO: Division by zero\\n", stderr);
    exit(2);
  }
  if (a == INT64_MIN && b == -1) vq_overflow();
  return a / b;
}

static inline int64_t vq_neg(int64_t a) {
  if (a == INT64_MIN) vq_overflow();
  return -a;
}

static inline void vq_print_int(int64_t value) { printf("%" PRId64 "\\n", value); }
`;
}
