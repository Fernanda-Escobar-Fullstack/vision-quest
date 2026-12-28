/**
 * Character, error-code, and escape-sequence constants shared by the lexer.
 *
 * This module centralizes the literal characters, diagnostic codes, default
 * source name, and escape mappings so the scanner and its consumers use a
 * single, frozen source of truth.
 */

/**
 * Reusable characters involved in scanning `.vq` source code.
 *
 * Keys describe the character role (for example `SLASH` or `NEWLINE`) and the
 * values are the literal characters themselves.
 */
export const CHAR = Object.freeze({
  EMPTY: "",
  SPACE: " ",
  TAB: "\t",
  NEWLINE: "\n",
  CARRIAGE_RETURN: "\r",
  VERTICAL_TAB: "\v",
  FORM_FEED: "\f",
  DOUBLE_QUOTE: '"',
  BACKSLASH: "\\",
  SLASH: "/",
  STAR: "*",
  PLUS: "+",
  MINUS: "-",
  EQUAL: "=",
  BANG: "!",
  GREATER: ">",
  LESS: "<",
  AMPERSAND: "&",
  PIPE: "|",
  LEFT_PAREN: "(",
  RIGHT_PAREN: ")",
  LEFT_BRACE: "{",
  RIGHT_BRACE: "}",
  LEFT_BRACKET: "[",
  RIGHT_BRACKET: "]",
  DOT: ".",
  COMMA: ",",
  COLON: ":",
  SEMICOLON: ";",
});

/**
 * Diagnostic codes emitted by the lexer for malformed input.
 *
 * Keeping them in one place lets callers compare against stable identifiers
 * instead of parsing human-readable error messages.
 */
export const ERROR_CODE = Object.freeze({
  INVALID_CHARACTER: "INVALID_CHARACTER",
  INVALID_ESCAPE: "INVALID_ESCAPE",
  UNTERMINATED_STRING: "UNTERMINATED_STRING",
  UNTERMINATED_COMMENT: "UNTERMINATED_COMMENT",
});

/**
 * Default display name assigned to source input that was not given a name,
 * used in diagnostics.
 */
export const DEFAULT_SOURCE_NAME = "<input>.vq";

/**
 * Maps supported escape letters appearing after a backslash to their actual
 * character values, for example `n` to a newline or `t` to a tab.
 *
 * The quote and backslash entries allow literals such as `\"` and `\\`.
 */
export const ESCAPE_SEQUENCES: Readonly<Record<string, string>> = Object.freeze({
  [CHAR.DOUBLE_QUOTE]: CHAR.DOUBLE_QUOTE,
  [CHAR.BACKSLASH]: CHAR.BACKSLASH,
  n: CHAR.NEWLINE,
  r: CHAR.CARRIAGE_RETURN,
  t: CHAR.TAB,
});