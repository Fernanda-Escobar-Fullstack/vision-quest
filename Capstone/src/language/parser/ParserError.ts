/**
 * Parser diagnostic type for the `.vq` language.
 *
 * Defines the error thrown when the parser encounters a token that does not
 * match the expected grammar, capturing what was expected and what was found.
 */

import type { SourcePosition, Token } from "../lexer/tokens.ts";

/**
 * Error raised when the parser encounters an unexpected token.
 *
 * Exposes the offending source location along with the expected and found
 * text in addition to a formatted message.
 */
export class ParserError extends Error {
  readonly code = "UNEXPECTED_TOKEN";
  readonly sourceName: string;
  readonly location: SourcePosition;
  readonly expected: string;
  readonly found: string;

  /**
   * Builds a parser error positioned at the offending token.
   *
   * @param expected Description of the grammar element that was expected.
   * @param token The token where parsing failed, used for location and message.
   * @param sourceName Name of the source being parsed.
   */
  constructor(expected: string, token: Token, sourceName: string) {
    const found = token.type === "EOF" ? "end of file" : JSON.stringify(token.lexeme);
    super(`${sourceName}:${token.span.start.line}:${token.span.start.column}: Expected ${expected}; found ${found}`);
    this.name = "ParserError";
    this.sourceName = sourceName;
    this.location = token.span.start;
    this.expected = expected;
    this.found = found;
  }
}
