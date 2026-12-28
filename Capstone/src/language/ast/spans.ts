/**
 * Source-span utilities for AST construction.
 *
 * Provides a helper to combine the spans of two AST values into one range.
 */

import type { SourceSpan } from "../lexer/tokens.ts";

/**
 * Combines two spanned values into a single source range.
 *
 * The result starts at `start`'s beginning and ends at `end`'s end.
 *
 * @param start Value contributing the starting position.
 * @param end Value contributing the ending position.
 * @returns A span covering both values.
 */
export function spanBetween(start: { readonly span: SourceSpan }, end: { readonly span: SourceSpan }): SourceSpan {
  return { start: start.span.start, end: end.span.end };
}
