/**
 * Public entry points for the `.vq` parser.
 *
 * Re-exports the parser classes and offers convenience functions that parse
 * tokens or raw source text directly.
 */

import { DEFAULT_SOURCE_NAME } from "../lexer/characters.ts";
import { tokenize } from "../lexer/index.ts";
import type { Token } from "../lexer/tokens.ts";
import type { Program } from "../ast/index.ts";
import { Parser } from "./Parser.ts";

export { Parser } from "./Parser.ts";
export { ParserError } from "./ParserError.ts";

/**
 * Parses an existing token stream into a program.
 *
 * @param tokens Tokens to parse; must end with an EOF token.
 * @param sourceName Display name used in diagnostics.
 * @returns The parsed program AST.
 * @throws {ParserError} When the tokens do not match the grammar.
 */
export function parse(tokens: readonly Token[], sourceName = DEFAULT_SOURCE_NAME): Program {
  return new Parser(tokens, sourceName).parse();
}

/**
 * Tokenizes and parses raw `.vq` source in a single call.
 *
 * @param source The source code to parse.
 * @param sourceName Display name used in diagnostics.
 * @returns The parsed program AST.
 * @throws {LexerError} When the source contains lexical errors.
 * @throws {ParserError} When the tokens do not match the grammar.
 */
export function parseSource(source: string, sourceName = DEFAULT_SOURCE_NAME): Program {
  return parse(tokenize(source, sourceName), sourceName);
}
