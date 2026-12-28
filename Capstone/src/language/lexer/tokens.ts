/**
 * Token vocabulary, source-location types, and lookup tables for the `.vq`
 * language lexer.
 *
 * This module defines the closed set of token names, the derived `TokenType`
 * union, the spans attached to tokens, and the keyword and punctuation tables
 * used while scanning.
 */

import { CHAR } from "./characters.ts";

/**
 * All token names recognized by the lexer, frozen so the vocabulary cannot be
 * extended accidentally. Each value equals its key.
 */
export const TOKEN_TYPE = Object.freeze({
  LET: "LET", IMPORT: "IMPORT", IF: "IF", ELSE: "ELSE", WHILE: "WHILE",
  PRINT: "PRINT", ASSERT: "ASSERT",
  CHECK: "CHECK", USE: "USE", SOURCE: "SOURCE", TARGET: "TARGET",
  OPTIONS: "OPTIONS", EXPECT: "EXPECT",
  TRUE: "TRUE", FALSE: "FALSE",
  IDENTIFIER: "IDENTIFIER", INTEGER: "INTEGER", STRING: "STRING",
  ASSIGN: "ASSIGN", PLUS: "PLUS", MINUS: "MINUS", STAR: "STAR", SLASH: "SLASH",
  GREATER: "GREATER", LESS: "LESS", GREATER_EQUAL: "GREATER_EQUAL",
  LESS_EQUAL: "LESS_EQUAL", EQUAL_EQUAL: "EQUAL_EQUAL",
  BANG_EQUAL: "BANG_EQUAL", BANG: "BANG", AND_AND: "AND_AND", OR_OR: "OR_OR",
  LEFT_PAREN: "LEFT_PAREN", RIGHT_PAREN: "RIGHT_PAREN",
  LEFT_BRACE: "LEFT_BRACE", RIGHT_BRACE: "RIGHT_BRACE",
  LEFT_BRACKET: "LEFT_BRACKET", RIGHT_BRACKET: "RIGHT_BRACKET",
  DOT: "DOT", COMMA: "COMMA", COLON: "COLON", SEMICOLON: "SEMICOLON",
  EOF: "EOF",
} as const);

/**
 * The union of every valid token name, derived from {@link TOKEN_TYPE}.
 */
export type TokenType = (typeof TOKEN_TYPE)[keyof typeof TOKEN_TYPE];

/**
 * A location in the source code, expressed as a zero-based character offset
 * plus a one-based line and column.
 */
export interface SourcePosition {
  readonly offset: number;
  readonly line: number;
  readonly column: number;
}

/**
 * The source range covered by a token or AST node, from `start` to `end`.
 *
 * `sourceName` optionally identifies the originating file.
 */
export interface SourceSpan {
  readonly sourceName?: string;
  readonly start: SourcePosition;
  readonly end: SourcePosition;
}

/**
 * A single lexical token produced by the scanner.
 *
 * `lexeme` is the exact source text, `value` is the interpreted value (`null`
 * when not applicable), and `span` locates it in the source.
 */
export interface Token {
  readonly type: TokenType;
  readonly lexeme: string;
  readonly value: string | number | boolean | null;
  readonly span: SourceSpan;
}

/**
 * Maps reserved words to their corresponding token types.
 */
export const KEYWORDS: Readonly<Record<string, TokenType>> = Object.freeze({
  let: TOKEN_TYPE.LET, import: TOKEN_TYPE.IMPORT, if: TOKEN_TYPE.IF, else: TOKEN_TYPE.ELSE, while: TOKEN_TYPE.WHILE,
  print: TOKEN_TYPE.PRINT, assert: TOKEN_TYPE.ASSERT,
  check: TOKEN_TYPE.CHECK, use: TOKEN_TYPE.USE,
  source: TOKEN_TYPE.SOURCE, target: TOKEN_TYPE.TARGET,
  options: TOKEN_TYPE.OPTIONS, expect: TOKEN_TYPE.EXPECT,
  true: TOKEN_TYPE.TRUE, false: TOKEN_TYPE.FALSE,
});

/**
 * Maps single-character punctuation and operators to their token types.
 *
 * Multi-character operators such as `==` and `&&` are handled by the lexer
 * separately and are intentionally absent here.
 */
export const SINGLE_CHARACTER_TOKENS: Readonly<Record<string, TokenType>> = Object.freeze({
  [CHAR.PLUS]: TOKEN_TYPE.PLUS,
  [CHAR.MINUS]: TOKEN_TYPE.MINUS,
  [CHAR.STAR]: TOKEN_TYPE.STAR,
  [CHAR.SLASH]: TOKEN_TYPE.SLASH,
  [CHAR.LEFT_PAREN]: TOKEN_TYPE.LEFT_PAREN,
  [CHAR.RIGHT_PAREN]: TOKEN_TYPE.RIGHT_PAREN,
  [CHAR.LEFT_BRACE]: TOKEN_TYPE.LEFT_BRACE,
  [CHAR.RIGHT_BRACE]: TOKEN_TYPE.RIGHT_BRACE,
  [CHAR.LEFT_BRACKET]: TOKEN_TYPE.LEFT_BRACKET,
  [CHAR.RIGHT_BRACKET]: TOKEN_TYPE.RIGHT_BRACKET,
  [CHAR.DOT]: TOKEN_TYPE.DOT,
  [CHAR.COMMA]: TOKEN_TYPE.COMMA,
  [CHAR.COLON]: TOKEN_TYPE.COLON,
  [CHAR.SEMICOLON]: TOKEN_TYPE.SEMICOLON,
});