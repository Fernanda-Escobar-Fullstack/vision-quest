/**
 * Hand-written lexer for the `.vq` language.
 *
 * Scans source text into {@link Token}s while tracking line and column
 * positions, skipping whitespace and comments, decoding string escapes, and
 * reporting malformed input through {@link LexerError}. The module also
 * re-exports the token types consumed by downstream stages.
 */

import { CHAR, DEFAULT_SOURCE_NAME, ERROR_CODE, ESCAPE_SEQUENCES } from "./characters.ts";
import { KEYWORDS, SINGLE_CHARACTER_TOKENS, TOKEN_TYPE } from "./tokens.ts";
import type { SourcePosition, Token, TokenType } from "./tokens.ts";

// Keeps the original public type imports compatible with other modules.
export type { SourcePosition, SourceSpan, TokenType, Token } from "./tokens.ts";

// Auxiliary functions.
function isDigit(character: string): boolean {
  return character >= "0" && character <= "9";
}

function isIdentifierStart(character: string): boolean {
  return (character >= "a" && character <= "z") ||
    (character >= "A" && character <= "Z") || character === "_";
}
function isIdentifierPart(character: string): boolean {
  return isIdentifierStart(character) || isDigit(character);
}

/**
 * Error raised when the lexer encounters invalid or unterminated input.
 *
 * Carries a stable diagnostic `code`, the `sourceName`, and the offending
 * `location` in addition to a formatted message.
 */
export class LexerError extends Error {
  readonly code: string;
  readonly sourceName: string;
  readonly location: SourcePosition;

  /**
   * Builds a lexical error with a formatted message.
   *
   * @param code Stable diagnostic code from `ERROR_CODE`.
   * @param description Human-readable explanation of the problem.
   * @param sourceName Name of the source being scanned.
   * @param location Position where the problem was detected.
   */
  constructor(code: string, description: string, sourceName: string, location: SourcePosition) {
    super(`${sourceName}:${location.line}:${location.column}: ${description}`);
    this.name = "LexerError";
    this.code = code;
    this.sourceName = sourceName;
    this.location = location;
  }
}

/**
 * Converts `.vq` source text into a flat token stream.
 *
 * A lexer instance is bound to one source string and its display name. Calling
 * {@link Lexer.tokenize} resets scanning state, so an instance can be reused.
 */
export class Lexer {
  private readonly source: string;
  private readonly sourceName: string;
  private offset = 0;
  private line = 1;
  private column = 1;

  /**
   * Creates a lexer for the given source text.
   *
   * @param source The raw source code to scan.
   * @param sourceName Display name used in diagnostics.
   */
  constructor(source: string, sourceName = DEFAULT_SOURCE_NAME) {
    this.source = source;
    this.sourceName = sourceName;
  }

  /**
   * Scans the full source and returns its tokens, ending with an EOF token.
   *
   * Scanning state is reset at the start, so repeated calls yield the same
   * result for the same source.
   *
   * @returns The token list, always terminated by a `TOKEN_TYPE.EOF` token.
   * @throws {LexerError} When the source contains an invalid character, an
   * invalid or unterminated string escape, an unterminated string literal, or
   * an unterminated block comment.
   */
  tokenize(): Token[] {
    this.offset = 0;
    this.line = 1;
    this.column = 1;

    const tokens: Token[] = [];

    while (!this.isAtEnd()) {
      const start = this.position();
      const character = this.advance();

      // Skips whitespace characters.
      if (this.isWhitespace(character)) continue;

      // Skips single-line comments.
      if (character === CHAR.SLASH && this.peek() === CHAR.SLASH) { 
        this.advance();

        while (!this.isAtEnd() && this.peek() !== CHAR.NEWLINE && this.peek() !== CHAR.CARRIAGE_RETURN) {
          this.advance();
        }
        continue;
      }
      
      // Recognizes block comments and skips them.
      if (character === CHAR.SLASH && this.peek() === CHAR.STAR) {
        this.advance();
        this.skipBlockComment(start);
        continue;
      }

      // Reads string literals.
      if (character === CHAR.DOUBLE_QUOTE) {
        tokens.push(this.readString(start));
        continue;
      }

      // Reads integer literals.
      if (isDigit(character)) {
        tokens.push(this.readInteger(start));
        continue;
      }

      // Reads identifiers and reserved words.
      if (isIdentifierStart(character)) {
        tokens.push(this.readIdentifier(start));
        continue;
      }

      // Recognizes single-character tokens and adds them to the list of tokens.
      const singleToken = SINGLE_CHARACTER_TOKENS[character];

      if (singleToken !== undefined) {
        tokens.push(this.makeToken(singleToken, start));
        continue;
      }

      // Recognizes multi-character operators and invalid characters.
      switch (character) {
        case CHAR.EQUAL:
          tokens.push(this.makeToken(this.match(CHAR.EQUAL) ? TOKEN_TYPE.EQUAL_EQUAL : TOKEN_TYPE.ASSIGN, start));
          break;

        case CHAR.BANG:
          tokens.push(this.makeToken(this.match(CHAR.EQUAL) ? TOKEN_TYPE.BANG_EQUAL : TOKEN_TYPE.BANG, start));
          break;

        case CHAR.GREATER:
          tokens.push(this.makeToken(this.match(CHAR.EQUAL) ? TOKEN_TYPE.GREATER_EQUAL : TOKEN_TYPE.GREATER, start));
          break;

        case CHAR.LESS:
          tokens.push(this.makeToken(this.match(CHAR.EQUAL) ? TOKEN_TYPE.LESS_EQUAL : TOKEN_TYPE.LESS, start));
          break;

        case CHAR.AMPERSAND:
          if (!this.match(CHAR.AMPERSAND)) {
            throw this.error(ERROR_CODE.INVALID_CHARACTER, "Unexpected '&'; use '&&' for logical AND", start);
          }
          tokens.push(this.makeToken(TOKEN_TYPE.AND_AND, start));
          break;

        case CHAR.PIPE:
          if (!this.match(CHAR.PIPE)) {
            throw this.error(ERROR_CODE.INVALID_CHARACTER, "Unexpected '|'; use '||' for logical OR", start);
          }
          tokens.push(this.makeToken(TOKEN_TYPE.OR_OR, start));
          break;

        default:
          throw this.error(ERROR_CODE.INVALID_CHARACTER, `Unexpected character ${JSON.stringify(character)}`, start);
      }
    }

    const end = this.position();
    tokens.push({ type: TOKEN_TYPE.EOF, lexeme: CHAR.EMPTY, value: null, span: { start: end, end } });

    return tokens;
  }

  // Reads a complete identifier or reserved word.
  private readIdentifier(start: SourcePosition): Token {
    while (isIdentifierPart(this.peek())) this.advance();

    const lexeme = this.source.slice(start.offset, this.offset);

    const keyword = KEYWORDS[lexeme];

    if (keyword === TOKEN_TYPE.TRUE || keyword === TOKEN_TYPE.FALSE) {
      return this.makeToken(keyword, start, keyword === TOKEN_TYPE.TRUE);
    }

    return this.makeToken(keyword ?? TOKEN_TYPE.IDENTIFIER, start);
  }

  // Reads an integer (numbers) and preserves its original digits.
  private readInteger(start: SourcePosition): Token {
    while (isDigit(this.peek())) this.advance();

    const lexeme = this.source.slice(start.offset, this.offset);

    return this.makeToken(TOKEN_TYPE.INTEGER, start, lexeme);
  }

  // Reads a string and processes escape characters.
  private readString(start: SourcePosition): Token {
    let value = CHAR.EMPTY;

    while (!this.isAtEnd()) {
      const character = this.peek();

      // Handles the closing double quote of the string.
      if (character === CHAR.DOUBLE_QUOTE) {
        this.advance();
        return this.makeToken(TOKEN_TYPE.STRING, start, value);
      }

      // Handles line breaks and unterminated strings.
      if (character === CHAR.NEWLINE || character === CHAR.CARRIAGE_RETURN) {
        throw this.error(ERROR_CODE.UNTERMINATED_STRING, "Unterminated string literal before line break", start);
      }

      // Handles escape sequences within the string like \n or \t.
      if (character === CHAR.BACKSLASH) {
        const escapeStart = this.position();
        this.advance();

        if (this.isAtEnd() || this.peek() === CHAR.NEWLINE || this.peek() === CHAR.CARRIAGE_RETURN) {
          throw this.error(ERROR_CODE.UNTERMINATED_STRING, "Unterminated string escape sequence", start);
        }

        const escaped = this.advance();
        const decoded = ESCAPE_SEQUENCES[escaped];

        if (decoded === undefined) {
          throw this.error(ERROR_CODE.INVALID_ESCAPE, `Invalid escape sequence \\${escaped}`, escapeStart);
        }

        value += decoded;
        continue;
      }

      value += this.advance();
    }

    throw this.error(ERROR_CODE.UNTERMINATED_STRING, "Unterminated string literal at end of file", start);
  }

  // Skips a block comment until its closing symbol.
  private skipBlockComment(start: SourcePosition): void {
    while (!this.isAtEnd()) {
      if (this.peek() === CHAR.STAR && this.peekNext() === CHAR.SLASH) {
        this.advance();
        this.advance();
        return;
      }

      this.advance();
    }

    throw this.error(ERROR_CODE.UNTERMINATED_COMMENT, "Unterminated block comment", start);
  }

  // Creates a token with its type, value, and position.
  private makeToken(type: TokenType, start: SourcePosition, value: Token["value"] = null): Token {
    return {
      type,
      lexeme: this.source.slice(start.offset, this.offset),
      value,
      span: { start, end: this.position() },
    };
  }

  // Creates a lexical error at a specific position.
  private error(code: string, message: string, start: SourcePosition): LexerError {
    return new LexerError(code, message, this.sourceName, start);
  }

  // Returns the current position in the source code.
  private position(): SourcePosition {
    return { offset: this.offset, line: this.line, column: this.column };
  }

  // Checks if the scanner reached the end of the source.
  private isAtEnd(): boolean {
    return this.offset >= this.source.length;
  }

  // Returns the current character without consuming it.
  private peek(): string {
    return this.source[this.offset] ?? CHAR.EMPTY;
  }

  // Returns the next character without consuming it.
  private peekNext(): string {
    return this.source[this.offset + 1] ?? CHAR.EMPTY;
  }

  // Consumes the next character if it matches the expected one.
  private match(expected: string): boolean {
    if (this.peek() !== expected) return false;

    this.advance();
    return true;
  }

  // Checks if a character is whitespace.
  private isWhitespace(character: string): boolean {
    return character === CHAR.SPACE || character === CHAR.TAB || character === CHAR.NEWLINE ||
      character === CHAR.CARRIAGE_RETURN || character === CHAR.VERTICAL_TAB || character === CHAR.FORM_FEED;
  }

  // Moves forward and updates the line and column position.
  private advance(): string {
    const character = this.source[this.offset] ?? CHAR.EMPTY;
    this.offset += 1;

    // Handles Windows line endings as one line break.
    if (character === CHAR.CARRIAGE_RETURN) {
      if (this.peek() === CHAR.NEWLINE) this.offset += 1;
      this.line += 1;
      this.column = 1;
      return CHAR.NEWLINE;
    }

    if (character === CHAR.NEWLINE) {
      this.line += 1;
      this.column = 1;
      return CHAR.NEWLINE;
    }

    this.column += 1;
    return character;
  }
}

/**
 * Convenience wrapper that tokenizes source text in a single call.
 *
 * @param source The raw source code to scan.
 * @param sourceName Display name used in diagnostics.
 * @returns The token list, always terminated by an EOF token.
 * @throws {LexerError} For the same malformed input cases as
 * {@link Lexer.tokenize}.
 */
export function tokenize(source: string, sourceName = DEFAULT_SOURCE_NAME): Token[] {
  return new Lexer(source, sourceName).tokenize();
}
