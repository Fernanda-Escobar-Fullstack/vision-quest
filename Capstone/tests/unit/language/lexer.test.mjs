
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tokenize, Lexer, LexerError } from '../../../src/language/lexer/index.ts';

// Defines expected error codes used by the tests.
const ERROR_CODE = Object.freeze({
  INVALID_CHARACTER: 'INVALID_CHARACTER',
  UNTERMINATED_STRING: 'UNTERMINATED_STRING',
  INVALID_ESCAPE: 'INVALID_ESCAPE',
  UNTERMINATED_COMMENT: 'UNTERMINATED_COMMENT',
});

const EOF = 'EOF';

// Returns only the token types from the source code.
const typeNames = (source) =>
  tokenize(source).map((token) => token.type);

// Reads a test fixture from the language directory.
const fixture = (name) => readFileSync(
  fileURLToPath(new URL(`../../fixtures/language/${name}`, import.meta.url)),
  'utf8',
);

// Checks lexical errors and their source locations.
const expectLexerError = (source, {
  code,
  column,
  line = 1,
  offset,
  sourceName,
}) => {
  assert.throws(
    () => tokenize(source, sourceName),
    (error) => {
      assert.ok(error instanceof LexerError);
      assert.equal(error.code, code);
      assert.equal(error.location.line, line);
      assert.equal(error.location.column, column);

      if (offset !== undefined) {
        assert.equal(error.location.offset, offset);
      }

      if (sourceName !== undefined) {
        assert.equal(error.sourceName, sourceName);
        assert.match(
          error.message,
          new RegExp(`${sourceName.replace(/\./g, '\\.')}:${line}:${column}`)
        );
      }

      return true;
    }
  );
};

// Checks reserved words and boolean literals.
test('recognizes every keyword and boolean literal', () => {
  assert.deepEqual(typeNames(
    'let if else while print assert check use source target options expect true false'
  ), [
    'LET', 'IF', 'ELSE', 'WHILE', 'PRINT', 'ASSERT',
    'CHECK', 'USE', 'SOURCE', 'TARGET', 'OPTIONS',
    'EXPECT', 'TRUE', 'FALSE', EOF,
  ]);

  const tokens = tokenize('true false');
  assert.equal(tokens[0].value, true);
  assert.equal(tokens[1].value, false);
});

// Checks arithmetic, assignment, comparison, and logical operators.
test('recognizes arithmetic, assignment, comparisons, and logical operators', () => {
  assert.deepEqual(typeNames('= + - * / > < >= <= == != ! && ||'), [
    'ASSIGN', 'PLUS', 'MINUS', 'STAR', 'SLASH',
    'GREATER', 'LESS', 'GREATER_EQUAL', 'LESS_EQUAL',
    'EQUAL_EQUAL', 'BANG_EQUAL', 'BANG',
    'AND_AND', 'OR_OR', EOF,
  ]);
});

// Checks punctuation used by the Vision Quest grammar.
test('recognizes punctuation required by the .vq grammar', () => {
  assert.deepEqual(typeNames('(){}[].,:;'), [
    'LEFT_PAREN', 'RIGHT_PAREN',
    'LEFT_BRACE', 'RIGHT_BRACE',
    'LEFT_BRACKET', 'RIGHT_BRACKET',
    'DOT', 'COMMA', 'COLON', 'SEMICOLON', EOF,
  ]);
});

// Checks identifier, integer, and escaped string values.
test('recognizes integer, escaped string, and identifier values', () => {
  const tokens = tokenize('let user_2 = 42; print("line\\n\\\"two\\\"");');

  assert.equal(tokens[1].lexeme, 'user_2');
  assert.equal(tokens[3].value, '42');
  assert.equal(tokens[7].value, 'line\n"two"');
});

// Checks verifier references and result properties.
test('recognizes verifier references as identifier-dot-identifier', () => {
  const tokens = tokenize('use authentication.rate_limit; print(result.status);');

  assert.deepEqual(tokens.map((token) => token.type), [
    'USE', 'IDENTIFIER', 'DOT', 'IDENTIFIER',
    'SEMICOLON', 'PRINT', 'LEFT_PAREN',
    'IDENTIFIER', 'DOT', 'IDENTIFIER',
    'RIGHT_PAREN', 'SEMICOLON', EOF,
  ]);

  assert.equal(tokens[3].lexeme, 'rate_limit');
});

// Checks configuration lists and negative integer syntax.
test('recognizes config lists, negative numbers as unary minus plus integer', () => {
  assert.deepEqual(typeNames(
    'languages: ["typescript", "javascript"]; let n = -5;'
  ), [
    'IDENTIFIER', 'COLON', 'LEFT_BRACKET',
    'STRING', 'COMMA', 'STRING',
    'RIGHT_BRACKET', 'SEMICOLON',
    'LET', 'IDENTIFIER', 'ASSIGN',
    'MINUS', 'INTEGER', 'SEMICOLON', EOF,
  ]);
});

// Checks whitespace, comments, and Windows line endings.
test('skips whitespace and both comment styles, including multiline CRLF', () => {
  const tokens = tokenize(
    ' // comment\r\nlet x = 1; /* first\r\nsecond */\r\nprint(x);'
  );

  assert.deepEqual(tokens.map((token) => token.type), [
    'LET', 'IDENTIFIER', 'ASSIGN',
    'INTEGER', 'SEMICOLON',
    'PRINT', 'LEFT_PAREN', 'IDENTIFIER',
    'RIGHT_PAREN', 'SEMICOLON', EOF,
  ]);

  assert.deepEqual(tokens[0].span.start, {
    offset: 13,
    line: 2,
    column: 1,
  });

  assert.equal(tokens[5].span.start.line, 4);
});

// Checks that comment symbols inside strings remain text.
test('does not misinterpret comment markers inside strings', () => {
  const tokens = tokenize('"https://example.test/a/*b*/"');

  assert.equal(tokens[0].value, 'https://example.test/a/*b*/');
});

// Checks tokenization using a valid language fixture.
test('produces the expected token sequence for a valid .vq fixture', () => {
  const tokens = tokenize(fixture('valid/basic.vq'), 'basic.vq');

  assert.deepEqual(tokens.map((token) => token.type), [
    'LET', 'IDENTIFIER', 'ASSIGN', 'INTEGER',
    'SEMICOLON', 'WHILE', 'LEFT_PAREN',
    'IDENTIFIER', 'GREATER', 'INTEGER',
    'RIGHT_PAREN', 'LEFT_BRACE',
    'PRINT', 'LEFT_PAREN', 'IDENTIFIER',
    'RIGHT_PAREN', 'SEMICOLON',
    'IDENTIFIER', 'ASSIGN', 'IDENTIFIER',
    'MINUS', 'INTEGER', 'SEMICOLON',
    'RIGHT_BRACE', EOF,
  ]);
});

// Checks security syntax without executing security operations.
test('tokenizes a realistic security check fixture without running it', () => {
  const tokens = tokenize(fixture('valid/security-check.vq'));

  assert.equal(tokens[0].type, 'LET');
  assert.ok(tokens.some((token) => token.type === 'CHECK'));
  assert.ok(tokens.some((token) => token.type === 'EXPECT'));
  assert.ok(tokens.some((token) => token.type === 'LEFT_BRACKET'));
  assert.equal(tokens.at(-1).type, EOF);
});

// Checks invalid characters and their source locations.
test('reports invalid characters with filename, line and column', () => {
  expectLexerError(fixture('invalid/invalid-character.vq'), {
    code: ERROR_CODE.INVALID_CHARACTER,
    sourceName: 'invalid-character.vq',
    line: 2,
    column: 1,
    offset: 11,
  });
});

// Checks unsupported single-character logical operators.
test('reports lone & and | as invalid operators', () => {
  for (const operator of ['&', '|']) {
    expectLexerError(`a ${operator} b`, {
      code: ERROR_CODE.INVALID_CHARACTER,
      column: 3,
    });
  }
});

// Checks strings without closing quotation marks.
test('reports unterminated strings at their opening quote', () => {
  expectLexerError('let x = "oops', {
    code: ERROR_CODE.UNTERMINATED_STRING,
    column: 9,
  });

  expectLexerError('"bad\nnewline"', {
    code: ERROR_CODE.UNTERMINATED_STRING,
    column: 1,
  });
});

// Checks invalid escape sequences.
test('reports invalid escape sequences at the backslash', () => {
  expectLexerError('"oops\\q"', {
    code: ERROR_CODE.INVALID_ESCAPE,
    column: 6,
  });
});

// Checks block comments without a closing delimiter.
test('reports unclosed block comments at the opening slash', () => {
  expectLexerError('let x=1; /* never closed', {
    code: ERROR_CODE.UNTERMINATED_COMMENT,
    column: 10,
  });
});

// Checks that large integer literals preserve their digits.
test('preserves large integer literals exactly without imposing a runtime range', () => {
  const tokens = tokenize('90071992547409929999999');

  assert.equal(tokens[0].type, 'INTEGER');
  assert.equal(tokens[0].value, '90071992547409929999999');
});

// Checks that empty input still produces an EOF token.
test('empty input still emits EOF with the correct location', () => {
  assert.deepEqual(tokenize(''), [{
    type: EOF,
    lexeme: '',
    value: null,
    span: {
      start: { offset: 0, line: 1, column: 1 },
      end: { offset: 0, line: 1, column: 1 },
    },
  }]);
});

// Checks that the same lexer instance can tokenize repeatedly.
test('Lexer.tokenize() returns the same result on repeated calls', () => {
  const lexer = new Lexer('print(1);');

  assert.deepEqual(lexer.tokenize(), lexer.tokenize());
});
