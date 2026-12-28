/**
 * Recursive-descent parser for the `.vq` language.
 *
 * Consumes a token stream from the lexer and builds the AST defined in
 * `../ast`, applying the language's operator precedence and enforcing the
 * accepted statement and security-check grammar. Malformed input is reported
 * through {@link ParserError}.
 */

import { TOKEN_TYPE } from "../lexer/tokens.ts";
import type { Token, TokenType } from "../lexer/tokens.ts";
import { DEFAULT_SOURCE_NAME } from "../lexer/characters.ts";
import { RESULT_PROPERTIES } from "../ast/expressions.ts";
import { spanBetween } from "../ast/spans.ts";
import type {
  Program, Statement, ImportStatement, Expression, BlockStatement, IfStatement,
  WhileStatement, PrintStatement, AssertStatement, VariableDeclaration,
  AssignmentExpression, Identifier, IntegerLiteral, BooleanLiteral,
  StringLiteral, BinaryExpression, BinaryOperator, LogicalExpression,
  LogicalOperator, UnaryExpression, UnaryOperator, ResultPropertyAccess,
  ResultProperty, GroupingExpression, SecurityCheckExpression, CheckItem,
  VerifierReference, UseClause, SourceClause, TargetClause, OptionsBlock,
  ExpectBlock, ConfigEntry, ConfigValue, ConfigScalar, ConfigList,
} from "../ast/index.ts";
import { ParserError } from "./ParserError.ts";

/**
 * Turns a token stream into a {@link Program} AST.
 *
 * Statements are recognized and delegated to specialized parsing methods,
 * with expressions parsed using the precedence chain from logical OR down to
 * unary and primary expressions.
 */
export class Parser {
  private current = 0;
  private readonly tokens: readonly Token[];
  private readonly sourceName: string;

  /**
   * Creates a parser over an already-lexed token stream.
   *
   * @param tokens Tokens to parse. Must be non-empty and end with an EOF token.
   * @param sourceName Display name used in diagnostics.
   * @throws {Error} When the token stream is empty or does not end with EOF.
   */
  constructor(tokens: readonly Token[], sourceName = DEFAULT_SOURCE_NAME) {

    // Verify that the token stream is terminated by an EOF token, as required by the parser.
    if (tokens.length === 0 || tokens[tokens.length - 1]?.type !== TOKEN_TYPE.EOF) {
      throw new Error("Parser requires a token stream terminated by EOF");
    }

    this.tokens = tokens;
    this.sourceName = sourceName;
  }

  /**
   * Parses the entire token stream into a program.
   *
   * Parsing state is reset at the start, so the method can be called again on
   * the same instance.
   *
   * @returns The parsed program, spanning its first through last statement.
   * @throws {ParserError} When a statement or expression does not match the
   * grammar.
   */
  parse(): Program {
    this.current = 0;
    const body: Statement[] = [];

    // While there are more tokens to process, parse statements and add them to the program body.
    while (!this.isAtEnd()) {
      if (this.match(TOKEN_TYPE.IMPORT)) body.push(this.parseImport(this.previous()));
      else body.push(this.parseStatement());
    }
    const first = body[0] ?? this.peek();
    const last = body[body.length - 1] ?? this.peek();
    return { kind: "Program", body, span: spanBetween(first, last) };
  }

  // Recognizes what type of statement is next in the token stream and delegates to the appropriate parsing method.
  private parseStatement(): Statement {
    if (this.match(TOKEN_TYPE.LET)) return this.parseVariableDeclaration(this.previous());
    if (this.match(TOKEN_TYPE.IF)) return this.parseIf(this.previous());
    if (this.match(TOKEN_TYPE.WHILE)) return this.parseWhile(this.previous());
    if (this.match(TOKEN_TYPE.PRINT)) return this.parsePrint(this.previous());
    if (this.match(TOKEN_TYPE.ASSERT)) return this.parseAssert(this.previous());
    if (this.check(TOKEN_TYPE.IDENTIFIER)) return this.parseAssignment();
    throw this.error("a statement (let, assignment, if, while, print or assert)");
  }

  // Parses a top-level import whose dependency will be resolved before execution.
  private parseImport(start: Token): ImportStatement {
    const path = this.string(this.consume(TOKEN_TYPE.STRING, "a quoted path after import"));
    const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after import path");
    return { kind: "ImportStatement", path, span: spanBetween(start, end) };
  }

  // Parses a variable declaration statement, which consists of the 'let' keyword, an identifier, an assignment operator, an initializer expression, and a semicolon.
  private parseVariableDeclaration(start: Token): VariableDeclaration {
    const identifier = this.parseIdentifier("a variable name after 'let'");
    this.consume(TOKEN_TYPE.ASSIGN, "'=' after variable name");
    const initializer = this.parseExpression();
    const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after variable declaration");
    return { kind: "VariableDeclaration", identifier, initializer, span: spanBetween(start, end) };
  }

  // Modifies a variable's value by parsing an assignment expression, which consists of an identifier, an assignment operator, an expression, and a semicolon.
  private parseAssignment(): AssignmentExpression {
    const target = this.parseIdentifier("an assignment target");
    this.consume(TOKEN_TYPE.ASSIGN, "'=' after assignment target");
    const value = this.parseExpression();
    const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after assignment");
    return { kind: "AssignmentExpression", target, value, span: spanBetween(target, end) };
  }

  // Parses an if statement, which consists of the 'if' keyword, a condition in parentheses, a then block, and an optional else block.
  private parseIf(start: Token): IfStatement {
    this.consume(TOKEN_TYPE.LEFT_PAREN, "'(' after 'if'");
    const test = this.parseExpression();
    this.consume(TOKEN_TYPE.RIGHT_PAREN, "')' after if condition");
    const consequent = this.parseBlock();
    const alternate = this.match(TOKEN_TYPE.ELSE) ? this.parseBlock() : null;
    return {
      kind: "IfStatement", test, consequent, alternate,
      span: spanBetween(start, alternate ?? consequent),
    };
  }

  // Parses a while statement, which consists of the 'while' keyword, a condition in parentheses, and a body block.
  private parseWhile(start: Token): WhileStatement {
    this.consume(TOKEN_TYPE.LEFT_PAREN, "'(' after 'while'");
    const test = this.parseExpression();
    this.consume(TOKEN_TYPE.RIGHT_PAREN, "')' after while condition");
    const body = this.parseBlock();
    return { kind: "WhileStatement", test, body, span: spanBetween(start, body) };
  }

  // Parses a block of statements enclosed in braces, which is used as the body of control flow statements like if and while.
  private parseBlock(): BlockStatement {
    const open = this.consume(TOKEN_TYPE.LEFT_BRACE, "'{' to start block");
    const body: Statement[] = [];
    while (!this.check(TOKEN_TYPE.RIGHT_BRACE) && !this.isAtEnd()) {
      body.push(this.parseStatement());
    }
    const close = this.consume(TOKEN_TYPE.RIGHT_BRACE, "'}' to close block");
    return { kind: "BlockStatement", body, span: spanBetween(open, close) };
  }

  // Parses a print statement, which consists of the 'print' keyword, an expression in parentheses, and a semicolon.
  private parsePrint(start: Token): PrintStatement {
    const argument = this.parseParenthesizedArgument("print");
    const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after print statement");
    return { kind: "PrintStatement", argument, span: spanBetween(start, end) };
  }

  // Parses an assert statement, which consists of the 'assert' keyword, an expression in parentheses, and a semicolon.
  private parseAssert(start: Token): AssertStatement {
    const argument = this.parseParenthesizedArgument("assert");
    const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after assert statement");
    return { kind: "AssertStatement", argument, span: spanBetween(start, end) };
  }

  // Parses an expression enclosed in parentheses, which is used in print and assert statements.
  private parseParenthesizedArgument(keyword: string): Expression {
    this.consume(TOKEN_TYPE.LEFT_PAREN, `'(' after '${keyword}'`);
    const argument = this.parseExpression();
    this.consume(TOKEN_TYPE.RIGHT_PAREN, `')' after ${keyword} expression`);
    return argument;
  }

  // Parses an expression, which can be a literal, identifier, security check, or a parenthesized expression.
  private parseExpression(): Expression {
    return this.parseLogicalOr();
  }

  // Precedence: OR, AND, equality, comparison, additive, multiplicative, unary.
  private parseLogicalOr(): Expression {
    let left = this.parseLogicalAnd();
    while (this.match(TOKEN_TYPE.OR_OR)) {
      const operator = this.previous().lexeme as LogicalOperator;
      const right = this.parseLogicalAnd();
      left = this.logical(operator, left, right);
    }
    return left;
  }

  private parseLogicalAnd(): Expression {
    let left = this.parseEquality();
    while (this.match(TOKEN_TYPE.AND_AND)) {
      const operator = this.previous().lexeme as LogicalOperator;
      const right = this.parseEquality();
      left = this.logical(operator, left, right);
    }
    return left;
  }

  private parseEquality(): Expression {
    let left = this.parseComparison();
    while (this.match(TOKEN_TYPE.EQUAL_EQUAL, TOKEN_TYPE.BANG_EQUAL)) {
      const operator = this.previous().lexeme as BinaryOperator;
      const right = this.parseComparison();
      left = this.binary(operator, left, right);
    }
    return left;
  }

  private parseComparison(): Expression {
    let left = this.parseAddition();
    while (this.match(TOKEN_TYPE.GREATER, TOKEN_TYPE.GREATER_EQUAL, TOKEN_TYPE.LESS, TOKEN_TYPE.LESS_EQUAL)) {
      const operator = this.previous().lexeme as BinaryOperator;
      const right = this.parseAddition();
      left = this.binary(operator, left, right);
    }
    return left;
  }

  private parseAddition(): Expression {
    let left = this.parseMultiplication();
    while (this.match(TOKEN_TYPE.PLUS, TOKEN_TYPE.MINUS)) {
      const operator = this.previous().lexeme as BinaryOperator;
      const right = this.parseMultiplication();
      left = this.binary(operator, left, right);
    }
    return left;
  }

  private parseMultiplication(): Expression {
    let left = this.parseUnary();
    while (this.match(TOKEN_TYPE.STAR, TOKEN_TYPE.SLASH)) {
      const operator = this.previous().lexeme as BinaryOperator;
      const right = this.parseUnary();
      left = this.binary(operator, left, right);
    }
    return left;
  }

  private parseUnary(): Expression {
    if (this.match(TOKEN_TYPE.BANG, TOKEN_TYPE.MINUS)) {
      const start = this.previous();
      const argument = this.parseUnary();
      return {
        kind: "UnaryExpression", operator: start.lexeme as UnaryOperator,
        argument, span: spanBetween(start, argument),
      };
    }
    return this.parsePrimary();
  }

  // Parses a primary expression, which can be a literal, identifier, security check, or a parenthesized expression.
  private parsePrimary(): Expression {
    if (this.match(TOKEN_TYPE.INTEGER)) return this.integer(this.previous());
    if (this.match(TOKEN_TYPE.TRUE, TOKEN_TYPE.FALSE)) return this.boolean(this.previous());
    if (this.match(TOKEN_TYPE.STRING)) return this.string(this.previous());
    if (this.match(TOKEN_TYPE.CHECK)) return this.parseSecurityCheck(this.previous());
    if (this.match(TOKEN_TYPE.IDENTIFIER)) {
      const object = this.identifier(this.previous());
      if (!this.match(TOKEN_TYPE.DOT)) return object;
      const property = this.parseIdentifier("a result property after '.'");
      if (!RESULT_PROPERTIES.some((name) => name === property.name)) {
        throw new ParserError(`a supported result property (${RESULT_PROPERTIES.join(", ")})`,
          this.previous(), this.sourceName);
      }
      return {
        kind: "ResultPropertyAccess", object, property: property.name as ResultProperty,
        span: spanBetween(object, property),
      } satisfies ResultPropertyAccess;
    }
    if (this.match(TOKEN_TYPE.LEFT_PAREN)) {
      const open = this.previous();
      const expression = this.parseExpression();
      const close = this.consume(TOKEN_TYPE.RIGHT_PAREN, "')' after grouped expression");
      return { kind: "GroupingExpression", expression, span: spanBetween(open, close) } satisfies GroupingExpression;
    }
    throw this.error("an expression (literal, identifier, check or parenthesized expression)");
  }

  // Parses a security check expression, which consists of the 'check' keyword, a quoted name, and a block of check items enclosed in braces.
  private parseSecurityCheck(start: Token): SecurityCheckExpression {
    const nameToken = this.consume(TOKEN_TYPE.STRING, 'a quoted name after "check"');
    const name = this.string(nameToken);
    this.consume(TOKEN_TYPE.LEFT_BRACE, "'{' after check name");
    const items: CheckItem[] = [];
    while (!this.check(TOKEN_TYPE.RIGHT_BRACE) && !this.isAtEnd()) {
      items.push(this.parseCheckItem());
    }
    const close = this.consume(TOKEN_TYPE.RIGHT_BRACE, "'}' to close check");
    return { kind: "SecurityCheckExpression", name, items, span: spanBetween(start, close) };
  }

  // Parses a check item, which can be a use clause, source clause, target clause, options block, or expect block.
  private parseCheckItem(): CheckItem {
    if (this.match(TOKEN_TYPE.USE)) {
      const start = this.previous();
      const module = this.parseIdentifier("a verifier module after 'use'");
      this.consume(TOKEN_TYPE.DOT, "'.' between verifier module and name");
      const verifier = this.parseIdentifier("a verifier name after '.'");
      const reference: VerifierReference = {
        kind: "VerifierReference", module, verifier, span: spanBetween(module, verifier),
      };
      const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after verifier reference");
      return { kind: "UseClause", reference, span: spanBetween(start, end) } satisfies UseClause;
    }
    if (this.match(TOKEN_TYPE.SOURCE)) {
      const start = this.previous();
      const path = this.string(this.consume(TOKEN_TYPE.STRING, "a quoted source path"));
      const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after source path");
      return { kind: "SourceClause", path, span: spanBetween(start, end) } satisfies SourceClause;
    }
    if (this.match(TOKEN_TYPE.TARGET)) {
      const start = this.previous();
      const url = this.string(this.consume(TOKEN_TYPE.STRING, "a quoted target URL"));
      const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after target URL");
      return { kind: "TargetClause", url, span: spanBetween(start, end) } satisfies TargetClause;
    }
    if (this.match(TOKEN_TYPE.OPTIONS)) return this.parseConfigBlock(this.previous(), "OptionsBlock");
    if (this.match(TOKEN_TYPE.EXPECT)) return this.parseConfigBlock(this.previous(), "ExpectBlock");
    throw this.error("a check clause (use, source, target, options or expect)");
  }

  // Parses a configuration block, which can be either an options block or an expect block, consisting of a series of configuration entries enclosed in braces.
  private parseConfigBlock(start: Token, kind: "OptionsBlock"): OptionsBlock;
  private parseConfigBlock(start: Token, kind: "ExpectBlock"): ExpectBlock;
  private parseConfigBlock(start: Token, kind: "OptionsBlock" | "ExpectBlock"): OptionsBlock | ExpectBlock {
    this.consume(TOKEN_TYPE.LEFT_BRACE, "'{' to start configuration block");
    const entries: ConfigEntry[] = [];
    while (!this.check(TOKEN_TYPE.RIGHT_BRACE) && !this.isAtEnd()) {
      entries.push(this.parseConfigEntry());
    }
    const close = this.consume(TOKEN_TYPE.RIGHT_BRACE, "'}' to close configuration block");
    return { kind, entries, span: spanBetween(start, close) };
  }

  // Parses a configuration entry, which consists of a key, a colon, a value, and a semicolon.
  private parseConfigEntry(): ConfigEntry {
    const key = this.parseIdentifier("a configuration key");
    this.consume(TOKEN_TYPE.COLON, "':' after configuration key");
    const value = this.parseConfigValue();
    const end = this.consume(TOKEN_TYPE.SEMICOLON, "';' after configuration value");
    return { kind: "ConfigEntry", key, value, span: spanBetween(key, end) };
  }

  // Parses a configuration value, which can be either a scalar or a list of scalars enclosed in brackets.
  private parseConfigValue(): ConfigValue {
    if (!this.match(TOKEN_TYPE.LEFT_BRACKET)) return this.parseConfigScalar();
    const open = this.previous();
    const elements: ConfigScalar[] = [];
    if (!this.check(TOKEN_TYPE.RIGHT_BRACKET)) {
      elements.push(this.parseConfigScalar());
      while (this.match(TOKEN_TYPE.COMMA)) elements.push(this.parseConfigScalar());
    }
    const close = this.consume(TOKEN_TYPE.RIGHT_BRACKET, "']' after configuration list");
    return { kind: "ConfigList", elements, span: spanBetween(open, close) } satisfies ConfigList;
  }

  // Parses a configuration scalar, which can be an integer, boolean, string, identifier, or a negative integer.
  private parseConfigScalar(): ConfigScalar {
    if (this.match(TOKEN_TYPE.MINUS)) {
      const minus = this.previous();
      const integer = this.integer(this.consume(TOKEN_TYPE.INTEGER, "an integer after '-' in configuration"));
      return {
        kind: "UnaryExpression", operator: "-", argument: integer,
        span: spanBetween(minus, integer),
      } satisfies UnaryExpression;
    }
    if (this.match(TOKEN_TYPE.INTEGER)) return this.integer(this.previous());
    if (this.match(TOKEN_TYPE.TRUE, TOKEN_TYPE.FALSE)) return this.boolean(this.previous());
    if (this.match(TOKEN_TYPE.STRING)) return this.string(this.previous());
    if (this.match(TOKEN_TYPE.IDENTIFIER)) return this.identifier(this.previous());
    throw this.error("a configuration scalar (integer, boolean, string or identifier)");
  }

  private parseIdentifier(expected: string): Identifier {
    return this.identifier(this.consume(TOKEN_TYPE.IDENTIFIER, expected));
  }

  private identifier(token: Token): Identifier {
    return { kind: "Identifier", name: token.lexeme, span: token.span };
  }

  private integer(token: Token): IntegerLiteral {
    return { kind: "IntegerLiteral", value: token.lexeme, span: token.span };
  }

  private boolean(token: Token): BooleanLiteral {
    return { kind: "BooleanLiteral", value: token.type === TOKEN_TYPE.TRUE, span: token.span };
  }

  private string(token: Token): StringLiteral {
    return { kind: "StringLiteral", value: token.value as string, span: token.span };
  }

  private binary(operator: BinaryOperator, left: Expression, right: Expression): BinaryExpression {
    return { kind: "BinaryExpression", operator, left, right, span: spanBetween(left, right) };
  }

  private logical(operator: LogicalOperator, left: Expression, right: Expression): LogicalExpression {
    return { kind: "LogicalExpression", operator, left, right, span: spanBetween(left, right) };
  }

  private match(...types: TokenType[]): boolean {
    for (const type of types) {
      if (this.check(type)) { this.advance(); return true; }
    }
    return false;
  }

  private consume(type: TokenType, expected: string): Token {
    if (this.check(type)) return this.advance();
    throw this.error(expected);
  }

  private check(type: TokenType): boolean {
    return this.peek().type === type;
  }

  private advance(): Token {
    if (!this.isAtEnd()) this.current += 1;
    return this.previous();
  }

  private isAtEnd(): boolean {
    return this.peek().type === TOKEN_TYPE.EOF;
  }

  private peek(): Token {
    return this.tokens[this.current] ?? this.tokens[this.tokens.length - 1]!;
  }

  private previous(): Token {
    return this.tokens[this.current - 1]!;
  }

  private error(expected: string): ParserError {
    return new ParserError(expected, this.peek(), this.sourceName);
  }
}
