import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tokenize } from '../../../src/language/lexer/index.ts';
import { Parser, ParserError, parse, parseSource } from '../../../src/language/parser/index.ts';

const fixture = (name) => readFileSync(
  fileURLToPath(new URL(`../../fixtures/language/${name}`, import.meta.url)),
  'utf8',
);
const expression = (text) => parseSource(`let value = ${text};`).body[0].initializer;
const check = (text) => expression(`check "test" { ${text} }`);

function expectSyntaxError(source, expected, { line, column, sourceName = 'invalid.vq' } = {}) {
  assert.throws(() => parseSource(source, sourceName), (error) => {
    assert.ok(error instanceof ParserError);
    assert.equal(error.code, 'UNEXPECTED_TOKEN');
    assert.equal(error.sourceName, sourceName);
    assert.match(error.message, /Expected .*; found /);
    assert.match(error.message, new RegExp(expected));
    if (line !== undefined) assert.equal(error.location.line, line);
    if (column !== undefined) assert.equal(error.location.column, column);
    return true;
  });
}

test('empty input produces an empty Program with the EOF source span', () => {
  assert.deepEqual(parseSource(''), {
    kind: 'Program', body: [],
    span: { start: { offset: 0, line: 1, column: 1 }, end: { offset: 0, line: 1, column: 1 } },
  });
});

test('supports token streams, source strings, and reusing a Parser instance', () => {
  const tokens = tokenize('let x = 2; x = x - 1;');
  const parser = new Parser(tokens);
  assert.deepEqual(parser.parse(), parser.parse());
  assert.deepEqual(parser.parse(), parse(tokens));
  assert.deepEqual(parse(tokens), parseSource('let x = 2; x = x - 1;'));
});

test('parses declarations and assignments as separate AST statement kinds', () => {
  const [declaration, assignment] = parseSource('let item = 10; item = 20;').body;
  assert.equal(declaration.kind, 'VariableDeclaration');
  assert.equal(declaration.identifier.kind, 'Identifier');
  assert.equal(declaration.identifier.name, 'item');
  assert.equal(declaration.initializer.value, '10');
  assert.equal(assignment.kind, 'AssignmentExpression');
  assert.equal(assignment.target.name, 'item');
  assert.equal(assignment.value.value, '20');
});

test('honors multiplication before addition and groups left-associative operators', () => {
  const sum = expression('1 + 2 * 3 - 4 / 2');
  assert.equal(sum.operator, '-');
  assert.equal(sum.left.operator, '+');
  assert.equal(sum.left.right.operator, '*');
  assert.equal(sum.right.operator, '/');
  const subtraction = expression('9 - 5 - 2');
  assert.equal(subtraction.operator, '-');
  assert.equal(subtraction.left.operator, '-');
  assert.equal(subtraction.left.left.value, '9');
});

test('recognizes every comparison and equality operator', () => {
  for (const operator of ['>', '<', '>=', '<=', '==', '!=']) {
    assert.equal(expression(`a ${operator} b`).operator, operator);
  }
  const comparison = expression('1 + 2 >= 3 * 4 == false');
  assert.equal(comparison.operator, '==');
  assert.equal(comparison.left.operator, '>=');
  assert.equal(comparison.left.left.operator, '+');
  assert.equal(comparison.left.right.operator, '*');
});

test('logical AND takes precedence over OR; comparisons bind more tightly', () => {
  const ast = expression('a || b && 1 < 2');
  assert.equal(ast.kind, 'LogicalExpression');
  assert.equal(ast.operator, '||');
  assert.equal(ast.right.kind, 'LogicalExpression');
  assert.equal(ast.right.operator, '&&');
  assert.equal(ast.right.right.operator, '<');
  const orChain = expression('a || b || c');
  assert.equal(orChain.left.operator, '||');
});

test('unary NOT/minus are right-associative and parentheses override precedence', () => {
  const ast = expression('!(-2 + 3)');
  assert.equal(ast.operator, '!');
  assert.equal(ast.argument.kind, 'GroupingExpression');
  assert.equal(ast.argument.expression.operator, '+');
  assert.equal(ast.argument.expression.left.operator, '-');
  const grouped = expression('(1 + 2) * 3');
  assert.equal(grouped.operator, '*');
  assert.equal(grouped.left.kind, 'GroupingExpression');
  assert.equal(expression('!!true').argument.operator, '!');
});

test('retains exact integer digits and decoded string literals', () => {
  assert.equal(expression('90071992547409929999999').value, '90071992547409929999999');
  assert.equal(expression('"line\\nnext"').value, 'line\nnext');
  assert.equal(expression('true').value, true);
  assert.equal(expression('false').value, false);
});

test('parses if/else and while blocks with nested statements', () => {
  const program = parseSource(`
    let a = 3;
    while (a > 0) {
      if (a == 1) { print(a); } else { assert(true); }
      a = a - 1;
    }
  `);
  const loop = program.body[1];
  assert.equal(loop.kind, 'WhileStatement');
  assert.equal(loop.body.kind, 'BlockStatement');
  assert.equal(loop.body.body.length, 2);
  const branch = loop.body.body[0];
  assert.equal(branch.kind, 'IfStatement');
  assert.equal(branch.consequent.body[0].kind, 'PrintStatement');
  assert.equal(branch.alternate.body[0].kind, 'AssertStatement');
});

test('parses if without else and empty blocks', () => {
  const statement = parseSource('if (true) {} while (false) {}').body;
  assert.equal(statement[0].alternate, null);
  assert.deepEqual(statement[0].consequent.body, []);
  assert.deepEqual(statement[1].body.body, []);
});

test('parses every supported result property', () => {
  for (const property of ['id', 'status', 'findings_count', 'severity', 'evidence']) {
    const ast = expression(`result.${property}`);
    assert.equal(ast.kind, 'ResultPropertyAccess');
    assert.equal(ast.object.name, 'result');
    assert.equal(ast.property, property);
  }
});

test('parses check expressions with verifier, source, target, options and policy', () => {
  const ast = check(`
    use authentication.rate_limit;
    source "./src";
    target "http://localhost:3000";
    options { attempts: 5; languages: ["typescript", "javascript"]; }
    expect { protection_enabled: true; }
  `);
  assert.equal(ast.kind, 'SecurityCheckExpression');
  assert.equal(ast.name.value, 'test');
  assert.deepEqual(ast.items.map((item) => item.kind), [
    'UseClause', 'SourceClause', 'TargetClause', 'OptionsBlock', 'ExpectBlock',
  ]);
  const [use, source, target, options, expected] = ast.items;
  assert.equal(use.reference.kind, 'VerifierReference');
  assert.equal(use.reference.module.name, 'authentication');
  assert.equal(use.reference.verifier.name, 'rate_limit');
  assert.equal(source.path.value, './src');
  assert.equal(target.url.value, 'http://localhost:3000');
  assert.equal(options.entries[1].value.kind, 'ConfigList');
  assert.deepEqual(options.entries[1].value.elements.map(({ value }) => value), ['typescript', 'javascript']);
  assert.equal(expected.entries[0].value.value, true);
});

test('supports empty lists, mixed scalar lists, variable references and negative integers in configs', () => {
  const ast = check(`
    use code.static_analysis;
    options {
      empty: [];
      values: [-12, true, false, "text", chosen];
      limit: -90071992547409929999999;
    }
  `);
  const entries = ast.items[1].entries;
  assert.deepEqual(entries[0].value.elements, []);
  assert.deepEqual(entries[1].value.elements.map(({ kind }) => kind), [
    'UnaryExpression', 'BooleanLiteral', 'BooleanLiteral', 'StringLiteral', 'Identifier',
  ]);
  assert.equal(entries[1].value.elements[0].argument.value, '12');
  assert.equal(entries[2].value.argument.value, '90071992547409929999999');
});

test('retains duplicate clauses and keys for later semantic validation instead of silently losing them', () => {
  const ast = check('use code.static_analysis; use code.static_analysis; options { x: 1; x: 2; }');
  assert.equal(ast.items.length, 3);
  assert.equal(ast.items[2].entries.length, 2);
  assert.deepEqual(ast.items[2].entries.map((e) => e.key.name), ['x', 'x']);
});

test('real basic fixture parses with expected control-flow shape', () => {
  const ast = parseSource(fixture('valid/basic.vq'), 'basic.vq');
  assert.deepEqual(ast.body.map(({ kind }) => kind), ['VariableDeclaration', 'WhileStatement']);
  assert.deepEqual(ast.body[1].body.body.map(({ kind }) => kind), ['PrintStatement', 'AssignmentExpression']);
});

test('real security fixture parses and connects status checks to if/else', () => {
  const ast = parseSource(fixture('valid/security-check.vq'), 'security-check.vq');
  assert.equal(ast.body[1].initializer.kind, 'SecurityCheckExpression');
  assert.equal(ast.body[2].kind, 'IfStatement');
  assert.equal(ast.body[2].test.left.kind, 'ResultPropertyAccess');
  assert.equal(ast.body[2].test.left.property, 'status');
});

test('captures accurate half-open line and column spans for nested nodes', () => {
  const program = parseSource('let x = 1;\nprint(x);', 'spans.vq');
  assert.deepEqual(program.span.start, { offset: 0, line: 1, column: 1 });
  assert.deepEqual(program.span.end, { offset: 20, line: 2, column: 10 });
  assert.deepEqual(program.body[1].span.start, { offset: 11, line: 2, column: 1 });
});

test('JSON serialization preserves discriminants and locations without circular references', () => {
  const ast = parseSource('let x = check "t" { use code.static_analysis; };');
  assert.deepEqual(JSON.parse(JSON.stringify(ast)), ast);
});

test('reports missing semicolon, missing assignment value and incomplete expression', () => {
  expectSyntaxError('let x = 1', "';' after variable declaration", { line: 1, column: 10 });
  expectSyntaxError('x = ;', 'an expression', { line: 1, column: 5 });
  expectSyntaxError('let x = 1 + ;', 'an expression');
});

test('reports missing block braces, parentheses and unexpected else', () => {
  expectSyntaxError('if (true) print(1);', "'\\{' to start block");
  expectSyntaxError('while (true) {', "'\\}' to close block");
  expectSyntaxError('print(1;', "'\\)' after print expression");
  expectSyntaxError('else { print(1); }', 'a statement');
});

test('reports missing verifier parts and incomplete check expressions', () => {
  expectSyntaxError('let x = check 3 {};', 'a quoted name');
  expectSyntaxError('let x = check "x" { use code; };', 'between verifier module and name');
  expectSyntaxError('let x = check "x" { use code.; };', 'a verifier name');
  expectSyntaxError('let x = check "x" { use code.v; ', "'\\}' to close check");
  expectSyntaxError('let x = check "x" { wat foo; };', 'a check clause');
});

test('reports malformed configuration entries and list contents', () => {
  expectSyntaxError('let x = check "x" { options { a = 1; } };', "':' after configuration key");
  expectSyntaxError('let x = check "x" { options { a: [1,]; } };', 'a configuration scalar');
  expectSyntaxError('let x = check "x" { expect { a: -true; } };', "an integer after '-'");
  expectSyntaxError('let x = check "x" { options { a: [1 + 2]; } };', "'\\]' after configuration list");
  expectSyntaxError('let x = check "x" { options { a: [[1]]; } };', 'a configuration scalar');
});

test('rejects unsupported syntax without broadening the approved grammar', () => {
  expectSyntaxError('let list = [1,2];', 'an expression');
  expectSyntaxError('let x = foo.bar;', 'a supported result property');
  expectSyntaxError('{ print(1); }', 'a statement');
  expectSyntaxError('print(1, 2);', "'\\)' after print expression");
  expectSyntaxError('f();', "'=' after assignment target");
  expectSyntaxError('let a = 1; a.b = 2;', "'=' after assignment target");
});

test('syntax errors include source path and exact location for CRLF input', () => {
  expectSyntaxError('let x = 1;\r\nprint(2);\r\nassert();', 'an expression', {
    line: 3, column: 8, sourceName: 'specimen.vq',
  });
});
