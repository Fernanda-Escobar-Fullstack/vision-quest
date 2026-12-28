import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { parseSource } from '../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../src/language/semantic/index.ts';
import { Interpreter } from '../src/language/interpreter/Interpreter.ts';
import { Optimizer } from '../src/language/optimizer/index.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';

const sourceName = 'examples/mathematical-demo.vq';
const source = await readFile(new URL('../examples/mathematical-demo.vq', import.meta.url), 'utf8');
const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const original = parseSource(source, sourceName);
const optimized = new Optimizer(analyzer).optimize(original);
const before = await new Interpreter(analyzer).run(original, sourceName);
const after = await new Interpreter(analyzer).run(optimized, sourceName);
assert.deepEqual(after, before, 'Optimization must preserve the complete interpreter result');

const initializer = program => {
  const declaration = program.body.find(node => node.kind === 'VariableDeclaration' && node.identifier.name === 'pointsPerRound');
  assert.ok(declaration, 'The demo must declare pointsPerRound');
  return declaration.initializer;
};

// Render only this demo's expression nodes, retaining every binary grouping.
function expression(node) {
  switch (node.kind) {
    case 'IntegerLiteral': return node.value;
    case 'Identifier': return node.name;
    case 'GroupingExpression': return expression(node.expression);
    case 'BinaryExpression': return `(${expression(node.left)} ${node.operator} ${expression(node.right)})`;
    default: throw new Error(`Unsupported demo expression: ${node.kind}`);
  }
}

console.log(`File: ${sourceName}`);
console.log(`BEFORE: ${expression(initializer(original))}`);
console.log(`AFTER:  ${expression(initializer(optimized))}`);
console.log(`Original output:  ${before.output.join(', ')}`);
console.log(`Optimized output: ${after.output.join(', ')}`);
console.log('MATCH: output, variables, trace, and logical execution budget.');
