import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { parseSource } from '../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../src/language/semantic/index.ts';
import { Interpreter } from '../src/language/interpreter/Interpreter.ts';
import { Optimizer } from '../src/language/optimizer/index.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';

const sourceName = 'examples/constant-optimization.vq';
const source = await readFile(new URL('../examples/constant-optimization.vq', import.meta.url), 'utf8');
const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const original = parseSource(source, sourceName);
const optimized = new Optimizer(analyzer).optimize(original);
const before = await new Interpreter(analyzer).run(original, sourceName);
const after = await new Interpreter(analyzer).run(optimized, sourceName);
assert.deepEqual(after.output, before.output);
assert.deepEqual(after, before);
assert.equal(optimized.body[2].initializer.value, '6');
assert.equal(optimized.body[4].argument.value, '20');
console.log('Before:', JSON.stringify(original.body[2].initializer, null, 2));
console.log('After:', JSON.stringify(optimized.body[2].initializer, null, 2));
console.log('Output:', after.output.join(', '));
// Count AST nodes without treating execution metadata as extra expressions.
function nodeCount(node) {
  if (Array.isArray(node)) return node.reduce((total, item) => total + nodeCount(item), 0);
  if (node === null || typeof node !== 'object' || typeof node.kind !== 'string') return 0;
  return 1 + Object.entries(node).filter(([key]) => key !== 'evaluation' && key !== 'span')
    .reduce((total, [, child]) => total + nodeCount(child), 0);
}
console.log(`AST nodes: ${nodeCount(original)} -> ${nodeCount(optimized)}`);
console.log(`Logical execution steps: ${before.steps} -> ${after.steps}`);
