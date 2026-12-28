import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { parseSource } from '../src/language/parser/index.ts';
import { SemanticAnalyzer } from '../src/language/semantic/index.ts';
import { CTranspiler, CTranspilationService } from '../src/language/transpiler/index.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';

// Demonstrates the public AST-to-C pipeline without changing the existing CLI.
// Selects an example without changing the public transpilation pipeline.
const exampleName = process.argv.includes('--control-flow') ? 'operators-control-flow' : 'transpiler-basic';
const sourcePath = resolve(`examples/${exampleName}.vq`);
const sourceName = `examples/${exampleName}.vq`;
const source = await readFile(sourcePath, 'utf8');
const program = parseSource(source, sourceName);
const transpiler = new CTranspiler(new SemanticAnalyzer(createDefaultVerifierRegistry()));
const service = new CTranspilationService(transpiler);
const result = await service.transpileToFile(program, resolve(`examples/${exampleName}.c`), {
  sourceName,
  ...(process.argv.includes('--compile') ? { executablePath: resolve(`examples/${exampleName}`) } : {}),
});

if (result.diagnostics.length > 0) {
  for (const diagnostic of result.diagnostics) {
    const location = diagnostic.span ? `:${diagnostic.span.start.line}:${diagnostic.span.start.column}` : '';
    console.error(`${diagnostic.sourceName}${location}: ${diagnostic.code}: ${diagnostic.message}`);
  }
  process.exitCode = 1;
} else {
  console.log(`Generated: ${result.sourcePath}`);
  if (result.executablePath) console.log(`Compiled: ${result.executablePath}`);
}
