import { resolve } from 'node:path';
import { CTranspiler, CTranspilationService } from '../src/language/transpiler/index.ts';
import { SemanticAnalyzer } from '../src/language/semantic/index.ts';
import { createDefaultVerifierRegistry } from '../src/security/registry/index.ts';

// Generates an executable C11 source from a project entry point and its imports.
const [entry, destination, ...flags] = process.argv.slice(2);
const help = 'Usage: npm run transpile:project -- <entry.vq> <output.c> [--compile <executable>] [--project-root <directory>] [--security-bridge]';
if (!entry || !destination || !entry.endsWith('.vq') || !destination.endsWith('.c')) {
  console.error(help);
  process.exitCode = 2;
} else {
  let executablePath;
  let projectRoot;
  let securityBridge = false;
  let invalid = false;
  for (let index = 0; index < flags.length; index++) {
    const flag = flags[index];
    if (flag === '--security-bridge') securityBridge = true;
    else if (flag === '--compile' && flags[index + 1]) executablePath = resolve(flags[++index]);
    else if (flag === '--project-root' && flags[index + 1]) projectRoot = resolve(flags[++index]);
    else invalid = true;
  }
  if (invalid) {
    console.error(help);
    process.exitCode = 2;
  } else {
    const service = new CTranspilationService(new CTranspiler(new SemanticAnalyzer(createDefaultVerifierRegistry())));
    try {
      const result = await service.transpileProjectToFile(resolve(entry), resolve(destination), {
        ...(projectRoot ? { projectRoot } : {}),
        ...(executablePath ? { executablePath } : {}), securityBridge,
      });
      if (result.diagnostics.length) {
        for (const diagnostic of result.diagnostics) {
          const line = diagnostic.span ? `:${diagnostic.span.start.line}:${diagnostic.span.start.column}` : '';
          console.error(`${diagnostic.sourceName}${line}: ${diagnostic.code}: ${diagnostic.message}`);
        }
        process.exitCode = 2;
      } else {
        console.log(`Generated: ${result.sourcePath}`);
        if (result.executablePath) console.log(`Compiled: ${result.executablePath}`);
      }
    } catch (error) {
      console.error(`Generation failed: ${error?.code ?? 'INPUT_ERROR'}`);
      process.exitCode = 2;
    }
  }
}
