/**
 * Implements the `optimize` inspection command and the shared optimizer factory.
 * It inspects AST transformations and prints before/after evidence without
 * executing programs or producing security reports.
 */
import { dirname, resolve } from "node:path";
import { VqProjectResolver } from "../language/project/VqProjectResolver.ts";
import { SemanticAnalyzer } from "../language/semantic/index.ts";
import { Optimizer } from "../language/optimizer/index.ts";
import { createDefaultVerifierRegistry } from "../security/registry/index.ts";
import { optimizationOptionsFor } from "./OptimizationOptions.ts";
import type { IO, ParsedCommand } from "./CliArguments.ts";

/**
 * Creates an optimizer configured with the default verifier registry.
 *
 * @returns A new optimizer instance.
 */
export function createInspectionOptimizer(): Optimizer {
  return new Optimizer(new SemanticAnalyzer(createDefaultVerifierRegistry()));
}

/**
 * Executes the `optimize` command, resolving the project and printing optimization
 * evidence either as JSON or human-readable text.
 *
 * @param input - Parsed command containing the target and flags.
 * @param io - Output sinks for results and diagnostics.
 * @returns 0 on success, or 2 on error.
 */
export async function executeOptimizeCommand(input: ParsedCommand, io: IO): Promise<number> {
  try {
    const file = resolve(input.target);
    const program = await new VqProjectResolver().resolve(file, input.flags.get("--project-root")?.[0] ?? dirname(file));
    const options = optimizationOptionsFor(input);
    const result = createInspectionOptimizer().inspect(program, options, file);
    const evidence = { enabled: options.enabled, original: program, optimized: result.program, passes: result.passes, diagnostics: result.diagnostics };
    if (input.flags.has("--json")) io.out(JSON.stringify(evidence, null, 2));
    else {
      io.out(`Optimization: ${options.enabled ? "enabled" : "disabled"}`);
      io.out(`Original AST:\n${JSON.stringify(program, null, 2)}`);
      for (const pass of result.passes) {
        io.out(`${pass.id}: ${pass.changes.length} change(s)`);
        for (const change of pass.changes) {
          const span = change.span;
          io.out(`${span?.sourceName ?? file}:${span?.start.line ?? 1}:${span?.start.column ?? 1} ${change.path}: ${JSON.stringify(change.before)} -> ${JSON.stringify(change.after)}`);
        }
      }
      io.out(`Optimized AST:\n${JSON.stringify(result.program, null, 2)}`);
      for (const item of result.diagnostics) io.out(`${item.span.sourceName ?? file}:${item.span.start.line}:${item.span.start.column} ${item.code}: ${item.message}`);
    }
    return 0;
  } catch (error) {
    // Parser errors may contain source tokens; report only their code and location.
    if (error && typeof error === "object" && "location" in error && "sourceName" in error) {
      const location = error.location as { line: number; column: number };
      io.error(`${error.sourceName}:${location.line}:${location.column}: ${"code" in error ? error.code : "INVALID_SOURCE"}`);
    } else io.error(error instanceof Error ? error.message : "Optimization failed");
    return 2;
  }
}
