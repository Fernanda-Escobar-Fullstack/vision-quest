/**
 * Implements the WASM target of the CLI: resolves and analyzes a `.vq` project,
 * generates and optionally compiles WAT/WASM, and runs or serves the module.
 * It coordinates existing language, backend and runtime modules without
 * implementing verifier logic itself.
 */
import { PolicyTrackingExecutor } from "../security/bridge/PolicyTrackingExecutor.ts";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { basename, dirname, extname, join, resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { VqProjectResolver } from "../language/project/VqProjectResolver.ts";
import { SemanticAnalyzer } from "../language/semantic/index.ts";
import { createDefaultVerifierRegistry } from "../security/registry/index.ts";
import { OptimizedProgramPreparation } from "../language/pipeline/ProgramPreparation.ts";
import { WasmGenerator } from "../language/backends/wasm/WasmGenerator.ts";
import { WasmBinaryCompiler } from "../language/backends/wasm/WasmBinaryCompiler.ts";
import { WasmRunner } from "../runtime/wasm/WasmRunner.ts";
import { startWasmBrowserServer } from "../runtime/wasm/WasmBrowserServer.ts";
import { createLiveEngine } from "./LiveSecurityEngine.ts";
import { optimizationOptionsFor } from "./OptimizationOptions.ts";
import { positive, type ParsedCommand, type IO } from "./CliArguments.ts";

/**
 * Executes the WASM transpilation/run flow for a parsed command.
 *
 * @param input - Parsed command containing the `.vq` target and flags.
 * @param io - Output sinks for diagnostics and results.
 * @returns The exit code (0 success, a runtime exit code, or 2 on error).
 */
export async function executeWasmCommand(input: ParsedCommand, io: IO): Promise<number> {
  const flag = (name: string) => input.flags.get(name)?.[0];
  try {
    for (const key of input.flags.keys()) {
      if (!["--target", "--output", "--compile", "--run", "--serve", "--port", "--compiler", "--compile-timeout-ms", "--execution-timeout-ms", "--project-root", "--steps", "--iterations", "--no-optimize", "--optimize", "--pass", "--disable-pass", "--integer-width", "--security-mode", "--authorize", "--allow-http", "--allow-origin", "--test-identities", "--max-requests", "--timeout-ms"].includes(key)) throw new Error(`UNSUPPORTED_WASM_OPTION: ${key}`);
    }
    if (flag("--integer-width") && flag("--integer-width") !== "32") throw new Error("UNSUPPORTED_WASM_INTEGER_WIDTH");
    const mode = flag("--security-mode") ?? "none";
    if (!["none", "live"].includes(mode)) throw new Error("UNSUPPORTED_WASM_SECURITY_MODE");
    if (mode === "none" && ["--authorize", "--allow-http", "--allow-origin", "--test-identities"].some(key => flag(key))) throw new Error("SECURITY_MODE_REQUIRED");
    if (flag("--run") && flag("--serve")) throw new Error("Conflicting execution modes");
    const source = resolve(input.target);
    const runOutput = join(process.cwd(), ".visionquest", "build", `${basename(source, ".vq")}.wat`);
    const output = resolve(flag("--output") ?? (input.command === "run" ? runOutput : source.replace(/\.vq$/, ".wat")));
    if (extname(source) !== ".vq" || extname(output) !== ".wat") throw new Error("Expected .vq input and .wat output");
    const projectRoot = resolve(flag("--project-root") ?? dirname(source));
    const registry = createDefaultVerifierRegistry();
    const analyzer = new SemanticAnalyzer(registry);
    const ast = await new VqProjectResolver().resolve(source, projectRoot);
    const analysis = analyzer.analyze(ast, source);
    if (!analysis.isValid) { for (const d of analysis.diagnostics) io.error(`${d.sourceName}:${d.span.start.line}:${d.span.start.column}: ${d.code}: ${d.message}`); return 2; }
    const generator = new WasmGenerator();
    const steps = positive(flag("--steps") ?? "10000", "--steps"), iterations = positive(flag("--iterations") ?? "1000", "--iterations");
    const original = generator.generate(ast, steps, iterations);
    if (original.manifest.checks.length && mode === "none") throw new Error("SECURITY_MODE_REQUIRED: Use --security-mode live");
    const prepared = new OptimizedProgramPreparation(analyzer, optimizationOptionsFor(input)).prepare(ast, source);
    const generated = generator.generate(prepared, steps, iterations);
    const manifestPath = output.replace(/\.wat$/, ".manifest.json");
    await mkdir(dirname(output), { recursive: true });
    await writeFile(output, generated.wat);
    await writeFile(manifestPath, JSON.stringify(generated.manifest, null, 2) + "\n");
    io.out(`Generated: ${output}`);
    if (flag("--compile") || flag("--run") || flag("--serve")) {
      const binary = output.replace(/\.wat$/, ".wasm");
      let bytes: Uint8Array;
      if (flag("--compiler")) {
        await promisify(execFile)(flag("--compiler")!, [output, "-o", binary], { timeout: positive(flag("--compile-timeout-ms") ?? "15000", "--compile-timeout-ms") });
        bytes = await readFile(binary);
      } else { bytes = new WasmBinaryCompiler().compile(generated.wat); await writeFile(binary, bytes); }
      if (!WebAssembly.validate(bytes)) throw new Error("INVALID_WASM_BINARY");
      io.out(`Compiled: ${binary}`);
      if (flag("--run") || flag("--serve")) {
        const executor = mode === "live" ? await createLiveEngine(input, projectRoot, registry) : undefined;
        const timeout = positive(flag("--execution-timeout-ms") ?? "30000", "--execution-timeout-ms");
        if (flag("--serve")) {
          const port = flag("--port") ? positive(flag("--port")!, "--port") : 0;
          const server = await startWasmBrowserServer(bytes, generated.manifest, executor, port, timeout);
          io.out(`Browser: ${server.url}`);
          io.out("Press Ctrl+C to stop the local server.");
          return 0;
        }
        const tracking = executor ? new PolicyTrackingExecutor(executor) : undefined;
        const execution = await new WasmRunner().run(bytes, generated.manifest, tracking, timeout);
        for (const line of execution.output) io.out(line);
        if (execution.error) io.error(execution.error);
        const exitCode = tracking?.exitCode(execution.exitCode) ?? execution.exitCode;
        io.out(`Exit code: ${exitCode}`);
        return exitCode;
      }
    }
    return 0;
  } catch (error) {
    io.error((error as NodeJS.ErrnoException).code === "ENOENT" ? "WASM_DEPENDENCY_NOT_FOUND" : (error as Error).message);
    return 2;
  }
}
