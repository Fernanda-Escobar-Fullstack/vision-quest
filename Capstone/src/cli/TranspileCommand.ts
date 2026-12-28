/**
 * Implements the `transpile` command for the C and x86 targets. It validates CLI
 * options, delegates compilation and native execution to transpiler, backend and
 * security-bridge modules, and reports generated paths and exit codes without
 * reimplementing parser or runtime internals.
 */
import { PolicyTrackingExecutor } from "../security/bridge/PolicyTrackingExecutor.ts";
import { X86Compiler } from "../language/backends/x86/X86Compiler.ts";
import { executeWasmCommand } from "./WasmCommand.ts";
import { optimizationOptionsFor } from "./OptimizationOptions.ts";
import { mkdir } from "node:fs/promises";
import { basename, dirname, extname, join, resolve } from "node:path";
import { CTranspiler, CTranspilationService, NativeCCompiler, CExecutableRunner } from "../language/transpiler/index.ts";
import { OptimizedProgramPreparation } from "../language/pipeline/ProgramPreparation.ts";
import { SemanticAnalyzer } from "../language/semantic/index.ts";
import { createLiveEngine } from "./LiveSecurityEngine.ts";
import { createDefaultVerifierRegistry } from "../security/registry/index.ts";
import { CSecurityBridgeRunner, SnapshotSecurityExecutor } from "../security/bridge/index.ts";
import { LocalReportStore } from "../reporting/LocalReportStore.ts";
import { positive, type IO, type ParsedCommand } from "./CliArguments.ts";

/**
 * Executes the transpilation flow for a parsed command, delegating to the WASM
 * command when the target is WASM.
 *
 * @param input - Parsed command containing the `.vq` target and flags.
 * @param io - Output sinks for diagnostics and results.
 * @returns 0 on success, a native/runtime exit code, or 2 on error.
 */
export async function executeTranspileCommand(input: ParsedCommand, io: IO): Promise<number> {
  const flag = (name: string) => input.flags.get(name)?.[0];
  const enabled = (name: string) => flag(name) === "true";
  const source = resolve(input.target);
  if (extname(source) !== ".vq") { io.error("INPUT_ERROR: Expected a .vq file"); return 2; }
  const target = flag("--target") ?? "c";
  if (target === "wasm") return executeWasmCommand(input, io);
  if (!["c", "x86"].includes(target)) { io.error("UNSUPPORTED_TARGET: Expected c, x86 or wasm"); return 2; }
  const nativeAssembly = target === "x86";
  if (enabled("--serve") || flag("--port")) { io.error("UNSUPPORTED_TARGET_OPTION: Browser serving requires wasm"); return 2; }

  const mode = flag("--security-mode") ?? "none";
  if (!["none", "live", "snapshot"].includes(mode)) {
    io.error("INVALID_SECURITY_RUNTIME_CONFIGURATION: Unknown security mode");
    return 2;
  }
  if (mode === "none" && (enabled("--authorize") || flag("--analysis-id"))) {
    io.error("INVALID_SECURITY_RUNTIME_CONFIGURATION: Security options require an explicit security mode");
    return 2;
  }
  const width = flag("--integer-width") ?? "32";
  if (width !== "32" && width !== "64") { io.error("INVALID_INTEGER_WIDTH: Expected 32 or 64"); return 2; }
  const compile = enabled("--compile") || enabled("--run");
  const runOutput = join(process.cwd(), ".visionquest", "build", `${basename(source, ".vq")}${nativeAssembly ? ".s" : ".c"}`);
  const output = resolve(flag("--output") ?? (input.command === "run" ? runOutput : source.replace(/\.vq$/, nativeAssembly ? ".s" : ".c")));
  if ((nativeAssembly ? ![".s", ".asm"].includes(extname(output)) : extname(output) !== ".c") || output === source) {
    io.error("INVALID_OUTPUT: Expected a separate target source destination");
    return 2;
  }
  const executable = resolve(flag("--executable") ?? output.replace(/\.(c|s|asm)$/, ""));
  const projectRoot = resolve(flag("--project-root") ?? dirname(source));
  const registry = createDefaultVerifierRegistry();

  try {
    const timeoutMs = flag("--compile-timeout-ms") ? positive(flag("--compile-timeout-ms")!, "--compile-timeout-ms") : 15000;
    const compiler = nativeAssembly ? new X86Compiler(output, compile, flag("--compiler") ?? "cc", timeoutMs) : new NativeCCompiler(flag("--compiler") ?? "cc", timeoutMs);
    const intermediate = nativeAssembly ? `${output}.c` : output;
    if (compile && [source, output, intermediate].includes(executable)) { io.error("INVALID_OUTPUT: Executable must be separate"); return 2; }
    const analyzer = new SemanticAnalyzer(registry);
    const preparation = optimizationOptionsFor(input).enabled ? new OptimizedProgramPreparation(analyzer, optimizationOptionsFor(input)) : undefined;
    const service = new CTranspilationService(new CTranspiler(analyzer), compiler, preparation);
    // Allow an explicitly requested output directory without changing the source directory.
    await mkdir(dirname(output), { recursive: true });
    const result = await service.transpileProjectToFile(source, intermediate, {
      sourceName: source, projectRoot, integerWidth: width === "32" ? 32 : 64,
      securityBridge: mode !== "none", captureFinalVariables: enabled("--capture-vars"),
      ...(compile || nativeAssembly ? { executablePath: executable } : {}),
      limits: {
        ...(flag("--steps") ? { maxSteps: positive(flag("--steps")!, "--steps") } : {}),
        ...(flag("--iterations") ? { maxIterations: positive(flag("--iterations")!, "--iterations") } : {}),
      },
    });
    for (const diagnostic of result.diagnostics) {
      const location = diagnostic.span ? `:${diagnostic.span.start.line}:${diagnostic.span.start.column}` : "";
      io.error(`${diagnostic.sourceName}${location}: ${diagnostic.code}: ${diagnostic.message}`);
    }
    if (result.code === null || result.diagnostics.length) return 2;
    io.out(`Generated: ${nativeAssembly ? output : result.sourcePath}`);
    if (result.executablePath) io.out(`Compiled: ${result.executablePath}`);
    if (!enabled("--run")) {
      if (mode !== "none") io.error("RUNTIME_DEPENDENCY: Native security checks require an explicitly configured bridge to execute");
      return 0;
    }

    if (!result.executablePath) { io.error("C_COMPILER_ERROR: No executable was produced"); return 2; }
    const timeout = flag("--execution-timeout-ms") ? positive(flag("--execution-timeout-ms")!, "--execution-timeout-ms") : 10000;
    let exitCode: number;
    if (mode === "none") {
      const execution = await new CExecutableRunner().run(result.executablePath, { timeoutMs: timeout });
      writeOutput(execution.stdout.split("\n").filter((line, index, lines) => index < lines.length - 1 || line.length > 0), io);
      if (execution.stderr) io.error(execution.stderr.trimEnd());
      if (enabled("--capture-vars")) io.out(`Final variables: ${JSON.stringify(execution.variables)}`);
      exitCode = execution.exitCode;
    } else {
      const executor = mode === "snapshot"
        ? await loadSnapshot(flag("--analysis-id"), flag("--report-dir"), registry, io)
        : await createLiveEngine(input, projectRoot, registry);
      const tracking = new PolicyTrackingExecutor(executor);
      const execution = await new CSecurityBridgeRunner(tracking, timeout).run(result.executablePath);
      writeOutput(execution.output, io);
      if (execution.stderr) io.error(execution.stderr.trimEnd());
      if (enabled("--capture-vars")) io.out(`Final variables: ${JSON.stringify(execution.variables ?? {})}`);
      exitCode = mode === "snapshot" ? execution.exitCode : tracking.exitCode(execution.exitCode);
    }
    io.out(`Exit code: ${exitCode}`);
    return exitCode;
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error && typeof error.code === "string"
      ? error.code : "TRANSPILATION_EXECUTION_ERROR";
    // Do not expose source contents, process arguments or credentials in diagnostics.
    io.error(`Transpilation failed: ${code}`);
    return 2;
  }
}

/**
 * Writes each provided output line to the sink unchanged.
 *
 * @param lines - Lines to write.
 * @param io - Output sink.
 */
function writeOutput(lines: readonly string[], io: IO): void {
  for (const line of lines) io.out(line);
}

/**
 * Loads a snapshot security executor from a stored report, without starting live verifiers.
 *
 * @param analysisId - Analysis ID of the stored report.
 * @param reportDir - Optional directory containing stored reports.
 * @param registry - Verifier registry to use.
 * @param io - Output sink used to announce snapshot mode.
 * @returns The loaded snapshot security executor.
 * @throws {Error & { code: "SNAPSHOT_ANALYSIS_ID_REQUIRED" }} When no analysis ID is provided.
 */
async function loadSnapshot(analysisId: string | undefined, reportDir: string | undefined,
  registry: ReturnType<typeof createDefaultVerifierRegistry>, io: IO): Promise<SnapshotSecurityExecutor> {
  if (!analysisId) throw Object.assign(new Error("Missing snapshot ID"), { code: "SNAPSHOT_ANALYSIS_ID_REQUIRED" });
  const store = new LocalReportStore(resolve(reportDir ?? ".visionquest/reports"));
  const executor = await SnapshotSecurityExecutor.load(store, analysisId, registry);
  io.error(`SNAPSHOT_MODE: Evaluating Analysis ID ${executor.analysisId}; no live scan is performed`);
  return executor;
}

