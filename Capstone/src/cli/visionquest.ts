#!/usr/bin/env node
/**
 * Entry point and command dispatcher for the Vision Quest CLI. Parses arguments
 * via {@link argumentsFor} and delegates each command to its dedicated command
 * module; it also handles the `--help`, pass listing, `report` and `run-all`
 * flows, and sets the process exit code when invoked directly.
 */
import { executeDocsCommand } from "./DocsCommand.ts";
import { createInspectionOptimizer, executeOptimizeCommand } from "./OptimizeCommand.ts";
import { join, resolve } from "node:path";
import { LocalReportStore, ReportStoreError } from "../reporting/LocalReportStore.ts";
import { HELP, argumentsFor, type IO } from "./CliArguments.ts";
import { executeRunCommand } from "./RunCommand.ts";
import { executeTranspileCommand } from "./TranspileCommand.ts";
import { readdir } from "node:fs/promises";

/**
 * Runs the CLI for the given arguments, dispatching to the appropriate command.
 *
 * @param argv - Arguments after the executable name.
 * @param io - Output sinks; defaults to console logging.
 * @returns The process exit code (0 success, 1 failed policy/assertion,
 * 2 input/runtime error, 3 incomplete checks).
 */
export async function runCli(argv: readonly string[], io: IO = {
  out: (text) => console.log(text), error: (text) => console.error(text),
}): Promise<number> {
  if (argv.length === 0 || argv[0] === "--help") { io.out(HELP); return 0; }
  if (argv[0] === "docs") return executeDocsCommand(argv.slice(1), io);
  if (argv.length === 2 && argv[0] === "optimize" && argv[1] === "--list-passes") {
    io.out(createInspectionOptimizer().availablePasses().join("\n")); return 0;
  }
  let input: ReturnType<typeof argumentsFor>;
  try { input = argumentsFor(argv); }
  catch (error) { io.error((error as Error).message); return 2; }
  if (input.command === "optimize") return executeOptimizeCommand(input, io);
  if (input.flags.has("--pass") || input.flags.has("--disable-pass")) {
    const available = new Set(createInspectionOptimizer().availablePasses());
    for (const id of [...(input.flags.get("--pass") ?? []), ...(input.flags.get("--disable-pass") ?? [])]) {
      if (!available.has(id)) { io.error(`Unknown optimization pass: ${id}`); return 2; }
    }
  }
  if (input.command === "transpile") return executeTranspileCommand(input, io);
  const flag = (name: string) => input.flags.get(name)?.[0];
  const reportDir = resolve(flag("--report-dir") ?? join(process.cwd(), ".visionquest", "reports"));
  const store = new LocalReportStore(reportDir);
  if (input.command === "report") {
    try {
      if (!input.target) {
        io.out(JSON.stringify(await store.list(), null, 2));
        return 0;
      }
      const report = await store.load(input.target);
      io.out(JSON.stringify(report, null, 2));
      return 0;
    } catch (error) {
      io.error(error instanceof ReportStoreError ? `${error.code}: ${error.message}` : "Unable to retrieve report");
      return 2;
    }
  }

  if (input.command === "run-all") {
    let files: string[];
    try {
      files = (await readdir(resolve(input.target), { recursive: true, withFileTypes: true }))
        .filter((entry) => entry.isFile() && entry.name.endsWith(".vq"))
        .map((entry) => resolve(entry.parentPath, entry.name)).sort();
    } catch { io.error("RUN_ALL_DIRECTORY_ERROR: Unable to read policy directory"); return 2; }
    if (!files.length) { io.error("RUN_ALL_EMPTY: No .vq policies found"); return 2; }
    const flagArgs = [...input.flags.entries()].flatMap(([name, values]) => values.flatMap((value) => value === "true" ? [name] : [name, value]));
    const codes: number[] = [];
    for (const file of files) {
      io.out(`Policy: ${file}`);
      codes.push(await runCli(["run", file, ...flagArgs], io));
    }
    return codes.includes(2) ? 2 : codes.includes(1) ? 1 : codes.includes(3) ? 3 : 0;
  }

  const executionTarget = input.flags.get("--target")?.[0] ?? "interpreter";
  if (!["interpreter", "c", "x86", "wasm"].includes(executionTarget)) {
    io.error("UNSUPPORTED_TARGET: Expected interpreter, c, x86 or wasm"); return 2;
  }
  if (executionTarget !== "interpreter") {
    const flags = new Map(input.flags);
    flags.set("--compile", ["true"]);
    flags.set("--run", ["true"]);
    if (flags.get("--authorize")?.[0] === "true") flags.set("--security-mode", ["live"]);
    return executeTranspileCommand({ ...input, flags }, io);
  }
  return executeRunCommand(input, reportDir, store, io);
}

const directCommand = process.argv[2];
if (directCommand && ["run", "run-all", "report", "optimize", "transpile", "build", "docs", "--help"].includes(directCommand)) {
  process.exitCode = await runCli(process.argv.slice(2));
}
