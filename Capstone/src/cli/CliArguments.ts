/**
 * Defines the Vision Quest CLI argument contract: help text, argument parsing and
 * validation, and small helpers for typed flag values and local test identities.
 * This module only parses and validates input; it does not execute commands.
 */
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { TestIdentity } from "../security/engine/VerificationContext.ts";

/** Usage and options text shown by the CLI. */
export const HELP = `Vision Quest CLI
Usage:
  visionquest docs [--port <1-65535>]
  visionquest run <file.vq> [--target interpreter|c|x86|wasm] [options]
  visionquest run-all <directory> [--target interpreter|c|x86|wasm] [options]
  visionquest report [analysis-id] [--report-dir <dir>]
  visionquest optimize <file.vq> [options]
Options for optimize:
  --project-root <dir>      Limit import resolution
  --json                    Print structured before/after evidence
Shared optimization options for run, transpile and optimize:
  --no-optimize             Disable optimization
  --pass <id>               Select a pass (repeatable)
  --disable-pass <id>       Exclude a pass (repeatable)
  --optimize                Enable the built-in AST optimization passes
Options for transpile:
  --serve                   Serve a compiled WASM module in a local browser
  --port <n>                Optional browser server port
  --target c|x86|wasm       Select compilation target
  --output <file>           Write generated .c, .s or .wat to this path
  --compile                 Produce a native executable or .wasm
  --run                     Compile and execute the program
  --executable <file>       Set the native output path
  --compiler <command>      Select native compiler or optional WAT assembler
  --compile-timeout-ms <n>  Limit compilation time
  --execution-timeout-ms <n> Limit native execution time
  --integer-width <32|64>  Select the supported signed integer width
  --security-mode <none|live|snapshot> Require an explicitly selected security runtime
  --analysis-id <uuid>      Select a stored report for snapshot execution
  --report-dir <dir>        Directory containing stored analysis reports
  --capture-vars           Show test-only final scalar variable values
  --project-root <dir>      Limit imports and authorized file access
Options for run:
  --trace                 Show redacted execution events
  --report-dir <dir>      Save reports here (default: .visionquest/reports)
  --project-root <dir>    Limit file scans to this folder
  --authorize             Confirm permission to perform security checks
  --allow-http            Permit explicitly allowed local test servers
  --allow-origin <url>    Permit this local origin (can repeat)
  --test-identities <file> Use local JSON test identities (not saved to reports)
  --max-requests <n>      Requests per verifier (default: 10)
  --timeout-ms <n>        Verifier timeout (default: 10000)
  --steps <n>             Maximum interpreter steps
  --iterations <n>        Maximum loop iterations
Exit codes: 0 success, 1 failed policy or assertion, 2 input/runtime error, 3 incomplete checks.`;

/** Output sinks used by the CLI for normal output and error messages. */
export type IO = { out(text: string): void; error(text: string): void };

/**
 * Parses a positive safe integer flag value.
 *
 * @param value - Raw flag value.
 * @param key - Flag name used in the error message.
 * @returns The parsed positive integer.
 * @throws {Error} When the value is not a safe integer of at least 1.
 */
export function positive(value: string, key: string): number {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1) throw new Error(`Invalid ${key}`);
  return number;
}

/**
 * Parses CLI arguments into a command, a target and a flag map, validating that
 * only options allowed for the selected command are present.
 *
 * @param argv - Arguments after the executable name.
 * @returns The parsed command, target and flags.
 * @throws {Error} For unknown commands or options, missing values, repeated options,
 * conflicting optimization options, or invalid/missing targets.
 */
export function argumentsFor(argv: readonly string[]): { command: string; target: string; flags: Map<string, string[]> } {
  const [rawCommand] = argv;
  const command = rawCommand === "build" ? "transpile" : rawCommand;
  if (!command || !["run", "run-all", "report", "transpile", "build", "optimize"].includes(command)) throw new Error(HELP);
  const optionalReportTarget = command === "report" && (argv[1] === undefined || argv[1]!.startsWith("--"));
  const target = optionalReportTarget ? "" : argv[1];
  if (target === undefined || (!target && command !== "report")) throw new Error(HELP);
  const rest = argv.slice(optionalReportTarget ? 1 : 2);
  const flags = new Map<string, string[]>();
  const boolean = new Set(["--trace", "--authorize", "--allow-http", "--compile", "--run", "--capture-vars", "--serve", "--optimize", "--no-optimize", "--json"]);
  const optimizationOptions = ["--optimize", "--no-optimize", "--pass", "--disable-pass"];
  const runOptions = [...optimizationOptions, "--trace", "--authorize", "--allow-http", "--allow-origin", "--report-dir",
    "--project-root", "--test-identities", "--max-requests", "--timeout-ms", "--steps", "--iterations", "--target"];
  const transpileOptions = ["--target", "--output", "--compile", "--run", "--capture-vars", "--executable",
    "--compiler", "--serve", "--port", "--compile-timeout-ms", "--execution-timeout-ms", "--integer-width", "--security-mode",
    "--analysis-id", ...runOptions.filter((name) => name !== "--trace")];
  const allowed = new Set(command === "report" ? ["--report-dir"] : ["run", "run-all"].includes(command) ? runOptions : command === "optimize" ? [...optimizationOptions, "--project-root", "--json"] : transpileOptions);
  for (let i = 0; i < rest.length; i++) {
    const key = rest[i]!;
    if (!allowed.has(key)) throw new Error(`Unknown option: ${key}`);
    const value = boolean.has(key) ? "true" : rest[++i];
    if (value === undefined || (!boolean.has(key) && value.startsWith("--"))) throw new Error(`Missing value for ${key}`);
    if (flags.has(key) && !["--allow-origin", "--pass", "--disable-pass"].includes(key)) throw new Error(`Repeated option: ${key}`);
    flags.set(key, [...(flags.get(key) ?? []), value]);
  }
  if (flags.has("--optimize") && flags.has("--no-optimize")) throw new Error("Conflicting optimization options");
  return { command, target, flags };
}

/**
 * Reads a JSON file of local test identities.
 *
 * @param path - Path to the identities file.
 * @returns The parsed identities keyed by name.
 * @throws {Error} When the file is not valid JSON, is not an object, or contains an invalid identity.
 */
export async function readIdentities(path: string): Promise<Record<string, TestIdentity>> {
  const data: unknown = JSON.parse(await readFile(resolve(path), "utf8"));
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("Invalid test identities file");
  const result = data as Record<string, unknown>;
  for (const identity of Object.values(result)) {
    if (!identity || typeof identity !== "object" || Array.isArray(identity) ||
      typeof (identity as Record<string, unknown>).username !== "string") throw new Error("Invalid test identity");
  }
  return result as Record<string, TestIdentity>;
}

/**
 * Validates that a value is an explicit local HTTP/HTTPS origin.
 *
 * @param value - URL string to validate.
 * @returns The normalized origin.
 * @throws {Error} When the URL is not a bare local HTTP/HTTPS origin.
 */
export function localOrigin(value: string): string {
  const url = new URL(value);
  if (!["http:", "https:"].includes(url.protocol) || !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Only local HTTP/HTTPS origins are allowed");
  }
  return url.origin;
}


/** Parsed CLI command produced by {@link argumentsFor}. */
export type ParsedCommand = ReturnType<typeof argumentsFor>;
