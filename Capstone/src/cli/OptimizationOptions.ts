/**
 * Translates parsed CLI flags into optimizer configuration. Execution optimizes
 * only when explicitly requested, while the inspection command optimizes by default.
 */
import type { ParsedCommand } from "./CliArguments.ts";
import type { OptimizationOptions } from "../language/optimizer/index.ts";

/**
 * Resolves optimization options from a parsed command.
 *
 * @param input - Parsed command whose flags determine the options.
 * @returns The optimization options for the selected passes.
 */
export function optimizationOptionsFor(input: ParsedCommand): OptimizationOptions {
  const flags = input.flags;
  return {
    enabled: !flags.has("--no-optimize") && (input.command === "optimize" || flags.has("--optimize") || flags.has("--pass") || flags.has("--disable-pass")),
    ...(flags.has("--pass") ? { enabledPasses: flags.get("--pass")! } : {}),
    ...(flags.has("--disable-pass") ? { disabledPasses: flags.get("--disable-pass")! } : {}),
  };
}
