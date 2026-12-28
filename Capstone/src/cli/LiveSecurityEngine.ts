/**
 * Builds a live security engine for the CLI, requiring explicit authorization and
 * routing all live verifier execution through the existing Security Engine.
 */
import { SecurityEngine } from "../security/engine/SecurityEngine.ts";
import { createDefaultVerifierRegistry } from "../security/registry/index.ts";
import { localOrigin, positive, readIdentities, type ParsedCommand } from "./CliArguments.ts";

/**
 * Creates an authorized live {@link SecurityEngine} from the parsed command.
 *
 * @param input - Parsed command containing security-related flags.
 * @param projectRoot - Root used for authorized file access and imports.
 * @param registry - Verifier registry to use.
 * @returns The configured security engine.
 * @throws {Error & { code: "AUTHORIZATION_REQUIRED" }} When `--authorize` is not set.
 */
export async function createLiveEngine(input: ParsedCommand, projectRoot: string,
  registry: ReturnType<typeof createDefaultVerifierRegistry>): Promise<SecurityEngine> {
  const flag = (name: string) => input.flags.get(name)?.[0];
  if (flag("--authorize") !== "true") {
    throw Object.assign(new Error("Explicit authorization required"), { code: "AUTHORIZATION_REQUIRED" });
  }
  return new SecurityEngine(registry, {}, {
    projectRoot, authorized: true, allowHttp: flag("--allow-http") === "true",
    allowedOrigins: (input.flags.get("--allow-origin") ?? []).map(localOrigin),
    testIdentities: flag("--test-identities") ? await readIdentities(flag("--test-identities")!) : {},
    limits: {
      maxRequests: flag("--max-requests") ? positive(flag("--max-requests")!, "--max-requests") : 10,
      executionTimeoutMs: flag("--timeout-ms") ? positive(flag("--timeout-ms")!, "--timeout-ms") : 10000,
      requestTimeoutMs: 3000, maxConcurrent: 1,
    },
  });
}
