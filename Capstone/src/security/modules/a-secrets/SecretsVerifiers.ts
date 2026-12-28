/**
 * Secrets module verifiers: scan authorized project files for embedded
 * credentials, private keys, exposed environment files, and unsafe config.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type ProjectTextFile, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";

const IDs = ["hardcoded", "environment", "frontend_exposure", "private_keys", "config_files"] as const;
type Finding = { path: string; line: number; kind: "credential" | "private_key" | "environment" };

function list(request: SecurityCheckRequest, key: string): readonly string[] | undefined {
  const value = request.options[key];
  return Array.isArray(value) ? value as readonly string[] : undefined;
}

function enabled(request: SecurityCheckRequest, name: string): boolean {
  return request.options[name] !== false;
}

function isEnvironment(path: string): boolean {
  const filename = path.split("/").at(-1) ?? "";
  return /^\.env(?:\.|$)/.test(filename) && !/\.example$|\.sample$|\.template$/.test(filename);
}

function isFrontend(path: string, source: string): boolean {
  return /(^|\/)(public|client|frontend|dist|build|browser|web)(\/|$)/i.test(`${source}/${path}`) ||
    /\.(html|jsx|tsx|vue|svelte)$/i.test(path);
}

function isConfig(path: string): boolean {
  return isEnvironment(path) || /(^|\/)(config|settings|secrets)(\/|\.|$)/i.test(path) ||
    /\.(ya?ml|toml|ini|properties|config|json)$/i.test(path);
}

function selected(files: readonly ProjectTextFile[], request: SecurityCheckRequest, check: string): readonly ProjectTextFile[] {
  const extensionFilter = list(request, "include_extensions")?.map((value) => value.toLowerCase().replace(/^\.?/, "."));
  const excluded = list(request, "exclude_paths") ?? [];
  const env = list(request, "env_files");
  const builds = list(request, "build_paths");
  const includes = list(request, "include_paths");
  return files.filter(({ path }) => {
    if (path === ".gitignore") return check === "environment" || check === "scan";
    if (excluded.some((name) => path === name || path.startsWith(`${name.replace(/\/$/, "")}/`))) return false;
    if (extensionFilter && !extensionFilter.some((ext) => path.toLowerCase().endsWith(ext))) return false;
    if (check === "hardcoded" && isEnvironment(path)) return false;
    if (check === "environment" && !(isEnvironment(path) || (env?.includes(path) ?? false))) return false;
    if (check === "frontend_exposure" && !isFrontend(path, request.source ?? "")) return false;
    if (check === "frontend_exposure" && builds && !builds.some((name) => path.startsWith(name))) return false;
    if (check === "config_files" && !isConfig(path) && !(includes?.includes(path) ?? false)) return false;
    return true;
  });
}

function placeholder(text: string): boolean {
  return /^(?:\$\{|\$[A-Z_]|process\.env\.|import\.meta\.env\.|<|\{\{|[\s]*$|true$|false$|null$|undefined$|none$|test$|example$|dummy$|changeme$|your[_-]|placeholder$|xxxxx|\*\*\*)/i.test(text);
}

function detect(file: ProjectTextFile, kind: string): Finding[] {
  const findings: Finding[] = [];
  for (const [index, line] of file.content.split(/\r?\n/).entries()) {
    if (kind !== "private_keys" && /BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY/.test(line)) {
      findings.push({ path: file.path, line: index + 1, kind: "private_key" });
      continue;
    }
    if (/BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY/.test(line)) {
      findings.push({ path: file.path, line: index + 1, kind: "private_key" });
      continue;
    }
    if (kind === "private_keys") continue;
    // Ignore comments and obvious example values to reduce false alarms.
    if (/^\s*(?:\/\/|#|\*)/.test(line)) continue;
    const match = line.match(/\b(?:password|passwd|secret|secret_key|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b["']?\s*[:=]\s*["'`]?([^\s"'`,;]+)/i);
    const token = match?.[1];
    if (token && token.length >= 7 && !placeholder(token)) {
      findings.push({ path: file.path, line: index + 1, kind: "credential" });
    }
    if (!match && /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b/.test(line)) {
      findings.push({ path: file.path, line: index + 1, kind: "credential" });
    }
  }
  return findings;
}

function ignoreEnv(content: string, path: string): boolean {
  const name = path.split("/").at(-1)!;
  return content.split(/\r?\n/).some((line) => {
    const pattern = line.trim();
    return pattern === ".env*" || pattern === ".env" || pattern === name || pattern === "**/.env*";
  });
}

// Scan only readable project files; evidence never contains the matched value.
async function run(request: SecurityCheckRequest, context: VerificationContext, check: string): Promise<SecurityCheckResult> {
  const files = await context.projectFiles();
  const candidates = selected(files, request, check);
  if (candidates.length === 0) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const findings: Finding[] = [];
  const scanCredentials = enabled(request, "detect_credentials") && check !== "private_keys";
  const scanKeys = enabled(request, "detect_private_keys") && check !== "hardcoded";
  if (!scanCredentials && !scanKeys) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  for (const file of candidates) {
    if (file.path === ".gitignore") continue;
    for (const finding of detect(file, check === "private_keys" ? "private_keys" : "all")) {
      if (finding.kind === "credential" && !scanCredentials) continue;
      if (finding.kind === "private_key" && !scanKeys) continue;
      findings.push(finding);
    }
  }
  const exposed = findings.length;
  const envPaths = candidates.filter(({ path }) => isEnvironment(path));
  const gitignore = files.find(({ path }) => path === ".gitignore")?.content;
  const notIgnored = envPaths.filter((file) => gitignore === undefined || !ignoreEnv(gitignore, file.path));
  const publicEnv = envPaths.some(({ path }) => /(^|\/)(public|dist|build)(\/|$)/.test(path));
  const weakEnvHandling = (check === "environment" || check === "scan") && enabled(request, "inspect_gitignore") &&
    notIgnored.length > 0;
  const evidence = [
    `Scanned ${candidates.filter((item) => item.path !== ".gitignore").length} authorized project files`,
    ...findings.slice(0, 50).map((item) => `${item.path}:${item.line}: possible ${item.kind} exposure [REDACTED]`),
    ...(weakEnvHandling ? [`${notIgnored.length} environment file(s) have no matching .gitignore rule`] : []),
    ...(publicEnv ? ["An environment file is inside a public build directory"] : []),
  ];
  return {
    id: request.verifierId, status: exposed > 0 || publicEnv ? "FAIL" : weakEnvHandling ? "WARNING" : "PASS",
    findings_count: BigInt(exposed + (weakEnvHandling ? notIgnored.length : 0)),
    severity: exposed > 0 || publicEnv ? "HIGH" : weakEnvHandling ? "LOW" : null,
    evidence,
    observations: {
      exposed_secrets: BigInt(exposed),
      private_keys_exposed: findings.some((item) => item.kind === "private_key"),
      sensitive_env_public: publicEnv,
    },
  };
}

/**
 * Creates the five secrets verifier adapters keyed by canonical verifier ID.
 * All six share the same file-scanning implementation and differ only in the
 * file-selection and detection rules applied for their check name.
 *
 * @returns A read-only record mapping `secrets.*` IDs to verifier adapters.
 */
export function createSecretsVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  return Object.fromEntries(IDs.map((name) => [`secrets.${name}`, {
    execute: (request: SecurityCheckRequest, _contract: unknown, context: VerificationContext) => run(request, context, name),
  }]));
}
