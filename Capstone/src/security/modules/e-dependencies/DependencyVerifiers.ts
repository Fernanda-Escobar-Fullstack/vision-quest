/**
 * Dependencies module verifiers: lockfile consistency, lifecycle scripts,
 * integrity, provenance, outdated or unsupported packages, advisory matches, and
 * a limited offline audit.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type ProjectTextFile, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult } from "../../../language/runtime/RuntimeEnvironment.ts";
import { flag, isObject, result, stringOption } from "../../engine/VerifierHelpers.ts";

const IDS = ["lockfile", "install_scripts", "integrity", "vulnerabilities", "third_party"] as const;
type Manifest = { packages: Record<string, string>; scripts: Record<string, string>; files: readonly ProjectTextFile[]; lock?: ProjectTextFile; lockData?: Record<string, unknown> };

function strings(value: unknown): Record<string, string> {
  return isObject(value) ? Object.fromEntries(Object.entries(value).filter((entry): entry is [string, string] => typeof entry[1] === "string")) : {};
}

async function manifest(context: VerificationContext): Promise<Manifest> {
  const files = await context.projectFiles();
  const manifests = files.filter((file) => /(^|\/)package\.json$/.test(file.path));
  if (manifests.length !== 1) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  let pkg: unknown;
  try { pkg = JSON.parse(manifests[0]!.content); } catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
  if (!isObject(pkg)) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const lock = files.find((file) => file.path === manifests[0]!.path.replace(/package\.json$/, "package-lock.json"));
  let lockData: Record<string, unknown> | undefined;
  if (lock) {
    try { const parsed: unknown = JSON.parse(lock.content); if (isObject(parsed)) lockData = parsed; }
    catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
  }
  return { files, packages: { ...strings(pkg.dependencies), ...strings(pkg.devDependencies) },
    scripts: strings(pkg.scripts), lock, lockData };
}

function lockState(data: Manifest): { found: boolean; consistent?: boolean; packages?: Record<string, unknown> } {
  if (!data.lock) return { found: false };
  const packages = data.lockData?.packages;
  if (!isObject(packages) || !isObject(packages[""])) return { found: true };
  const root = packages[""] as Record<string, unknown>;
  const locked = { ...strings(root.dependencies), ...strings(root.devDependencies) };
  const names = Object.keys(data.packages);
  const consistent = names.every((name) => locked[name] === data.packages[name]);
  return { found: true, consistent, packages };
}

async function check(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const kind = request.verifierId.split(".")[1];
  const data = await manifest(context);
  const lock = lockState(data);
  if (kind === "lockfile") {
    const name = stringOption(request, "lockfile")!;
    if (name !== "package-lock.json") throw new VerificationUnavailable("UNSUPPORTED_FLOW");
    return result(request, !lock.found || lock.consistent === false ? "FAIL" : lock.consistent ? "PASS" : "NOT_VERIFIED",
      [`npm lockfile present: ${lock.found}; exact manifest dependency ranges agree: ${lock.consistent ?? "unknown"}`],
      { lockfile_required: lock.found, ...(lock.consistent !== undefined ? { lockfile_consistent: lock.consistent } : {}) },
      Number(!lock.found || lock.consistent === false));
  }
  if (kind === "install_scripts") {
    const scripts = Object.entries(data.scripts).filter(([name]) => /^(?:preinstall|install|postinstall|prepare)$/.test(name));
    const risky = scripts.filter(([_name, body]) => /(?:curl|wget)\b.*\|\s*(?:sh|bash)|\b(?:eval|sudo|rm\s+-rf)\b|https?:\/\//i.test(body));
    return result(request, risky.length ? "WARNING" : "PASS", [
      `Checked ${scripts.length} npm lifecycle scripts without logging script bodies`,
      ...risky.map(([name]) => `Potentially risky lifecycle script: ${name} [script redacted]`),
    ], { risky_install_scripts: BigInt(risky.length) }, risky.length);
  }
  if (kind === "third_party") {
    const number = Object.keys(data.packages).length;
    return result(request, "PASS", [`Found ${number} declared npm dependencies in the supplied manifest`],
      { components_requiring_review: BigInt(number) });
  }
  if (kind === "integrity") {
    if (!lock.packages) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const entries = Object.entries(lock.packages).filter(([name, value]) => name.startsWith("node_modules/") && isObject(value) &&
      typeof value.resolved === "string" && /^https?:/.test(value.resolved));
    if (!entries.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const lacking = entries.filter(([_name, value]) => !isObject(value) || typeof value.integrity !== "string" ||
      !/^sha(?:256|384|512)-/.test(value.integrity));
    return result(request, lacking.length ? "FAIL" : "PASS",
      [`Checked integrity hashes on ${entries.length} resolved npm packages; missing/unsupported: ${lacking.length}`],
      { integrity_verified: lacking.length === 0 }, lacking.length);
  }
  if (["outdated", "unsupported", "provenance"].includes(kind)) {
    if (!lock.packages) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const entries = Object.entries(lock.packages).filter(([name, value]) => name.startsWith("node_modules/") && isObject(value))
      .map(([name, value]) => [name, value as Record<string, unknown>] as const);
    if (!entries.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    if (kind === "outdated") {
      if (entries.some(([_name, value]) => typeof (value as Record<string, unknown>).latest !== "string")) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      const count = entries.filter(([_name, value]) => value.version !== value.latest).length;
      return result(request, count ? "FAIL" : "PASS", [`Compared ${entries.length} locked packages with supplied latest-version metadata; outdated: ${count}`], { outdated_packages: BigInt(count) }, count);
    }
    if (kind === "unsupported") {
      if (entries.some(([_name, value]) => typeof value.deprecated !== "boolean" && typeof value.deprecated !== "string")) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      const count = entries.filter(([_name, value]) => value.deprecated === true || typeof value.deprecated === "string").length;
      return result(request, count ? "FAIL" : "PASS", [`Reviewed support metadata for ${entries.length} locked packages; unsupported: ${count}`], { unsupported_packages: BigInt(count) }, count);
    }
    if (entries.some(([_name, value]) => typeof value.provenance !== "boolean")) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const missing = entries.filter(([_name, value]) => value.provenance !== true).length;
    return result(request, missing ? "FAIL" : "PASS", [`Reviewed provenance metadata for ${entries.length} locked packages; missing: ${missing}`], { provenance_available: missing === 0 }, missing);
  }
  if (kind === "vulnerabilities") {
    const advisoryFile = stringOption(request, "advisory_source");
    if (!advisoryFile) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const matches = await context.projectFiles(advisoryFile);
    if (matches.length !== 1) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    let raw: unknown;
    try { raw = JSON.parse(matches[0]!.content); } catch { throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE"); }
    if (!isObject(raw) || typeof raw.updatedAt !== "string" || !Array.isArray(raw.advisories)) {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    const age = Date.now() - Date.parse(raw.updatedAt);
    if (!Number.isFinite(age) || age < 0 || age > 30 * 24 * 3600 * 1000) {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    if (!lock.packages) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    const matchesAdvisory: { name: string; version: string; severity: string; id: string }[] = [];
    for (const advisory of raw.advisories) {
      if (!isObject(advisory) || typeof advisory.package !== "string" || typeof advisory.version !== "string" ||
        typeof advisory.id !== "string" || !["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(advisory.severity as string)) {
        throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      }
      if (!/^(?:@?[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]{1,128}$/.test(advisory.package) ||
        !/^[A-Za-z0-9.+_-]{1,64}$/.test(advisory.version) ||
        !/^[A-Za-z0-9_.:-]{1,128}$/.test(advisory.id)) {
        throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
      }
      const candidate = lock.packages[`node_modules/${advisory.package}`];
      if (isObject(candidate) && candidate.version === advisory.version) {
        matchesAdvisory.push({ name: advisory.package, version: advisory.version, severity: advisory.severity as string, id: advisory.id });
      }
    }
    const critical = matchesAdvisory.filter((item) => item.severity === "CRITICAL").length;
    const high = matchesAdvisory.filter((item) => item.severity === "HIGH").length;
    const problem = matchesAdvisory.length > 0;
    // This is a dated local advisory fixture, not a guarantee of complete coverage.
    return result(request, problem ? "FAIL" : "WARNING", [
      `Matched local advisory snapshot (${raw.updatedAt}) against npm lock versions`,
      ...matchesAdvisory.slice(0, 20).map((item) => `${item.name}@${item.version}: ${item.id} (${item.severity})`),
      ...(!problem ? ["No matches in the supplied snapshot; advisory coverage not independently confirmed"] : []),
    ], { critical_vulnerabilities: BigInt(critical), high_vulnerabilities: BigInt(high) }, matchesAdvisory.length);
  }
  if (kind === "audit") {
    // Never claim a complete audit if advisories or external tool results are unavailable.
    if (flag(request, "check_vulnerabilities") || flag(request, "check_outdated") || flag(request, "check_unsupported")) {
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    }
    const script = Object.entries(data.scripts).some(([name, body]) => /^(preinstall|install|postinstall)$/.test(name) && /curl.*\|/.test(body));
    return result(request, !lock.found || script ? "FAIL" : "WARNING", [
      `Limited offline npm review; lockfile present: ${lock.found}; suspicious lifecycle script: ${script}`,
      "External advisories and freshness were not checked",
    ], { lockfile_required: lock.found, critical_vulnerabilities: 0n, high_vulnerabilities: 0n }, Number(!lock.found || script));
  }
  // A remaining unsupported flow must never be reported as a clean dependency result.
  throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
}

/**
 * Creates the five dependency verifier adapters keyed by canonical verifier ID.
 * Results rely on the supplied manifest, lockfile, and alert fixtures; they do
 * not query remote registries or advisory services.
 *
 * @returns A read-only record mapping `dependencies.*` IDs to verifier adapters.
 */
export function createDependencyVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  return Object.fromEntries(IDS.map((name) => [`dependencies.${name}`, {
    execute: (r: SecurityCheckRequest, _contract: unknown, c: VerificationContext) => check(r, c),
  }]));
}
