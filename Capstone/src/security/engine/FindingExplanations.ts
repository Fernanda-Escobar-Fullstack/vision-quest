/**
 * Builds standardized, non-alarmist explanations and risk descriptions for
 * security check outcomes and generated findings.
 */
import type { SecurityStatus } from "../../language/runtime/RuntimeEnvironment.ts";

const RISKS: Readonly<Record<string, string>> = Object.freeze({
  secrets: "Exposed credentials, environment values, or private keys can let an unauthorized party access data or services as the application.",
  authentication: "Weak authentication or session controls can allow account takeover, session theft, or continued access after a user should have been signed out.",
  api: "Missing API authentication, authorization, validation, or transport controls can expose data or permit actions the caller is not allowed to perform.",
  code: "Unsafe data flow or validation patterns can allow untrusted input to change queries, commands, pages, files, or error responses in unintended ways.",
  dependencies: "Uncontrolled or vulnerable dependencies can introduce known flaws, unreviewed installation behavior, or artifacts whose origin and integrity cannot be established.",
  web: "Missing browser and transport protections can expose traffic, application internals, or user actions to interception, injection, or unintended public access.",
  monitoring: "Insufficient logs, alerts, exception handling, or health signals can expose sensitive data or delay detection and investigation of an attack or outage.",
  production: "Unsafe production configuration, recovery, timeout, retry, or deployment controls can increase exposure, prolong failures, or prevent reliable restoration.",
});

function verifierLabel(verifierId: string): string {
  const [module = "security", verifier = "control"] = verifierId.split(".", 2);
  return `${module} ${verifier.replaceAll("_", " ")}`;
}

function riskFor(verifierId: string): string {
  return RISKS[verifierId.split(".", 1)[0]!] ?? "A failed security control can leave the inspected application exposed to unintended access or behavior.";
}

function reasonLabel(reason: string | undefined): string {
  return (reason ?? "INSUFFICIENT_EVIDENCE").replaceAll("_", " ").toLowerCase();
}

/**
 * Produces a human-readable explanation of a security check outcome, including
 * the corresponding risk for FAIL and WARNING states.
 *
 * @param verifierId Canonical verifier identifier (`module.verifier`).
 * @param status The status to explain.
 * @param reason Optional reason code used for non-conclusive statuses.
 * @returns A complete explanation sentence or sentences.
 */
export function explainSecurityCheck(verifierId: string, status: SecurityStatus, reason?: string): string {
  const label = verifierLabel(verifierId);
  if (status === "PASS") return `The ${label} check completed with sufficient evidence and found no violation of the declared policy in the inspected scope.`;
  if (status === "FAIL") return `The ${label} check confirmed that observed evidence does not satisfy the declared policy. ${riskFor(verifierId)}`;
  if (status === "WARNING") return `The ${label} check found suspicious indicators, but the available evidence does not confirm an exploitable vulnerability. ${riskFor(verifierId)}`;
  if (status === "NOT_APPLICABLE") return `The ${label} control was not evaluated because it does not apply to the supplied target or configuration (${reasonLabel(reason)}).`;
  return `The ${label} check could not reach a security conclusion because verification was incomplete (${reasonLabel(reason)}). This result does not show that the control passed or failed.`;
}

/**
 * Produces an explanation for an aggregated finding generated from a verifier
 * observation count, distinguishing confirmed policy failures from warnings.
 *
 * @param verifierId Canonical verifier identifier (`module.verifier`).
 * @param status Status associated with the finding.
 * @param count Number of observations recorded by the verifier.
 * @returns A complete explanation sentence or sentences.
 */
export function explainGeneratedFinding(verifierId: string, status: SecurityStatus, count: bigint): string {
  const label = verifierLabel(verifierId);
  if (status === "FAIL") return `The ${label} check recorded ${count} observation(s) that violate the declared policy. The control failure is confirmed by the available evidence, although exploitation is not established. ${riskFor(verifierId)}`;
  return `The ${label} check recorded ${count} suspicious observation(s). They may indicate a security weakness, but the available evidence does not confirm exploitation. ${riskFor(verifierId)}`;
}
