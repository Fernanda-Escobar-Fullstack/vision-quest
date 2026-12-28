// Maps completed checks to the shared CLI policy convention, without re-evaluating verifiers.
export function securityPolicyExitCode(statuses) {
  if (statuses.some(status => status === "FAIL" || status === "WARNING")) return 1;
  if (statuses.includes("NOT_VERIFIED")) return 3;
  return 0;
}
