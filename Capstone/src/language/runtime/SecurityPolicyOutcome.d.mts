import type { SecurityStatus } from "./RuntimeEnvironment.ts";
export function securityPolicyExitCode(statuses: readonly SecurityStatus[]): 0 | 1 | 3;
