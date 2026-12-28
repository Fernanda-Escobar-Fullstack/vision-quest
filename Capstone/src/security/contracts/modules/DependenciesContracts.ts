/**
 * Declares the stable dependencies-module verifier contracts and their input
 * schemas.
 */
import type { VerifierContract } from "../VerifierContract.ts";
import { f, implementedContract } from "../ContractBuilder.ts";

/** Dependency verifier contracts covering advisories, lockfiles, scripts, integrity, and provenance. */
export const DEPENDENCIES_CONTRACTS: readonly VerifierContract[] = Object.freeze([
  implementedContract(
    "dependencies.vulnerabilities",
    "Checks dependency versions against available vulnerability advisories.",
    "required",
    "forbidden",
    false,
    false,
    {
      "advisory_source": f("string", "Configured advisory data source or local database reference.", false)
    },
    {
      "critical_vulnerabilities": f("int", "Maximum permitted critical advisories.", false, {"min": 0, "comparison": "maximum"}),
      "high_vulnerabilities": f("int", "Maximum permitted high advisories.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "dependencies.lockfile",
    "Checks lockfile presence and consistency with the manifest.",
    "required",
    "forbidden",
    false,
    false,
    {
      "lockfile": f("string", "Path to the lockfile to validate.", true)
    },
    {
      "lockfile_required": f("bool", "Whether the lockfile must exist.", true),
      "lockfile_consistent": f("bool", "Whether the lockfile must match the manifest.", false)
    },
  ),

  implementedContract(
    "dependencies.install_scripts",
    "Inspects dependency installation scripts for risky behavior.",
    "required",
    "forbidden",
    false,
    false,
    {
      "package_manager": f("string", "Package manager whose metadata is inspected.", false, {"allowedValues": ["npm"]})
    },
    {
      "risky_install_scripts": f("int", "Maximum permitted risky installation scripts.", false, {"min": 0, "comparison": "maximum"})
    },
  ),

  implementedContract(
    "dependencies.integrity",
    "Reviews available package integrity hashes and metadata.",
    "required",
    "forbidden",
    false,
    false,
    {},
    {
      "integrity_verified": f("bool", "Whether package integrity must be verified.", true)
    },
  ),

  implementedContract(
    "dependencies.third_party",
    "Identifies third-party components requiring security review.",
    "required",
    "forbidden",
    false,
    false,
    {
      "include_dev_dependencies": f("bool", "Include development dependencies in the inventory.", false)
    },
    {
      "components_requiring_review": f("int", "Maximum permitted components requiring review.", false, {"min": 0, "comparison": "maximum"})
    },
  ),
]);
