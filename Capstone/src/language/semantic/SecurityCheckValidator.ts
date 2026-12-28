/**
 * Semantic validation for security check expressions.
 *
 * Verifies clause structure, verifier registration, source and target inputs,
 * and options/expect configuration against the verifier contracts. Diagnostics
 * are forwarded to the owning semantic analyzer.
 */

import type { SecurityCheckExpression } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import type { VerifierContract } from "../../security/contracts/VerifierContract.ts";
import type { VerifierContractLookup } from "./VerifierContractLookup.ts";
import type { InferredType, SemanticErrorCode } from "./SemanticAnalyzer.ts";
import { ConfigFieldValidator } from "./ConfigFieldValidator.ts";

/**
 * Checks verifier clauses and configuration independently from general
 * expression inference.
 */
export class SecurityCheckValidator {
  private readonly registry: VerifierContractLookup;
  private readonly reportDiagnostic: (code: SemanticErrorCode, message: string, span: SourceSpan) => void;
  private readonly configValidator: ConfigFieldValidator;

  /**
   * Creates a validator bound to a verifier registry.
   * @param registry Lookup used to resolve verifier contracts.
   * @param reportDiagnostic Reports a semantic diagnostic.
   * @param resolveIdentifier Resolves a variable name to its current type.
   */
  constructor(
    registry: VerifierContractLookup,
    reportDiagnostic: (code: SemanticErrorCode, message: string, span: SourceSpan) => void,
    resolveIdentifier: (name: string) => InferredType | undefined,
  ) {
    this.registry = registry;
    this.reportDiagnostic = reportDiagnostic;
    this.configValidator = new ConfigFieldValidator(reportDiagnostic, resolveIdentifier);
  }

  // Reports a security-specific diagnostic through the owning analysis session.
  private report(code: SemanticErrorCode, message: string, span: SourceSpan): void {
    this.reportDiagnostic(code, message, span);
  }

  /**
   * Validates a security check against the registry and the current scope.
   * @param expression Security check expression to validate.
   */
  validate(expression: SecurityCheckExpression): void {
    if (expression.name.value.trim().length === 0) {
      this.report("EMPTY_CHECK_NAME", "A security check must have a non-empty name", expression.name.span);
    }

    const uses = expression.items.filter((item) => item.kind === "UseClause");
    const sources = expression.items.filter((item) => item.kind === "SourceClause");
    const targets = expression.items.filter((item) => item.kind === "TargetClause");
    const optionsBlocks = expression.items.filter((item) => item.kind === "OptionsBlock");
    const expectBlocks = expression.items.filter((item) => item.kind === "ExpectBlock");

    if (uses.length === 0) {
      this.report("MISSING_USE_CLAUSE", "A security check must contain exactly one use clause", expression.span);
    } else if (uses.length > 1) {
      this.report("DUPLICATE_CLAUSE", "A security check cannot contain more than one use clause", uses[1].span);
    }

    this.reportDuplicateClause(sources, "source");
    this.reportDuplicateClause(targets, "target");
    this.reportDuplicateClause(optionsBlocks, "options");
    this.reportDuplicateClause(expectBlocks, "expect");

    for (const source of sources) {
      if (source.path.value.trim().length === 0) {
        this.report("INVALID_SOURCE_PATH", "The source path cannot be empty", source.path.span);
      }
    }

    for (const target of targets) {
      this.validateTarget(target.url.value, target.url.span);
    }

    if (uses.length !== 1) {
      this.configValidator.inferUnboundConfigValues(optionsBlocks, expectBlocks);
      return;
    }

    const reference = uses[0].reference;
    const contract = this.registry.get(reference.module.name, reference.verifier.name);

    if (contract === undefined) {
      this.report(
        "UNKNOWN_VERIFIER",
        `Verifier '${reference.module.name}.${reference.verifier.name}' is not registered`,
        reference.span,
      );
      this.configValidator.inferUnboundConfigValues(optionsBlocks, expectBlocks);
      return;
    }

    this.validateInputClauses(contract, sources.length, targets.length, reference.span);

    for (const block of optionsBlocks) {
      this.configValidator.validateConfigEntries(block.entries, contract.options, "options");
    }

    for (const block of expectBlocks) {
      this.configValidator.validateConfigEntries(block.entries, contract.expectations, "expect");
    }

    this.configValidator.validateRequiredFields(contract.options, optionsBlocks.flatMap((block) => block.entries), "options", expression.span);
    this.configValidator.validateRequiredFields(contract.expectations, expectBlocks.flatMap((block) => block.entries), "expect", expression.span);
  }

  private validateInputClauses(
    contract: VerifierContract,
    sourceCount: number,
    targetCount: number,
    span: SourceSpan,
  ): void {
    this.validateInputRequirement("source", contract.source, sourceCount, span);
    this.validateInputRequirement("target", contract.target, targetCount, span);

    if (contract.requireAnyInput && sourceCount === 0 && targetCount === 0) {
      this.report(
        "MISSING_REQUIRED_CLAUSE",
        `Verifier '${contract.id}' requires a source clause, a target clause, or both`,
        span,
      );
    }
  }

  private validateInputRequirement(
    name: "source" | "target",
    requirement: VerifierContract["source"],
    count: number,
    span: SourceSpan,
  ): void {
    if (requirement === "required" && count === 0) {
      this.report("MISSING_REQUIRED_CLAUSE", `Verifier requires a '${name}' clause`, span);
    }

    if (requirement === "forbidden" && count > 0) {
      this.report("UNEXPECTED_CLAUSE", `This verifier does not accept a '${name}' clause`, span);
    }
  }

  private reportDuplicateClause(
    items: readonly { readonly span: SourceSpan }[],
    name: string,
  ): void {
    if (items.length > 1) {
      this.report("DUPLICATE_CLAUSE", `A security check cannot contain more than one '${name}' clause`, items[1].span);
    }
  }

  private validateTarget(value: string, span: SourceSpan): void {
    try {
      const target = new URL(value);

      if ((target.protocol !== "http:" && target.protocol !== "https:") ||
          target.hostname.length === 0 || target.username.length > 0 || target.password.length > 0) {
        this.report(
          "INVALID_TARGET_URL",
          "A target must be an absolute HTTP or HTTPS URL without embedded credentials",
          span,
        );
      }
    } catch {
      this.report("INVALID_TARGET_URL", "A target must be a valid absolute HTTP or HTTPS URL", span);
    }
  }

}
