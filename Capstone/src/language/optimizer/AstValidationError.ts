/**
 * Error thrown when an AST fails structural, semantic, or security validation
 * during optimization.
 *
 * The `stage` records which pass or phase detected the failure; the message
 * includes it as a prefix.
 */
export class AstValidationError extends Error {
  readonly stage: string;

  /**
   * @param stage The pass or phase that detected the failure.
   * @param message Detail about the failed validation.
   */
  constructor(stage: string, message: string) {
    super(`${stage}: ${message}`);
    this.name = "AstValidationError";
    this.stage = stage;
  }
}
