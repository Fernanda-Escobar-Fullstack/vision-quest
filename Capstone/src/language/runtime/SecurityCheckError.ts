// Defines the stable execution error contract shared by the language and security runtime.
export type SecurityEngineErrorCode = "UNREGISTERED_VERIFIER" | "MISSING_VERIFIER_IMPLEMENTATION"
  | "INVALID_SECURITY_CONFIGURATION" | "INVALID_SECURITY_RESULT" | "AUTHORIZATION_REQUIRED";

export class SecurityEngineError extends Error {
  readonly code: SecurityEngineErrorCode;
  constructor(code: SecurityEngineErrorCode, message: string) {
    super(message);
    this.name = "SecurityEngineError";
    this.code = code;
  }
}

