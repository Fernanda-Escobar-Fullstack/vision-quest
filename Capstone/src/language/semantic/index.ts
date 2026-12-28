/**
 * Public entry point for the semantic analysis stage, re-exporting the
 * analyzer, its error type, result and diagnostic types, and the verifier
 * contract lookup port.
 */

export { SemanticAnalyzer } from "./SemanticAnalyzer.ts";
export { SemanticAnalysisError } from "./SemanticAnalysisError.ts";
export type {
  SemanticAnalysisResult,
  SemanticDiagnostic,
  SemanticErrorCode,
  SemanticType,
} from "./SemanticAnalyzer.ts";
export type { VerifierContractLookup } from "./VerifierContractLookup.ts";
