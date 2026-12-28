/**
 * Public AST-to-C API for transpilation, native execution, and equivalence
 * testing.
 *
 * Parsing and native compilation remain separate responsibilities.
 */
export { CTranspiler } from "./CTranspiler.ts";
export type { CTranspilationResult, CTranspilerOptions } from "./CTranspiler.ts";
export { CTranspilationService } from "./CTranspilationService.ts";
export type { CFileOptions, CFileResult } from "./CTranspilationService.ts";
export { NativeCCompiler } from "./CCompiler.ts";
export type { CCompiler, CCompilationResult } from "./CCompiler.ts";
export type { CTranspilerDiagnostic, CTranspilerDiagnosticCode } from "./CTranspilerDiagnostic.ts";
export { CTypeMapper } from "./CTypeMapper.ts";
export type { CIntegerWidth, CRepresentableType, CScalarType, CValueType } from "./CTypeMapper.ts";

// Public native execution and test-only final-state capture APIs.
export { CExecutableRunner } from "./CExecutableRunner.ts";
export type { CExecutionResult, CExecutionOptions } from "./CExecutableRunner.ts";
export { extractFinalVariables } from "../runtime/CFinalVariableRecords.ts";
export type { CFinalValue } from "../runtime/CFinalVariableRecords.ts";
export { CEquivalenceHarness } from "./CEquivalenceHarness.ts";
export type { CEquivalenceOptions, CEquivalenceResult } from "./CEquivalenceHarness.ts";
