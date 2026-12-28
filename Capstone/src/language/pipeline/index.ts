/**
 * Public barrel for the pipeline helpers that sit between semantics and the
 * execution backends: program preparation before execution and the harness
 * that verifies optimizations preserve observable behavior.
 */
export { OptimizedProgramPreparation, type ProgramPreparation } from "./ProgramPreparation.ts";
export { OptimizationEquivalenceHarness, type OptimizationEquivalenceOptions, type OptimizationEquivalenceResult } from "./OptimizationEquivalenceHarness.ts";
