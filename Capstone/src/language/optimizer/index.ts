/**
 * Public barrel for the optimization subsystem.
 *
 * Re-exports the optimizer, the pass contract and options, the AST/semantic
 * validation helpers, the expression rewriter, every built-in optimization
 * pass, and the security guard used to keep optimizations behavior-preserving.
 */
export { Optimizer, type OptimizationSemanticValidator } from "./Optimizer.ts";
export type { OptimizationPass, OptimizationOptions } from "./OptimizationPass.ts";
export { AstValidator } from "./AstValidator.ts";
export { AstValidationError } from "./AstValidationError.ts";
export { rewriteExpressions } from "./AstExpressionRewriter.ts";
export { RedundantBooleanGroupingPass } from "./passes/RedundantBooleanGroupingPass.ts";
export { ConstantPropagationPass } from "./passes/ConstantPropagationPass.ts";
export { ConstantFoldingPass } from "./passes/ConstantFoldingPass.ts";
export { ArithmeticSimplificationPass } from "./passes/ArithmeticSimplificationPass.ts";
export { ConstantConditionPass } from "./passes/ConstantConditionPass.ts";
export { BooleanSimplificationPass } from "./passes/BooleanSimplificationPass.ts";
export { UnreachableBranchPass } from "./passes/UnreachableBranchPass.ts";
export { SecurityOptimizationGuard } from "./SecurityOptimizationGuard.ts";
