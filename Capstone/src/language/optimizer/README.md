# Optimization Engine

The optimizer is an independent AST-to-AST stage. The interpreter and C transpiler use the shared AST execution metadata, not the optimizer implementation. Optimization is opt-in in the API and CLI. Existing commands run without optimization unless requested.

## Usage

```ts
import { Optimizer } from "./src/language/optimizer/index.ts";
import { parseSource } from "./src/language/parser/index.ts";
import { SemanticAnalyzer } from "./src/language/semantic/index.ts";
import { Interpreter } from "./src/language/interpreter/Interpreter.ts";
import { CTranspiler } from "./src/language/transpiler/index.ts";
import { createDefaultVerifierRegistry } from "./src/security/registry/index.ts";

const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
const original = parseSource("let flag = ((true)); print(flag);", "example.vq");
const optimizer = new Optimizer(analyzer);
const optimized = optimizer.optimize(original, {}, "example.vq");
const execution = await new Interpreter(analyzer).run(optimized, "example.vq");
const generated = new CTranspiler(analyzer).transpile(optimized, "example.vq");
```

For programs with imports, resolve the project with `VqProjectResolver` before optimization, just as for existing AST consumers.

## Pass configuration

- `enabled: false`: return an isolated, validated copy without executing passes.
- `enabledPasses`: select a subset of registered pass IDs; an empty list selects none.
- `disabledPasses`: exclude registered IDs, taking precedence over inclusion.
- Passes execute in registration order, not selection order. Duplicate registration IDs and unknown selection IDs are rejected.
- Supply an ordered array of `OptimizationPass` implementations as the second constructor argument to replace the default pipeline.

The `redundant-boolean-grouping` pass removes grouping around boolean literals, retaining the outer source span. The expression rewriter traverses nested executable expressions and control-flow blocks but leaves security configuration untouched.

## Validation and guarantees

The engine validates node kinds, field shapes, operators, source spans and semantic correctness before optimization and after each enabled pass. Each pass receives a detached copy; accepted results are also detached. A malformed or semantically invalid result stops the pipeline with an `AstValidationError` identifying the stage. Source ranges must originate in the input AST.

Structural and semantic validity do not prove behavioral equivalence for arbitrary custom passes. Pass authors must preserve observable behavior and test both execution backends. The built-in passes preserve the original logical step budget and keep security checks unchanged. Optimization is available through the API and the `--optimize` CLI flag.

## Validation commands

```sh
npm run typecheck
npm run validate
node --experimental-strip-types --test tests/unit/language/optimizer.test.mjs
```

## Arithmetic and constant optimization

The default pipeline runs boolean grouping, constant propagation, constant
folding, arithmetic simplification, constant condition evaluation, boolean
simplification, and unreachable branch removal in that order. Use `enabledPasses` or
`disabledPasses` to select `constant-propagation`, `constant-folding`, and
`arithmetic-simplification` independently. The optimizer validates the original
program and every intermediate AST.

- Propagation tracks proven integer values through declarations and assignments.
  Facts are discarded at control-flow joins, loop boundaries and imports; each
  nested block starts with an empty fact map. Security configuration and result
  property owners are not rewritten.
- Folding evaluates nested integer arithmetic using BigInt and truncates division
  toward zero. Every intermediate result must fit the conservative symmetric
  signed 32-bit range (-2147483647 through 2147483647), shared by both C widths
  and the interpreter. Division by zero, out-of-range values and the asymmetric
  minimum are left to the original backend. Incompatible types are rejected by
  semantic validation before any pass executes.
- Simplification removes additive zero, subtractive zero, multiplicative one
  and division by one without discarding the nonconstant operand or its span.
  Multiplication by zero is deliberately not removed because it can hide errors.

These passes preserve the original execution-step budget, including the steps of removed operands and synthetic negative literals. The original backend differences for overflow remain. Programs are optimized only when explicitly requested through the API or CLI.

### Constant Folding Demonstration

From the repository root, run:

```sh
node --experimental-strip-types scripts/demo-constant-optimization.mjs
```

The demonstration prints the original multiplication AST and its replacement
integer literal (`6`), verifies output, final variables, trace and execution-step equivalence, and compares the number of executable AST nodes. The example also folds `(2 + 3) * 4` to `20`.

## Logical and control flow optimization

- `constant-condition` evaluates safe integer comparisons, boolean equality,
  logical expressions and negation when the result is known.
- `boolean-simplification` removes neutral operands and respects short-circuit
  evaluation. It keeps a left operand that must run even when the right operand
  determines the result.
- `unreachable-branch` clears proven unreachable block bodies, including false
  loop bodies. It keeps the original control statement and block scopes.
  It does not unroll loops or remove assertions from reachable code.

The passes keep security checks, unsupported string and integer literals, and
other backend-sensitive expressions in discarded code when safety is uncertain.
They retain the spans of surviving expressions and the original condition span
when folding to a literal. The built-in passes keep the original iteration count, step budget, and failure location. Behavioral equivalence assumes valid input for both backends.

```sh
node --experimental-strip-types --test tests/unit/language/control-flow-optimizer.test.mjs
```

## Security-aware optimization

The optimizer treats security checks and result properties as protected operations. It validates their source order and configuration after each pass. Status comparisons keep their original meaning. Ordinary calculations before or after a check may still be simplified.

- Check names, verifier IDs, `source`, `target`, `options`, and `expect` entries remain unchanged.
- Checks in unreachable branches remain in the AST but are not executed.
- Reachable assertions, result values, findings, evidence and report references remain intact.
- Authorization, verifier request validation, and policy evaluation remain the responsibility of the existing Security Engine. The optimizer does not run verifiers or create reports.
- Snapshot replay keeps the recorded Analysis ID. Independent live analyses still receive their own IDs.
- Custom passes that change a program with checks, result properties, assertions or loops are rejected until their implementation is reviewed and registered as verified. Unverified passes may operate on ordinary programs, but their equivalence and exact step accounting are the responsibility of their authors.

## Execution budgets

Optimized expressions carry internal `evaluation` metadata when a transformation changes the steps or source location. The interpreter and C emitter charge the original steps before and after the remaining operation, including conditional steps for short-circuit logic. The metadata is part of the AST and survives cloning and JSON serialization. It is not source-language syntax and must not be edited manually.

The loop body and guard retain their lexical scope and iteration checks. The default passes do not unroll loops or raise execution limits. A folded expression can require fewer arithmetic operations without reducing the logical budget. Step counts measure resource limits, not elapsed time or CPU instructions.

The AST API is a trusted in-process interface, not a security sandbox for arbitrary JavaScript plugins. No new dependency on the Security Engine is introduced in the optimizer or AST layer.

```sh
node --experimental-strip-types --test tests/unit/language/security-aware-optimizer.test.mjs
```

## Execution pipeline

Use the same optional flag for interpretation and native C generation:

```sh
npm run vq -- run examples/constant-optimization.vq --optimize
npm run vq -- transpile examples/constant-optimization.vq --output /tmp/vq-optimized.c --run --optimize
```

Omit `--optimize` to use the original AST. Imports are resolved before optimization. The interpreter and C generator consume the same AST contract. `OptimizedProgramPreparation` can also be injected into `CTranspilationService` for file-based generation, or called before `Interpreter.run` in application code.

To compare four executions of the same program:

```ts
import { OptimizationEquivalenceHarness } from "./src/language/pipeline/index.ts";

const comparison = await new OptimizationEquivalenceHarness(analyzer).compare(original, "example.vq");
console.log(comparison.outcome);
```

The harness compares printed output (including output before runtime failures), final scalar variables, errors and native exit codes. It also compares full interpreter results or failure traces, including source locations and logical execution budgets on successful runs. Native diagnostics are compared before and after optimization. `MATCH` means that the observed behavior agrees; it is not a proof for every possible input. Unsupported C programs return `UNSUPPORTED`, including bounded integer overflow when interpretation succeeds. Native step-limit diagnostics do not expose source spans in the existing C runtime.

### Security replay

For deterministic security comparisons, pass a factory that loads the same historical report for each execution:

```ts
const comparison = await new OptimizationEquivalenceHarness(analyzer).compare(original, "policy.vq", {
  securityExecutorFactory: () => SnapshotSecurityExecutor.load(store, analysisId, registry),
});
```

Each of the four executions receives a fresh executor. The harness records and compares the ordered requests and returned values in memory; it does not write these observations to reports. The factory must provide deterministic test or snapshot results, not repeat live scans. Snapshot execution uses the existing replay restrictions, including the limitation that historical reports do not retain all original request parameters. The harness does not relax authorization or snapshot validation. Its returned outputs and diagnostic details are intended for trusted development use and should not be published automatically.

For native replay through the CLI:

```sh
npm run vq -- transpile examples/security-policy-snapshot.vq --output /tmp/vq-policy.c --run --optimize --security-mode snapshot --analysis-id <uuid> --report-dir .visionquest/reports
```

The interpreter's snapshot mode remains available through its injected executor API. The `run` command retains its existing live execution and reporting behavior. Historical reports are not modified by the optimizer.

```sh
node --experimental-strip-types --test tests/unit/language/optimization-pipeline.test.mjs
```

## Inspect optimization

```sh
npm run vq -- optimize --list-passes
npm run vq -- optimize examples/constant-optimization.vq
npm run vq -- optimize examples/constant-optimization.vq --pass constant-folding --json
npm run vq -- optimize examples/constant-optimization.vq --no-optimize
npm run vq -- run examples/constant-optimization.vq --pass constant-folding
npm run vq -- transpile examples/constant-optimization.vq --optimize --disable-pass constant-propagation
```

The inspection command resolves imports and validates the AST without executing the program. It shows the original and optimized AST, changes by pass, source locations and diagnostics for retained constant division by zero or arithmetic outside the shared safe range. Passes with no changes are listed too. It does not report every reason a dynamic expression was left unchanged. Unknown passes and rejected transformations return an error. Pass selection follows registration order; exclusion takes precedence. Normal execution remains unchanged when optimization is disabled. JSON evidence includes literal source values and absolute source paths; inspect it before sharing. Repeated runs using the same files and options produce the same evidence.

## Before and after demonstration

```sh
node --experimental-strip-types scripts/verify-optimization.mjs
```

The original example uses `maxAttempts * multiplier` and `(2 + 3) * 4`. Constant propagation and folding replace those expressions with `6` and `20`. The script compares all four execution paths and checks the illustrative simplified `.vq` file against their output. The simplified source file is not a serialization of execution metadata: running it independently may use fewer logical steps. The actual optimized AST retains the original logical step budget. The comparison requires a local C11 compiler and fails if either backend cannot run the example.

The automated inspection tests cover each registered pass individually and compare one representative request from each of the eight security families using controlled executors, not live scans. Existing tests cover historical snapshot replay, errors, scopes, reassignment and execution limits.
