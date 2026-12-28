/**
 * Helpers for reporting optimizer behavior: field-level AST change descriptions
 * and diagnostics for constant arithmetic that optimization left in place.
 */
import { isDeepStrictEqual } from "node:util";
import type { Program } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import { rewriteExpressions } from "./AstExpressionRewriter.ts";
import { integerConstant } from "./IntegerConstants.ts";

/** A single changed AST field between two program versions. */
export interface OptimizationChange {
  /** Dotted/indexed path to the changed field within the program. */
  readonly path: string;
  /** Value before transformation. */
  readonly before: unknown;
  /** Value after transformation. */
  readonly after: unknown;
  /** Source location associated with the change, when available. */
  readonly span?: SourceSpan;
}

/** A non-fatal diagnostic about arithmetic retained after optimization. */
export interface OptimizationDiagnostic {
  /** Stable diagnostic code, for example `DIVISION_BY_ZERO_RETAINED`. */
  readonly code: string;
  /** Human-readable explanation. */
  readonly message: string;
  /** Source location of the retained expression. */
  readonly span: SourceSpan;
}

// Compare changed AST fields without reporting execution metadata as source edits.
/**
 * Compares two programs and reports each changed AST field.
 *
 * `span` and `evaluation` metadata are ignored so that location bookkeeping is
 * not presented as a source edit.
 *
 * @param before The program before transformation.
 * @param after The program after transformation.
 * @returns One entry per differing field, with its path and optional span.
 */
export function describeChanges(before: Program, after: Program): OptimizationChange[] {
  const changes: OptimizationChange[] = [];
  function visit(a: unknown, b: unknown, path: string, span?: SourceSpan): void {
    if (isDeepStrictEqual(a, b)) return;
    if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) {
      a.forEach((value, index) => visit(value, b[index], `${path}[${index}]`, span));
      return;
    }
    if (a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)) {
      const left = a as Record<string, unknown>;
      const right = b as Record<string, unknown>;
      const location = (left.span as SourceSpan | undefined) ?? span;
      if (left.kind === right.kind) {
        for (const key of new Set([...Object.keys(left), ...Object.keys(right)])) {
          if (key !== "span" && key !== "evaluation") visit(left[key], right[key], `${path}.${key}`, location);
        }
        return;
      }
      span = location;
    }
    changes.push({ path, before: a, after: b, ...(span ? { span } : {}) });
  }
  visit(before, after, "program");
  return changes;
}

// Report retained constant arithmetic without evaluating the program.
/**
 * Reports constant arithmetic left in the program after optimization.
 *
 * Detects retained division by zero and arithmetic outside the shared safe
 * integer range, without executing the program.
 *
 * @param program The optimized program to inspect.
 * @returns Diagnostics for each retained constant arithmetic expression.
 */
export function inspectRetainedArithmetic(program: Program): OptimizationDiagnostic[] {
  const diagnostics: OptimizationDiagnostic[] = [];
  rewriteExpressions(program, (node) => {
    if (node.kind !== "BinaryExpression" || !["+", "-", "*", "/"].includes(node.operator)) return node;
    const left = integerConstant(node.left);
    const right = integerConstant(node.right);
    if (node.operator === "/" && right === 0n) {
      diagnostics.push({ code: "DIVISION_BY_ZERO_RETAINED", message: "Division by zero was left unchanged; runtime rules still apply.", span: node.span });
    } else if (left !== undefined && right !== undefined && integerConstant(node) === undefined) {
      diagnostics.push({ code: "NUMERIC_RANGE_RETAINED", message: "Arithmetic outside the shared safe integer range was left unchanged.", span: node.span });
    }
    return node;
  });
  return diagnostics;
}
