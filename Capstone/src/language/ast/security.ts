/**
 * AST node contracts for `.vq` security checks.
 *
 * Defines verifier references, source and target clauses, configuration
 * entries and scalar values, and the security check expression that groups
 * them, along with the closed `CheckItem` union.
 */

import type { AstNode, ExpressionNode } from "./core.ts";
import type { BooleanLiteral, Identifier, IntegerLiteral, StringLiteral, UnaryExpression } from "./expressions.ts";

/**
 * Reference to a verifier identified by a module and a verifier name.
 *
 * The two identifiers are distinct, keeping verifier registry lookup
 * unambiguous.
 */
export interface VerifierReference extends AstNode<"VerifierReference"> {
  readonly module: Identifier;
  readonly verifier: Identifier;
}

/**
 * `use` clause selecting the verifier to run.
 */
export interface UseClause extends AstNode<"UseClause"> {
  readonly reference: VerifierReference;
}

/**
 * `source` clause pointing at the input to analyze.
 */
export interface SourceClause extends AstNode<"SourceClause"> {
  readonly path: StringLiteral;
}

/**
 * `target` clause pointing at the URL to analyze.
 */
export interface TargetClause extends AstNode<"TargetClause"> {
  readonly url: StringLiteral;
}

/**
 * Negative integer represented as a unary minus applied to an integer literal.
 *
 * The configuration grammar permits unary minus only on an integer literal.
 */
export type NegativeConfigInteger = UnaryExpression & {
  readonly operator: "-";
  readonly argument: IntegerLiteral;
};
/**
 * A single configuration value: an integer, boolean, string, identifier, or
 * negative integer.
 */
export type ConfigScalar = IntegerLiteral | BooleanLiteral | StringLiteral | Identifier | NegativeConfigInteger;

/**
 * Ordered list of configuration scalar values.
 */
export interface ConfigList extends AstNode<"ConfigList"> {
  readonly elements: readonly ConfigScalar[];
}

/**
 * A configuration value, either a single scalar or a list of scalars.
 */
export type ConfigValue = ConfigScalar | ConfigList;

/**
 * One `key: value;` configuration entry.
 */
export interface ConfigEntry extends AstNode<"ConfigEntry"> {
  readonly key: Identifier;
  readonly value: ConfigValue;
}

/**
 * `options` block holding configuration entries.
 */
export interface OptionsBlock extends AstNode<"OptionsBlock"> {
  readonly entries: readonly ConfigEntry[];
}

/**
 * `expect` block holding expected-result configuration entries.
 */
export interface ExpectBlock extends AstNode<"ExpectBlock"> {
  readonly entries: readonly ConfigEntry[];
}

/**
 * Closed union of the clauses and blocks allowed inside a security check.
 */
export type CheckItem = UseClause | SourceClause | TargetClause | OptionsBlock | ExpectBlock;

/**
 * A `check` expression grouping a named check with its clauses and blocks.
 *
 * Item order and duplicates are preserved for the later semantic and
 * configuration validator; the parser validates syntax only, not verifier
 * registration or required inputs.
 */
export interface SecurityCheckExpression extends ExpressionNode<"SecurityCheckExpression"> {
  readonly name: StringLiteral;
  readonly items: readonly CheckItem[];
}
