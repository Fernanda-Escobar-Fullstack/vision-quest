/**
 * Builds sidecar metadata for generated WASM modules.
 *
 * The manifest records interned strings and security checks so the host runtime
 * can reconstruct only requests declared by the validated AST.
 */
import type { SecurityCheckExpression } from "../../ast/index.ts";
import type { SemanticType } from "../../semantic/index.ts";

/**
 * A configuration field belonging to an options or expectations block.
 */
export interface WasmField {
  readonly section: "options" | "expectations";
  readonly key: string;
  readonly list: boolean;
  readonly types: readonly SemanticType[];
}

/**
 * A security check call recorded in the module manifest.
 */
export interface WasmCheck {
  readonly name: string;
  readonly verifierId: string;
  readonly source?: string;
  readonly target?: string;
  readonly fields: readonly WasmField[];
}

/**
 * Sidecar metadata emitted alongside a generated WASM module.
 */
export interface WasmManifest {
  readonly version: 1;
  readonly strings: readonly string[];
  readonly checks: readonly WasmCheck[];
}

/**
 * Sidecar metadata is generated from the validated AST, never from security results.
 */
export class WasmMetadata {
  readonly strings: string[] = [];
  readonly checks: WasmCheck[] = [];

  /**
   * Interns a string and returns its manifest index.
   *
   * @param value String used by the generated module.
   * @returns The stable index of the string.
   */
  string(value: string): number {
    const existing = this.strings.indexOf(value);
    if (existing >= 0) return existing;
    return this.strings.push(value) - 1;
  }

  /**
   * Records a security check and returns its manifest index.
   *
   * @param node Validated security check expression.
   * @param fields Configuration fields serialized for the check.
   * @returns The index of the newly recorded check.
   * @throws {Error} When the check has no verifier reference.
   */
  check(node: SecurityCheckExpression, fields: readonly WasmField[]): number {
    const use = node.items.find(item => item.kind === "UseClause");
    if (!use) throw new Error("Missing verifier reference");
    const source = node.items.find(item => item.kind === "SourceClause");
    const target = node.items.find(item => item.kind === "TargetClause");
    return this.checks.push({ name: node.name.value, verifierId: `${use.reference.module.name}.${use.reference.verifier.name}`,
      ...(source ? { source: source.path.value } : {}), ...(target ? { target: target.url.value } : {}), fields }) - 1;
  }

  /**
   * @returns A manifest referencing the current string and check arrays.
   */
  manifest(): WasmManifest { return { version: 1, strings: this.strings, checks: this.checks }; }
}
