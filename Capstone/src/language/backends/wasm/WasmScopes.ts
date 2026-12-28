/**
 * Maps lexical identifiers to unique WebAssembly function locals across nested
 * scopes.
 */
import type { SemanticType } from "../../semantic/index.ts";

/**
 * A lexical variable bound to a generated WASM local.
 */
export interface WasmLocal { readonly name: string; readonly type: SemanticType }

/**
 * Maps lexical identifiers to unique WebAssembly function locals.
 */
export class WasmScopes {
  private readonly scopes = [new Map<string, WasmLocal>()];
  readonly locals: string[] = [];

  /**
   * Allocates a fresh anonymous local.
   *
   * @returns The generated local name.
   */
  temporary(): string {
    const local = `$v${this.locals.length}`;
    this.locals.push(local);
    return local;
  }

  /**
   * Declares a named local in the current scope.
   *
   * @param name Source-level variable name.
   * @param type Inferred semantic type.
   * @returns The generated local name.
   */
  declare(name: string, type: SemanticType): string {
    const local = this.temporary();
    this.scopes.at(-1)!.set(name, { name: local, type });
    return local;
  }

  /**
   * Resolves the nearest visible binding for a name.
   *
   * @param name Source-level variable name.
   * @returns The bound local and its type.
   * @throws {Error} When the name is not declared in any active scope.
   */
  lookup(name: string): WasmLocal {
    for (const scope of [...this.scopes].reverse()) {
      const local = scope.get(name);
      if (local) return local;
    }
    throw new Error(`Undefined local: ${name}`);
  }

  /**
   * Runs an action inside a nested lexical scope.
   *
   * @param action Action executed while the nested scope is active.
   * @returns The action's result.
   */
  nested<T>(action: () => T): T {
    this.scopes.push(new Map());
    try { return action(); } finally { this.scopes.pop(); }
  }
}
