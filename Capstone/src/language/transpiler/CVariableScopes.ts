/**
 * Tracks the nearest visible variable type across generated lexical blocks.
 */
import type { InferredType } from "../semantic/SemanticAnalyzer.ts";

/**
 * Tracks the nearest visible variable type across generated lexical blocks.
 */
export class CVariableScopes {
  private readonly scopes: Map<string, InferredType>[] = [new Map()];

  /**
   * Opens a new lexical scope without discarding outer bindings.
   */
  enter(): void {
    this.scopes.push(new Map());
  }

  /**
   * Leaves a nested block while keeping global bindings available.
   *
   * @throws {Error} When attempting to close the root scope.
   */
  exit(): void {
    if (this.scopes.length === 1) throw new Error("Cannot close the root C generation scope");
    this.scopes.pop();
  }

  /**
   * Rejects duplicate declarations in the same scope but allows shadowing.
   *
   * @param name Variable name.
   * @param type Inferred type of the variable.
   * @returns `true` when the declaration was added, `false` on a duplicate.
   */
  declare(name: string, type: InferredType): boolean {
    const scope = this.scopes[this.scopes.length - 1]!;
    if (scope.has(name)) return false;
    scope.set(name, type);
    return true;
  }

  /**
   * Returns the variables declared in the current block without exposing mutable scopes.
   *
   * @returns A copy of the current block's variable types.
   */
  current(): ReadonlyMap<string, InferredType> {
    return new Map(this.scopes[this.scopes.length - 1]!);
  }

  /**
   * Looks up the nearest lexical declaration for assignment and inference.
   *
   * @param name Variable name to resolve.
   * @returns The nearest visible type, or `undefined` when not declared.
   */
  resolve(name: string): InferredType | undefined {
    for (let index = this.scopes.length - 1; index >= 0; index -= 1) {
      const type = this.scopes[index]!.get(name);
      if (type !== undefined) return type;
    }
    return undefined;
  }
}
