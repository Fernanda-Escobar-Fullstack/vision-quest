import type { SourceSpan } from "../lexer/tokens.ts";
import type { ExecutionTrace, RuntimeValue } from "./RuntimeEnvironment.ts";
import { traceValue } from "./RuntimeValueFormatter.ts";

// Records ordered, redacted runtime events independently of variable storage.
export class ExecutionTraceRecorder {
  private readonly trace: ExecutionTrace[] = [];

  record(kind: ExecutionTrace["kind"], detail: string, span: SourceSpan, scopes: readonly ReadonlyMap<string, RuntimeValue>[]): void {
    // Save the visible variable state after each event.
    const variables: Record<string, string> = Object.create(null);
    for (const scope of scopes) {
      for (const [name, value] of scope) variables[name] = traceValue(value);
    }
    this.trace.push(Object.freeze({
      kind, detail, span, sequence: this.trace.length + 1,
      variables: Object.freeze(variables),
    }));
  }

  // Exposes the live list for error construction, preserving existing semantics.
  get entries(): readonly ExecutionTrace[] { return this.trace; }

  // Publishes an immutable trace for successful executions.
  snapshot(): readonly ExecutionTrace[] { return Object.freeze([...this.trace]); }
}
