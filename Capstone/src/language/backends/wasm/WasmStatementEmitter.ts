import type { Statement } from "../../ast/index.ts";
import { WasmExpressionEmitter, unsupported } from "./WasmExpressionEmitter.ts";
import type { WasmScopes } from "./WasmScopes.ts";
import type { WasmMetadata } from "./WasmManifest.ts";

export class WasmStatementEmitter {
  private readonly scopes: WasmScopes;
  private readonly expressions: WasmExpressionEmitter;
  private nextLabel = 0;
  constructor(scopes: WasmScopes, metadata: WasmMetadata) { this.scopes = scopes; this.expressions = new WasmExpressionEmitter(scopes, metadata); }

  emit(body: readonly Statement[]): string {
    return body.map(statement => `(call $step)\n${this.statement(statement)}`).join("\n");
  }

  private statement(node: Statement): string {
    const expr = (value: Parameters<WasmExpressionEmitter["emit"]>[0]) => this.expressions.emit(value);
    switch (node.kind) {
      case "VariableDeclaration": {
        const value = expr(node.initializer);
        return `(local.set ${this.scopes.declare(node.identifier.name, value.type)} ${value.code})`;
      }
      case "AssignmentExpression": return `(local.set ${this.scopes.lookup(node.target.name).name} ${expr(node.value).code})`;
      case "PrintStatement": {
        const value = expr(node.argument);
        if (value.type === "SecurityCheckResult") throw new Error("UNSUPPORTED_WASM: Print individual security result properties");
        return `(call $print (i32.const ${value.type === "int" ? 0 : value.type === "bool" ? 1 : 2}) ${value.code})`;
      }
      case "AssertStatement": return `(if (i32.eqz ${expr(node.argument).code}) (then (call $error (i32.const 1)) (unreachable)))`;
      case "IfStatement": {
        const test = expr(node.test).code;
        const yes = this.scopes.nested(() => this.emit(node.consequent.body));
        const no = node.alternate ? this.scopes.nested(() => this.emit(node.alternate!.body)) : "";
        return `(if ${test} (then ${yes}) (else ${no}))`;
      }
      case "WhileStatement": {
        const id = this.nextLabel++;
        const test = expr(node.test).code;
        const body = this.scopes.nested(() => this.emit(node.body.body));
        return `(block $exit${id}\n(loop $loop${id}\n(br_if $exit${id} (i32.eqz ${test}))\n(call $iteration)\n${body}\n(br $loop${id})))`;
      }
      default: return unsupported(node);
    }
  }
}
