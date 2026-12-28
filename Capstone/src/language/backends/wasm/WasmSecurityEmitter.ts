import type { Expression, SecurityCheckExpression } from "../../ast/index.ts";
import type { WasmValue } from "./WasmExpressionEmitter.ts";
import type { WasmField, WasmMetadata } from "./WasmManifest.ts";

// Emits configuration expressions exactly once and delegates execution to the host.
export class WasmSecurityEmitter {
  private readonly metadata: WasmMetadata;
  private readonly emit: (node: Expression) => WasmValue;

  constructor(metadata: WasmMetadata, emit: (node: Expression) => WasmValue) {
    this.metadata = metadata;
    this.emit = emit;
  }

  generate(node: SecurityCheckExpression): WasmValue {
    const fields: WasmField[] = [];
    const values: WasmValue[] = [];
    for (const item of node.items) {
      if (item.kind !== "OptionsBlock" && item.kind !== "ExpectBlock") continue;
      for (const entry of item.entries) {
        const list = entry.value.kind === "ConfigList";
        const expressions = entry.value.kind === "ConfigList" ? entry.value.elements : [entry.value];
        const generated = expressions.map(value => this.emit(value));
        fields.push({ section: item.kind === "OptionsBlock" ? "options" : "expectations", key: entry.key.name,
          list, types: generated.map(value => value.type) });
        values.push(...generated);
      }
    }
    const id = this.metadata.check(node, fields);
    return { type: "SecurityCheckResult", code: `(block (result i32) (call $begin (i32.const ${id})) ${values.map(value => `(call $field ${value.code})`).join(" ")} (call $check))` };
  }
}
