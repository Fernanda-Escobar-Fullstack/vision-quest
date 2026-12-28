/**
 * Lowers validated AST expressions into folded WebAssembly text.
 *
 * Integers and booleans are native i32 values, while strings and security
 * results are represented as opaque host handles.
 */
import { leadingSteps, trailingSteps, RESULT_PROPERTIES, type Expression } from "../../ast/index.ts";
import type { SemanticType } from "../../semantic/index.ts";
import type { WasmScopes } from "./WasmScopes.ts";
import type { WasmMetadata } from "./WasmManifest.ts";
import { WasmSecurityEmitter } from "./WasmSecurityEmitter.ts";

/**
 * Emitted WASM expression represented by WAT code and a semantic type.
 */
export interface WasmValue { readonly type: SemanticType; readonly code: string }
/**
 * Rejects an AST node that the WASM backend cannot lower.
 *
 * @param node Unsupported AST node.
 * @throws {Error} Always, with the node kind and source position.
 */
export function unsupported(node: { kind: string; span: { start: { line: number; column: number } } }): never {
  throw new Error(`UNSUPPORTED_WASM: ${node.kind} at ${node.span.start.line}:${node.span.start.column}`);
}

const arithmetic = new Map([["+", "add"], ["-", "sub"], ["*", "mul"]]);
const comparisons = new Map([["==", "eq"], ["!=", "ne"], [">", "gt_s"], ["<", "lt_s"], [">=", "ge_s"], ["<=", "le_s"]]);
const propertyTypes: Record<string, SemanticType> = { id: "string", status: "string", findings_count: "int", severity: "nullable_string",
  evidence: "EvidenceList", evidence_refs: "EvidenceList", finding_refs: "EvidenceList", origin: "string", analysis_id: "nullable_string", reason: "nullable_string", execution_status: "string" };
const steps = (count: number) => "(call $step) ".repeat(count);

/**
 * Integers and booleans are native i32 values; strings and results use opaque host handles.
 */
export class WasmExpressionEmitter {
  private readonly scopes: WasmScopes;
  private readonly metadata: WasmMetadata;
  /**
   * @param scopes Lexical local-variable mapping.
   * @param metadata Sidecar metadata used for strings and security checks.
   */
  constructor(scopes: WasmScopes, metadata: WasmMetadata) { this.scopes = scopes; this.metadata = metadata; }

  /**
   * Emits an expression exactly once while preserving step-count behavior.
   *
   * @param node Validated AST expression.
   * @returns The emitted WAT expression and its semantic type.
   * @throws {Error} When the expression kind or value is unsupported.
   */
  emit(node: Expression): WasmValue {
    const value = this.value(node);
    const before = steps(leadingSteps(node).length);
    const after = trailingSteps(node);
    if (!after.length) return { ...value, code: `(block (result i32) ${before}${value.code})` };
    const local = this.scopes.temporary();
    const trailing = after.map(group => group.when === undefined ? steps(group.spans.length) :
      `(if ${group.when ? `(local.get ${local})` : `(i32.eqz (local.get ${local}))`} (then ${steps(group.spans.length)}))`).join(" ");
    return { ...value, code: `(block (result i32) ${before}(local.set ${local} ${value.code}) ${trailing} (local.get ${local}))` };
  }

  private value(node: Expression): WasmValue {
    switch (node.kind) {
      case "IntegerLiteral": {
        const value = BigInt(node.value);
        if (value > 2147483647n || value < -2147483648n) throw new Error("INTEGER_OVERFLOW: WASM supports signed 32-bit integers");
        return { type: "int", code: `(i32.const ${value})` };
      }
      case "BooleanLiteral": return { type: "bool", code: `(i32.const ${node.value ? 1 : 0})` };
      case "StringLiteral": return { type: "string", code: `(call $string (i32.const ${this.metadata.string(node.value)}))` };
      case "Identifier": {
        const local = this.scopes.lookup(node.name);
        return { type: local.type, code: `(local.get ${local.name})` };
      }
      case "GroupingExpression": return this.emit(node.expression);
      case "UnaryExpression": {
        if (node.operator === "-") {
          let literal = node.argument;
          let count = 0;
          while (literal.kind === "GroupingExpression") { count += leadingSteps(literal).length + trailingSteps(literal).reduce((n, g) => n + g.spans.length, 0); literal = literal.expression; }
          if (literal.kind === "IntegerLiteral" && BigInt(literal.value) === 2147483648n) {
            count += leadingSteps(literal).length + trailingSteps(literal).reduce((n, g) => n + g.spans.length, 0);
            return { type: "int", code: `(block (result i32) ${steps(count)}(i32.const -2147483648))` };
          }
        }
        const argument = this.emit(node.argument);
        return node.operator === "!" ? { type: "bool", code: `(i32.eqz ${argument.code})` } :
          { type: "int", code: `(call $checked (i64.sub (i64.const 0) (i64.extend_i32_s ${argument.code})))` };
      }
      case "BinaryExpression": {
        const left = this.emit(node.left), right = this.emit(node.right);
        const op = arithmetic.get(node.operator);
        if (op) return { type: "int", code: `(call $checked (i64.${op} (i64.extend_i32_s ${left.code}) (i64.extend_i32_s ${right.code})))` };
        if (node.operator === "/") return { type: "int", code: `(call $divide ${left.code} ${right.code})` };
        const cmp = comparisons.get(node.operator);
        if (cmp) {
          if (left.type === "string" || left.type === "nullable_string") {
            const eq = `(call $equal ${left.code} ${right.code})`;
            return { type: "bool", code: node.operator === "==" ? eq : `(i32.eqz ${eq})` };
          }
          return { type: "bool", code: `(i32.${cmp} ${left.code} ${right.code})` };
        }
        return unsupported(node);
      }
      case "LogicalExpression": {
        const left = this.emit(node.left), right = this.emit(node.right);
        return { type: "bool", code: `(if (result i32) ${left.code} (then ${node.operator === "&&" ? right.code : "(i32.const 1)"}) (else ${node.operator === "&&" ? "(i32.const 0)" : right.code}))` };
      }
      case "ResultPropertyAccess": return { type: propertyTypes[node.property]!, code: `(call $property (local.get ${this.scopes.lookup(node.object.name).name}) (i32.const ${RESULT_PROPERTIES.indexOf(node.property)}))` };
      case "SecurityCheckExpression": return new WasmSecurityEmitter(this.metadata, expression => this.emit(expression)).generate(node);
      default: return unsupported(node);
    }
  }
}
