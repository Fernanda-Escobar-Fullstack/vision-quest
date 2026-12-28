/**
 * Emits runtime requests for validated security checks.
 *
 * The emitter serializes only validated check fields and delegates execution to
 * the configured host bridge without depending on any security adapter.
 */
import type { ConfigScalar, ConfigValue, Expression, SecurityCheckExpression } from "../ast/index.ts";
import type { CExpressionValue } from "./CExpressionEmitter.ts";
import type { CGenerationContext } from "./CGenerationContext.ts";
import { cHexLiteral } from "./CStringLiteral.ts";

/**
 * Emits runtime requests for validated checks without depending on any security adapter.
 */
export class CSecurityCheckEmitter {
  private readonly context: CGenerationContext;
  private readonly emitExpression: (expression: Expression) => CExpressionValue;

  /**
   * @param context Shared C generation context.
   * @param emitExpression Callback used to lower configuration expressions.
   */
  constructor(context: CGenerationContext, emitExpression: (expression: Expression) => CExpressionValue) {
    this.context = context;
    this.emitExpression = emitExpression;
  }

  /**
   * Serializes only validated check fields and executes them in source order.
   *
   * @param expression Validated security check expression.
   * @returns A temporary holding the decoded security check result.
   * @throws {CGenerationError} When the bridge is disabled or the check is malformed.
   */
  emit(expression: SecurityCheckExpression): CExpressionValue {
    if (!this.context.securityBridge) {
      return this.context.fail("UNSUPPORTED_NODE", "Security checks require a configured runtime bridge", expression.span);
    }
    const use = expression.items.find((item) => item.kind === "UseClause");
    if (!use) return this.context.fail("SEMANTIC_ERROR", "Missing verifier reference", expression.span);
    const source = expression.items.find((item) => item.kind === "SourceClause");
    const target = expression.items.find((item) => item.kind === "TargetClause");
    const hex = (value: string): string => cHexLiteral(value) ?? this.context.fail(
      "UNSUPPORTED_STRING", "Invalid security configuration string", expression.span);
    const id = `${use.reference.module.name}.${use.reference.verifier.name}`;
    this.context.write(`vq_bridge_begin(${hex(expression.name.value)}, ${hex(id)}, ${source ? hex(source.path.value) : "NULL"}, ${target ? hex(target.url.value) : "NULL"});`);
    for (const item of expression.items) {
      if (item.kind !== "OptionsBlock" && item.kind !== "ExpectBlock") continue;
      const section = item.kind === "OptionsBlock" ? "O" : "E";
      for (const entry of item.entries) this.emitField(section, hex(entry.key.name), entry.value);
    }
    this.context.write("vq_bridge_run();");
    return { type: "SecurityCheckResult", name: this.context.temporary("SecurityCheckResult", "vq_bridge_receive()") };
  }

  // Keeps configuration arrays ordered while preserving each runtime scalar type.
  private emitField(section: string, key: string, value: ConfigValue): void {
    if (value.kind === "ConfigList") {
      this.context.write(`vq_bridge_list_begin("${section}", ${key});`);
      for (const entry of value.elements) this.emitScalar("L", '"-"', entry);
      this.context.write("vq_bridge_list_end();");
      return;
    }
    this.emitScalar(section, key, value);
  }

  // Evaluates identifier configurations at runtime, not when translating the AST.
  private emitScalar(section: string, key: string, value: ConfigScalar): void {
    const generated = this.emitExpression(value);
    if (generated.type === "bool" || generated.type === "int" || generated.type === "string") {
      this.context.write(`vq_bridge_${generated.type}("${section}", ${key}, ${generated.name});`);
      return;
    }
    this.context.fail("UNSUPPORTED_TYPE", "Security configuration requires scalar values", value.span);
  }
}
