import type { WasmManifest } from "../../language/backends/wasm/WasmManifest.ts";
import type { SecurityCheckExecutor } from "../../language/interpreter/Interpreter.ts";
import type { ConfigRuntimeValue } from "../../language/runtime/RuntimeEnvironment.ts";

// Reconstructs only requests declared in the validated module metadata.
export class WasmSecurityGateway {
  private readonly manifest: WasmManifest;
  private readonly executor?: SecurityCheckExecutor;
  constructor(manifest: WasmManifest, executor?: SecurityCheckExecutor) { this.manifest = manifest; this.executor = executor; }

  async execute(id: unknown, values: unknown): Promise<unknown> {
    if (!this.executor) throw new Error("AUTHORIZATION_REQUIRED");
    if (typeof id !== "number" || !Number.isInteger(id) || !this.manifest.checks[id] || !Array.isArray(values)) throw new Error("INVALID_WASM_CHECK");
    const check = this.manifest.checks[id]!;
    if (values.length !== check.fields.reduce((total, field) => total + field.types.length, 0)) throw new Error("INVALID_WASM_FIELD");
    const options: Record<string, ConfigRuntimeValue> = Object.create(null);
    const expectations: Record<string, ConfigRuntimeValue> = Object.create(null);
    let index = 0;
    for (const field of check.fields) {
      const converted = field.types.map(type => {
        const value: unknown = values[index++];
        if (type === "int" && typeof value === "string" && /^-?\d{1,10}$/.test(value)) {
          const integer = BigInt(value);
          if (integer >= -2147483648n && integer <= 2147483647n) return integer;
        }
        if (type === "bool" && typeof value === "boolean") return value;
        if (type === "string" && typeof value === "string" && value.length <= 8192) return value;
        throw new Error("INVALID_WASM_FIELD");
      });
      const destination = field.section === "options" ? options : expectations;
      destination[field.key] = field.list ? converted : converted[0]!;
    }
    const result = await this.executor.execute({ name: check.name, verifierId: check.verifierId,
      ...(check.source !== undefined ? { source: check.source } : {}), ...(check.target !== undefined ? { target: check.target } : {}), options, expectations });
    // Observations are internal engine data, not part of the browser transport.
    const { observations: _internal, ...publicResult } = result;
    return publicResult;
  }
}

export function encodeRuntime(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) => typeof item === "bigint" ? item.toString() : item);
}
