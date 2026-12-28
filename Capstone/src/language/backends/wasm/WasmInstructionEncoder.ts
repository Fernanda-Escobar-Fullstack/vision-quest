/**
 * Encodes parsed folded WAT instructions into WebAssembly binary opcodes.
 *
 * Function, global, and local symbols are resolved through index maps supplied
 * by the module assembler.
 */
import { atom, form, tag, type WatNode } from "./GeneratedWatReader.ts";
import { signed, unsigned, valueType } from "./WasmEncoding.ts";

const opcodes: Readonly<Record<string, number>> = Object.freeze({
  unreachable: 0x00, "i32.eqz": 0x45, "i32.eq": 0x46, "i32.ne": 0x47, "i32.lt_s": 0x48,
  "i32.gt_s": 0x4a, "i32.le_s": 0x4c, "i32.ge_s": 0x4e, "i64.lt_s": 0x53, "i64.gt_s": 0x55,
  "i32.or": 0x72, "i64.add": 0x7c, "i64.sub": 0x7d, "i64.mul": 0x7e, "i64.div_s": 0x7f,
  "i32.wrap_i64": 0xa7, "i64.extend_i32_s": 0xac,
});

/**
 * Encodes WAT instructions and their symbol references into binary bytes.
 */
export class WasmInstructionEncoder {
  private readonly functions: ReadonlyMap<string, number>;
  private readonly globals: ReadonlyMap<string, number>;
  private readonly locals: ReadonlyMap<string, number>;
  /**
   * @param functions Function symbol to index map.
   * @param globals Global symbol to index map.
   * @param locals Local symbol to index map.
   */
  constructor(functions: ReadonlyMap<string, number>, globals: ReadonlyMap<string, number>, locals: ReadonlyMap<string, number>) {
    this.functions = functions; this.globals = globals; this.locals = locals;
  }

  private index(map: ReadonlyMap<string, number>, node: WatNode | undefined): number[] {
    const key = atom(node), index = map.get(key);
    if (index === undefined) throw new Error(`UNKNOWN_WASM_SYMBOL: ${key}`);
    return unsigned(index);
  }

  /**
   * Encodes one WAT node into binary instructions.
   *
   * @param node WAT node to encode.
   * @param labels Active block labels, innermost first.
   * @returns The encoded instruction bytes.
   * @throws {Error} When a symbol, label, or instruction is unsupported.
   */
  encode(node: WatNode, labels: readonly (string | null)[] = []): number[] {
    const [operation, ...args] = form(node), op = atom(operation);
    const emit = (items: readonly WatNode[], nested = labels) => items.flatMap(item => this.encode(item, nested));
    if (op === "i32.const" || op === "i64.const") return [op === "i32.const" ? 0x41 : 0x42, ...signed(BigInt(atom(args[0])))];
    if (op === "call") return [...emit(args.slice(1)), 0x10, ...this.index(this.functions, args[0])];
    if (op === "local.get" || op === "local.set") return [...emit(args.slice(1)), op === "local.get" ? 0x20 : 0x21, ...this.index(this.locals, args[0])];
    if (op === "global.get" || op === "global.set") return [...emit(args.slice(1)), op === "global.get" ? 0x23 : 0x24, ...this.index(this.globals, args[0])];
    if (op === "br" || op === "br_if") {
      const depth = labels.indexOf(atom(args[0]));
      if (depth < 0) throw new Error("UNKNOWN_WASM_LABEL");
      return [...emit(args.slice(1)), op === "br" ? 0x0c : 0x0d, ...unsigned(depth)];
    }
    if (op === "block" || op === "loop" || op === "if") {
      const label = typeof args[0] === "string" && args[0].startsWith("$") ? atom(args.shift()) : null;
      const type = tag(args[0]) === "result" ? valueType(atom(form(args.shift())[1])) : 0x40;
      const nested = [label, ...labels];
      if (op === "if") {
        const condition = args.shift();
        const yes = form(args.shift());
        const no = args.length ? form(args.shift()) : undefined;
        if (!condition || yes[0] !== "then" || (no && no[0] !== "else")) throw new Error("INVALID_WASM_IF");
        return [...this.encode(condition, labels), 0x04, type, ...emit(yes.slice(1), nested), ...(no ? [0x05, ...emit(no.slice(1), nested)] : []), 0x0b];
      }
      return [op === "block" ? 0x02 : 0x03, type, ...emit(args, nested), 0x0b];
    }
    if (Object.hasOwn(opcodes, op)) return [...emit(args), opcodes[op]!];
    throw new Error(`UNSUPPORTED_WASM_INSTRUCTION: ${op}`);
  }
}
