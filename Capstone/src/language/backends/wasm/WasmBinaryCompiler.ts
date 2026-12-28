/**
 * Assembles the generated folded WAT subset into a validated WebAssembly
 * binary module.
 *
 * External WABT tooling remains optional because this module is self-contained.
 */
import { atom, form, tag, readGeneratedWat, type WatForm, type WatNode } from "./GeneratedWatReader.ts";
import { name, section, unsigned, valueType, vector } from "./WasmEncoding.ts";
import { WasmInstructionEncoder } from "./WasmInstructionEncoder.ts";

interface FunctionShape {
  readonly id: string;
  readonly parameters: readonly { id?: string; type: string }[];
  readonly locals: readonly { id?: string; type: string }[];
  readonly results: readonly string[];
  readonly exports: readonly string[];
  readonly body: readonly WatNode[];
}

function declarations(nodes: readonly WatNode[], kind: string): { id?: string; type: string }[] {
  return nodes.filter(node => tag(node) === kind).flatMap(node => {
    const values = form(node).slice(1).map(atom);
    return values[0]?.startsWith("$") ? [{ id: values[0], type: values[1]! }] : values.map(type => ({ type }));
  });
}

function functionShape(node: WatForm, fallback: string): FunctionShape {
  const fields = node.slice(1);
  const id = typeof fields[0] === "string" && fields[0].startsWith("$") ? atom(fields.shift()) : fallback;
  return { id, parameters: declarations(fields, "param"), locals: declarations(fields, "local"),
    results: declarations(fields, "result").map(item => item.type),
    exports: fields.filter(item => tag(item) === "export").map(item => JSON.parse(atom(form(item)[1])) as string),
    body: fields.filter(item => !["param", "local", "result", "export"].includes(tag(item) ?? "")) };
}

/**
 * A self-contained assembler for the generated folded WAT subset. External WABT remains optional.
 */
export class WasmBinaryCompiler {
  /**
   * Assembles WAT text into a binary module.
   *
   * @param wat Generated folded WAT source.
   * @returns The validated WebAssembly binary bytes.
   * @throws {Error} When the WAT is malformed, uses unsupported sections, or
   * produces a module that fails WebAssembly validation.
   */
  compile(wat: string): Uint8Array {
    const items = readGeneratedWat(wat).slice(1);
    const imports = items.filter(item => tag(item) === "import").map(form);
    const globals = items.filter(item => tag(item) === "global").map(form);
    const functions = items.filter(item => tag(item) === "func").map((item, index) => functionShape(form(item), `$fn${index}`));
    if (imports.length + globals.length + functions.length !== items.length) throw new Error("UNSUPPORTED_WASM_SECTION");
    const imported = imports.map((item, index) => functionShape(form(item[3]), `$import${index}`));
    const all = [...imported, ...functions];
    const functionIds = new Map(all.map((item, index) => [item.id, index]));
    const globalIds = new Map(globals.map((item, index) => [atom(item[1]), index]));
    const types = all.map(fn => [0x60, ...vector(fn.parameters.map(item => [valueType(item.type)])), ...vector(fn.results.map(type => [valueType(type)]))]);
    const importEntries = imports.map((item, index) => [...name(JSON.parse(atom(item[1]))), ...name(JSON.parse(atom(item[2]))), 0, ...unsigned(index)]);
    const globalEntries = globals.map(item => {
      const type = form(item[2]);
      if (type[0] !== "mut") throw new Error("UNSUPPORTED_WASM_GLOBAL");
      return [valueType(atom(type[1])), 1, ...new WasmInstructionEncoder(functionIds, globalIds, new Map()).encode(item[3]!), 0x0b];
    });
    const exports = functions.flatMap((fn, index) => fn.exports.map(exported => [...name(exported), 0, ...unsigned(imports.length + index)]));
    const code = functions.map(fn => {
      const locals = new Map([...fn.parameters, ...fn.locals].flatMap((item, index) => item.id ? [[item.id, index] as const] : []));
      const encoder = new WasmInstructionEncoder(functionIds, globalIds, locals);
      const body = [...vector(fn.locals.map(item => [1, valueType(item.type)])), ...fn.body.flatMap(item => encoder.encode(item)), 0x0b];
      return [...unsigned(body.length), ...body];
    });
    const bytes = Uint8Array.from([0, 97, 115, 109, 1, 0, 0, 0, ...section(1, vector(types)), ...section(2, vector(importEntries)),
      ...section(3, vector(functions.map((_fn, index) => unsigned(imports.length + index)))), ...section(6, vector(globalEntries)),
      ...section(7, vector(exports)), ...section(10, vector(code))]);
    if (!WebAssembly.validate(bytes)) throw new Error("INVALID_WASM_BINARY: Generated module failed validation");
    return bytes;
  }
}
