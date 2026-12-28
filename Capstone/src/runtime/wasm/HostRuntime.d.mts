import type { WasmManifest } from "../../language/backends/wasm/WasmManifest.ts";
export function createHost(manifest: WasmManifest, execute: (id: number, values: unknown[]) => unknown,
  print: (line: string) => void): WebAssembly.Imports;
