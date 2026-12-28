/**
 * Generates a WebAssembly text module and its sidecar manifest from a validated
 * AST program.
 */
import type { AstBackend } from "../AstBackend.ts";
import type { Program } from "../../ast/index.ts";
import { WasmMetadata, type WasmManifest } from "./WasmManifest.ts";
import { WasmScopes } from "./WasmScopes.ts";
import { WasmStatementEmitter } from "./WasmStatementEmitter.ts";

/**
 * Generated WASM artifact containing the WAT source and security metadata.
 */
export interface WasmArtifact { readonly wat: string; readonly manifest: WasmManifest }

/**
 * Backend that lowers a validated program to folded WAT with execution guards.
 */
export class WasmGenerator implements AstBackend<WasmArtifact, [steps?: number, iterations?: number]> {
  /**
   * @param program Validated AST program.
   * @param steps Maximum execution steps encoded in the module.
   * @param iterations Maximum loop iterations encoded in the module.
   * @returns The generated WAT and manifest.
   * @throws {RangeError} When a limit is not a positive safe integer.
   */
  generate(program: Program, steps = 10000, iterations = 1000): WasmArtifact {
    if (![steps, iterations].every(value => Number.isSafeInteger(value) && value > 0)) throw new RangeError("Invalid WASM execution limits");
    const metadata = new WasmMetadata();
    const scopes = new WasmScopes();
    const body = new WasmStatementEmitter(scopes, metadata).emit(program.body);
    const wat = `(module
(import "vq" "print" (func $print (param i32 i32)))
(import "vq" "string" (func $string (param i32) (result i32)))
(import "vq" "equal" (func $equal (param i32 i32) (result i32)))
(import "vq" "begin" (func $begin (param i32)))
(import "vq" "field" (func $field (param i32)))
(import "vq" "check" (func $check (result i32)))
(import "vq" "property" (func $property (param i32 i32) (result i32)))
(import "vq" "error" (func $error (param i32)))
(global $steps (mut i64) (i64.const 0))
(global $iterations (mut i64) (i64.const 0))
(func $checked (param $n i64) (result i32)
  (if (i32.or (i64.lt_s (local.get $n) (i64.const -2147483648)) (i64.gt_s (local.get $n) (i64.const 2147483647))) (then (call $error (i32.const 2)) (unreachable)))
  (i32.wrap_i64 (local.get $n)))
(func $divide (param $a i32) (param $b i32) (result i32)
  (if (i32.eqz (local.get $b)) (then (call $error (i32.const 5)) (unreachable)))
  (call $checked (i64.div_s (i64.extend_i32_s (local.get $a)) (i64.extend_i32_s (local.get $b)))))
${this.guard("step", "steps", steps, 3)}
${this.guard("iteration", "iterations", iterations, 4)}
(func (export "run")
${scopes.locals.map(local => `(local ${local} i32)`).join("\n")}
(global.set $steps (i64.const 0))
(global.set $iterations (i64.const 0))
${body}))\n`;
    return { wat, manifest: metadata.manifest() };
  }

  private guard(name: string, counter: string, limit: number, error: number): string {
    return `(func $${name} (global.set $${counter} (i64.add (global.get $${counter}) (i64.const 1)))
(if (i64.gt_s (global.get $${counter}) (i64.const ${limit})) (then (call $error (i32.const ${error})) (unreachable))))`;
  }
}
