import { Worker } from "node:worker_threads";
import type { WasmManifest } from "../../language/backends/wasm/WasmManifest.ts";
import type { SecurityCheckExecutor } from "../../language/interpreter/Interpreter.ts";
import { WasmSecurityGateway, encodeRuntime } from "./WasmSecurityGateway.ts";

export interface WasmExecution { readonly output: readonly string[]; readonly exitCode: number; readonly error?: string }

// Runs WASM off the main thread and handles asynchronous engine requests there.
export class WasmRunner {
  async run(binary: Uint8Array, manifest: WasmManifest, executor?: SecurityCheckExecutor, timeout = 30000): Promise<WasmExecution> {
    const gateway = new WasmSecurityGateway(manifest, executor);
    const worker = new Worker(new URL("./NodeWorker.mjs", import.meta.url), { workerData: { binary, manifest, timeout } });
    const output: string[] = [];
    let outputBytes = 0;
    return new Promise(resolve => {
      let complete = false;
      const finish = (exitCode: number, error?: string) => {
        if (complete) return;
        complete = true; clearTimeout(timer); void worker.terminate(); resolve({ output, exitCode, error });
      };
      const timer = setTimeout(() => finish(2, "EXECUTION_TIMEOUT"), timeout);
      worker.on("message", async message => {
        if (complete) return;
        if (message.type === "print") {
          outputBytes += Buffer.byteLength(message.line) + 1;
          if (outputBytes > 1024 * 1024) return finish(2, "EXECUTION_OUTPUT_LIMIT");
          output.push(message.line);
        } else if (message.type === "done") finish(message.exitCode, message.error);
        else if (message.type === "check") {
          let response: string;
          try { response = encodeRuntime({ ok: true, result: await gateway.execute(message.id, message.values) }); }
          catch { response = encodeRuntime({ ok: false, error: "SECURITY_EXECUTION_FAILED" }); }
          const state = new Int32Array(message.buffer, 0, 2);
          const bytes = new Uint8Array(message.buffer, 8);
          let encoded = new TextEncoder().encode(response);
          if (encoded.length > bytes.length) encoded = new TextEncoder().encode('{"ok":false,"error":"SECURITY_RESPONSE_LIMIT"}');
          bytes.set(encoded); Atomics.store(state, 1, encoded.length); Atomics.store(state, 0, 1); Atomics.notify(state, 0);
        }
      });
      worker.once("error", () => finish(2, "WASM_WORKER_ERROR"));
      worker.once("exit", () => finish(2, "WASM_WORKER_EXIT"));
    });
  }
}
