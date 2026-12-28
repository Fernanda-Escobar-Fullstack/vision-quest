import { parentPort, workerData } from "node:worker_threads";
import { createHost } from "./HostRuntime.mjs";

// Blocking occurs only inside the worker; the parent awaits the real verifier.
const execute = (id, values) => {
  const buffer = new SharedArrayBuffer(1024 * 1024 + 8);
  const state = new Int32Array(buffer, 0, 2);
  parentPort.postMessage({ type: "check", id, values, buffer });
  if (Atomics.wait(state, 0, 0, workerData.timeout) === "timed-out") throw new Error("SECURITY_BRIDGE_TIMEOUT");
  const length = Atomics.load(state, 1);
  if (length < 1 || length > buffer.byteLength - 8) throw new Error("SECURITY_BRIDGE_ERROR");
  const response = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer, 8, length)));
  if (!response.ok) throw new Error(response.error);
  return response.result;
};
try {
  const host = createHost(workerData.manifest, execute, line => parentPort.postMessage({ type: "print", line }));
  const { instance } = await WebAssembly.instantiate(workerData.binary, host);
  instance.exports.run();
  parentPort.postMessage({ type: "done", exitCode: 0 });
} catch (error) {
  parentPort.postMessage({ type: "done", exitCode: error.message === "ASSERTION_FAILED" ? 1 : 2, error: error.message });
}
