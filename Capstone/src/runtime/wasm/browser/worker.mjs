import { securityPolicyExitCode } from "/policy.mjs";
import { createHost } from "/host.mjs";

// Synchronous imports block the dedicated worker only. The local server awaits the engine.
self.onmessage = async ({ data: config }) => {
  try {
    const statuses = [];
    const execute = (id, values) => {
      const request = new XMLHttpRequest();
      request.open("POST", "/check", false);
      request.setRequestHeader("Content-Type", "application/json");
      request.setRequestHeader("X-VQ-Token", config.token);
      request.send(JSON.stringify({ id, values }));
      if (request.status !== 200) throw new Error("SECURITY_BRIDGE_ERROR");
      const response = JSON.parse(request.responseText);
      if (!response.ok) throw new Error(response.error);
      statuses.push(response.result.status);
      return response.result;
    };
    const host = createHost(config.manifest, execute, line => self.postMessage({ type: "print", line }));
    const response = await fetch("/program.wasm", { cache: "no-store" });
    if (!response.ok) throw new Error("WASM_DOWNLOAD_ERROR");
    const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), host);
    instance.exports.run();
    const exitCode = securityPolicyExitCode(statuses);
    self.postMessage({ type: "done", exitCode, ...(exitCode ? { error: exitCode === 3 ? "SECURITY_CHECKS_INCOMPLETE" : "SECURITY_POLICY_REVIEW_REQUIRED" } : {}) });
  } catch (error) {
    self.postMessage({ type: "done", exitCode: error.message === "ASSERTION_FAILED" ? 1 : 2, error: error.message });
  }
};
