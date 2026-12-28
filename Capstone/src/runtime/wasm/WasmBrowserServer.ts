import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { WasmManifest } from "../../language/backends/wasm/WasmManifest.ts";
import type { SecurityCheckExecutor } from "../../language/interpreter/Interpreter.ts";
import { WasmSecurityGateway, encodeRuntime } from "./WasmSecurityGateway.ts";

const resources = new Map([
  ["/", ["./browser/index.html", "text/html; charset=utf-8"]],
  ["/browser.mjs", ["./browser/browser.mjs", "text/javascript; charset=utf-8"]],
  ["/worker.mjs", ["./browser/worker.mjs", "text/javascript; charset=utf-8"]],
  ["/policy.mjs", ["../../language/runtime/SecurityPolicyOutcome.mjs", "text/javascript; charset=utf-8"]],
  ["/host.mjs", ["./HostRuntime.mjs", "text/javascript; charset=utf-8"]],
]);

async function readRequest(request: IncomingMessage): Promise<unknown> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 65536) throw new Error("REQUEST_LIMIT");
    parts.push(chunk);
  }
  return JSON.parse(Buffer.concat(parts).toString("utf8"));
}

function respond(response: ServerResponse, status: number, body: string | Uint8Array, type = "application/json"): void {
  response.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; frame-ancestors 'none'" });
  response.end(body);
}

// Serves only generated artifacts and a fixed, authorized verification gateway on loopback.
export async function startWasmBrowserServer(binary: Uint8Array, manifest: WasmManifest, executor?: SecurityCheckExecutor,
  port = 0, timeout = 30000): Promise<{ url: string; close(): Promise<void> }> {
  const gateway = new WasmSecurityGateway(manifest, executor);
  const token = randomBytes(32).toString("hex");
  let origin = "";
  let active = false;
  const server = createServer(async (request, response) => {
    try {
      if (request.headers.host !== new URL(origin).host || request.headers["sec-fetch-site"] === "cross-site") return respond(response, 403, '{}');
      if (request.method === "GET") {
        if (request.url === "/config") return respond(response, 200, encodeRuntime({ manifest, token, timeout }));
        if (request.url === "/program.wasm") return respond(response, 200, binary, "application/wasm");
        const resource = resources.get(request.url ?? "");
        if (resource) return respond(response, 200, await readFile(new URL(resource[0]!, import.meta.url)), resource[1]!);
      }
      if (request.method === "POST" && request.url === "/check") {
        if (!executor || request.headers.origin !== origin || request.headers["x-vq-token"] !== token ||
          request.headers["content-type"] !== "application/json" || active) return respond(response, 403, '{}');
        active = true;
        try {
          const data = await readRequest(request) as { id?: unknown; values?: unknown };
          const result = await gateway.execute(data.id, data.values);
          const payload = encodeRuntime({ ok: true, result });
          if (Buffer.byteLength(payload) > 1024 * 1024) throw new Error("SECURITY_RESPONSE_LIMIT");
          return respond(response, 200, payload);
        } finally { active = false; }
      }
      respond(response, 404, '{}');
    } catch { if (!response.headersSent) respond(response, 400, '{"ok":false,"error":"SECURITY_BRIDGE_ERROR"}'); }
  });
  server.requestTimeout = Math.max(timeout, 1000);
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", resolve); });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("BROWSER_SERVER_ERROR");
  origin = `http://127.0.0.1:${address.port}`;
  return { url: origin, close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}
