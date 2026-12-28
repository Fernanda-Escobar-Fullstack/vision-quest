/** Serves the bundled developer guide on loopback without development tools. */
import { createServer } from "node:http";
import { lstat, readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { IO } from "./CliArguments.ts";

const mediaTypes: Readonly<Record<string, string>> = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8",
  js: "text/javascript; charset=utf-8", json: "application/json; charset=utf-8", png: "image/png",
};

/**
 * Loads only flat, regular guide assets and serves them on 127.0.0.1.
 * @param port Requested port; zero lets the operating system choose one.
 * @param directory Optional asset directory for embedding and tests.
 * @returns The URL and a close function for the running server.
 * @throws {Error} If assets are missing, the port is invalid, or binding fails.
 */
export async function startDocsServer(port = 0, directory?: string): Promise<{ url: string; close(): Promise<void> }> {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("DOCS_INVALID_PORT");
  const roots = directory ? [directory] : [
    fileURLToPath(new URL("../docs/site/", import.meta.url)),
    fileURLToPath(new URL("../../docs/site/dist/", import.meta.url)),
  ];
  let assets: Map<string, { body: Buffer; type: string }> | undefined;
  for (const root of roots) {
    try {
      const loaded = new Map<string, { body: Buffer; type: string }>();
      for (const name of await readdir(root)) {
        const type = mediaTypes[name.split(".").pop() ?? ""];
        if (!type || !/^[A-Za-z0-9._-]+$/.test(name)) continue;
        const path = join(root, name), info = await lstat(path);
        if (!info.isFile() || info.isSymbolicLink() || info.size > 10_000_000) continue;
        loaded.set(`/${name}`, { body: await readFile(path), type });
      }
      if (loaded.has("/index.html") && loaded.has("/app.js") && loaded.has("/verifiers.json")) { assets = loaded; break; }
    } catch {
      // Try the development build when the packaged guide is absent.
    }
  }
  if (!assets) throw new Error("DOCS_ASSETS_MISSING: Reinstall the distribution or build the guide from source");
  let origin = "";
  const server = createServer((request, response) => {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
    if (request.headers.host !== new URL(origin).host || request.headers["sec-fetch-site"] === "cross-site") {
      response.writeHead(403); response.end(); return;
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      response.writeHead(405, { Allow: "GET, HEAD" }); response.end(); return;
    }
    const path = (request.url ?? "/").split("?")[0]!;
    const asset = assets!.get(path === "/" ? "/index.html" : path);
    if (!asset) { response.writeHead(404); response.end(); return; }
    response.writeHead(200, { "Content-Type": asset.type, "Content-Length": asset.body.length });
    response.end(request.method === "HEAD" ? undefined : asset.body);
  });
  server.requestTimeout = 10000;
  server.headersTimeout = 10000;
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", resolve); });
  const address = server.address();
  if (!address || typeof address === "string") { server.close(); throw new Error("DOCS_SERVER_ERROR"); }
  origin = `http://127.0.0.1:${address.port}`;
  return { url: origin, close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}

/** Handles docs options separately so existing language-command parsing is unchanged. */
export async function executeDocsCommand(args: readonly string[], io: IO): Promise<number> {
  if (args.length === 1 && args[0] === "--help") {
    io.out("Usage: visionquest docs [--port <1-65535>]\nServes the included guide on loopback. Open the printed URL; press Ctrl+C to stop.");
    return 0;
  }
  if (args.length && (args.length !== 2 || args[0] !== "--port" || !/^\d+$/.test(args[1]!))) {
    io.error("DOCS_INVALID_OPTION: Expected docs [--port <1-65535>]"); return 2;
  }
  const port = args.length ? Number(args[1]) : 0;
  if (args.length && (port < 1 || port > 65535)) { io.error("DOCS_INVALID_PORT"); return 2; }
  try {
    const server = await startDocsServer(port);
    io.out(`Documentation: ${server.url}`);
    io.out("Open this local URL in your browser. Press Ctrl+C to stop.");
    return 0;
  } catch (error) {
    io.error((error as NodeJS.ErrnoException).code === "EADDRINUSE" ? "DOCS_PORT_IN_USE" : (error as Error).message);
    return 2;
  }
}
