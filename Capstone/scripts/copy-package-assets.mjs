import { cp, mkdir } from "node:fs/promises";

// Copies runtime assets that TypeScript does not emit into the installable package.
const destination = "dist/runtime/wasm/browser";
await mkdir(destination, { recursive: true });
await cp("src/runtime/wasm/browser/index.html", `${destination}/index.html`, { force: true });
await mkdir("dist/docs/site", { recursive: true });
await cp("docs/site/dist", "dist/docs/site", { recursive: true, force: true });
console.log("Package runtime assets and compiled developer guide copied");
