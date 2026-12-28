import { mkdir } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

await mkdir("release", { recursive: true });
await mkdir(".tmp-npm-cache", { recursive: true });
const executable = resolve("node_modules", ".bin", process.platform === "win32" ? "vsce.cmd" : "vsce");
const result = spawnSync(executable, ["package", "--out", resolve("release", "vision-quest-1.0.0.vsix"), "--no-dependencies", "--allow-missing-repository"], {
  cwd: resolve("extension"), stdio: "inherit", env: { ...process.env, npm_config_cache: resolve(".tmp-npm-cache") },
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
