import { readdirSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

// Enumerates authored source and tooling files without external dependencies.
function sourceFiles(folder) {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const fullPath = join(folder, entry.name);
    if (entry.isDirectory()) return sourceFiles(fullPath);
    return entry.isFile() && /\.(ts|mjs)$/.test(entry.name) ? [fullPath] : [];
  });
}

// Applies the same TypeScript stripping syntax used by the runtime.
const files = [...sourceFiles("src"), ...sourceFiles("scripts")];
for (const file of files) {
  const checked = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", "--check", file],
    { encoding: "utf8" });
  if (checked.status !== 0) {
    process.stderr.write(`Syntax failed: ${file}\n${checked.stderr}`);
    process.exit(1);
  }
}
console.log(`Syntax verified: ${files.length} files`);
