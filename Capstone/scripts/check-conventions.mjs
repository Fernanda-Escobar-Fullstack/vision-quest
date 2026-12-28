import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

// Scans the source tree and checks mechanical project conventions.
function collect(folder) {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) return collect(path);
    return entry.isFile() && path.endsWith(".ts") ? [path] : [];
  });
}

// Rejects non-JSDoc block comments and forbidden implementation imports in language modules.
const files = collect("src");
const errors = [];
for (const file of files) {
  const source = readFileSync(file, "utf8");
  // JSDoc block comments (/** ... */) are permitted; other block comments are not.
  const withoutJSDoc = source.replace(/\/\*\*[\s\S]*?\*\//g, "");
  if (withoutJSDoc.includes("/*")) {
    errors.push(`${file}: non-JSDoc block-comment delimiters are not allowed`);
  }
  if (file.startsWith("src/language/") && /from\s+["'][^"']*security\/engine\//.test(source)) {
    errors.push(`${file}: the language must not depend on the Security Engine implementation`);
  }
}
if (errors.length > 0) {
  process.stderr.write(errors.join("\n") + "\n");
  process.exit(1);
}
console.log(`Architecture and source conventions verified: ${files.length} TypeScript files`);
