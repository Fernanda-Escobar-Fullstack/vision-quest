import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { DEFAULT_VERIFIER_CONTRACTS } from "../src/security/contracts/defaultVerifierContracts.ts";
import { parseSource } from "../src/language/parser/index.ts";
import { SemanticAnalyzer } from "../src/language/semantic/index.ts";
import { createDefaultVerifierRegistry } from "../src/security/registry/index.ts";
import { LANGUAGE_EXAMPLES, DOCUMENTED_EXAMPLES } from "../docs/site/src/content.ts";

import { policyFor, VERIFIER_NOTES, configurationFor, inputFor } from "../docs/site/src/reference.ts";
import { KEYWORDS, TOKEN_TYPE } from "../src/language/lexer/tokens.ts";
import { FIELD_HELP_ES } from "../docs/site/src/field-help.ts";
import { HELP } from "../src/cli/CliArguments.ts";
import { SecurityRequestValidator } from "../src/security/engine/SecurityRequestValidator.ts";

const counts = new Map();
for (const c of DEFAULT_VERIFIER_CONTRACTS) counts.set(c.module, (counts.get(c.module) ?? 0) + 1);
if (DEFAULT_VERIFIER_CONTRACTS.length !== 40 || new Set(DEFAULT_VERIFIER_CONTRACTS.map(c => c.id)).size !== 40 || counts.size !== 8 || [...counts.values()].some(n => n !== 5)) throw new Error("Expected eight modules with five unique verifiers each");
const out = "docs/site/dist";
await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
const analyzer = new SemanticAnalyzer(createDefaultVerifierRegistry());
for (const [name, source] of Object.entries({ ...DOCUMENTED_EXAMPLES, ...LANGUAGE_EXAMPLES, ...Object.fromEntries(DEFAULT_VERIFIER_CONTRACTS.map(c => [c.id, policyFor(c)])) })) {
  const program = parseSource(source, `docs:${name}`);
  const result = analyzer.analyze(program, `docs:${name}`);
  if (!result.isValid) throw new Error(`Invalid documented example ${name}: ${result.diagnostics.map(item => item.code).join(", ")}`);
}
const requestValidator = new SecurityRequestValidator();
for (const c of DEFAULT_VERIFIER_CONTRACTS) {
  if (!VERIFIER_NOTES[c.id]?.en || !VERIFIER_NOTES[c.id]?.es) throw new Error(`Missing bilingual verifier guide: ${c.id}`);
  for (const name of [...Object.keys(c.options), ...Object.keys(c.expectations)]) if (!FIELD_HELP_ES[name]) throw new Error(`Missing Spanish field help: ${name}`);
  const config = configurationFor(c);
  const runtime = values => Object.fromEntries(Object.entries(values).map(([k,v]) => [k, typeof v === "number" ? BigInt(v) : v]));
  requestValidator.validateRequest({ name: `${c.id} review`, verifierId: c.id, ...inputFor(c), options: runtime(config.options), expectations: runtime(config.expectations) }, c);
}
const integratedDemo = {source:await readFile("examples/integrated-security/integrated-security-demo.vq","utf8"),safe:await readFile("examples/integrated-security/frontend/src/index.ts","utf8"),unsafe:await readFile("examples/integrated-security/fixtures/unsafe-backend.ts","utf8")};
analyzer.assertValid(parseSource(integratedDemo.source,"integrated-security-demo.vq"));
await writeFile(`${out}/language.json`, JSON.stringify({ integratedDemo, grammar: await readFile("src/language/grammar/visionquest.ebnf", "utf8"), keywords: Object.keys(KEYWORDS), tokens: Object.keys(TOKEN_TYPE), cliHelp: HELP }, null, 2) + "\n");
await writeFile(`${out}/verifiers.json`, JSON.stringify(DEFAULT_VERIFIER_CONTRACTS, null, 2) + "\n");
const compiled = spawnSync(process.platform === "win32" ? "npx.cmd" : "npx", ["tsc", "-p", "docs/site/tsconfig.json"], { stdio: "inherit" });
if (compiled.status !== 0) process.exit(compiled.status ?? 1);
let html = await readFile("docs/site/index.html", "utf8");
html = html.replace("__STYLES_URI__", "./styles.css").replace("__CONTRACTS_URI__", "./verifiers.json").replace("__LOGO_URI__", "./vision-quest-transparent.png").replace("__SCRIPT_URI__", "./app.js");
await writeFile(`${out}/index.html`, html);
await writeFile(`${out}/styles.css`, await readFile("docs/site/styles.css"));
await writeFile(`${out}/vision-quest-transparent.png`, await readFile("assets/vision-quest-transparent.png"));
console.log(`Documentation built: ${Object.keys({ ...DOCUMENTED_EXAMPLES, ...LANGUAGE_EXAMPLES }).length} language examples and 40 individual templates validated, ${DEFAULT_VERIFIER_CONTRACTS.length} verifier contracts exported`);
