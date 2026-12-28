import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { DEFAULT_VERIFIER_CONTRACTS } from "../../src/security/contracts/defaultVerifierContracts.ts";

test("extension contributes the language, workspace views and official commands", async () => {
  const manifest = JSON.parse(await readFile("extension/package.json", "utf8"));
  assert.equal(manifest.engines.vscode, "^1.95.0");
  assert.ok(manifest.contributes.languages[0].extensions.includes(".vq"));
  assert.deepEqual(manifest.contributes.views.visionQuest.map(view => view.id), ["visionQuest.workspace", "visionQuest.programs"]);
  const commands = new Set(manifest.contributes.commands.map(item => item.command));
  for (const id of ["visionQuest.run", "visionQuest.build", "visionQuest.openDocs", "visionQuest.openReport", "visionQuest.selectTarget"]) assert.ok(commands.has(id), id);
});

test("generated verifier completions stay aligned with the registry snapshot", async () => {
  const contracts = DEFAULT_VERIFIER_CONTRACTS;
  assert.equal(contracts.length, 40);
  assert.deepEqual([...new Set(contracts.map(item => item.module))], ["secrets", "authentication", "api", "code", "dependencies", "web", "monitoring", "production"]);
  assert.ok(contracts.every(item => item.implementationStatus === "implemented"));
});
