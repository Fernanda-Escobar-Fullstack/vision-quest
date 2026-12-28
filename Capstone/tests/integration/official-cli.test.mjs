import test from "node:test";
import assert from "node:assert/strict";
import { runCli } from "../../src/cli/visionquest.ts";

test("run accepts all four target names and rejects unknown targets", async () => {
  const errors = [];
  const code = await runCli(["run", "examples/basic.vq", "--target", "future"], {
    out() {}, error(line) { errors.push(line); },
  });
  assert.equal(code, 2);
  assert.deepEqual(errors, ["UNSUPPORTED_TARGET: Expected interpreter, c, x86 or wasm"]);
});

test("compiled run is a compatibility alias for build and execute", async (context) => {
  if (process.platform !== "linux" || process.arch !== "x64") context.skip("Linux x86-64 toolchain test");
  for (const target of ["c", "x86", "wasm"]) {
    const output = [], errors = [];
    const code = await runCli(["run", "examples/basic.vq", "--target", target], {
      out(line) { output.push(line); }, error(line) { errors.push(line); },
    });
    assert.equal(code, 0, `${target}: ${errors.join(" ")}`);
    assert.ok(output.some(line => line === "Vision Quest C transpiler"), target);
  }
});
