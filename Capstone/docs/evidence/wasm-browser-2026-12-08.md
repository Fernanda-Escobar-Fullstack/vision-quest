# Browser WebAssembly execution evidence

Observed on **December 8, 2026**, during the Vision Quest documentation review.

## Source and required constructs

The existing [demonstration](../../examples/compilation-targets/wasm.vq) declares `value = 3`, `multiplier = 5`, and `result = value * multiplier`. It executes `while (result > 0)`, subtracts one on each iteration, and prints the final result. This covers integer locals, initialization, multiplication, a loop, and variable update.

## Executed command

From the repository root:

```bash
npm run vq -- build examples/compilation-targets/wasm.vq --target wasm --output /tmp/vq-docs-browser/program.wat --compile --serve --port 4174
```

The command generated WAT, a manifest, and a validated WASM binary through the existing built-in compiler. It started the existing loopback host at `http://127.0.0.1:4174`.

## Observed browser interaction

The review opened the page in the in-app browser and clicked **Run WebAssembly**. The resulting browser state was:

```text
Title: Vision Quest WASM Runner
Heading: Vision Quest — WebAssembly
Status: Completed — exit code 0
Output: 0
```

The author supplied the screenshot below and approved the reflection. The image is preserved in this repository and attached to the [Wiki evidence section](https://gitlab.com/jala-university1/cohort-3/ES.CSPR-366.GA.T2.26.M3/SC/fernanda.escobar/capstone/-/wikis/Execution-Targets#actual-browser-execution-evidence).

![Successful browser WASM execution: output 0 and exit code 0](wasm-browser-2026-12-08.png)

This was actual browser-worker execution of the generated binary, not merely a Node WASM run or an HTTP gateway test. It demonstrates the scalar program only; it does not claim that every security verifier was executed in the browser UI.

## Reproduction

For a durable local output directory:

```bash
npm run vq -- build examples/compilation-targets/wasm.vq --target wasm --output build/browser-demo.wat --compile --serve --port 4174
```

Open the URL printed by the command and click **Run WebAssembly**. Expect output `0` and completion with exit code `0`. Stop the server with Ctrl+C. Omit `--port 4174` if that port is already in use.

The browser host requires Node.js 22.16+ and a modern browser. No Emscripten or WABT installation is required for this generated program. The binary uses explicit host imports and does not run as an unrestricted standalone security scanner.
