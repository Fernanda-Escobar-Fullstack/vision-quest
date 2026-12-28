<div align="center">
  <img src="assets/vision-quest-transparent.png" alt="Vision Quest emblem" width="300">
  <h1>Vision Quest</h1>
  <p><strong>A small language for explicit, evidence-based security policies.</strong></p>
  <p>My Programming Languages Capstone · Language design, compilers, and application security</p>
  <p>
    <img src="https://img.shields.io/badge/version-0.1.4-15803d?style=flat-square" alt="Version 0.1.4">
    <img src="https://img.shields.io/badge/Node.js-22.16%2B-334155?style=flat-square" alt="Requires Node.js 22.16 or later">
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-334155?style=flat-square" alt="MIT license"></a>
  </p>
  <p>
    <a href="#installation-and-quick-start">Quick start</a> &middot;
    <a href="#integrated-security-demonstration">Demo</a> &middot;
    <a href="#architecture">Architecture</a> &middot;
    <a href="#security-policies">Security policies</a> &middot;
    <a href="#build-test-and-package">Development</a>
  </p>
</div>

---

I’m **Maria Fernanda Escobar Zambrana**, and I built Vision Quest as my Programming Languages Capstone. I wanted to connect the concepts I studied in class—lexing, parsing, semantic analysis, interpretation, and code generation—with a practical application: writing explicit security policies.

I designed `.vq` programs to combine variables, decisions, loops, and assertions with registered security verifiers. I use one validated Abstract Syntax Tree (AST) across the reference interpreter, C11 generation, Linux x86-64 assembly through C lowering, and WebAssembly. This lets me explore how the same language behaves across different execution targets.

| Execution targets | Security catalogue | Optimization | Developer tools |
|:---:|:---:|:---:|:---:|
| Interpreter · C11 · x86-64 · WASM | 40 verifiers · 8 modules | 7 optional AST passes | CLI · VS Code extension · Offline guide |

> I built Vision Quest to evaluate specific policies against configured evidence. A passing check applies only to that scope; it does not certify an application as secure.

## Explore the project

- **Try it:** [Quick start](#installation-and-quick-start) · [Integrated demo](#integrated-security-demonstration) · [Prerequisites](#prerequisites)
- **Understand it:** [Features](#features) · [Architecture](#architecture) · [Security policies](#security-policies) · [Limitations](#limitations)
- **Work with it:** [CLI workflows](#cli-workflows) · [Reports and exit codes](#reports-and-exit-codes) · [Build and test](#build-test-and-package) · [Repository map](#repository-and-documentation)

## Installation and quick start

Requirements: **Node.js 22.16+ and npm**. See [prerequisites](#prerequisites) for native compilers and optional workflows.

### Use the release package

I distribute Vision Quest v0.1.4 as a GitHub release package. To try it in your application folder:

```bash
npm install --save-dev "https://github.com/Fernanda-Escobar-Fullstack/vision-quest/releases/download/v0.1.4/visionquest-capstone-0.1.4.tgz"
npm ls visionquest-capstone
npx --no-install visionquest --help
```

Alternatively, download that `.tgz` and install it with `npm install --save-dev ./visionquest-capstone-0.1.4.tgz`. I distribute the package as a release archive rather than through the public npm registry.

I included a bundled developer guide in **0.1.4**, so you can read the documentation without cloning the source or installing development tools:

```bash
npx --no-install visionquest docs
```

Open the printed loopback URL. `--port 4173` selects a port; Ctrl+C stops the server. I provide the guide in English and Spanish, with light and dark themes, the full EBNF, CLI and compilation instructions, optimization and reporting guidance, and examples for all 40 verifiers.

### Develop from source

Clone this repository using its GitHub **Code** button, open a terminal in the cloned folder, then run:

```bash
npm ci
npm run vq -- --help
npm run vq -- run examples/compilation-targets/wasm.vq
```

The final command prints `0`. `npm ci` prepares the CLI and its guide. Repository commands below use the source CLI through `npm run vq --`; consumers use `npx --no-install visionquest` instead.

### Mathematics and optimization

I created [`mathematical-demo.vq`](examples/mathematical-demo.vq) to demonstrate the language fundamentals separately from security checks. It calculates a score over three rounds:

```vq
let rounds = 3;
let pointsPerRound = (2 + 3) * 2;
let total = 0;
let round = 0;

while (round < rounds) {
    total = total + pointsPerRound;
    round = round + 1;
}

print(total);
print(rounds - round);
```

| Requirement | Where I demonstrate it |
|---|---|
| At least three variables | `rounds`, `pointsPerRound`, `total`, `round` |
| Arithmetic | `(2 + 3) * 2`, accumulation with `+`, remaining rounds with `-` |
| Iteration | `while (round < rounds)` |
| Output | `print(total)` and `print(rounds - round)` |
| Comparison | `round < rounds` |

To compare execution before and after optimization:

```bash
npm run vq -- run examples/mathematical-demo.vq
npm run vq -- run examples/mathematical-demo.vq --optimize
npm run vq -- optimize examples/mathematical-demo.vq
```

Both executions print the same program output, followed by report metadata:

```text
30
0
```

The score is **30**, with **0** rounds remaining. In the optimization inspection, I can show how constant folding replaces `(2 + 3) * 2` with the integer literal `10` in the AST. The loop and its accumulating variables remain. The inspection shows the original AST, optimized AST, and changes by pass; it does not rewrite the source file. Add `--json` for structured evidence or `--trace` to a run to inspect execution.

I preserve the original logical execution budget during optimization, so fewer arithmetic expressions in the AST do not imply fewer reported logical steps or a measured speedup.

For a presentation, I start with this mathematical example to explain syntax, execution, and optimization, then use the integrated security demo below to show those same constructs in an application-security policy.

## Integrated security demonstration

I created [`integrated-security-demo.vq`](examples/integrated-security/integrated-security-demo.vq) to bring the language and security engine together. It reviews separate frontend and backend fixtures using real `secrets.hardcoded` calls. I use variables, arithmetic, comparisons, blocks, `if`, `while`, `print`, and a final assertion to express the workflow. An inconclusive check never approves the policy.

```sh
npm run demo:integrated
# Run the safe fixture directly through the source CLI:
npm run vq -- run examples/integrated-security/integrated-security-demo.vq --project-root examples/integrated-security
```

I set up the demonstration to test safe, unsafe, and inconclusive scenarios across four targets, with optimization enabled and disabled. The script uses disposable temporary copies to preserve the original fixtures. See the [demo instructions](examples/integrated-security/README.md).

## Features

For this capstone, I implemented:

- Integer, Boolean, and string values; lexical scopes; assignments; arithmetic and logical expressions.
- `if`/`else`, `while`, `print`, `assert`, and project-scoped imports.
- Lexer, recursive-descent parser, semantic analysis, and source-located diagnostics.
- Reference interpreter with redacted traces and configurable execution limits.
- Seven optional AST optimization passes with validation and security-order guards.
- Checked C11, Linux x86-64 through C lowering, and WAT/WASM generation.
- Eight security modules with 40 implemented verifier contracts and built-in adapters.
- Authorized local HTTP checks, bounded file scans, sanitized reports, and explicit policy exit codes.
- CLI, offline developer guide, and a locally packageable VS Code extension.

## Architecture

```text
.vq files -> lexer/parser -> shared AST -> semantic analysis -> optional optimizer
                                        |
               +------------------------+-------------------------+
               |                        |                         |
          interpreter             checked C11               WAT -> WASM
               |                   |       |                  Node/browser
               |                native   x86-64                    |
               +------------------------+--------------------------+
                                        |
                              host-controlled Security Engine
                                        |
                           verifier observations and result policy
```

I separated the language from concrete Security Engine implementations through verifier interfaces. C and x86 security programs use a native bridge; WASM uses explicit host imports and a manifest. Successful interpreter CLI runs persist analysis reports. Compiled CLI runs return output and status without automatically creating equivalent stored reports.

## Prerequisites

| Workflow | Requirement |
|---|---|
| CLI and development | Node.js **22.16+** and npm |
| C compilation | A C11 compiler available as `cc`, or selected with `--compiler` |
| x86-64 generation | Linux x64 and a GCC-compatible compiler |
| WASM | Node.js or a modern browser; the built-in assembler needs no Emscripten or WABT installation |
| VS Code extension | VS Code 1.95+ and Node.js; native targets also need their compiler |
| `npm run docs:serve` | Python 3 |

The verification suite needs loopback networking and a native compiler to exercise every target. Native tests may be skipped when their toolchain is unavailable; inspect the test summary.

## CLI workflows

| Command | Purpose |
|---|---|
| `run <file.vq>` | Execute a policy; default target is the interpreter |
| `run-all <directory>` | Recursively execute `.vq` files in sorted order |
| `report [analysis-id]` | List stored summaries or read one report |
| `optimize <file.vq> [--json]` | Inspect optimized ASTs and diagnostics without executing checks |
| `optimize --list-passes` | List the seven pass IDs |
| `build <file.vq>` / `transpile <file.vq>` | Generate C, assembly, or WAT; `build` is an alias |

Run the same basic program through all four targets:

```bash
npm run vq -- run examples/basic.vq --target interpreter
npm run vq -- run examples/basic.vq --target c
npm run vq -- run examples/basic.vq --target x86
npm run vq -- run examples/basic.vq --target wasm
```

Compiled `run` artifacts go under `.visionquest/build/`. To retain named outputs, use `build` with `--output`:

```bash
npm run vq -- build examples/compilation-targets/wasm.vq --target c --output build/demo.c --compile --run
npm run vq -- build examples/compilation-targets/wasm.vq --target x86 --output build/demo.s --compile --run
npm run vq -- build examples/compilation-targets/wasm.vq --target wasm --output build/demo.wat --compile --run
```

C defaults to signed 32-bit integers; `--integer-width 64` selects signed 64-bit integers for C/x86. WASM uses signed 32-bit values. The x86 workflow retains an intermediate `.s.c` file. WASM writes `.wat` and `.manifest.json`; compilation also produces `.wasm`.

For browser execution:

```bash
npm run vq -- build examples/compilation-targets/wasm.vq --target wasm --output build/demo.wat --compile --serve
```

Open the printed loopback URL, click **Run WebAssembly**, and expect output `0` with **Completed — exit code 0**. Stop the server with Ctrl+C. Browser execution was verified on December 8, 2026; see the [browser verification record](docs/evidence/wasm-browser-2026-12-08.md).

Optimization is opt-in for execution and builds:

```bash
npm run vq -- optimize examples/constant-optimization.vq --json
npm run vq -- run examples/constant-optimization.vq --optimize
```

Use `--pass <id>` and `--disable-pass <id>` to select passes, or `--no-optimize` to disable them. Inspection optimizes by default and prints AST evidence rather than rewritten `.vq` source.

## Security policies

I organized the security catalogue into **40 verifier contracts across eight modules**, with five verifiers per module.

I included this [local secrets policy](examples/security-bridge.vq) as a small example of the verifier interface:

```vq
let checked = check "local secrets scan" {
    use secrets.hardcoded;
    source "assets/safe.ts";
    expect { exposed_secrets: 0; }
};
print(checked.status);
assert(checked.status == "PASS");
```

```bash
npm run vq -- run examples/security-bridge.vq --project-root examples --authorize
npm run vq -- run examples/security-bridge.vq --target wasm --project-root examples --authorize
```

Static checks use project-scoped files. Contracts marked as requiring authorization need `--authorize`; compiled live security execution also requires it. For `build`/`transpile`, explicitly add `--security-mode live --authorize`. C/x86 also support replay of stored reports; WASM does not.

HTTP checks additionally need `--allow-http` and repeatable `--allow-origin <local-origin>` flags. Only `localhost`, `127.0.0.1`, and `[::1]` origins are accepted. Test identities are supplied with `--test-identities <file>` and stay outside `.vq` source. Use dedicated local services and accounts that you are authorized to test.

| Module | Verifiers | Scope |
|---|---:|---|
| `secrets` | 5 | Credentials, keys, environment files, frontend/configuration exposure |
| `authentication` | 5 | Bounded login attempts, cookies, token storage and logout |
| `api` | 5 | Anonymous authentication, cross-user object access, JSON fields and transport |
| `code` | 5 | Source patterns for injection, XSS, validation, CORS, errors, uploads |
| `dependencies` | 5 | Supplied advisories, npm lockfiles, lifecycle scripts, integrity metadata and inventory |
| `web` | 5 | HTTPS, security headers, selected public resources, debug and error disclosure |
| `monitoring` | 5 | Logs, exceptions, alerts, health checks |
| `production` | 5 | Declared environment, debug, timeouts, retries and external-service URLs |

I use five result states: `PASS`, `FAIL`, `WARNING`, `NOT_VERIFIED`, and `NOT_APPLICABLE`. I exercise all 40 adapters in controlled audit scenarios; those scenarios do not establish complete coverage of arbitrary real applications. Static analysis is heuristic, dependency checks use supplied evidence, and configuration evidence is not independent infrastructure verification.

### Reports and exit codes

Successful interpreter runs save reports in `.visionquest/reports/` and print an Analysis ID. This also applies to scalar programs with no security checks. Use `--report-dir <directory>` to choose another location.

```bash
npm run vq -- report
# Replace the UUID below with an Analysis ID printed by a successful run:
npm run vq -- report <analysis-id>
```

| Exit code | Meaning |
|---|---|
| `0` | Execution completed without a failed or incomplete security policy |
| `1` | `FAIL`, `WARNING`, or a false assertion |
| `2` | Input, semantic, build, authorization, or runtime error |
| `3` | At least one `NOT_VERIFIED`, unless a failure takes precedence |

`NOT_APPLICABLE` alone does not fail the default gate. An explicit `assert(result.status == "PASS")` rejects every non-PASS status. Failed execution does not automatically persist a partial interpreter report. Reports redact evidence and trace strings; policy authors should still avoid printing sensitive values.

## Build, test, and package

I use the following commands to check the implementation and build the CLI, guide, and extension:

```bash
npm run validate          # Conventions, syntax, and all Node tests
npm run typecheck         # Separate TypeScript check
npm run verify:all        # Typecheck, package, language/optimizer/security/target/extension tests, demo
npm run build:package     # Installable CLI under dist/
npm run build            # Offline guide and extension compilation/assets
npm run package:extension # release/vision-quest-1.0.0.vsix
npm pack --dry-run        # Inspect the CLI package without creating a tarball
```

Focused commands include `test:language`, `test:optimizer`, `test:targets`, `test:extension`, `audit:security`, and `demo:toolchain`. The [Makefile](Makefile) exposes `install`, `build`, `validate`, `verify`, `extension`, `release`, and `clean-generated`. `npm run release:local` validates, verifies, and packages the extension.

My integrated demonstration checks policy behavior across safe, unsafe, and inconclusive fixtures on the interpreter, C11, Linux x86-64, and WASM/Node, with optimization enabled and disabled. I treat these results as evidence for the tested scenarios, rather than a guarantee about other applications.

To distribute the CLI locally:

```bash
# In this repository:
npm pack
# In the consuming project's directory, using the actual tarball path:
npm install --save-dev ./visionquest-capstone-0.1.4.tgz
npx --no-install visionquest --help
```

I keep the root package, `visionquest-capstone@0.1.4`, marked private and distribute it through release archives. I version the VS Code extension separately at `1.0.0`. To install its local package:

```bash
code --install-extension release/vision-quest-1.0.0.vsix
```

`build:package` cleans `dist/`; keep personal artifacts under `build/` instead. Generated dependencies, binaries, audit reports, and runtime data are excluded from Git; intentional security fixtures remain versioned.

## Limitations

I kept the scope focused on the language pipeline and evidence-based policy execution. These are the current boundaries of my implementation:

- No user-defined functions, classes, floating-point values, implicit conversions, or general-purpose arrays. Lists are limited to verifier configuration.
- Imports are top-level, project-scoped, and cycle-checked.
- Interpreter `bigint` values can exceed the fixed-width ranges supported by C/x86/WASM. Cross-target equivalence applies within the shared supported range.
- The built-in WAT compiler accepts the generator's WAT subset, not arbitrary WAT programs.
- C/x86 require an installed native toolchain; x86 currently targets Linux x64.
- Full trace/report persistence is an interpreter CLI feature; compiled targets have different host interfaces.
- Browser WASM security calls require the loopback Node host; the module cannot scan files or contact arbitrary targets independently.
- Missing, stale, inaccessible, or unsupported evidence may produce `NOT_VERIFIED`. No integrated AI assistant, Git-history scanner, or general production scanner is implemented.

## Repository and documentation

| Location | Contents |
|---|---|
| [`vision-quest-presentation.html`](vision-quest-presentation.html) | Interactive HTML slides for my capstone final demo |
| [`src/language/`](src/language/) | Grammar, AST, frontend, interpreter, optimizer, backends |
| [`src/security/`](src/security/) | Contracts, registry, engine, eight modules, native bridges |
| [`src/runtime/wasm/`](src/runtime/wasm/) | Node/browser hosts and security gateway |
| [`src/reporting/`](src/reporting/) | Sanitized report creation and storage |
| [`tests/`](tests/) and [`security-tests/`](security-tests/) | Automated tests and controlled security scenarios |
| [`examples/`](examples/) | Runnable language and target examples |
| [`scripts/`](scripts/), [`extension/`](extension/), [`docs/site/`](docs/site/) | Build tools, VS Code integration, offline guide |

I maintain the complete bilingual usage manual in the bundled guide. Run `npx --no-install visionquest docs` to explore the language, CLI, verifier catalogue, and compilation examples.

## Author

**Maria Fernanda Escobar Zambrana**

I designed and implemented the language, compiler pipeline, security engine, CLI, and VS Code integration for my Programming Languages Capstone. My focus was to connect language theory with a working tool whose behavior I could explain, test, and demonstrate.

## License

I share this project under the [MIT license](LICENSE). Copyright © 2026 Vision Quest.
