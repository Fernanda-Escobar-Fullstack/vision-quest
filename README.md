# Vision Quest

I’m **Maria Fernanda Escobar Zambrana**, a software engineering student. I built Vision Quest as my Programming Languages Capstone to explore how a small programming language can express and evaluate application-security policies. I also built TaskFlow, a task-management web app that I use as a local project to test those policies.

![Diagram showing a Vision Quest policy reading TaskFlow source files, evaluating findings and returning a review decision](docs/vision-quest-workflow.svg)

## What I built

| Project | Role |
| --- | --- |
| [Capstone](Capstone/README.md) | The Vision Quest language and tools. I implemented a lexer, parser, semantic analysis, an interpreter, optional AST optimizations and code generation for C11, Linux x86-64 and WebAssembly. |
| [TaskFlow](Taskflow/README.md) | A React and TypeScript task manager with an Express API and SQLite. I use its frontend and backend as evidence for local security checks. |

## How the language works

I write policies in `.vq` files using variables, arithmetic, conditions, loops, printing and assertions. A `check` selects a registered security verifier, the source to inspect and the expected result. The language engine parses and validates the program, then the security engine evaluates the selected evidence. The program can use the returned status and finding count to decide what to print or whether to assert.

For example, I can ask the `secrets.hardcoded` verifier to inspect TaskFlow’s frontend:

```vq
let result = check "frontend review" {
  use secrets.hardcoded;
  source "frontend/src";
  options { detect_credentials: true; }
  expect { exposed_secrets: 0; }
};
print(result.findings_count);
```

A passing check applies to its selected evidence and expectations. `NOT_VERIFIED` means there was insufficient evidence, and I do not treat it as approval. Some verifiers use heuristics, so their findings need review.

## Try the integrated example

The [integrated TaskFlow policy](Taskflow/security/local/secrets/01-hardcoded-integrated.vq) checks both `frontend/src` and `backend/src`. It counts findings and passed checks, then prints `APPROVE` or `REVIEW`. I included a synthetic credential in the frontend as a teaching fixture, so the example is expected to request review.

From the repository root, with **Node.js 22.16+ and npm**:

```bash
cd Capstone
npm ci
npm run vq -- run ../Taskflow/security/local/secrets/01-hardcoded-integrated.vq --project-root ../Taskflow --authorize
```

The program prints four lines for remaining scopes, findings, passed checks and the decision. One local run produced:

```text
0
3
0
REVIEW
```

The finding count can change as source or verifier rules change. The CLI also prints an analysis ID and report location. See the [TaskFlow security guide](Taskflow/security/README.md) for more policies and HTTP checks.

## Run the web app

From the repository root:

```bash
cd Taskflow
npm ci
npm run dev
```

Open http://127.0.0.1:5173 to register a test account and add, complete or delete tasks. The API listens on port 3001. The source review above works without starting the app.

The optional TaskFlow security lab contains deliberate weaknesses. I keep it on loopback with disposable test data and avoid exposing it through public hosts or tunnels. Normal development mode leaves the lab routes disabled.

## Explore further

- [Capstone guide](Capstone/README.md) — language syntax, architecture, execution targets and CLI.
- [TaskFlow guide](Taskflow/README.md) — app setup and local development.
- [Security policies](Taskflow/security/README.md) — local and HTTP examples, expected outcomes and limitations.
