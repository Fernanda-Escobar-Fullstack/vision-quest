# Vision Quest

I’m **Maria Fernanda Escobar Zambrana**, a software engineering student. I brought these two projects together to share my work on programming languages and web development. I built Capstone to put language concepts into practice, and TaskFlow gives me a local web application where I can explore security checks.

## Projects

| Project | What I built |
| --- | --- |
| [Capstone](Capstone/README.md) | A small language called Vision Quest, with a lexer, parser, semantic analysis, interpreter, code generation and security verifiers. |
| [TaskFlow](Taskflow/README.md) | A responsive task-management app with React, TypeScript, Express and SQLite. I included a controlled security lab for local testing. |

## Try Capstone

With Node.js 22.16+ and npm installed, I can run the language from source:

```bash
cd Capstone
npm ci
npm run vq -- run examples/mathematical-demo.vq
```

This example uses variables, arithmetic and a loop. It prints `30` and `0`. To inspect constant folding and other optimization passes, I can run:

```bash
npm run vq -- optimize examples/mathematical-demo.vq
```

For a security-policy demonstration, I can use `npm run demo:integrated`. The [Capstone guide](Capstone/README.md) covers targets, requirements and limitations.

## Try TaskFlow

From the repository root, with Node.js 20.19+ and npm installed:

```bash
cd Taskflow
npm ci
npm run dev
```

I can open http://127.0.0.1:5173, register a test account, add tasks, mark them complete and delete them. The API runs on port 3001. I use disposable credentials for local testing.

To check the backend and build the frontend:

```bash
npm test
npm run build
```

## How the projects relate

I use TaskFlow as a controlled application for exploring Vision Quest policies. Its [security directory](Taskflow/security/README.md) contains policy examples and coverage notes. Some checks require additional evidence or local endpoints. A passing check only applies to the evidence and scope evaluated.

The optional TaskFlow security demo contains deliberate weaknesses. I keep it on loopback with disposable data and never expose it through a public host or tunnel. Normal development mode leaves those routes disabled.

## Further reading

- [Capstone documentation](Capstone/README.md) for architecture, CLI commands and security policies.
- [TaskFlow documentation](Taskflow/README.md) for setup, troubleshooting and lab instructions.
