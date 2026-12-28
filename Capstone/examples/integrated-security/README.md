# Integrated security demonstration

`integrated-security-demo.vq` is one real security policy, not a separate language runtime. It reviews the frontend and backend source folders, accumulates observed findings and requires every check to return PASS. NOT_VERIFIED is never accepted.

The safe files are `frontend/src/index.ts` and `backend/src/app.ts`. `fixtures/unsafe-backend.ts` contains a synthetic nonfunctional credential for a deliberately negative test. No real credentials are used.

From the repository root:

```sh
npm run demo:integrated
npm run vq -- run examples/integrated-security/integrated-security-demo.vq --project-root examples/integrated-security
```

The first command creates independent temporary project copies. It tests safe, unsafe and missing-backend evidence with optimization enabled and disabled on interpreter, C11, Linux x86-64 and WASM/Node (24 executions). Native targets require `cc` and the supplied Node security bridge. WASM uses the supplied assembler and gateway. Temporary artifacts are removed afterward.

The second command runs only the safe example and writes the interpreter's normal report. To exercise a compiled safe example, use the official CLI with a separate output location:

```sh
npm run vq -- build examples/integrated-security/integrated-security-demo.vq --target c --output /tmp/vq-integrated-demo.c --run --security-mode live --authorize --project-root examples/integrated-security
```

Use `--target x86` with a `.s` output or `--target wasm` with a `.wat` output for the other compiled hosts. Standalone native execution of security checks requires the configured bridge; a WASM binary also requires its host imports/gateway.

Output is remaining work, total findings, accepted checks, and the decision:

| Scenario | Output | Program outcome |
| --- | --- | --- |
| Safe | `0`, `0`, `2`, `APPROVE` | Completes |
| Unsafe backend | `0`, `1`, `1`, `REVIEW` | Assertion rejects |
| Missing backend | `0`, `0`, `1`, `REVIEW` | Assertion rejects |

Multiplication calculates the number of checks, addition accumulates findings and completion counters, and subtraction calculates remaining work. The loop selects different scopes instead of repeating an unrelated calculation. The final gate checks both accepted results and the findings budget. The optimizer folds the fixed check-budget expression while retaining both real checks and the rejection behavior.
