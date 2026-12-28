# Vision Quest security verifier audit

This directory contains isolated, local-only scenarios used to execute every registered verifier.
No scenario is a production application and no service binds to a public interface.

Run the complete audit from the Capstone root:

```bash
npm run audit:security
```

Generated artifacts are written to `security-tests/results/`:

- `verifier-matrix.json` — one executed row per registered verifier.
- `verifier-matrix.md` — human-readable audit matrix.
- `analysis-report.json` — report-shaped JSON with findings and evidence references.

`PASS`, `FAIL`, `WARNING`, and `NOT_VERIFIED` are expected outcomes of real scenario conditions.
The audit passes only when all 40 registered IDs execute, return a normalized result, preserve safe
evidence, and match the scenario's justified expected status.

The active catalogue contains exactly five IDs per module. Scenario files are copied to a temporary project before dated fixture evidence is prepared; tracked fixtures are not refreshed in place. The expected controlled distribution is 20 PASS, 12 FAIL and 8 WARNING. Inconclusive and defect cases are covered separately by the unit regressions and integrated demo. These are fixture observations, not a certification of arbitrary projects.
