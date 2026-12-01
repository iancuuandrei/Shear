# Contributing to KubeCut

Contributions are welcome — especially new Kubernetes/Cloud privilege-escalation primitives, hardened negative controls, and cloud IAM policy parsers.

## Development setup

```bash
npm install
npm run build
npm test
npm run benchmark
```

## Adding a new attack primitive

Every new escalation technique should ship with both a **positive test** and a **negative control** so we preserve 0% false positives:

1. Add the edge kind and MITRE ATT&CK metadata to [`packages/core/src/model/types.ts`](packages/core/src/model/types.ts) and [`packages/core/src/model/techniques.ts`](packages/core/src/model/techniques.ts).
2. Emit the directed edge (with a deterministic `cutId`, `sourceFile`, `sourceLine`, and ready-to-apply `remediationPatch`) in [`packages/core/src/engine/compiler.ts`](packages/core/src/engine/compiler.ts).
3. Add at least one attack scenario (and any relevant negative control) to [`packages/core/src/benchmarks/accuracySuite.ts`](packages/core/src/benchmarks/accuracySuite.ts).
4. Document the new primitive in [`docs/attack-primitives.md`](docs/attack-primitives.md).
5. Regenerate persistent stores and visuals if preset metrics changed:
   ```bash
   npm run build
   npm run generate:stores
   npm run generate:visuals
   npm test && npm run benchmark
   ```

## Pull request checklist

- `npm run build` succeeds across `@kubecut/core`, `@kubecut/cli`, and `@kubecut/web`.
- `npm test` passes with zero skipped tests.
- `npm run benchmark` maintains 100% accuracy (0 false positives, 0 false negatives).
- No real cluster credentials, tokens, or API keys are committed anywhere in `examples/` or `stores/`.
