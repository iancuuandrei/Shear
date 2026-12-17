# Contributing to Shear

Contributions are welcome — especially new Kubernetes, Multi-Cloud, Enterprise Identity (Okta/Entra), and guardrail-suppression primitives, hardened negative controls, and read-only collector extensions.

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
2. Emit the directed edge (with a deterministic `cutId`, `sourceFile`, `sourceLine`, and ready-to-apply `remediationPatch`) in [`packages/core/src/engine/compiler.ts`](packages/core/src/engine/compiler.ts) (or the relevant specialized compiler in `packages/core/src/engine/`).
3. Add positive &amp; negative control coverage to the relevant test suite in `packages/core/src/*.test.ts` and benchmark scenarios.
4. Document the new primitive in [`docs/attack-primitives.md`](docs/attack-primitives.md).
5. Regenerate persistent stores and visuals if preset metrics changed:
   ```bash
   npm run build
   npm run generate:stores
   npm run generate:visuals
   npm test && npm run benchmark
   ```

## Pull request checklist

- `npm run build` succeeds across `@shear/core`, `@shear/cli`, and `@shear/web`.
- `npm test` passes across all Vitest suites with zero skipped tests (the Cyclonus strict gate is a documented known failure; see [TESTING.md](TESTING.md)).
- `packages/core/src/**` (excluding `*.test.ts`) has `0` `node:*` imports to preserve Browser WASM parity.
- `npm run test:benchmark` and `npm run test:audit` pass: scoring, mathematical properties and every published benchmark figure stay consistent with their evidence.
- No real cluster credentials, tokens, or API keys are committed anywhere in `examples/` or `stores/`.
