# Verification

Run npm run test:benchmark and npm run evidence:check for the integrated benchmark pipeline. See [measurement scope](docs/benchmarks.md) and [results](docs/benchmark-review.md).

For the complete benchmark audit, `npm run test:benchmark` also runs the comparative-statistics tests and the independent mathematical property tests. `npm run test:audit` re-runs every audit investigation into a temporary directory and verifies three things:

- the recorded findings still hold
- every number in the master registry matches its artifact
- the original evidence is byte-identical

`npm run benchmark:audit` regenerates all audit artifacts. See [the complete benchmark audit](docs/COMPLETE_BENCHMARK_AUDIT.md).

The Cyclonus test in `externalConformance.test.ts` checks the audited contract: zero wrong decisions, every deny cell decided, and exactly 163 decided and 80 fail-closed `UNVERIFIED` allow cells. It no longer demands 243/243 decided cells, because the test scores a connectivity label against an availability verdict ([root cause](docs/BENCHMARK_ROOT_CAUSES.md#1-cyclonus-80-unverified-outcomes)).

Install the locked dependencies with `npm ci`. Use `npm run verify:repairs` for the local repair workflow. It builds from source, runs the relevant core and CLI tests, checks CLI and MCP contracts, runs the independent benchmarks, exercises both browser builds and installs packed tarballs into a temporary consumer. It requires a Git checkout, Chrome or Chromium, a local Kustomize renderer and an npm cache populated by the install. Set `CHROME_PATH` when needed.

The output at `dist/repair-verification.json` records the base commit, a digest of the working inputs, commands, durations, outcome and standalone HTML digest. Any changed inputs cause the run to fail. The hash covers the package sources, build files, scripts, selected fixtures, benchmark records and generated scorecard. It includes local edits and platform-specific line endings. This is a local check record, not a signature or production certification.

## Verification levels

| Command | Checks |
|---|---|
| `npm run build` | TypeScript builds, CLI and Vite application |
| `npm test` | The complete existing core and CLI Vitest suites. Build first. |
| `npm run build:offline` | Shared core and standalone HTML. Run after the web build because Vite empties its output directory. |
| `npm run test:repair-browser` and `npm run test:repair-browser -- --offline` | Headless Chrome at 390 and 1440 pixels. Editing, conflicts, alternative candidates, proposal comparison, downloads, proof replay and a one-byte mismatch. Use `--screenshots` for local captures. |
| `npm run test:packaging` | Actual npm tarballs in an isolated offline consumer, declarations, comparison and candidate replay |
| `npm run test:review-history` | Real Relate WASM on the standalone file and web route, including proof rejection, duplicate recording, comparison, lineage and clearing |
| `npm run test:history-corpus` | Native and WASM graph validation against verified reports on 36 release files, including all 435 accepted pairs |
| `npm run benchmark:history -- --quick` | Graph shape and query answers on both native and WASM Relate |
| `npm run benchmark:history-browser -- --quick` | Cold worker initialization, subsequent inserts, compare and trace in Chrome |
| `npm run test:performance` and `npm run performance:check` | Mutation tests and offline recomputation of the [recorded measurements](docs/performance.md) |
| `npm run test:policy-parity -- --quick` | Fresh versus reused policy results, also versus the previous build when present |
| `npm run benchmark:endurance -- --quick` | Input isolation, eviction and cache limits |
| `npm run benchmark:repairs -- --check` | [Exhaustive enumeration](docs/repair-choices-benchmark.md) and analytic multiplicity |
| `npm run benchmark:splits -- --check` | [Rule expressiveness](docs/rule-splitting-benchmark.md) and rendered permission matrices |
| `npm run benchmark:proposals -- --check` | [Independent proposals](docs/rbac-proposals-benchmark.md), real release files with synthetic requirements and unsupported inputs |
| `npm run benchmark:coupled -- --check` | [Connected optimization](docs/coupled-choices.md) with separate transfer and enumeration oracles |
| `npm run test:evidence` and `npm run evidence:check` | [Recompute recorded benchmark claims](docs/benchmarks.md) and detect changed scores or stale Markdown |
| `npm run test:readiness` and `npm run release:readiness` | [Inventory](docs/release-readiness.md) across the available result families |
| `npm run evidence:release` | Require v3 source SHA equal to HEAD and successful qualification. Expected to reject the archived run. |

## Separate integration checks

The [Kubernetes oracle](docs/rbac-kubernetes-oracle.md) starts isolated local API servers. Run its default, `--splits` and `--proposals` suites separately. Recorded results are available offline. The local verification command never represents them as fresh live runs.

The [protected repair guide](docs/protected-repair.md) documents additional reference checks including a Python MILP comparison. The [historical methodology](docs/benchmarks.md) identifies archived result sets and separates unavailable or skipped comparisons. The [conformance guide](docs/conformance.md) describes the third-party fixtures. Verify the current suite output whenever versions, fixtures or intended scope change.
