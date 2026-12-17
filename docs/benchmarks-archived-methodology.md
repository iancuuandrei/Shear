# Archived benchmark methodology (v1–v3 records)

> Superseded by [benchmarks.md](benchmarks.md). Kept unchanged below for traceability of the archived v3 scorecard and its offline checks.

**Current assessment (2026-12-18).** The [complete benchmark audit](COMPLETE_BENCHMARK_AUDIT.md) supersedes the summaries below where they differ. Every benchmark appears once in its machine-readable [master table](../benchmarks/results/complete-audit/master-table.json). Each quoted number is bound to its artifact by `npm run test:audit`, and `npm run benchmark:audit` regenerates all audit evidence. Root causes are in [BENCHMARK_ROOT_CAUSES.md](BENCHMARK_ROOT_CAUSES.md) and statistics in [SCIENTIFIC_VALIDATION.md](SCIENTIFIC_VALIDATION.md). The other audit documents are [COMPETITIVE_POSITIONING.md](COMPETITIVE_POSITIONING.md), [MATHEMATICAL_CORRECTNESS.md](MATHEMATICAL_CORRECTNESS.md), [PERFORMANCE_VALIDATION.md](PERFORMANCE_VALIDATION.md) and [REMAINING_LIMITATIONS.md](REMAINING_LIMITATIONS.md). [PUBLICATION_READY_BENCHMARKS.md](PUBLICATION_READY_BENCHMARKS.md) lists what may be quoted.

**Evidence status.** See the [reconstructed head-to-head comparison](BENCHMARK_COMPARISON.md) for fresh, label-blind local evaluations of Shear 1.0.0 against Trivy v0.77.0, Kubescape v4.0.21, KubeLinter v0.8.3, Polaris v10.2.7, and Grype v0.122.1 scored through [`benchmarks/independent/score.mjs`](../benchmarks/independent/score.mjs), plus the F7b feasibility/optimality reconstruction, F7c brute-force bridge oracle, and fresh 9-tier S22d Native/WASM parity. The older 23-suite and F1–F9 JSON files in `benchmarks/results/` are preserved byte-for-byte as historical archives; read the [integrity audit](BENCHMARK_AUDIT.md), [unsupported claims](BENCHMARK_UNSUPPORTED_CLAIMS.md), and [limitations](BENCHMARK_LIMITATIONS.md) before citing archived figures. The [before-and-after table](benchmark-review.md) records the archive replay summary.

For the local review workflow, see [latency and graph methods](performance.md) and [the paired measurements](performance-results.md). Those studies use a different baseline and scope from the archived v3 scorecard.

Start with the [recorded v3 scorecard](benchmark-evidence.md). Its first table shows whether the suites and head-to-head run met their own qualification criteria. The reports carry a source revision, which may differ from your checkout. Passing the consistency check alone says nothing about whether a new build qualifies.

## Check the records offline

From the repository root with Node.js 20 or newer, run the following commands. They need no npm dependencies, network, local scanner binaries or native builds.

```sh
node scripts/check-benchmark-evidence.mjs
node --test scripts/check-benchmark-evidence.test.mjs
```

The first command defaults to `--check`. It validates the three v3 JSON reports and compares the resulting Markdown to the committed scorecard. After reviewing a replacement set of reports, regenerate only the scorecard with `node scripts/check-benchmark-evidence.mjs --write`. A failed run can still be documented.

For release review, supply the full lowercase Git SHA of the candidate and require passing qualification. In a POSIX shell you can use the current commit as follows.

```sh
node scripts/check-benchmark-evidence.mjs --strict --source-sha "$(git rev-parse HEAD)"
```

`--strict` rejects failures in either recorded qualification, including failures recorded when the original runners were in non-strict mode. `--source-sha` independently rejects a different source revision. The check cannot authenticate who produced the files or tell whether the working tree was clean. SHA-256 fingerprints cover UTF-8 `JSON.stringify` output after parsing, so line endings and indentation do not affect them. Changes to object key order do.

## How to read the scorecard

- **F4a, F4b, F6a, F7a and F9** measure labeled fixture outcomes. F4a supplies a confusion matrix only. The other four supply individual labels and predictions. The check recomputes the scores, including the runners' rounding of precision and recall before calculating F1. F9 separately checks lower bounds on margins. Its collector data comes from fixture replay.
- **F6b** uses a constructed deployment topology. The exposed workload rows identify where source was available and which findings came from a constructed reference. Raw tool matches, cluster findings and call graph findings have different units and coverage. Their differences cannot establish a production false-positive rate or recall. Query timings cover only part of each stage. Elapsed times and raw tool totals are recorded observations without individual samples here.
- **F7b** measures modeled traffic preservation and remaining exposure separately. A topology qualifies as fully remediated only when its residual pair list is empty. Preserving modeled requests does not establish zero downtime on a running service.
- **F7c** compares complete bridge sets and exact margins independently. **F8** compares expected and detected revisions for each timeline across both reports. It does not infer a latency improvement from a query count.
- **Suite 22d** counts executed and skipped dimensions separately for each tier. The runner's qualification checks differences on executed dimensions. Full parity additionally requires every dimension to run. The standalone parity record must agree with the suite copy.

The checker evaluates the existing v3 protocol sizes and schema. If the protocol changes, review the checker and tests with it. These consistency checks do not rerun the engine, validate the original labels independently, or certify every field in the source files.

## Local measurements and replay

Use Node 20 or newer. Install the lockfile with npm ci, then build core and CLI. Keep each output directory fresh.

    npm run test:benchmark
    npm run test:evidence
    npm run test:readiness
    npm run test:performance
    npm run evidence:check
    npm run benchmark:review -- --out review-output
    npm run benchmark:full -- --measure --out scale-output
    npm run benchmark:v2 -- --measure --out inventory-output
    npm run benchmark:v3 -- --measure --out math-output
    node packages/cli/dist/index.js benchmark --format json

The three suite commands now collect new local observations by default. Each creates a new directory. Pass --replay explicitly to read historical evidence. The --measure flag also selects the live path. No report overwrites a previous run. A nonzero exit can mean an incomplete measurement or failed qualification. Read manifest.json and scale/runs.json even on failure.

- Wave 1 runs source parser checks, native and WASM fixture decisions, the eight model diagnostics and seven generated scale tiers.
- Wave 2 runs SBOM and workflow parser checks, modeled residuals, dual-layer scaling and four federation tiers.
- Wave 3 runs Terraform and source parsing, traffic and graph references, timeline attribution, ablation, provider fixture playback, large graph and federation measurements and nine parity tiers.
- The Wave 3 comparative entry point runs F8 end to end by default. Indexed and linear history attribution use identical snapshots, a fresh process for every observation and alternating order across four pairs. The endpoint is the first revision in the uninterrupted exposure interval ending at HEAD. The other comparative commands require matched receipts. None of these commands generates external scanner results.

The scope of fresh execution is partial. A parser pass is an input-handling observation. It cannot replace a detection score. Timing workers persist wall times and individual query samples. Wall time includes child startup and validation. Per-query timing excludes process setup. Native and WASM run sequentially within a scale worker. Their timing medians are descriptive. Capture hashes compare the returned row multisets and preserve multiplicity. The cut criterion checks order, cut IDs and reported exposure. CVE comparisons require both sides to execute the same bounded query. Missing dimensions preclude full parity. Stored graph nodes include auxiliary data and must be distinguished from asset counts. Plan residuals come from the same model and lack independent remediation verification.

To produce the combined report, run the three waves with --out paths named final-full, final-v2 and final-v3 under one parent. Run npm run benchmark:enterprise:v3 with --out F8 under that parent. Then run node benchmarks/independent/fresh-report.mjs PARENT NEW_DIRECTORY. The report checks evidence hashes and paired input identity.

The [fixture receipt](../benchmarks/fixture-observations.json) uses the generic scope in each fixture and a constant input filename. The [Cyclonus receipt](../benchmarks/cyclonus-observations.json) covers all cells. Set SHEAR_CONFORMANCE_REPORT to a new file path before running the external conformance test to save the complete ledger. The [graph receipt](../benchmarks/math-observations.json) contains expected and observed sets and margins. A failed gate returns a nonzero exit even when the evidence file is complete.

## Registered comparison input

Pass --manifest plan.json --receipts observations.json --out new-directory to a wave command. Use the [scorer schema](BENCHMARK_METHODOLOGY.md), with task IDs from [the catalog](../benchmarks/independent/catalog.mjs). For example the Wave 2 comparison accepts F1.classification. Replace the predictions array with observations. Each run repeats the exact task object. The rawOutputSha256 is the SHA-256 of UTF-8 JSON.stringify of the observations array. Preserve original logs with the inputs. Every observation carries caseId, inputSha256, status, exitCode, complete, and a normalized outcome. Only completed, exit-zero, complete receipts can supply a categorical decision. Unknown, unverified, abstention, error and timeout each have a separate status. Each planned tool must appear once with all cases. A comparative command requires at least two tools. The report lists other pending tasks and never qualifies the whole wave from one task.

For exact comparisons the manifest holds reference and the observation supplies actual. For parity each observation records executed flags plus native and wasm arrays for bfs, cut and cve. For remediation require a plan digest, replay digest, applied changes, residual pairs, preserved dependencies and a verified availability status. These checks validate supplied assertions. Independent verification of the bytes behind their digests remains a prerequisite for publication.

## Tool scope

Historical Trivy, Kubescape, KubeLinter and Polaris records used different rule subsets and different file or directory grouping. Grype and Trivy image reports use different finding units. The historical F2 comparison assigned zero fixes without running that task. These are incomparable with a graph decision or verified remediation. The locally restored versions and their binary digests are recorded in the accompanying installation receipt. Version probes establish availability only. The historical databases and per-case execution receipts are unavailable. There is no demonstrated cross-tool winner and no verified holdout.
