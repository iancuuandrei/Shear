# Policy review performance

[Timing tables](performance-results.md) · [Review workflow](repair-review.md) · [Reproduction requirements](../TESTING.md)

## Which number answers which question?

The CLI, a warm API call, a browser interaction and a graph query have different costs. This study compares two **local builds** against each other. The earlier one already included repair review, choice enumeration, independent proposal comparison and the standalone app. Both use the same installed runtime packages for the paired tests. The earlier build predates the new review history and does not have a separate Git revision. The comparison does not measure a published Shear version against other products.

| Question | Experiment | Primary data |
|---|---|---|
| How long does one command take, including startup? | [Fresh process, CPU and peak RSS](repair-process-benchmark.md) | [Processes](../benchmarks/results/repair-process.json) |
| What if a reviewer changes one input repeatedly? | [Paired warm calls](policy-latency.md) | [Timings and paired intervals](../benchmarks/results/policy-latency.json) |
| How long from the click to a visible update? | [Offline browser](#browser-method) | [Fresh Chrome contexts](../benchmarks/results/repair-browser-latency.json) |
| Is the exact optimizer still correct on coupled choices? | [Enumeration and transfer matrices](coupled-choices.md) | [Solver samples](../benchmarks/results/coupled-choices.json) |
| Do decisions, candidate bytes and rejection behavior agree? | [Differential replay](policy-parity.md) | [Case hashes](../benchmarks/results/policy-parity.json) |
| What survives after many edits and invalid inputs? | [Session endurance and eviction](review-endurance.md) | [Heap and RSS snapshots](../benchmarks/results/review-endurance.json) |
| How quickly can a reviewer follow a candidate across revisions? | [Native Relate and WASM in Node](relate-review-benchmark.md) | [Graph sizes and queries](../benchmarks/results/relate-review-history.json) |
| How much does lazy browser initialization cost? | [First and subsequent history actions](history-browser.md) | [Offline clicks](../benchmarks/results/history-browser.json) |

## What changed

The CLI loads a dedicated repair entry point for the small commands. Loading native Relate is reserved for commands that need it. YAML is tokenized once and composed independently under the two supported interpretations. The renderer clones only modified documents and preserves explicit end markers. The solver interns repeated constraints and uses a compact representation for eligible narrow frontiers. See [the math and independent reference checks](coupled-choices.md).

`createRbacReviewSession()` holds up to one source and one candidate, keyed by exact text, scope and default namespace. It defaults to a million JavaScript UTF-16 code units per slot. This limits input text, not total process memory. Use one session per workspace and call `clear()` when switching users or projects. A changed input causes a miss. Contract checks, optimization and proof verification still execute. Verifiers rebuild from the input strings.

The review graph joins accepted decisions by source and candidate digest, resolved edit and normalized requested operation. Both drivers run the same parameterized Cypher. Exact choice counts remain decimal strings. The CLI writes a staged native database and verifies a fresh read before publishing it. The browser uses a separate in-memory worker and discards a failed write session. The standalone file carries a compressed copy of Relate. Reading a history cannot substitute for validating the original proof.

## Browser method

The [runner](../scripts/bench-repair-browser.mjs) alternates which build runs first over twenty pairs of fresh offline contexts in one headless Chrome process. The initial result is measured from navigation. Interaction timers start just before a programmatic button click in the page. A mutation observer detects the result, followed by two animation frames as a proxy for a paint opportunity. This excludes upload, automation transport and pointer movement. The proxy does not observe the display itself. The test checks the result, matching digests and absence of network requests. The second fixture is the supplied ingress-nginx release with an authored lease permission contract.

Browser medians in the paired runner use nearest rank. The other timing tables average the middle two observations for even counts. p95 uses nearest rank. At twenty measurements this is the second slowest observation. Treat tail values as descriptive. Hardware, load, file caching and runtime versions affect these results. Warm confidence intervals resample paired observations on this host. They do not measure variation across machines. The smallest example showed a slower changing-source median and p95 in this run. Its one-shot review interval also spans parity. Keep this workload when testing future optimizations.

## Check the records

```sh
npm run test:performance
npm run performance:check
npm run test:history-corpus
```

The first two commands can check recorded evidence without repeating the timed studies. They reject inconsistent raw samples, mismatched build fingerprints between studies and stale tables. They cannot authenticate the recorded measurements. The third needs a built workspace. It replays the [36 supplied release manifests](../scripts/check-history-corpus.mjs) with authored contracts. The 752 nonempty documents yielded 30 verified reports and six matched rejections. Both engines had to reproduce all 30 traces and all 435 unordered comparisons. The reference reconstructs expected rows and links from contracts and reports. This tests history projection separately from the correctness of the underlying authorization model.

## Reproduce the paired runs

Use separate directories for the earlier and current builds. The downloadable kit includes two independent patches for base `dc74f874af58ee8eed925e941e07f6432529b4c8`. Apply each to its own clean copy. Build the earlier copy with `npm ci`, `npm run build` and `npm run offline -w @shear/web`. Copy the current `scripts/snapshot-repair-performance.mjs` into that copy's `scripts` directory and run it there. Copy the resulting `dist/latency-before` directory into the current checkout's `dist` directory. Also place the earlier `packages/core/src/engine/repairChoices.ts` at `dist/latency-before/repairChoices.ts` to repeat the optional solver study. A snapshot of the current code cannot recreate the earlier build.

Run these in the current checkout, sequentially on an idle host. The write commands replace local reports. For spot checks omit `--write` or use the quick modes documented above.

```sh
npm ci
npm run build
npm run offline -w @shear/web
npm run test:policy-parity -- --write
npm run benchmark:latency -- --write
npm run benchmark:process -- --write
npm run benchmark:browser -- --write
npm run benchmark:endurance -- --write
npm run benchmark:history -- --write
npm run benchmark:history-browser -- --write
node scripts/render-review-performance.mjs --write
npm run performance:check
```

## Method references

The study separates input processing from steady-state evaluation, following the distinction in [OPA's benchmark command](https://github.com/open-policy-agent/opa/blob/main/cmd/bench.go#L232-L275) and [Cedar's authorization benchmarks](https://github.com/cedar-policy/cedar/blob/main/cedar-policy/benches/cedar_benchmarks.rs#L120-L144). [Hyperfine](https://github.com/sharkdp/hyperfine) documents startup, warmup and shell overhead. [Node's resource usage API](https://nodejs.org/download/release/v22.16.0/docs/api/process.html#processresourceusage) defines the process metrics. [Kalibera and Jones](https://arxiv.org/abs/2007.10899) discuss uncertainty and effect sizes in performance studies. [Relate](https://github.com/relatedb/relate/tree/v1.5.0) and its [WebAssembly API](https://relatedb.ai/docs/reference/api/wasm/) provide the graph engines. No cross-product speed ranking was performed.
