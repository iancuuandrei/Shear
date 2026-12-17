# Performance validation

Every performance figure is labelled `FRESH` (measured during this audit) or `ARCHIVED` (quoted from a preserved report). Archived figures are never presented as fresh.

**Fresh measurements:**

| Item | Value |
|---|---|
| Time | 2026-12-17 22:48–22:56 UTC |
| Machine | AMD Ryzen 9 9955HX (32 logical CPUs), 31 GB RAM, Windows 10.0.26300, Node v25.9.0, `@relate/relate@1.5.0` |
| Total measurement time | 409 s |
| Concurrent load | The window overlapped other audit workloads (`npm run verify:repairs`; see [`concurrent-load-note.txt`](../benchmarks/results/complete-audit/regression/concurrent-load-note.txt)), so absolute fresh milliseconds may be inflated. Paired ratios with rotated order are less affected. |

**Side effect found and repaired.** The first fresh run invoked `shear scan` without `--out`. The CLI then wrote its default store, `./shear-audit.rl`, over an untracked file left in the repository root by an earlier session. That file is not benchmark evidence. It was restored byte for byte from the pre-audit snapshot (blob `cee999a2`), and the runner now writes to a temporary store.

**Code and records:**

| File | Contents |
|---|---|
| [`performance/perf-audit.mjs`](../benchmarks/independent/performance/perf-audit.mjs) | Runner (`--quick` smoke test, `--claims-only` table rebuild) |
| [`perf-worker.mjs`](../benchmarks/independent/performance/perf-worker.mjs) | One cold sample per fresh process |
| [`perf-stats.mjs`](../benchmarks/independent/performance/perf-stats.mjs) | Median, nearest-rank p95, type-7 quartiles, paired bootstrap ratio intervals, log–log slopes |
| [`performance-audit.json`](../benchmarks/results/complete-audit/performance/performance-audit.json), [`claims.csv`](../benchmarks/results/complete-audit/performance/claims.csv), [`fresh-samples.csv`](../benchmarks/results/complete-audit/performance/fresh-samples.csv) | Results |

## Claim verdicts

| Claim | Archived | Fresh | Workload equivalent? | Verdict |
|---|---|---|---|---|
| F8 bisect "20× vs linear" | Operation count: 100 vs 5 queries; a later run made 2 Relate / 15 driver queries | Driver queries: bisect 6 (11 with surgical revert), backward linear scan 9–24 | No (count, not time) | **Withdraw** |
| F8 16.06× latency ratio | One sample, search phase only, cold bisect vs warm linear | Same protocol: 17.2× median (13.7–18.9, n = 10) | Yes (same protocol) | Supported with qualification: search phase only |
| F8 end-to-end (earlier note: 1.23×) | — | Fresh process, backward-linear / bisect: 1.01× [0.99, 1.05] at T = 100; 1.01–1.04× on all four timelines | Yes | Supported with qualification: no end-to-end speedup; 1.23× not reproduced |
| S22a ablation 5.63× | 4.03×, one unpaired run per configuration | — | No | **Withdraw** |
| S22b 2,133 req/s | 176.1 attempted/s; rollback checked by edge count | — | No | **Withdraw** |
| S22b 250k BFS 1.95 ms | BFS p50 1.949 ms (published 0.964 ms elsewhere; ingest 36.7 s vs published 16.48 s) | — | Partial (BFS walks the 8k attack plane) | Supported with qualification |
| S22c 332 KB / 1.012 ms / 17.14× | 368 KB / 1.801 ms / 20.55×; 50-node folded summary; 10M is modelled | — | No | Not supported |
| S22d 9/9 exact parity, WASM 0.88–2.41× | 0/9 tiers fully executed; per-tier ms differ | Parity: see [root causes](BENCHMARK_ROOT_CAUSES.md#9-s22d-nativewasm-parity) | Partial | Supported with qualification |
| S12 Mega-10k BFS 10.29 ms | 10.285 ms | 94.2 ms p50 (p95 156 ms) on the same tier and query text | Partial | Not supported (not reproduced; archived revision unavailable) |
| S16 105k BFS 4.39 ms, 2,315 req/s | p50 matches; throughput counts attempts; concurrent correctness never recorded | — | Partial | Supported with qualification (latency only) |
| S17 6.29 ms at 1M assets | Matches; inventory modelled | — | Partial | Supported with qualification |
| F5 +10.9% / +0.6% overhead | Single samples, unchecked exit status; Shear reads precomputed scans | — | No | **Withdraw** |
| K8s-scale: KubeLinter 176.6 ms vs Shear 397.5 ms, Trivy 96.7× slower | One run, different work | — | No | Not supported |
| F4a "30.8× faster than Trivy" | Archive says 187.5× (in-process call vs external process) | — | No | **Withdraw** |
| F7a "14.4× faster than Trivy" | Archive 266 ms, not 88 ms | — | No | **Withdraw** |
| BadPods-128 `shear-cli` 930 ms | n = 3 | 1,205 ms median (IQR 899–1,251, n = 7); scanners not re-run | Partial (tools do different work) | Supported with qualification |
| SBOM-50 medians | Scanner wall time vs Shear in-process ingest | — | No | Supported with qualification: never a speed comparison |
| "Sub-5 ms admission" | p50 1.47 ms at 105k, 6.55 ms at 250k | The check alone: 1.17 ms median (p95 2.21). Cold CLI: 536 ms median (p95 779) | Partial | Supported with qualification: the check only, not the command |
| Policy latency, repair browser latency, review endurance, history browser | Paired designs with intervals | — | Yes | Supported with qualification: large "repeat" ratios are cache hits |

**Totals:** 22 claims. Six are withdrawn, three are not supported, and thirteen are supported only with qualification. On the shipped admission example (`admit-check stores/acme-prod-eks.rl examples/pr-diff/head-risky-pr.yaml`), the check reports `REJECT` with "Baseline Complete: false".

## F8 temporal bisect

**What each number counts.** The 20× is 100 linear queries against 5 bisect queries: an operation count. The fresh run counts driver queries directly.

**Warm search phase, median of 15 (milliseconds, driver queries in parentheses):**

| Timeline | Bisect, no revert | Bisect, default | Linear full | Linear backward |
|---|---:|---:|---:|---:|
| `direct-breach-20` | 6.2 (6) | 13.8 (11) | 43.1 (20) | 22.5 (9) |
| `margin-decay-50` | 15.3 (7) | 23.8 (12) | 197.5 (50) | 51.0 (11) |
| `cross-cloud-regression-50` | 10.9 (6) | 18.2 (11) | 207.7 (50) | 92.8 (18) |
| `flapping-100` | 23.6 (6) | 33.9 (11) | 697.9 (100) | 195.4 (24) |

**Ratios at T = 100.**

- Linear full over bisect: 29.8×.
- Linear backward over bisect: 8.2×. The backward scan is the fair linear baseline, and it finds all four culprits correctly.

**End to end.** A fresh process does module import, ledger build (0.7–4.7 s), ingest (50–216 ms) and search. Backward-linear over bisect is 1.01–1.04× on all four timelines, and every 95% interval contains 1. Bisection reduces query work, but in an end-to-end run that reduction is hidden by fixed costs.

## Native and WASM

| Measurement | Native | WASM |
|---|---|---|
| Cold module init | 1.6 ms | 50.5 ms (compile) |
| First query | 4.6 ms | 80.9 ms |
| Whole cold process | 177 ms | 260 ms |
| Warm counting workload, WASM/native | — | 2.06× at 1k nodes, 1.45× at 10k, 1.35× at 50k (identical results) |
| Warm acme-prod-eks (33 nodes), WASM/native | — | 0.93× [0.87, 0.995] (identical row sets) |

WASM is at parity on small warm graphs, slower on larger warm workloads, and clearly slower cold.

## Scaling (fresh, 7 generated tiers, 109–10,269 nodes, 3 fresh processes each)

| Stage | log–log slope vs nodes | R² |
|---|---:|---:|
| Ingest | 0.94 | 0.998 |
| Parse + compile | 0.66 | 0.97 |
| Path query (warm) | 0.66 | 0.99 |
| Audit without cut | 0.39 | 0.98 |
| Peak memory | 0.30 | 0.87 |

At 10,269 nodes: ingest 2.9 s, parse and compile 0.45 s, path query 94 ms p50, peak memory 361 MB. Database ingest dominates end-to-end time at every size. These slopes describe this generator and this range only; they are not complexity bounds. Fresh query latencies are 5–9× the archived figures, and the archived source revision is not available to explain the gap.

## Cold start, warm execution and isolated computation

| Distinction | Where it matters |
|---|---|
| Cold CLI vs in-process check | Admission: 536 ms vs 1.17 ms |
| Ledger build + ingest vs search | F8: seconds vs milliseconds |
| Parsing vs database vs query | Scaling table above |
| Scanner process vs ingest of scanner output | SBOM-50 |

Operation-count reductions (F8, S22a query counts) are not wall-clock speedups and are never reported as such.

## Which claims remain supported by equivalent workloads

| Supported | Not supported |
|---|---|
| The paired policy-latency and browser studies (same inputs, both builds) | Every cross-tool speed ratio: tools do different work or run in different process models |
| The F8 search-phase ratio, with its definition | The F8 end-to-end advantage |
| The in-process admission check latency | |
| Native/WASM warm parity on small graphs | |
