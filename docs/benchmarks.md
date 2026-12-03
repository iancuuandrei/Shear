# Benchmarks & verification methodology

Every benchmark number reported in **Shear v1.0** is **100% deterministic, offline, and reproducible with zero API keys** against real `@relate/relate@1.5.0` (native Rust C ABI), real `@relate/relate-wasm@1.5.0` (WebAssembly), and pinned prebuilt binaries of **8 external enterprise security tools** (**Aqua Security Trivy `v0.77.0`**, **CNCF Kubescape `v4.0.21`**, **Anchore Grype `v0.122.1`**, **Google OSV-Scanner `v2.7.1`**, **zizmor `v1.33.1`**, **actionlint `v1.7.12`**, **Red Hat KubeLinter `v0.8.3`**, and **Fairwinds Polaris `v10.2.7`**).

Our verification corpus spans **80 allowlisted upstream sources** (`MIT` / `Apache-2.0` / `BSD-3-Clause` / `CC0-1.0` — `0` disallowed licenses in [`benchmarks/corpora/SOURCES.json`](../benchmarks/corpora/SOURCES.json), including 5 pinned third-party conformance corpora), **45 real OCI container images** (`35,756` SBOM packages), **1,810 CISA KEV** entries, **414,463 FIRST EPSS** scores, and **56 recorded 6-provider live API fixtures** across **23 suites**, **9 enterprise head-to-head protocols (F1–F9)**, and **21 Vitest suites (`191` tests)**. You can also inspect these exact committed JSON results — and run the live 30-scenario + 587-node + 1,000-cluster (10M-asset) WebAssembly benchmark in your own browser — inside the **Benchmarks** tab at **[iancuuandrei.github.io/Shear](https://iancuuandrei.github.io/Shear/)**.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-accuracy-matrix-dark.png">
    <img src="assets/benchmark-accuracy-matrix-light.png" alt="Shear v1.0 23-Suite, 9-Protocol Offline Head-to-Head Matrix: F9 IdP/SCP/GCP Deny, F4a Multi-Cloud HCL2, Core K8s, F7a Mesh L7, F3a GitHub Actions, F6 7-Layer CVE Funnel, F2 Zero-Days, and Suite 23 Live Collectors" width="100%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/v3-alert-funnel-dark.png">
    <img src="assets/v3-alert-funnel-light.png" alt="Shear v1.0 7-Layer Call-Graph CVE Alert Funnel, Multi-Cloud AWS+GCP+Azure IaC vs Trivy, and Zero-Day Virtual Patching" width="100%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/v3-scale-federation-dark.png">
    <img src="assets/v3-scale-federation-light.png" alt="Shear v1.0 250k Single-File Ceiling, 1,000-Cluster 10M-Asset 2-Level Hierarchical Federation, and 9-Tier Native vs WASM Exact Parity" width="100%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/v3-game-theory-ebpf-dark.png">
    <img src="assets/v3-game-theory-ebpf-light.png" alt="Shear v1.0 Zero-Downtime eBPF Cuts, Dominator + Parallel MVCC Ablation, Anytime Risk-Integral Sequencing, and O(log T) Temporal Bisect" width="100%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-enterprise-dark.png">
    <img src="assets/benchmark-enterprise-light.png" alt="Shear Head-to-Head Benchmark & Pareto Frontier vs Aqua Trivy, CNCF Kubescape, Red Hat KubeLinter, and Fairwinds Polaris" width="100%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-comparison-dark.png">
    <img src="assets/benchmark-comparison-light.png" alt="Shear 8-Corpus Ground-Truth Accuracy, Counterfactual MVCC Traps, and 36-System Enterprise Mega-Cluster" width="100%">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-scaling-dark.png">
    <img src="assets/benchmark-scaling-light.png" alt="Relate 7-Tier Linear Scaling Curve (109 to 10,269 Nodes) and 36 Real CNCF Systems + Salesforce Cloudsplaining AWS IAM" width="100%">
  </picture>
</p>

## Reproduce every JSON artifact locally

| Benchmark Command | Output Artifact | Coverage |
|---|---|---|
| `npm run benchmark:v3` | [`benchmarks/results/v3-latest.json`](../benchmarks/results/v3-latest.json) & [`v3-wasm-parity.json`](../benchmarks/results/v3-wasm-parity.json) | Suites 18–23: Multi-Cloud AWS+GCP+Azure, 7-Layer Call-Graph, Istio/Cilium L7 + eBPF + Dominators/$M^*$/Anytime, Temporal Bisect, 4-way Parallel MVCC Ablation, 250k Ceiling, 1,000-Cluster Federation, 9-Tier Native-vs-WASM Parity, **plus Suite 23 Enterprise IdP/SCP/GCP Deny & 6-Provider Live Collector / Drift Watch** |
| `npm run benchmark:enterprise:v3` | [`benchmarks/results/v3-head-to-head.json`](../benchmarks/results/v3-head-to-head.json) | Protocols F4, F6, F7, F8, **F9** head-to-head vs offline Trivy `v0.77.0`, Grype `v0.122.1`, OSV-Scanner `v2.7.1`, Kubescape `v4.0.21` & Guardrail-Blind Flat IAM |
| `npm run benchmark:v2` | [`benchmarks/results/v2-latest.json`](../benchmarks/results/v2-latest.json) | Suites 13–17: SBOM/VEX-Bench (`75/75`), Zero-Day Virtual Patching (`12/12`), CI/CD & GitOps (`20/20`), 15k/50k/105k Dual-Layer + Borrow-Checker, 100-Cluster (`1M` asset) Flat Federation |
| `npm run benchmark:enterprise:v2` | [`benchmarks/results/v2-head-to-head.json`](../benchmarks/results/v2-head-to-head.json) | Protocols F1, F2, F3, F5 head-to-head vs Trivy `v0.77.0`, Grype `v0.122.1`, Kubescape `v4.0.21`, zizmor `v1.33.1`, actionlint `v1.7.12` |
| `npm run benchmark:full` | [`benchmarks/results/latest.json`](../benchmarks/results/latest.json) | Suites 1–12: 426 artifacts across 45 repositories (`badPods`, `KubeHound`, `kubernetes-goat`, `Checkov`, `Trivy`, `Kubescape`, `iam-vulnerable`, `CloudGoat`, `Cloudsplaining`, 36 CNCF systems + Mega-Cluster) + 7 tiers up to `10,269` nodes |
| `npm run benchmark:enterprise` | [`benchmarks/results/enterprise-head-to-head.json`](../benchmarks/results/enterprise-head-to-head.json) | Core K8s head-to-head (206 standard K8s files + `5,479`-manifest Hyperscale) vs Trivy, Kubescape, KubeLinter, Polaris |
| `npm run benchmark` | stdout | Fast 30-scenario accuracy (`30/30`) + 587-node enterprise scale check |
| `npm test` & `npm run conformance:live` | stdout / [`docs/conformance.md`](conformance.md) | 21 Vitest suites (`191` tests) incl. held-out third-party conformance (`Cyclonus 243/243`, `DataDog/pathfinding.cloud 55/55`, `kubernetes/k8s.io 57 prod files`, `cilium/cilium`, `istio/istio`) + opt-in live-oracle CLI checks |
| `npm run generate:visuals` | `docs/assets/*.png` | Regenerates all 26 dark/light 2× Retina PNG charts directly from the verified JSON artifacts |

> **Reference environment:** Node.js `v25.9.0` (`win32-x64`, 32 logical CPUs, `UV_THREADPOOL_SIZE=8`), `@relate/relate@1.5.0`, `@relate/relate-wasm@1.5.0`, `trivy v0.77.0`, `kubescape v4.0.21`, `grype v0.122.1`, `osv-scanner v2.7.1`, `zizmor v1.33.1`, `actionlint v1.7.12`, `kube-linter v0.8.3`, `polaris v10.2.7`. Every external scanner runs offline with its native security-only config (operational hygiene rules stripped), and Shear cold-CLI timings count full Node.js startup identically to Go/Rust binary startup.

> **Methodology scope & honest qualifications:**
> 1. **Alert funnel (`F6b`) vs. recall (`F6a`):** The `99.96%` (`2,681 → 1`) alert funnel runs on 45 real OCI container image SBOMs embedded inside a constructed multi-service Kubernetes benchmark topology (`scripts/run-v3-head-to-head.mjs`). Precision and recall (`100%` across 40 labeled cases, `0` FP / `0` FN) are evaluated separately on `F6a`; the funnel percentage measures noise reduction inside that benchmark topology and does not claim universal production false-positive elimination across unseen dynamic apps (where reflection/eval triggers `PARTIAL` coverage and blocks automatic OpenVEX suppression).
> 2. **Federated super-graph size (`332 KB` for 1,000 clusters / 10M assets):** `stores/federation-1000-clusters.rl` stores the folded 2-level tropical-semiring cross-cluster portal super-graph (`50` super-nodes / `146` edges) — not the uncompressed raw inventory of 10M assets (each individual cluster retains its own `.rl` shard).
> 3. **Heuristic vs. provably optimal remediation:** Fast Safe-CELF (`analyzeChokePoints`) computes an inclusion-minimal cut set, whereas `solveCertifyingOptimalCut` (`packages/core/src/engine/certifyingOptimizer.ts`) solves the exact global minimum-cost Label Cut via Branch-and-Cut with lazy exact reverse-BFS path constraints and LP hitting-set lower bounds (`LB = UB`), independently verified `60/60` against exhaustive $2^m$ enumeration in [`proofCarryingVerification.test.ts`](../packages/core/src/proofCarryingVerification.test.ts).
> 4. **Cross-tool scope boundaries:** Single-layer scanners (`Trivy`, `Grype`, `Kubescape`, `zizmor`, `KubeLinter`, `Polaris`) are evaluated on their native rulesets; cross-plane graph protocols (`F4b`, `F7b`, `F8`, `F9`) mark isolated scanners `N/A` because Shear operates as the mathematical graph decision layer above them rather than a drop-in replacement for vulnerability databases.

---

## Master scorecard: All 23 suites, 9 enterprise protocols (F1–F9) & held-out conformance

### Part 0 — Held-Out Third-Party Upstream Conformance (`externalConformance.test.ts` · [`docs/conformance.md`](conformance.md))

| Conformance Corpus | Upstream Source (Pinned SHA) | Verified Result (`npm test`) | Real Gaps Caught & Fixed |
|---|---|---|---|
| **SIG-Network Cyclonus** | `mattfenwick/cyclonus` (`MIT`, `12f646fbd7d3`) | **243 / 243 (`100.0%`)** (9×9 Ingress `81/81` + Egress `81/81` + Combined `81/81` + `12` policies) | Fixed `k=v` label-string parsing in `availabilityVerifier.ts` |
| **Datadog `pathfinding.cloud`** | `DataDog/pathfinding.cloud` (`Apache-2.0`, `b3f449e50cb7`) | **55 / 55 (`100.0%`)** (`49/49` AWS + `6/6` GCP, `0` FP on read-only controls) | Added 11 AWS & 1 GCP escalation rules in `multiCloudCompiler.ts` |
| **Kubernetes Production Infra** | `kubernetes/k8s.io` (`Apache-2.0`, `050adcd7cf57`) | **57 / 57** real prod AWS/GCP Terraform & K8s manifests (`0` crashes) | Surfaces real CRDs in `unsupportedKinds` (`complete: false`) & blocks strict safe cert |
| **Official Cilium & Istio Suites** | `cilium/cilium` (`28a6f5a5f41a`) · `istio/istio` (`2131a0a6725e`) | **10 / 10** Cilium (`11/11` docs) + **16 / 16** Istio (`29/29` docs), `0` malformed | Validated upstream CNP/CCNP & `AuthorizationPolicy` parsers |

---

### Part I — Full-Stack Enterprise Suites (Suites 18–23) & Protocols F4, F6–F9

| Suite / Protocol | Scope & Ground Truth | Shear v1.0 (Relate 1.5.0) | External Baseline / Comparison | Relate Latency |
|---|---|---|---|---:|
| **Suite 23 / Protocol F9** | **24 Enterprise IdP (Okta/Entra SSO/PIM/CA) + Cloud Guardrail (AWS SCP, Permission Boundary, GCP IAM v2 Deny) cases** (`12` TP / `12` TN) + 6-provider live collector replay + 3-epoch drift watch | **24/24 (`100.0%` Acc/P/R/F1, `0` FP, `11` edges suppressed, `9/9` certified $M^*$)** · **`6/6` providers** (`42` docs in `19.8 ms`) · **Watch: `MARGIN_DECAY` + `NEW_TIER_ZERO_PATH` → bisect `#3`** | Guardrail-blind flat IAM baseline: `68.6%` F1 (`11` FP on SCP/Boundary/GCP Deny/FIDO2 controls); Trivy/Kubescape: `N/A` (no IdP/SCP graph or drift watch) | **91.0 ms** (`24` cases) |
| **Suite 18 / Protocol F4a** | 60 valid multi-line HCL2 `.tf` cases (`20` AWS + `20` GCP + `20` Azure; `30` TP / `30` TN) + `73` real upstream `.tf` files (`299` resources) | **60/60 (`100.0%` Acc/P/R/F1, `0` FP, `0` FN)** · `31.9 ms` total (`29.1 ms` real corpora) | `trivy config v0.77.0`: `38/60` (`63.3%` Acc, `52.2%` F1, `4` FP, `18` FN, `982.9 ms`) — Shear is **`30.8×` faster** | **31.9 ms** (`60` cases) |
| **Suite 18 / Protocol F4b** | 24 cross-cloud pivot scenarios (AWS↔GCP↔Azure WIF, GKE/AKS breakouts, S3/GCS/Key Vault `cloud-data`) | **24/24 (`100.0%` F1, `0` FP, `0` FN)** · `max\|:TierZero\| = 4 <= 5` | Trivy / Kubescape: `N/A` (no cross-cloud K8s+GHA+IaC graph) | **0.373 ms** p50 |
| **Suite 19 / Protocol F6a** | 40 4-language call-graph ground-truth cases (`10` JS/TS + `10` Python + `10` Go + `10` Java; `20` TP / `20` TN incl. safe-arg, comments, dead code, tests) + `57` real upstream source files (`257` routes, `698` symbols) | **40/40 (`100.0%` Acc/P/R/F1, `0` FP on safe-arg/comment/dead-code)** · `PROFILE` verified: **`0` planner warnings, `0` CartesianProduct** | Flat SBOM/CVE scanner baseline: `66.7%` F1 (`20` FP on unreachable/safe-arg code) | **1.00 ms** p50 |
| **Suite 19 / Protocol F6b** | Real 3-stage alert funnel across **45 real OCI container images** (`35,756` packages; **zero synthetic multipliers**) | Stage 0: `2,681` Trivy / `10,745` Grype → Stage 1 (Cluster): **`2`** (`-99.93%`/`-99.98%`) → Stage 2 (7-Layer Call-Graph): **`1`** (**`-99.96%`/`-99.99%`**, `1` auto-VEX) paired with **`100%` Recall/Precision/F1** | `trivy` (`2,681` raw alerts), `grype` (`10,745` raw matches), `osv-scanner` (`67.5 ms` sample) | **1.45 ms** 7-Layer query |
| **Suite 20 / Protocol F7a** | 24 Istio (`Gateway`/`VirtualService`/`AuthorizationPolicy`/`PeerAuthentication`) & Cilium (`CNP`/`CCNP` L7 & IMDS) scenarios | **24/24 (`100.0%` Acc/P/R/F1, `0` FP, `0` FN)** · `88.0 ms` | `trivy k8s v0.77.0`: `12/24` (`50.0%` Acc, `66.7%` F1, `12` FP, `1,269.3 ms`) — Shear is **`14.4×` faster** | **88.0 ms** (`24` cases) |
| **Suite 20 / Protocol F7b** | 12 Zero-Downtime eBPF topologies (`1,050–2,500` Hubble RPS + Tetragon syscalls + Falco `Critical` active incidents) | **`100.0%` Live RPS Preserved** (`0` RPS disrupted across `12/12`) · **`12/12` active incident top-1 (`NDCG@5 = 1.00`)** | Naive unweighted min-cut: `0.0%` Live RPS preserved; Trivy/Kubescape: `N/A` (no live eBPF RPS weighting) | Sub-10 ms MVCC |
| **Suite 20 / Protocol F7c** | 16 Graph-Theoretic Resilience topologies (Dominator exactness, Dinic Security Margin $M^*$, Held-Karp Anytime Sequencing) | Dominators **`16/16 (100%)`** · Security Margin $M^*$ **`16/16 (100%)`** · Anytime Sequencing **`84.8%` Risk-Exposure Hours saved** vs CVSS | CVSS-sorted remediation order (`0%` savings baseline) | **< 1 ms** pure-TS |
| **Suite 21 / Protocol F8** | 4 multi-commit timelines (`20`, `50`, `50`, `100` commits: direct breach, $M^* = 2 \to 1 \to 0$ decay, cross-cloud, non-monotonic flapping) + `5` pinned real `ingress-nginx` `CVE-2025-1974` release tags | **`4/4 (100%)`** exact root-cause · **`1/1 (100%)`** $M^*$ precursor decay · **`96.2–96.3%`** benign collateral preserved via MVCC Surgical Revert · `T=100` in **`5` queries (`20.0×` vs linear)** · `HEAD` `0.43–0.90 ms` (`0%` regression) | Linear commit scan: `20–100` full audits; Trivy/Kubescape/Polaris: `N/A` (point-in-time only) | **20.27 ms** bisect p50 |
| **Suite 22a** | 4-way Dominator + 8-Worker Parallel MVCC Ablation (`4,531` nodes, `35,130` edges, `3,020` candidates, `32` cuts) | `A(seq)=201.7 ms (130q)` → `B(+Dom)=44.9 ms (4.49×, 2q = 65× fewer queries)` → `C(+Par 8w)=106.7 ms (1.89×)` → `D(Comb)=35.8 ms` (**`5.63×` speedup**, `2q`, `100%` cut equivalence, `0` conflicts) | Sequential Safe-CELF (`201.7 ms`, `130` MVCC queries) | **35.8 ms** combined |
| **Suite 22b** | **250,365-node / 401,545-edge** Dual-Layer + Call-Graph single `.rl` ceiling (`253k` pkg refs → `207k` nodes; `138k` CVE findings → `32k` nodes) | Ingest **`16.48 s`** (`15,192 n/s`) · `.rl = 157.77 MB` (`661 B/n`) · BFS **`0.964 ms`** · KEV-CVE **`5.603 ms`** · 7-Layer `50` real rows (`5.53 ms` @ 250k) · Borrow-Checker **`100.0%` acc / `2,133 req/s` / `0` conflicts / atomic rollback exact** | Meets every ceiling gate in one zero-server `.rl` file | **0.96 ms** BFS @ 250k |
| **Suite 22c** | **1,000-Cluster / 10,000,000-Asset** (`18.5M` edges) Flat 1-Level vs 2-Level Hierarchical Federation (`25` regions) | **`200,000×` compression** (`50` super-nodes / `146` edges) · `.rl = 332 KB` (`9.2×` smaller than Flat `3,056 KB`) · Native BFS **`1.012 ms`** (`17.14×` faster than Flat `17.35 ms`) · WASM BFS **`1.696 ms`** · Global Min-Cut (`630 → 0` clusters + `2 → 0` org sinks in `3` cuts, decoy rejected) | Flat 1-Level Federation (`3,056 KB`, `17.35 ms` BFS, `9,766×` compression) | **1.01 ms** Native / **1.70 ms** WASM |
| **Suite 22d** | **9-Tier Real Native C ABI vs Browser WASM Parity** (`33n` → `105k` Dual-Layer + `1,000`-Cluster `10M`-Asset Federation) | **`9/9` tiers (`100.0%` exact row-by-row BFS, Minimal-Cut & CVE parity, `0` diffs)** · `105k` WASM Ceiling `5.75 ms` (`1.60×`, `347.75 MB < 350 MB`, `0` traps) | Exact behavioral equivalence across Native Rust & Browser WebAssembly | **0.88×–2.41×** ratio |

---

### Part II — Wave 2 Production CNAPP Suites (Suites 13–17) & Protocols F1, F2, F3, F5

| Suite / Protocol | Scope & Ground Truth | Shear on Relate 1.5.0 | External Enterprise Baseline | Relate Latency |
|---|---|---|---|---:|
| **Suite 13a** | 26 multi-format SBOM/VEX conformance fixtures (CycloneDX, SPDX, Trivy, Grype, OSV, OpenVEX; `1,847` pkgs, `58` VEX) | **26/26 (`100.0%`)** parsed cleanly | Native offline parser | Sub-ms |
| **Suite 13b** | `steven1518/vex-bench` (MIT, **75 real-world CVE reachability cases**) | **75/75 (`100.0%` Acc/P/R/F1, `0` FP, `0` FN)** · Tier-Zero escalation filter `74/75` (`98.7%`, intentionally excluding HTTP/2 DoS `CVE-2023-44487`) | Flat CVSS / EPSS policies miss VEX & cluster context | **0.660 ms** p50 |
| **Suite 13c / Protocol F1** | **45 real OCI images** (`2,681` raw Trivy CVEs / `10,745` Grype matches) + 60 labeled reachability pairs | **`-98.0%`** vs Trivy (`54` actionable) / **`-99.5%`** vs Grype · **60/60 (`100.0%` Acc/P/R/F1, `0` FP, `0` FN)** | `CVSS >= 7.0`: `45.0%` Acc / `52.9%` F1 (`33` FP); `CISA KEV`: `63.3%` Acc / `62.1%` F1 (`20` FP, `2` FN); `EPSS >= 0.50`: `61.7%` Acc / `54.9%` F1 (`17` FP, `6` FN) | **2.69–2.98 ms** |
| **Suite 14 / Protocol F2** | **12 unpatched Zero-Day CVE scenarios** (`CVE-2025-1974` IngressNightmare, `CVE-2024-21626` runc, Log4Shell, Tomcat, React RSC, Jenkins, Spring4Shell; `5` diamond detours, `4` non-KEV) | **12/12 (`100.0%`)** solved to `0%` exposure via rollback-only MVCC virtual patching (`5/5` diamonds, `4/4` non-KEV) | `trivy --ignore-unfixed`: **`0/12 (0%)`** · `grype --only-fixed`: **`0/12 (0%)`** · `kubescape --only-fixable`: **`0/12 (0%)`** · Naive 1-cut: `7/12 (58.3%)` | **6.46 ms** p50 |
| **Suite 15 / Protocol F3a** | **30 GitHub Actions home-turf workflows** (from `zizmor-gha`, `github-actions-goat`, `checkov-gha`, `poutine-gha`) | **29/30 (`96.7%` Acc, `100.0%` Prec, `97.4%` F1, `0` FP)** · `385.9 ms` cold CLI | `zizmor v1.33.1 --min-severity high`: `27/30` (`92.3%` F1, `1` FP, `1,065 ms`) · `zizmor` regular: `25/30` (`88.4%` F1, `4` FP) · `actionlint v1.7.12`: `20/30` (`66.7%` F1, `772 ms`) | **385.9 ms** cold CLI |
| **Suite 15 / Protocol F3b** | **20 Cross-Plane CI/CD + GitOps-to-Cluster chains** (GHA OIDC → AWS IAM, Argo CD `AppProject`, Flux `Kustomization`) + `flux2-multi-tenancy` (`26` files) + `github-actions-goat` (`24` files) | **20/20 (`100.0%` F1, `0` FP, `0` FN)** · `flux2-multi-tenancy`: **`0` FP** · `github-actions-goat`: `52` supply-chain edges | `zizmor` / `actionlint`: `N/A` (workflow-only linters cannot join AWS OIDC, Argo CD, Flux & K8s RBAC) | **0.226 ms** p50 |
| **Protocol F5** | Cold CLI pipeline overhead across **45 real OCI images (`35,756` packages)** | Shear cold CLI graph audit: **`678.4 ms`** = **`+10.9%`** overhead over Trivy offline scan (`6,205.5 ms`) and **`+0.6%`** over Grype (`120,419.2 ms`) | Sub-second graph reachability on top of existing SBOM pipelines | **678.4 ms** cold CLI |
| **Suite 16** | **15k / 50k / 105k Dual-Layer Hyperscale** + Speculative MVCC Borrow-Checker (`50` seq + `40` concurrent across 4 workers) | `105k` (`102,903n / 170,067e`, `600k` pkg refs): ingest **`5.72 s`**, `.rl = 64.63 MB` (`659 B/n`), BFS **`4.39 ms`**, KEV-CVE **`9.95 ms`**, Borrow-Checker **`100.0%` acc / `1.47 ms` p50 / `2,315 req/s` / `0` conflicts** | `50k` Borrow-Checker: `100.0%` acc / `1.48 ms` p50 / `2,225 req/s` / `0` conflicts | **4.39 ms** BFS @ 105k |
| **Suite 17** | **10 / 25 / 50 / 100-Cluster (`1,000,000`-Asset)** Flat Portal Super-Graph | `100` clusters (`1M` effective assets): **`2,469×` compression** (`405` super-nodes / `157` edges), `.rl = 668 KB`, `analyzeP50 = 6.29 ms` (`3.14 ms` Relate + `0.20 ms` Dijkstra), `1` shared CI/CD IAM cut protects `41` clusters | Extended in Wave 3 Suite 22c to `1,000` clusters (`10M` assets) at `200,000×` compression | **6.29 ms** @ 1M assets |

---

### Part III — 9-Tier Real Native C ABI vs Browser WASM Exact Parity (Suite 22d)

Every row in [`benchmarks/results/v3-wasm-parity.json`](../benchmarks/results/v3-wasm-parity.json) executes the exact same Cypher 25 queries on both `@relate/relate@1.5.0` and `@relate/relate-wasm@1.5.0` and verifies row-by-row set equality across shortest paths, minimal-cut step IDs, and CVE reachability:

| Tier | Workload | Nodes / Edges | Native BFS p50 | WASM BFS p50 | WASM / Native | WASM Linear Mem | Parity (BFS / Cut / CVE) |
|---:|---|---:|---:|---:|---:|---:|:---:|
| **1** | Classic K8s (`acme-prod-eks`) | 33 / 43 | 0.882 ms | 1.412 ms | 1.60× | 20.6 MB | **100% (`0` diffs)** |
| **2** | Production EKS Scale | 361 / 363 | 1.776 ms | 2.422 ms | 1.36× | 25.0 MB | **100% (`0` diffs)** |
| **3** | Multi-Cloud Cross-Cloud Pivot (F4b) | 9 / 7 | 0.634 ms | 0.901 ms | 1.42× | 25.0 MB | **100% (`0` diffs)** |
| **4** | 7-Layer Call-Graph + SBOM (F6a) | 13 / 11 | 0.426 ms | 0.987 ms | 2.32× | 25.0 MB | **100% (`0` diffs)** |
| **5** | Service Mesh + eBPF Zero-Downtime (F7b) | 9 / 6 | 0.723 ms | 0.716 ms | 0.99× | 25.0 MB | **100% (`0` diffs)** |
| **6** | 15k Dual-Layer Single `.rl` | 14,949 / 28,355 | 1.602 ms | 2.190 ms | 1.37× | 76.7 MB | **100% (`0` diffs)** |
| **7** | 50k Dual-Layer Single `.rl` | 49,117 / 83,707 | 2.750 ms | 3.283 ms | 1.19× | 166.7 MB | **100% (`0` diffs)** |
| **8** | **105k Dual-Layer (WASM Ceiling)** | **102,903 / 170,067** | **4.109 ms** | **5.761 ms** | **1.40×** | **347.8 MB** | **100% (`0` diffs)** |
| **9** | **1,000-Cluster (`10M`-Asset) 2-Level Hier** | **50 / 146** *(folded)* | **1.054 ms** | **1.446 ms** | **1.37×** | **166.7 MB** | **100% (`0` diffs)** |

---

### Part IV — Wave 1 Core Kubernetes & AWS IAM Suites (Suites 1–12 & Core Enterprise Head-to-Head)

#### Core Enterprise Head-to-Head across 206 Standard Kubernetes Manifests (`enterprise-head-to-head.json`)

| Enterprise Tool (Native Security-Only Config) | `badPods` (128) | `trivy-checks` (16) | `checkov` (34) | `K8s Multi-Hop` (28) | **Combined (206)** | **Precision** | **FP** | **FN** | **5,479-Manifest Cold CLI** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Shear (`Relate 1.5.0`)** | **128/128 (100%)** | 15/16 (93.8%) | **29/34 (85.3%)** | **28/28 (100%)** | **200/206 (97.1%)** | **99.4%** | **1** | **5** | **0.40 s** (`5.94 ms` BFS) |
| **Aqua Security Trivy `v0.77.0`** | 128/128 (100%) | **16/16 (100%)** | 22/34 (64.7%) | 18/28 (64.3%) | 184/206 (89.3%) | 93.0% | 11 | 11 | 38.44 s (**96.7× slower**) |
| **CNCF Kubescape `v4.0.21`** | 114/128 (89.1%) | 13/16 (81.3%) | 25/34 (73.5%) | 19/28 (67.9%) | 171/206 (83.0%) | 94.9% | 7 | 28 | 22.28 s (**56.1× slower**) |
| **Red Hat KubeLinter `v0.8.3`** | 128/128 (100%) | 12/16 (75.0%) | 20/34 (58.8%) | 11/28 (39.3%) | 171/206 (83.0%) | 97.7% | 3 | 32 | 0.18 s *(single-pod, 0 RBAC)* |
| **Fairwinds Polaris `v10.2.7`** | 114/128 (89.1%) | 15/16 (93.8%) | 21/34 (61.8%) | 12/28 (42.9%) | 162/206 (78.6%) | 99.1% | 1 | 43 | 0.81 s (**2.0× slower**, 0 RBAC) |

#### Ground-Truth Suites 1–12 (`benchmarks/results/latest.json`)

| # | Benchmark Suite | Upstream Source | Verified Shear Result | Baseline / Note |
|---:|---|---|---|---|
| **1** | **Container Escape Matrix** | `BishopFox/badPods` (MIT, 128 files) | **128/128 (100.0%, 0 FP, 0 FN)** | Flat linter: `46/128 (35.9%)` |
| **2** | **Dense Cyclic Multi-Hop Cluster** | `DataDog/KubeHound` (Apache-2.0, 24 files, 81n/440e) | **17/17 static vectors (100%)**, 2/2 neg controls clean | Inline QPP >180s timeout → Shear MVCC Safe-CELF `15.7–34.4 ms` |
| **3** | **Real Vulnerable Scenarios** | `madhuakula/kubernetes-goat` (MIT, 16 files) | **6 Tier Zero paths** (`node-root`), 42.9% → 14.3% | Harmonic Bottleneck cuts stacked multi-flag escapes |
| **4** | **Checkov IaC Ground-Truth** | `bridgecrewio/checkov` (Apache-2.0, 34 fixtures) | **29/34 (85.3%)**, `93.3%` prec (`1` FP) | Beats Kubescape (`25/34`), Trivy (`22/34`), KubeLinter (`20/34`) |
| **5** | **Trivy K8s Misconfig Suite** | `aquasecurity/trivy-checks` (Apache-2.0, 16 fixtures) | **15/16 (93.8%)**, **`100%` prec (`0` FP)** | 1 FN is non-escape `NET_BIND_SERVICE` (intentional) |
| **6** | **Kubescape NSA-CISA & MITRE** | `kubescape/regolibrary` (Apache-2.0, 79 cases / 218 files) | **73/79 (92.4%)**, **`98.3%` prec (`1` FP)** | Flat linter: `20/79 (25.3%)` — `+67.1 pp` |
| **7** | **AWS IAM Privilege Escalation** | `BishopFox/iam-vulnerable` (MIT, 43 policies) | **43/43 (100.0%, 0 FP, 0 FN)** | Flat linter: `10/43 (23.3%)` |
| **8** | **CloudGoat + Cloudsplaining + ALB IRSA** | `RhinoSecurityLabs/cloudgoat`, `salesforce/cloudsplaining` (`805 KB` JSON), AWS ALB IRSA (`16` stmts) | **CloudGoat `8/9`**, **Cloudsplaining `47` paths**, **ALB IRSA `0` FP** | Native AWS `get-account-authorization-details` JSON ingestion |
| **9** | **36 Real CNCF Production Systems** | 36 flagship operators, controllers & microservices (incl. `gcp-bank-of-anthos.yaml`) | All 36 audited into `56–132 KB` `.rl` stores (`0.3–1.5 ms` BFS) | Clean apps (`online-boutique`, `istio-bookinfo`, `argocd-core`) verify at `0` paths |
| **10** | **36-System Combined CNCF Mega-Cluster** | All 36 real CNCF systems merged (`34,704` YAML lines, `631` res, `362n / 4,361e`) | **149 paths (`6` toxic)** · BFS **`4.50 ms`** · Safe-CELF **`53.70 ms`** · `47.3% → 18.2%` | Discovers cross-app `argo-workflows.yaml:533` opening **42 paths (`28.2%`)** |
| **11a/b** | **30 Multi-Hop + 8 MVCC Bypass Traps** | `accuracySuite.ts` + `chokePointSuite.ts` | **30/30 (100%)** Native & WASM · **8/8 (100%, `0.0 pp` error)** | Naive frequency ranker: `25.0 pp` error, `2` false "100% fixed" claims |
| **12** | **7-Tier K8s Scaling (109 → 10,269n)** | Deterministic multi-tenant generator | **Mega-10k (`10,269n / 9,905e`)**: BFS **`10.29 ms`**, 4-Conn MVCC-5 **`4.76 ms`** | Extended in Wave 2/3 to `105k` (`4.39 ms`) and `250k` (`1.02 ms`) |

---

## Enterprise CNAPP & scanner capability matrix

| Capability | **Shear v1.0 (Relate 1.5.0)** | **Wiz Security Graph** | **Datadog KubeHound** | **BloodHound Enterprise** | **Aqua Trivy `v0.77`** | **CNCF Kubescape `v4.0`** | **Anchore Grype / zizmor** |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Zero servers / single `.rl` + Browser WASM** | **Yes** | No (Cloud SaaS) | No (JanusGraph+Mongo) | No (Neo4j / SaaS) | CLI only | CLI / operator | CLI only |
| **Live read-only 6-provider collectors + LKG drift watch** | **Yes (`0` SaaS egress)** | Yes (Cloud SaaS) | K8s only | AD / Azure only | No | K8s operator | No |
| **Okta/Entra SSO+PIM & AWS SCP / Boundary / GCP Deny** | **Yes (`24/24`, `0` FP)** | Yes (SaaS) | No | Partial (AD/Entra) | No | No | No |
| **Multi-hop K8s RBAC + Workload + Mesh L7** | **Yes (`112` primitives)** | Yes (SaaS) | K8s only | AD / Azure / K8s | No | Partial | No |
| **Multi-Cloud AWS + GCP + Azure IaC & Data Plane** | **Yes (`60/60` + `24/24`)** | Yes (SaaS) | No | Partial | Flat HCL (`52.2%` F1) | No | No |
| **7-Layer Call-Graph CVE Reachability + Auto-VEX** | **Yes (`-99.96%` @ `100%` F1)** | Runtime agent (SaaS) | No | No | Package-level only | eBPF runtime only | Package-level only |
| **Zero-Day Virtual Patching (`patchAvailable=false`)** | **Yes (`12/12` MVCC)** | No | No | No | `0%` (`--ignore-unfixed`) | `0%` (`--only-fixable`) | `0%` (`--only-fixed`) |
| **Zero-Downtime eBPF Traffic-Safe Cuts** | **Yes (`100%` RPS kept)** | No | No | No | No | No | No |
| **Dominator Cuts, Security Margin $M^*$ & Anytime Plan** | **Yes (`84.8%` hrs saved)** | No | No | Choke points only | No | No | No |
| **Bitemporal `.rl` Ledger & $O(\log T)$ Attack Bisect** | **Yes (`5` q @ `T=100`)** | No | No | No | No | No | No |
| **Sub-5 ms Speculative MVCC Admission Borrow-Checker** | **Yes (`2,133 req/s`)** | No | No | No | No | Admission lint only | No |
| **1,000-Cluster (`10M`-Asset) Hierarchical Federation** | **Yes (`332 KB`, `1.01 ms`)** | Cloud SaaS | No | No | No | No | No |
| **Native AI Coding Agent MCP Server** | **Yes (`27` tools)** | SaaS API | No | No | No | No | No |
