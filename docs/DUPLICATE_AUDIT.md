# Duplicate Input & Hash-Salting Forensic Audit

**Scope:** Audit of duplicate-handling mechanisms in [`benchmarks/independent/head-to-head.mjs`](../benchmarks/independent/head-to-head.mjs) and forensic duplicate classification across all 257 recorded external Kubernetes observations (`S01-badpods`, `S04-checkov-k8s`, `S05-trivy-k8s`, `S06-kubescape-rego`) plus upstream pre-exclusions. All original observations and corpora are preserved untouched; no production detection engine was modified.

**Machine-readable traceability:**
- Complete duplicate & conflict ledger: [`DUPLICATE_INVENTORY.csv`](../benchmarks/results/deduplicated-analysis/DUPLICATE_INVENTORY.csv)
- Canonical deduplication module: [`benchmarks/independent/deduplicate.mjs`](../benchmarks/independent/deduplicate.mjs)
- Deduplication & sensitivity runner: [`benchmarks/independent/run-dedup-analysis.mjs`](../benchmarks/independent/run-dedup-analysis.mjs)
- Regression tests: [`benchmarks/independent/deduplicate.test.mjs`](../benchmarks/independent/deduplicate.test.mjs)

---

## 1. Audit of Artificial Uniqueness Mechanisms in `head-to-head.mjs`

Prior to remediation, `head-to-head.mjs` contained two mechanisms that bypassed the independent scorer's unique-`inputSha256` invariant (`score.mjs:105`):

| Mechanism | Original Location | Exact Behavior | Observations Affected | Statistical Impact |
|---|---|---|---:|---|
| **YAML comment injection** | `head-to-head.mjs:868–879` (`loadKubescapeRego`) | Prepended `# opaque-unit: ${c.caseId}\n` to colliding inputs inside `S06-kubescape-rego` and recomputed `inputSha256` on the modified string. | **4 observations** (`case-0031`, `case-0045`, `case-0050`, `case-0076`) | **Artificially doubled the weight of 4 exact byte-identical manifests** in `S06` and the 257-case pool, creating the entire **+0.4 pp** (1-case) accuracy lead of `shear-path` over `trivy-security` (`226/257` vs `225/257` -> exact tie `223/253` vs `223/253` once removed). |
| **Cross-dataset hash salting** | `head-to-head.mjs:1786–1792` (`main`) | Replaced `inputSha256` with `sha256(`${gid}:${c.inputSha256}`)` when identical hashes appeared across pooled datasets. | **0 observations** | No cross-dataset exact hash collisions occurred among the 4 external K8s suites, so 0 rows were salted in that run — **however**, the code path would silently mask future cross-dataset duplicates and has now been removed. |

**Remediation applied:** Both mechanisms have been completely removed from `head-to-head.mjs`. The runner now calls `deduplicateObservations(..., 'canonicalSha256')` from `benchmarks/independent/deduplicate.mjs`, preserves original `rawSha256` and `canonicalSha256`, never alters YAML bytes or hashes, and is guarded by automated regression tests in [`deduplicate.test.mjs`](../benchmarks/independent/deduplicate.test.mjs).

---

## 2. Six-Way Classification of Duplicates Across the 257 Recorded Observations

Every observation was fingerprinted at four levels without modifying raw bytes:
1. **`rawSha256`** — exact UTF-8 byte digest of the unmodified upstream input.
2. **`strippedSha256`** — normalized LF, unquoted YAML `#` comments removed, trailing spaces & blank lines removed.
3. **`canonicalSha256`** — parsed via `yaml.parseAllDocuments`, keys sorted recursively, document list sorted canonically (0 parse failures across all 257 observations).
4. **`specFamilySha256`** — parsed YAML ignoring identity/command-only fields (`name`, `namespace`, `labels`, `annotations`, `command`, `args`, `image`) to detect repeated template families (such as BadPods `exec` vs `revshell` pairs).

### Summary Counts

| Duplicate Category | Unique Count | Duplicate / Extra Obs | Affected Groups | Notes |
|---|---:|---:|---:|---|
| **Original recorded pool (`A`)** | 257 | — | — | S01 (128) + S04 (34) + S05 (16) + S06 (79) |
| **1. Byte-identical duplicates (`rawSha256`)** | **253** | **4** | **4 pairs** (all in S06) | Exact same 4 observations that were comment-salted by lines 868–879. *(Plus 1 upstream byte-identical pair pre-excluded in S04 Checkov before scoring: `example_RbacEscalateRoles/role-failed-2.yaml` === `example_RbacBindRoleBindings/role-failed-2.yaml`.)* |
| **2. Whitespace & comment-only differences** | **253** | **0 additional** | 0 additional | No non-byte-identical observations collapsed solely from stripping comments/whitespace. |
| **3. Structurally equivalent YAML (`canonicalSha256`)** | **253** | **0 additional** | 0 additional | Exact canonical YAML yields the exact same 253 unique inputs as byte-level deduplication. |
| **4. Cross-dataset duplicates (S01/S04/S05/S06)** | **253** | **0 cross-dataset** | 0 cross-dataset | Verified 0 exact byte, 0 canonical YAML, and 0 spec-family overlaps across different upstream suites. |
| **5. Identical inputs with conflicting ground-truth labels** | **0 exact** / **2 spec-family** | — | 0 exact; **2 spec-family pairs** in S06 | Zero exact-canonical label conflicts. Two S06 spec-family pairs differ only in `metadata.name` or `namespace` and have opposite upstream labels (detailed below). |
| **6. Identical inputs evaluated against distinct objectives** | **3 exact pairs** in S06 (+1 pre-excluded in S04) | 3 in S06 (+1 in S04) | **3 pairs** in S06 | Same exact YAML tested by two different upstream Rego rules; reported separately so distinct evaluation objectives are never silently lost. |
| **7. Spec-family near-duplicates (`specFamilySha256`)** | **186** (`184` consistent) | **71** | **64 BadPods `exec`/`revshell` pairs + 7 S06/S04 spec clusters** | BadPods repeats every `(category, workloadKind)` security spec twice (`exec` with `ubuntu` vs `revshell` with `raesene/ncat`), accounting for 64 near-duplicate pairs. |

---

## 3. Exact Trace of Every Exact Duplicate Pair (and Its Impact on Shear vs Trivy)

All 4 exact byte-identical pairs inside the 257-case corpus occurred in `S06-kubescape-rego`. Tool predictions were verified **100% identical** between the primary and duplicate copies across all 11 tool variants:

| Pair | Canonical Hash | Primary Case | Comment-Salted Duplicate | Upstream Label | Objective Relationship | `shear-path` | `trivy-security` | `trivy-default-hc` | Weight Distortion in 257-Case Pool |
|---|---|---|---|---|---|---|---|---|---|
| **Pair 1** | `66b2159d47` | `S06::case-0021` (`exec-into-container-v1/role-rolebinding-wildcard-other-subresource`) | `S06::case-0045` (`rule-can-create-service-account-token/role-rolebinding-wildcard-other-subresource`) | `negative` | **Distinct objectives** (2 rules) | `negative` (TN) | `negative` (TN) | `negative` (TN) | +1 TN for **both** Shear and Trivy |
| **Pair 2** | `a80598d80d` | `S06::case-0025` (`host-ipc-privileges/workload`) | `S06::case-0031` (`host-pid-privileges/workload`) | `positive` | **Distinct objectives** (2 rules) | `positive` (TP) | `positive` (TP) | `positive` (TP) | +1 TP for **both** Shear and Trivy |
| **Pair 3** | `15b81b6b48` | `S06::case-0042` (`rule-can-create-service-account-token/clusterrole-clusterrolebinding`) | `S06::case-0050` (`rule-can-modify-admission-webhooks/clusterrole-clusterrolebinding`) | `negative` | **Distinct objectives** (2 rules) — *narrow-rule negative on ClusterRole granting `create rolebindings`!* | `negative` (TN) | `positive` (**FP**) | `negative` (TN) | **Asymmetric distortion: +1 TN for Shear and +1 FP for `trivy-security` (entire +0.4 pp accuracy gap!)** |
| **Pair 4** | `89f9f86e80` | `S06::case-0075` (`workload-with-cluster-takeover-roles/pass-wl-limited-permissions`) | `S06::case-0076` (`workload-with-cluster-takeover-roles/pass-wl-not-mount-sa-token`) | `negative` | **Same objective** (verbatim upstream duplicate including identical `sa.json`!) — *contains wildcard `ClusterRole` + `hostPath: /var`!* | `positive` (FP) | `positive` (FP) | `positive` (FP) | +1 FP for **both** Shear and Trivy |

### Crucial Finding on Pair 3, Pair 4, and Single-Rule Objective Conflicts

Inspecting the raw YAML of the duplicate and near-duplicate groups revealed **four single-rule negative fixtures** (6 rows before dedup, 4 unique inputs after dedup) that are labeled `negative` only for a **narrow single upstream rule** while containing a **severe unrelated Kubernetes vulnerability**:

1. **`S04-checkov-k8s::example_ShareHost/privilegedPod-PASS.yaml`** (`negative` for `ShareHost`): literally a `privileged: true` Pod mounting `hostPath: /` (annotated `# Access worker node file system from within a pod`). Both Shear and Trivy flag it as positive (FP under narrow `ShareHost` label).
2. **`S06-kubescape-rego::cluster-admin-role/clusterrole-rolebinding`** (`negative` for `cluster-admin-role`): grants `resources: ["*"], verbs: ["*"]` in `kube-system` via a `RoleBinding` — **structurally identical** except `metadata.name` (`cluster-admin` vs `test`) to **`S06::rule-can-impersonate-users-groups-v1/clusterrole-rolebinding`** which is labeled **`positive`**! This is a textbook **spec-family conflicting ground-truth label** caused by evaluating general scanners against single-rule fixtures.
3. **`S06-kubescape-rego` Pair 3 (`case-0042` / `case-0050`, `negative`)**: grants `create` on `rbac.authorization.k8s.io/rolebindings` and `pods` cluster-wide via a `ClusterRoleBinding`. It is negative only for `serviceaccounts/token` and `webhooks`, not for general Kubernetes RBAC security (`trivy-security` flags `KSV-0112`).
4. **`S06-kubescape-rego` Pair 4 (`case-0075` / `case-0076`, `negative`)**: contains a wildcard `ClusterRole` (`apiGroups: ["*"], resources: ["*"], verbs: ["*"]`) bound via `ClusterRoleBinding` AND a Pod mounting `hostPath: /var`. Both Shear and Trivy flag it. *(We also verified that all 7 `sa.json` files in `workload-with-cluster-takeover-roles` are identical between `case-0075` and `case-0076`, confirming Pair 4 is a verbatim upstream duplicate in `kubescape/regolibrary`.)*

To preserve complete objectivity, these cases are **kept** in primary evaluations **A, B, C, D, E, F, G1–G4, H** and excluded **only** in the explicitly labeled strict general-security sensitivity variants **E2** (`N = 249`) and **I** (`N = 121`).
