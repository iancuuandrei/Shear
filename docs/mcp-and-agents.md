# MCP server, coding agents & CI integration

**Shear v1.0** exposes a native **Model Context Protocol (MCP)** stdio server (`shear-relate` `v1.0.0`) providing **32 structured security-graph tools**. It runs either attached to a persistent single-file `.rl` Relate store **or statelessly with zero `.rl` file** (auditing live multi-cloud snapshots, Okta/Entra SSO &amp; AWS SCP/GCP Deny bundles, inline K8s YAML, certified protected RBAC repairs, Terraform HCL2, GitHub Actions, SBOMs, source code, eBPF logs, and PR diffs directly in memory). The MCP SDK is lazy-loaded inside `shear mcp` so cold non-MCP CLI commands remain fast (~257 ms).

## One-command setup (`init-mcp`)

Generate the exact MCP config for your coding agent automatically (add `--write` to write the file):

```bash
# Claude Code (.mcp.json)
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client claude --write

# Cursor (.cursor/mcp.json)
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client cursor --write

# Codex CLI / Antigravity (stateless mode — no .rl store required)
node packages/cli/dist/index.js init-mcp --client codex
```

### Stateless mode (no `.rl` file required)

```json
{
  "mcpServers": {
    "shear": {
      "command": "node",
      "args": ["packages/cli/dist/index.js", "mcp"]
    }
  }
}
```

### Attached `.rl` store mode (all 32 tools enabled)

```json
{
  "mcpServers": {
    "shear": {
      "command": "node",
      "args": ["packages/cli/dist/index.js", "mcp", "stores/acme-prod-eks.rl"]
    }
  }
}
```

## Available MCP tools (32)

### Core Kubernetes, Choke-Point & Cypher Tools (1–11)

| # | Tool | Mode | Purpose | Key Arguments |
|---:|---|---|---|---|
| 1 | `cluster_summary` | Store | A–F Risk Grade, Tier-Zero exposure %, toxic combination counts, top 5 choke points & Relate timing | *(none)* |
| 2 | `find_attack_paths` | Store | Reverse-anchored O(V+E) shortest paths to Tier Zero (`cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets`, `cloud-data`) | `target?`, `namespace?`, `toxicOnly?`, `cutIds?`, `limit?` |
| 3 | `analyze_choke_points` | Store | Parallel Relate MVCC counterfactual choke points + Witness-Guided Safe-CELF Minimal-Cut Plan | `cutIds?` |
| 4 | `simulate_remediation` | Store | Counterfactually applies one or more `cutIds` in MVCC rollback and returns eliminated paths + `fallbackDetoursRevealed` | `cutIds` |
| 5 | `explain_choke_point` | Store | Deep breakdown of one `cutId`: eliminated paths, surviving fallback detours, MITRE context & `recommendedCompanionCutId` | `cutId`, `existingCutIds?` |
| 6 | `generate_remediation_plan` | **Stateless or Store** | Ordered minimal-cut patches, bash-safe `DRY_RUN=1` remediation script, or YAML patch plan | `format?`, `inlineYaml?`, `cutIds?` |
| 7 | `audit_inline_yaml` | **Stateless or Store** | Compiles and audits raw K8s YAML/JSON, Terraform `.tf`, or AWS IAM JSON arrays in an ephemeral Relate DB | `yaml?`, `files?`, `clusterName?`, `cutIds?`, `includeRemediationScript?`, `pathLimit?` |
| 8 | `blast_radius` | Store | Single-source traversal of every Tier-Zero target, Secret, CloudRole, and Workload reachable from one compromised asset | `asset`, `cutIds?` |
| 9 | `search_assets` | Store | Native Relate `FULLTEXT INDEX SEARCH` across all cluster vertices | `term` |
| 10 | `check_manifest_diff` | **Stateless or Store** | Compares `baseYaml` vs `headYaml` in isolated Relate graphs (`verdict: PASS \| FAIL` + newly introduced Tier-Zero paths) | `baseYaml`, `headYaml` |
| 11 | `run_cypher` | Store | Executes ad-hoc read-only Cypher 25 directly against the embedded `.rl` store | `cypher` |

### Supply-Chain, CVE, Zero-Day, Admission & Cost-Aware Tools (12–17)

| # | Tool | Mode | Purpose | Key Arguments |
|---:|---|---|---|---|
| 12 | `audit_cve_reachability` | **Stateless or Store** | 4-Gate Plane-B SBOM/CVE/VEX/KEV/EPSS reachability joined to Tier-Zero attack paths | `k8sYaml?`, `sbomJson?`, `vexJson?`, `epssCsv?`, `exposureModel?`, `minEpss?`, `minCvss?`, `limit?` |
| 13 | `simulate_zero_day_virtual_patch` | **Stateless or Store** | Injects an unpatched zero-day CVE (`patchAvailable=false`) in rollback-only MVCC and proves architectural virtual-patch cuts | `cveId?`, `purlPrefix?`, `pkgName?`, `exploitClass?`, `virtualPatchOnly?`, `workloadIds?`, `costOverrides?`, `inlineYaml?`, `sbomJson?` |
| 14 | `audit_cicd_supply_chain` | **Stateless** | Audits GitHub Actions workflows, Argo CD / Flux GitOps manifests, and Cloud OIDC/IAM trusts for cross-plane takeovers | `files?`, `workflowYaml?`, `iamJson?`, `k8sYaml?`, `repoName?`, `cutIds?`, `objective?`, `pathLimit?` |
| 15 | `speculative_admit_check` | **Stateless or Store** | Speculative MVCC Admission Borrow-Checker, about 1–2 ms in process (`ALLOW` / `REJECT`, atomic rollback, `0` disk writes) | `proposedYaml`, `baselineYaml?`, `deletedKeys?`, `timeoutMs?` |
| 16 | `federate_clusters` | **Stateless** | Compresses multiple `.rl` shards or inline clusters into a Flat Portal Super-Graph and ranks cross-cluster choke points | `shardPaths?`, `clusters?`, `globalIamYaml?`, `cutIds?`, `includeIntraShardPaths?` |
| 17 | `cost_aware_remediation_plan` | **Stateless or Store** | Computes `triage` (low-friction virtual patches) or `min-cost` (Dinic) minimal-cut remediation plan | `objective?`, `virtualPatchOnly?`, `cutIds?`, `costOverrides?`, `inlineYaml?` |

### Wave-3 Temporal, Mesh/eBPF, Resilience, Call-Graph, Multi-Cloud & Global Min-Cut Tools (18–25)

| # | Tool | Mode | Purpose | Key Arguments |
|---:|---|---|---|---|
| 18 | `temporal_history` | **Stateless or Store** | Inspects chronological commit timeline, Tier-Zero exposure, Security Margin $M^*$, and regression inflection commits | `ledgerPath?`, `commits?` |
| 19 | `temporal_bisect` | **Stateless or Store** | $O(\log T)$ Relate Temporal Bisect identifying exact guilty commit SHA, precursor decay ($M^* = 2 \to 1 \to 0$), and MVCC Surgical Revert | `ledgerPath?`, `commits?`, `mode?`, `entryId?`, `targetId?`, `preferFirstIntroduction?`, `computeSurgicalRevert?`, `allowPrecursorRevert?` |
| 20 | `audit_mesh_l7_policies` | **Stateless** | Audits Istio (`Gateway`/`VirtualService`/`AuthorizationPolicy`/`PeerAuthentication`) & Cilium (`CNP`/`CCNP`) L7 & IMDS guardrails | `yaml`, `hubbleJsonl?` |
| 21 | `zero_downtime_remediation_plan` | **Stateless or Store** | Fuses Hubble RPS, Tetragon syscalls & Falco alerts to solve `maxDisruptedRps`-constrained zero-downtime cuts + Anytime sequencing | `inlineYaml?`, `hubbleJsonl?`, `tetragonJsonl?`, `falcoJsonl?`, `windowSeconds?`, `maxDisruptedRps?`, `anytimeSequence?` |
| 22 | `analyze_resilience_margin` | **Stateless or Store** | Computes Lengauer-Tarjan certified 0-detour Dominator bridges, Security Margin ($M^* = 0/1/2+$), and Held-Karp Anytime Risk-Integral plan | `inlineYaml?` |
| 23 | `audit_callgraph_reachability` | **Stateless** | Executes 7-Layer JS/TS/Python/Go/Java Function-Level Call-Graph CVE Reachability + auto-generated OpenVEX suppression statements | `k8sYaml`, `sbomJson`, `sourceFiles`, `minEpss?`, `minCvss?` |
| 24 | `audit_multicloud_iac` | **Stateless** | Parses & audits Terraform HCL2 (`.tf`/`.tfvars`) + K8s + GitHub Actions across AWS, GCP, Azure & cloud data stores (`cloud-data`) | `files`, `cutIds?` |
| 25 | `federate_global_min_cut` | **Stateless** | Folds multi-region clusters into a 2-Level Hierarchical Tropical-Semiring Super-Graph and solves exact Global Minimal Cut | `clusters?`, `shardPaths?`, `globalIamYaml?` |

### v1.0 Enterprise Identity Plane, Live Collectors & Certified Protected Repair Tools (26–32)

| # | Tool | Mode | Purpose | Key Arguments |
|---:|---|---|---|---|
| 26 | `audit_idp_sso_graph` | **Stateless** | Audits Okta / Entra ID SSO, Conditional Access & PIM + AWS SCP / IAM Permission Boundary / GCP IAM v2 Deny intersection, returning live Tier-Zero paths, zero-FP guardrail suppressions & Security Margin $M^*$ | `inputs`, `clusterName?` |
| 27 | `collect_live_snapshot` | **Stateless or Persist `.rl`** | Runs read-only multi-cloud & IdP collectors across `k8s`, `aws`, `gcp`, `azure`, `github`, `okta` (live or deterministic `replayFixturesDir` with LKG cache) and returns `CollectorRunReport` + Tier-Zero audit | `providers?`, `replayFixturesDir?`, `cacheDir?`, `outStorePath?`, `runAudit?` |
| 28 | `rbac_repair` | **Stateless** | Computes certified minimum-cost protected Kubernetes RBAC repair on inline YAML (`supplied-namespaced-rbac` & full mixed-manifest `supplied-kubernetes-rbac` with `ClusterRole`/`ClusterRoleBinding`, subresources, `nonResourceURLs`, `remove-rule-resource`, and data-driven `preserveOtherSupportedAccess`; 0 disk writes) | `yaml`, `contract`, `timeBudgetMs?` |
| 29 | `verify_rbac_repair` | **Stateless** | Independently replays a `shear-rbac-repair-v1` proof receipt and checks exact candidate patched YAML bytes against the original YAML and contract (0 disk writes) | `yaml`, `contract`, `bundle`, `candidateYaml?` |
| 30 | `rbac_review` | **Stateless** | Return the primary repair receipt, optimal choices, edit effects and any conflict or alternative | `yaml`, `contract`, `timeBudgetMs?`, `maxStates?` |
| 31 | `verify_rbac_review` | **Stateless** | Replay the report and optionally compare the primary candidate byte for byte | `yaml`, `contract`, `review`, `candidateYaml?`, `timeBudgetMs?`, `maxStates?` |
| 32 | `compare_rbac_change` | **Stateless** | Check a proposed change against a contract independently of a repair receipt | `yaml`, `contract`, `candidateYaml` |

### Offline RBAC review

These three tools operate entirely in memory. They take no paths, use no store and contact no cluster. Results cover the supported RBAC semantics of the supplied manifests only. They cannot establish live access or deployment safety.

Pass `yaml` and `contract` as the **original text strings**, including line endings, whitespace and any trailing newline. The contract is JSON text. Parsing and reserializing it can change the digest used by the CLI. Read the JSON result from `content[0].text` and check MCP `isError` first.

1. Call `rbac_review` with the original inputs. Save the returned `review` object, which has the same format as a CLI review file. An `optimal` result includes the primary candidate in `review.bundle.patchedSource`. An `infeasible` result means the allowed edits cannot meet the contract. A `budget` result means analysis is incomplete, even if `planStatus` is optimal. The default limits are 5,000 ms and 100,000 choice states.
2. Call `verify_rbac_review` with the same inputs, `review` as an object or JSON string, and the proposed primary `candidateYaml`. Require `valid`, `candidateCompared` and `optimalCandidate` together for an exact optimal candidate check. A valid infeasibility proof has no candidate. Omitting `candidateYaml` verifies only the report.
3. Use `compare_rbac_change` for independently authored YAML. It reports `fail` for added access, missing required access or surviving forbidden access. Other lost access is reported in `lost` and also fails when `preserveOtherSupportedAccess` is enabled. A `pass` does not certify minimum cost.

## Example coding-agent workflows

1. **Live estate snapshot + IdP/SCP verification:** Before proposing an IAM or Okta Conditional Access edit, the agent calls `collect_live_snapshot(replayFixturesDir)` or `audit_idp_sso_graph(inputs)` to prove whether AWS SCPs, Permission Boundaries, GCP Deny Policies, or FIDO2 CA already block the escalation — and verifies Security Margin $M^*$.
2. **Pre-PR multi-cloud & K8s admission check:** Before committing a Terraform or K8s manifest edit, the agent calls `speculative_admit_check(proposedYaml)` (or `audit_multicloud_iac(files)` for AWS/GCP/Azure `.tf` PRs). Shear proves in `<5 ms` whether the diff opens any new Tier-Zero path or drops Security Margin $M^*$.
3. **Zero-day incident response without waiting for an upstream patch:** When a critical CVE drops with no fixed package yet, the agent calls `simulate_zero_day_virtual_patch(cveId, purlPrefix, virtualPatchOnly: true)` and `zero_downtime_remediation_plan(hubbleJsonl, maxDisruptedRps: 0)` to hand the on-call engineer an MVCC-verified, 0-RPS-disrupted virtual patch.
4. **Post-incident root-cause & surgical rollback:** Given a temporal `.rl` ledger, the agent calls `temporal_bisect(ledgerPath, computeSurgicalRevert: true)` to pinpoint the exact guilty commit in 3–5 Relate queries and generate minimal `git checkout` commands preserving >96% of benign release resources.

## GitHub Actions CI, policy gates & SARIF Code Scanning

See [`.github/workflows/shear-ci.yml`](../.github/workflows/shear-ci.yml) for the complete CI workflow. Shear exits with code `2` on policy, admission, or watch drift breaches (`--fail-on-toxic`, `--fail-on-critical`, `--fail-on-exposure <pct>`, `admit-check` REJECT, `watch --fail-on-drift`), supports stdin piping (`helm template ... | shear scan - --audit`), and exports **SARIF 2.1.0 with hop-by-hop `codeFlows`**:

```yaml
- name: Render Helm & run Shear v1.0 CI Gate + SARIF
  run: |
    helm template prod ./chart \
      | node packages/cli/dist/index.js scan - --audit \
          --sbom sbom.cdx.json \
          --source-dir ./src \
          --format sarif \
          --out shear.sarif \
          --fail-on-toxic

- name: Upload SARIF to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: shear.sarif
```
