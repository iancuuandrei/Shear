# Verify Kubernetes RBAC repairs against a live API server

The opt-in differential check starts its own Kubernetes API server and etcd on loopback with temporary credentials and storage. It sends Kubernetes `SubjectAccessReview` requests to that server, checks the same requests through the compiled Shear planner, and terminates the local processes. It does not read your kubeconfig.

Build from the repository root with `npm ci` and `npm run build`. The runner needs Node.js 20+, OpenSSL, and local `etcd` and `kube-apiserver` executables. To reproduce the Linux x86-64 reference run, download the official Kubernetes SIG controller-tools archive, check its SHA-512 digest, and run the script.

```sh
oracle_dir="$(mktemp -d)"
curl -fL https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v1.32.0/envtest-v1.32.0-linux-amd64.tar.gz -o "$oracle_dir/envtest.tgz"
(
  cd "$oracle_dir" || exit 1
  echo '3a9584af30d041c42893d8f7a860aa434976d4aee479cf2e9a50a9e5677dcc83d3012a2146a6feb5b2e95a7b3c6f657ae9c591745981262da8b06e4b61dcdf17  envtest.tgz' | sha512sum -c - &&
    tar -xzf envtest.tgz
) && node scripts/check-rbac-kubernetes.mjs "$oracle_dir/controller-tools/envtest"
```

The reference executables report Kubernetes v1.32.0 and etcd v3.5.16. The upstream release manifest records the archive digest. The script prints the SHA-256 digest of each executable, the number of actual authorization decisions by outcome, and the mismatch count. A disagreement or a failure to observe a policy update exits with an error. [Upstream release](https://github.com/kubernetes-sigs/controller-tools/releases/tag/envtest-v1.32.0) · [Release manifest](https://github.com/kubernetes-sigs/controller-tools/blob/HEAD/envtest-releases.yaml)

## Opt-in rule splitting check

After verifying and extracting the same archive, run the split suite separately.

```sh
node scripts/check-rbac-kubernetes.mjs "$oracle_dir/controller-tools/envtest" --splits
```

The fixture binds one service account to a namespaced Role granting `get`, `update` and `patch` on three resources (`configmaps`, `services`, `pods`) restricted to the name `release-info`. The first contract removes only `update configmaps`. The second also removes `patch services`. Both require every other cell and set `preserveOtherSupportedAccess: true`. Each row and column contains at least one required cell, so deleting whole rows, columns, the rule or the subject cannot satisfy either contract.

The [split reference run](../benchmarks/results/rbac-split-oracle.json) verified both infeasible default receipts and both optimal receipts with `editCosts: { "remove-rule-cell": 1 }`. The repairs cost 1 and 2, respectively, and retained 8 and 7 required permissions. Before and after each repair, the harness compares a hand-specified expectation, the API server's decision and a zero-edit Shear probe. Each stage checks all nine cells plus 42 distinct negative controls varying the name, namespace, subject, verb, resource or API group. All 204 comparisons agreed. These synthetic checks cover the sampled authorization decisions only. Kubernetes does not validate the optimizer's cost or prove workload availability.

## Opt-in review of hand-authored changes

Use the same verified executables for the proposal suite.

```sh
node scripts/check-rbac-kubernetes.mjs "$oracle_dir/controller-tools/envtest" --proposals
```

The baseline grants `release-bot` three permissions in `payments` on objects named `release`. A proposed change must preserve `get configmaps` and revoke `update configmaps`. The third permission, `get services`, is outside both explicit lists. The eight proposals are independently authored Role and RoleBinding variants. The repair optimizer does not generate them.

| Proposal | Expected review | Reason |
|---|---|---|
| Safe | Pass | Only the intended permission disappears |
| Missing required | Fail | The required ConfigMap read also disappears |
| Still forbidden | Fail | Reordering rules leaves the update permission in place |
| Extra name | Fail | The account gains read access to a ConfigMap named `preview` |
| Second identity | Fail | A second service account gains both reads |
| Collateral, strict | Fail | The Service read disappears |
| Collateral, relaxed | Pass | The same loss is reported and permitted |
| Addition, relaxed | Fail | Losing the Service read is permitted, adding the `preview` read is not |

Each stage checks three service accounts, two namespaces, three verbs, two resources and three object names. The harness compares the 108 Kubernetes decisions with the expected grants and with zero-edit planner calls. It then derives missing requirements, surviving and removed forbidden access, new grants and all other losses from the baseline and proposal authorization responses. A lost required permission appears in both `lost` and `missingRequired`. The harness checks full request sets, including subject and object name, and the declared before/after decisions.

The [proposal reference run](../benchmarks/results/rbac-proposal-oracle.json) matched all 972 authorization decisions across nine stages, all 16 declared before/after pairs and all eight expected verdicts (two passes and six failures). Readiness probes are excluded. The finite fixtures provide evidence about these changes only.

## Default suite

The first seven stages (`supplied-namespaced-rbac`, 144 decisions each = 1,008 decisions) load the authored example Role and RoleBinding, the optimizer's output, three wildcard/additive-overlap variants, and a two-stage relational repair on a shared Role. Four additional stages (`supplied-kubernetes-rbac`, 150 decisions each = 600 decisions; 1,608 total decisions, `0` mismatches) exercise mixed manifests containing non-RBAC resources, a `ClusterRole` + `ClusterRoleBinding` shadowing a namespaced `Role`, `RoleBinding -> ClusterRole` namespace isolation, subresources (`pods/exec`, `apps` `*/status`), `nonResourceURLs` (`/metrics`, `/livez/*`, `/debug/pprof`), `User`/`Group`/implicit `system:serviceaccounts:<ns>` membership, `remove-rule-resource` edits, and a data-driven relational repair protecting `coordination.k8s.io/leases` and a second service account. For the offline comparison the script supplies no permitted edits and asks whether each individual request can already be forbidden. This tests the named RBAC permission in the supplied scope. An API authorization decision does not establish admission, application availability or completeness of a production inventory.
