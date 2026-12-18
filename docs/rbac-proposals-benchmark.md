# Reviewing independently authored RBAC changes

The [offline run](../benchmarks/results/rbac-proposals.json) matched all **359
expected decisions** across four groups. The 219 failures below are proposals
that correctly failed their synthetic contracts. Six unsupported whole bundles
are counted separately. No repair solver generated any candidate or expected
decision.

| Comparison | Checked | Expected pass | Expected fail |
|---|---:|---:|---:|
| Unchanged whole distributions | 30 | 30 | 0 |
| Controlled changes appended to those distributions | 180 | 60 | 120 |
| Changes to isolated public Role and RoleBinding pairs | 147 | 49 | 98 |
| Upstream release comparisons | 2 | 1 | 1 |

## What actually changed upstream

The two examples below use historical distribution files and synthetic review
criteria. The outcomes describe these criteria alone. They say nothing about
upstream intent, release quality or what a deployed cluster allows.

* **Kubernetes Dashboard** [v2.6.1](https://raw.githubusercontent.com/kubernetes/dashboard/2ce9133f71d80ce549e9b0493f1075de3e8d5d1a/aio/deploy/recommended.yaml)
  to [v2.7.0](https://raw.githubusercontent.com/kubernetes/dashboard/42deb6b32a27296ac47d1f9839a68fab6053e5fc/aio/deploy/recommended.yaml).
  The full manifests differ only in the Dashboard image tag. The service account
  must retain get on the settings ConfigMap, must lack patch, and must preserve
  all other supported permissions. Expected **pass** with no access differences.
* **Ingress NGINX** [controller v1.3.0](https://raw.githubusercontent.com/kubernetes/ingress-nginx/e222b74b9e1055e34259eab0281974af77281df6/deploy/static/provider/cloud/deploy.yaml)
  to [controller v1.15.1](https://raw.githubusercontent.com/kubernetes/ingress-nginx/0a5901f3c64f11e92e487799b8da3f00cca37515/deploy/static/provider/cloud/deploy.yaml).
  Compare only the Role and RoleBinding named `ingress-nginx`. The service
  account retains get on ConfigMap `ingress-controller-leader` through the general
  read rule while losing update on that name. Both explicit requests are
  satisfied. Expected **fail** under a no-additions policy because the newer
  Role also introduces EndpointSlice get, list and watch and moves named Lease
  get and update to `ingress-nginx-leader`. The old Lease grants and ConfigMap
  create disappear. The script checks each of these changes separately.

For reproducibility, the [script](../scripts/bench-rbac-proposals.mjs) reconstructs
the earlier inputs from the local later files using the exact reverse text
changes. SHA-256 checks on **both** sides must match bytes obtained separately
from the four linked upstream commits. For Ingress NGINX, concatenate the two
selected YAML document slices in source order, including their opening markers.
All inputs use LF line endings. Running the benchmark requires no network.

## Coverage and controls

All 36 files in [cncf-production](../benchmarks/corpora/cncf-production) enter
the whole-file check. Of the 32 containing RBAC, 26 are supported. Four other
files have no RBAC and serve as empty-policy controls. Four files with external
role references and two with aggregation rules must produce the expected
unsupported-input errors. Unexpected errors fail the run. The explicit default
namespace is `default`. The [source inventory](../benchmarks/corpora/SOURCES.json)
records how the fixtures were obtained. Some omit CRDs or lack a pinned upstream
revision. The result records each local digest, repository and available commit.

Each supported bundle first undergoes an unchanged comparison. Then an isolated
Group, Role and RoleBinding are appended, leaving existing documents intact.
The new Role grants get and update on ConfigMap `settings` and get on `theme`.
The contract requires the settings read and forbids its update. The independently
defined controls check exact request lists as well as overall status.

| Candidate | Expected outcome |
|---|---|
| Remove only update and reorder the reads | Pass |
| Also remove the required settings read | Fail with a missing requirement |
| Leave update in place | Fail with a still-allowed forbidden request |
| Remove update and add get on a previously absent name | Fail with an addition |
| Remove update and the undeclared theme read | Pass with the loss reported |
| Same proposal with preservation enabled | Fail on the same loss |

The second exercise starts with all 55 RoleBindings. Four reference ClusterRoles
and two lack a same-file Role. For each of the 49 resolved Role pairs, retain
the original document slices in isolation and select one operation directly
from the first subject and a matching rule. Keeping the original grant fails
when forbidden. Removing the binding's subjects passes that contract when other
losses are allowed, and fails when the operation must be retained. This projection
can include pairs from otherwise unsupported distributions. It deliberately omits
alternative grants elsewhere in the bundle and is never counted as whole-file
coverage.

## Reproduce

```sh
npm run build:core
npm run benchmark:proposals -- --quick
npm run benchmark:proposals
```

Quick mode selects six files, includes both release comparisons and writes no
results. The full command refreshes the JSON only after all assertions pass.
Times are nearest-rank percentiles across single calls to
`compareRbacChangeFromStrings`, including parsing both policies. They exclude
fixture preparation, unsupported errors and result assertions. These are local
measurements on correlated test cases, with no warm-up. Representative counts
are finite policy comparison queries, not counts of live objects. This study
does not check workload health, Kubernetes admission or the effect of other
authorizers.

Run `npm run benchmark:proposals -- --check` to replay the full set of cases against the saved decision evidence without updating measurements. Runtime-dependent timings are excluded from this comparison.
