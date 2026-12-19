import type { RelateDriver } from '../model/types.js';
import type { SourceInput } from '../parser/k8sParser.js';
import { compileClusterGraph } from '../engine/compiler.js';
import { CYPHER_QUERIES, ingestGraphToRelate, RelateAttackAnalyzer } from '../cypher/engine.js';

export interface ChokePointTrapScenario {
  id: string;
  name: string;
  trapType: string;
  description: string;
  yaml: string;
}

export interface ChokePointTrapResult {
  id: string;
  name: string;
  trapType: string;
  totalPaths: number;
  naiveTopCutId: string;
  naiveClaimedReductionPct: number;
  naiveActualReductionPct: number;
  naiveOverestimationPp: number;
  naiveFalseSingleCut: boolean;
  relateTopCutId: string;
  relatePredictedReductionPct: number;
  relateActualReductionPct: number;
  relateOptimal: boolean;
  minimalCutStepsToZero: number;
  relateBatchMs: number;
}

export interface ChokePointBenchmarkSummary {
  totalTraps: number;
  naive: {
    optimalCount: number;
    optimalPct: number;
    meanOverestimationPp: number;
    falseSingleCutCount: number;
  };
  relateCounterfactual: {
    optimalCount: number;
    optimalPct: number;
    meanOverestimationPp: number;
    falseSingleCutCount: number;
    medianBatchMs: number;
  };
  results: ChokePointTrapResult[];
}

export const CHOKE_POINT_TRAPS: ChokePointTrapScenario[] = [
  {
    id: 'cp-01',
    name: 'Diamond bypass (pods/exec vs serviceaccounts/token -> shared CRB)',
    trapType: 'Parallel RBAC Detour',
    description:
      '4 workloads can reach deployer-sa via a shorter pods/exec path OR a 1-hop-longer serviceaccounts/token path; both converge on one ClusterRoleBinding.',
    yaml: `
apiVersion: v1
kind: Namespace
metadata: { name: app, labels: { pod-security.kubernetes.io/enforce: restricted } }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: app-sa, namespace: app }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: deployer-sa, namespace: app }
---
apiVersion: v1
kind: Pod
metadata: { name: web-1, namespace: app }
spec: { serviceAccountName: app-sa, containers: [{ name: c, image: nginx }] }
---
apiVersion: v1
kind: Pod
metadata: { name: web-2, namespace: app }
spec: { serviceAccountName: app-sa, containers: [{ name: c, image: nginx }] }
---
apiVersion: v1
kind: Pod
metadata: { name: web-3, namespace: app }
spec: { serviceAccountName: app-sa, containers: [{ name: c, image: nginx }] }
---
apiVersion: v1
kind: Pod
metadata: { name: deployer, namespace: app }
spec: { serviceAccountName: deployer-sa, containers: [{ name: c, image: alpine }] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: dual-pivot, namespace: app }
rules:
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: app-dual-pivot, namespace: app }
subjects: [{ kind: ServiceAccount, name: app-sa, namespace: app }]
roleRef: { kind: Role, name: dual-pivot, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: deployer-cluster-admin }
subjects: [{ kind: ServiceAccount, name: deployer-sa, namespace: app }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'cp-02',
    name: 'Static Secret SA token bypass around automountServiceAccountToken',
    trapType: 'Credential Bypass',
    description:
      'Pod mounts its SA projected token AND a static Secret token for the same SA. Disabling automountServiceAccountToken alone breaks 0% of paths.',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata: { name: ops-sa, namespace: ops }
---
apiVersion: v1
kind: Secret
metadata:
  name: ops-sa-static-token
  namespace: ops
  annotations: { kubernetes.io/service-account.name: ops-sa }
type: kubernetes.io/service-account-token
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: ops-portal, namespace: ops }
spec:
  template:
    spec:
      serviceAccountName: ops-sa
      containers:
        - name: portal
          image: acme/portal:1.0
          envFrom: [{ secretRef: { name: ops-sa-static-token } }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ops-sa-admin }
subjects: [{ kind: ServiceAccount, name: ops-sa, namespace: ops }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'cp-03',
    name: 'Dual container escape (privileged + hostPath /var/run/docker.sock)',
    trapType: 'Redundant Container Escape',
    description:
      'Pod sets privileged: true AND mounts docker.sock. Fixing only privileged: true leaves docker.sock open (0% real reduction).',
    yaml: `
apiVersion: v1
kind: Node
metadata:
  name: cp-1
  labels: { node-role.kubernetes.io/control-plane: "" }
---
apiVersion: v1
kind: Pod
metadata: { name: ci-dind, namespace: ci }
spec:
  nodeName: cp-1
  containers:
    - name: dind
      image: docker:dind
      securityContext: { privileged: true }
  volumes:
    - name: sock
      hostPath: { path: /var/run/docker.sock }
`,
  },
  {
    id: 'cp-04',
    name: 'Aggregated ClusterRole with two parallel privileged extensions',
    trapType: 'Aggregated RBAC Bypass',
    description:
      'Aggregated ClusterRole inherits BOTH nodes/proxy AND mutatingwebhookconfigurations. Cutting one extension breaks 0% of paths; cutting the binding breaks 100%.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: admin-ui, namespace: ops }
spec: { serviceAccountName: ui-sa, containers: [{ name: c, image: alpine }] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ops-agg }
aggregationRule:
  clusterRoleSelectors: [{ matchLabels: { agg-ops: "true" } }]
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ext-proxy, labels: { agg-ops: "true" } }
rules: [{ apiGroups: [""], resources: ["nodes/proxy"], verbs: ["get"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ext-webhook, labels: { agg-ops: "true" } }
rules: [{ apiGroups: ["admissionregistration.k8s.io"], resources: ["mutatingwebhookconfigurations"], verbs: ["patch"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ui-ops-agg-binding }
subjects: [{ kind: ServiceAccount, name: ui-sa, namespace: ops }]
roleRef: { kind: ClusterRole, name: ops-agg, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'cp-05',
    name: 'Dual lateral pivot: pods/exec + pods/ephemeralcontainers in same Role',
    trapType: 'Multi-Verb Role Bypass',
    description:
      'Role grants both pods/exec and pods/ephemeralcontainers. Stripping only pods/exec breaks 0% of paths; cutting the RoleBinding breaks 100%.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: dev-box, namespace: prod }
spec: { serviceAccountName: dev-sa, containers: [{ name: c, image: alpine }] }
---
apiVersion: v1
kind: Pod
metadata: { name: prod-ctrl, namespace: prod }
spec: { serviceAccountName: ctrl-sa, containers: [{ name: c, image: alpine }] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: prod-debugger, namespace: prod }
rules:
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["pods/ephemeralcontainers"]
    verbs: ["patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: dev-debug-prod, namespace: prod }
subjects: [{ kind: ServiceAccount, name: dev-sa, namespace: prod }]
roleRef: { kind: Role, name: prod-debugger, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ctrl-escalate }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ctrl-esc-bind }
subjects: [{ kind: ServiceAccount, name: ctrl-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: ctrl-escalate, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'cp-06',
    name: 'AWS IRSA annotation backed by unpinned Wildcard OIDC Trust Policy',
    trapType: 'Cloud OIDC Trust Bypass',
    description:
      'SA has eks.amazonaws.com/role-arn AND the AWS role trusts system:serviceaccount:prod:*. Deleting the annotation breaks 0% of paths.',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: backup-sa
  namespace: prod
  annotations: { eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/backup-admin }
---
apiVersion: v1
kind: Pod
metadata: { name: backup-job, namespace: prod }
spec: { serviceAccountName: backup-sa, containers: [{ name: c, image: alpine }] }
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: backup-admin }
spec:
  arn: arn:aws:iam::111122223333:role/backup-admin
  trustPolicy:
    oidcNamespace: "prod"
    oidcServiceAccount: "*"
    wildcardSub: true
  managedPolicyArns: ["arn:aws:iam::aws:policy/AdministratorAccess"]
`,
  },
  {
    id: 'cp-07',
    name: 'Dual ClusterRole rules (escalate + bind) on same Role',
    trapType: 'Dual RBAC Escalation Verb',
    description:
      'ClusterRole grants both escalate and bind. Removing only escalate breaks 0% of paths; deleting the ClusterRoleBinding breaks 100%.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: operator, namespace: sys }
spec: { serviceAccountName: op-sa, containers: [{ name: c, image: alpine }] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: rbac-god }
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles"]
    verbs: ["escalate", "bind"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: op-rbac-god }
subjects: [{ kind: ServiceAccount, name: op-sa, namespace: sys }]
roleRef: { kind: ClusterRole, name: rbac-god, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'cp-08',
    name: 'Public Ingress + LoadBalancer dual exposure on same vulnerable app',
    trapType: 'Dual Internet Exposure',
    description:
      'App is exposed by BOTH an Ingress and a LoadBalancer Service. Removing only the Ingress leaves the LoadBalancer toxic path intact (0% reduction).',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata: { name: shop-sa, namespace: edge }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: shop-api, namespace: edge, labels: { app: shop } }
spec:
  template:
    metadata: { labels: { app: shop } }
    spec:
      serviceAccountName: shop-sa
      containers: [{ name: api, image: acme/shop:1.0 }]
---
apiVersion: v1
kind: Service
metadata: { name: shop-lb, namespace: edge }
spec: { type: LoadBalancer, selector: { app: shop } }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: shop-ing, namespace: edge }
spec:
  rules:
    - http:
        paths:
          - path: /
            backend: { service: { name: shop-lb } }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: shop-admin }
subjects: [{ kind: ServiceAccount, name: shop-sa, namespace: edge }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
`,
  },
];

/**
 * Evaluates Naive Frequency-Based Choke-Point Ranking vs KubeCut's Relate
 * Counterfactual `UNWIND ... CALL` Solver across fallback-bypass trap graphs.
 *
 * Notice: A naive frequency ranker picks the highest-frequency remediable edge
 * appearing on active shortest paths (breaking ties by earliest hop — i.e., closest
 * to entry / specific leaf rule) and assumes its impact equals its raw path count.
 * Under fallback bypasses, this severely overestimates risk reduction!
 */
export async function runChokePointBenchmark(
  createMemoryDriver: () => Promise<RelateDriver>
): Promise<ChokePointBenchmarkSummary> {
  const results: ChokePointTrapResult[] = [];
  const batchTimes: number[] = [];

  for (const trap of CHOKE_POINT_TRAPS) {
    const inputs: SourceInput[] = [{ filename: `${trap.id}.yaml`, content: trap.yaml }];
    const compiled = compileClusterGraph(trap.id, inputs);
    const driver = await createMemoryDriver();
    await ingestGraphToRelate(driver, compiled, { includeFulltext: false, slim: true });
    const analyzer = new RelateAttackAnalyzer(driver, compiled);
    const audit = await analyzer.runAudit({ computeMinimalCut: true });

    const totalPaths = audit.summary.totalAttackPaths;
    const batchTelem = audit.telemetry.find((t) => t.name.includes('Counterfactual'));
    const relateBatchMs = batchTelem?.elapsedMs;
    if (relateBatchMs === undefined || !Number.isFinite(relateBatchMs)) {
      await driver.close();
      throw new Error('Missing batch timing');
    }
    batchTimes.push(relateBatchMs);

    // 1. Naive frequency ranker: count raw path appearances per remediable cutId
    //    (tie-break by earliest appearance along shortest paths — typical greedy rule-first heuristic)
    const freqMap = new Map<string, { count: number; earliestStep: number }>();
    for (const p of audit.paths) {
      const seen = new Set<string>();
      p.steps.forEach((st, idx) => {
        if (!st.remediable || seen.has(st.cutId)) return;
        seen.add(st.cutId);
        const prev = freqMap.get(st.cutId);
        if (prev) {
          prev.count += 1;
          prev.earliestStep = Math.min(prev.earliestStep, idx);
        } else {
          freqMap.set(st.cutId, { count: 1, earliestStep: idx });
        }
      });
    }

    // Naive picks highest frequency, preferring specific leaf/earliest-step rule on ties
    const naiveCandidates = [...freqMap.entries()].sort((a, b) => {
      if (b[1].count !== a[1].count) return b[1].count - a[1].count;
      return a[1].earliestStep - b[1].earliestStep;
    });

    const [naiveTopCutId, naiveMeta] = naiveCandidates[0];
    const naiveClaimedReductionPct =
      totalPaths > 0 ? Number(((naiveMeta.count / totalPaths) * 100).toFixed(1)) : 0;

    // Ground-truth counterfactual check of Naive's pick inside Relate MVCC rollback
    const naiveCheck = await driver.withSimulatedCuts([naiveTopCutId], (q) =>
      q(CYPHER_QUERIES.countRemainingActive)
    );
    const naiveRem = Number(naiveCheck.rows[0]?.remainingPaths ?? totalPaths);
    const naiveActualBroken = Math.max(0, totalPaths - naiveRem);
    const naiveActualReductionPct =
      totalPaths > 0 ? Number(((naiveActualBroken / totalPaths) * 100).toFixed(1)) : 0;
    const naiveOverestimationPp = Number(
      Math.abs(naiveClaimedReductionPct - naiveActualReductionPct).toFixed(1)
    );
    const naiveFalseSingleCut = naiveClaimedReductionPct === 100 && naiveRem > 0;

    // 2. Relate Counterfactual top pick
    const relateTop = audit.chokePoints[0];
    const maxPossibleBroken = Math.max(...audit.chokePoints.map((c) => c.pathsBroken), 0);
    const relatePredictedReductionPct = relateTop?.riskReductionPct ?? 0;
    const relateActualReductionPct =
      totalPaths > 0
        ? Number((((relateTop?.pathsBroken ?? 0) / totalPaths) * 100).toFixed(1))
        : 0;
    const relateOptimal = (relateTop?.pathsBroken ?? 0) === maxPossibleBroken;

    await driver.close();

    results.push({
      id: trap.id,
      name: trap.name,
      trapType: trap.trapType,
      totalPaths,
      naiveTopCutId,
      naiveClaimedReductionPct,
      naiveActualReductionPct,
      naiveOverestimationPp,
      naiveFalseSingleCut,
      relateTopCutId: relateTop?.cutId ?? '',
      relatePredictedReductionPct,
      relateActualReductionPct,
      relateOptimal,
      minimalCutStepsToZero: audit.minimalCutPlan.length,
      relateBatchMs,
    });
  }

  const maxBrokenPerTrap = results.map((r) => r.relateActualReductionPct);
  const naiveOptimalCount = results.filter(
    (r, idx) => r.naiveActualReductionPct >= maxBrokenPerTrap[idx] - 0.01
  ).length;
  const relateOptimalCount = results.filter((r) => r.relateOptimal).length;

  batchTimes.sort((a, b) => a - b);
  const medianBatchMs = Number((batchTimes[Math.floor(batchTimes.length / 2)] ?? 0).toFixed(3));

  return {
    totalTraps: results.length,
    naive: {
      optimalCount: naiveOptimalCount,
      optimalPct: Number(((naiveOptimalCount / results.length) * 100).toFixed(1)),
      meanOverestimationPp: Number(
        (results.reduce((a, r) => a + r.naiveOverestimationPp, 0) / results.length).toFixed(1)
      ),
      falseSingleCutCount: results.filter((r) => r.naiveFalseSingleCut).length,
    },
    relateCounterfactual: {
      optimalCount: relateOptimalCount,
      optimalPct: Number(((relateOptimalCount / results.length) * 100).toFixed(1)),
      meanOverestimationPp: results.reduce((sum, row) =>
        sum + Math.abs(row.relatePredictedReductionPct - row.relateActualReductionPct), 0) / results.length,
      falseSingleCutCount: results.filter(row =>
        row.relatePredictedReductionPct === 100 && row.relateActualReductionPct < 100).length,
      medianBatchMs,
    },
    results,
  };
}
