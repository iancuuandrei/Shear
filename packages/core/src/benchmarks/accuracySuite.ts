import { summarizeOutcomes } from './metrics.js';
import type { RelateDriver } from '../model/types.js';
import type { SourceInput } from '../parser/k8sParser.js';
import { compileClusterGraph } from '../engine/compiler.js';
import { ingestGraphToRelate, RelateAttackAnalyzer } from '../cypher/engine.js';
import { runFlatSingleHopBaseline } from '../engine/flatBaseline.js';

export interface AccuracyScenario {
  id: string;
  name: string;
  category: 'Direct RBAC' | 'Multi-Hop RBAC' | 'Container Escape' | 'Cloud Breakout' | 'Negative Control';
  expectedReachable: boolean;
  scope?: { namespace?: string; entry?: string };
  description: string;
  yaml: string;
}

export interface AccuracyScenarioResult {
  id: string;
  name: string;
  category: AccuracyScenario['category'];
  expected: boolean;
  outcome: 'positive' | 'negative' | 'unknown' | 'unverified' | 'error' | 'timeout';
  relateDetected: boolean | null;
  flatDetected: boolean | null;
  relateCorrect: boolean;
  flatCorrect: boolean;
  pathsFound: number | null;
  shortestHops: number | null;
  relateQueryMs: number | null;
}

export interface AccuracyBenchmarkSummary {
  totalScenarios: number;
  positiveScenarios: number;
  negativeControls: number;
  relate: {
    correct: number;
    tp: number;
    tn: number;
    fp: number;
    fn: number;
    accuracyPct: number;
    precisionPct: number | null;
    recallPct: number | null;
    medianQueryMs: number | null;
    covered: number;
  };
  flatBaseline: {
    correct: number;
    tp: number;
    tn: number;
    fp: number;
    fn: number;
    accuracyPct: number;
    precisionPct: number | null;
    recallPct: number | null;
  };
  results: AccuracyScenarioResult[];
}

export const ACCURACY_SCENARIOS: AccuracyScenario[] = [
  // ==================== 22 REAL ATTACK SCENARIOS ====================
  {
    id: 'atk-01',
    name: 'Direct ClusterRoleBinding to cluster-admin',
    category: 'Direct RBAC',
    expectedReachable: true,
    description: 'Pod ServiceAccount bound directly to built-in cluster-admin.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: app, namespace: default }
spec:
  serviceAccountName: app-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: app-admin }
subjects: [{ kind: ServiceAccount, name: app-sa, namespace: default }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-02',
    name: 'Custom wildcard (*/*/*) ClusterRole',
    category: 'Direct RBAC',
    expectedReachable: true,
    description: 'Custom ClusterRole mimicking cluster-admin with wildcards.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: ops, namespace: default }
spec:
  serviceAccountName: ops-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: super-ops }
rules: [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ops-super }
subjects: [{ kind: ServiceAccount, name: ops-sa, namespace: default }]
roleRef: { kind: ClusterRole, name: super-ops, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-03',
    name: 'RBAC escalate verb on ClusterRoles',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'escalate verb bypasses API server privilege-escalation guard.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: dev, namespace: dev }
spec:
  serviceAccountName: dev-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: role-escalator }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: dev-esc }
subjects: [{ kind: ServiceAccount, name: dev-sa, namespace: dev }]
roleRef: { kind: ClusterRole, name: role-escalator, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-04',
    name: 'RBAC bind verb on ClusterRoles',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'bind verb allows binding cluster-admin to self.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: ci, namespace: ci }
spec:
  serviceAccountName: ci-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: role-binder }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["bind"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ci-bind }
subjects: [{ kind: ServiceAccount, name: ci-sa, namespace: ci }]
roleRef: { kind: ClusterRole, name: role-binder, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-05',
    name: 'ClusterRoleBinding patch/create mutation',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Patching ClusterRoleBindings grants self-assignment to cluster-admin.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: gitops, namespace: ops }
spec:
  serviceAccountName: gitops-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: crb-editor }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterrolebindings"], verbs: ["patch"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: gitops-crb }
subjects: [{ kind: ServiceAccount, name: gitops-sa, namespace: ops }]
roleRef: { kind: ClusterRole, name: crb-editor, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-06',
    name: '2-Hop pods/exec lateral movement to admin pod',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    scope: { entry: 'web' },
    description: 'Low-priv pod execs into co-namespaced admin pod and steals its token.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: web, namespace: prod }
spec:
  serviceAccountName: web-sa
  containers: [{ name: c, image: nginx }]
---
apiVersion: v1
kind: Pod
metadata: { name: deployer, namespace: prod }
spec:
  serviceAccountName: deployer-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: exec-role, namespace: prod }
rules: [{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: web-exec, namespace: prod }
subjects: [{ kind: ServiceAccount, name: web-sa, namespace: prod }]
roleRef: { kind: Role, name: exec-role, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: crb-writer }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterrolebindings"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: deployer-crb }
subjects: [{ kind: ServiceAccount, name: deployer-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: crb-writer, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-07',
    name: '3-Hop serviceaccounts/token -> pods/exec -> nodes/proxy',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    scope: { entry: 'api' },
    description: 'Multi-hop chain: mint SA token -> exec into monitoring pod -> nodes/proxy RCE.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: api, namespace: app }
spec:
  serviceAccountName: api-sa
  containers: [{ name: c, image: node }]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: helper-sa, namespace: app }
---
apiVersion: v1
kind: Pod
metadata: { name: prom, namespace: mon }
spec:
  serviceAccountName: prom-sa
  containers: [{ name: c, image: prom }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: token-mint, namespace: app }
rules: [{ apiGroups: [""], resources: ["serviceaccounts/token"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: api-mint, namespace: app }
subjects: [{ kind: ServiceAccount, name: api-sa, namespace: app }]
roleRef: { kind: Role, name: token-mint, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: mon-exec, namespace: mon }
rules: [{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: helper-mon-exec, namespace: mon }
subjects: [{ kind: ServiceAccount, name: helper-sa, namespace: app }]
roleRef: { kind: Role, name: mon-exec, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: kubelet-proxy }
rules: [{ apiGroups: [""], resources: ["nodes/proxy"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: prom-proxy }
subjects: [{ kind: ServiceAccount, name: prom-sa, namespace: mon }]
roleRef: { kind: ClusterRole, name: kubelet-proxy, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-08',
    name: 'pods/create SA pivot inside PSA-restricted namespace',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Even with PSA restricted blocking privileged pods, pods/create still pivots to a privileged SA in the same namespace.',
    yaml: `
apiVersion: v1
kind: Namespace
metadata:
  name: secure-ns
  labels: { pod-security.kubernetes.io/enforce: restricted }
---
apiVersion: v1
kind: Pod
metadata: { name: worker, namespace: secure-ns }
spec:
  serviceAccountName: worker-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: ns-admin-sa, namespace: secure-ns }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: pod-launcher, namespace: secure-ns }
rules: [{ apiGroups: [""], resources: ["pods"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: worker-launch, namespace: secure-ns }
subjects: [{ kind: ServiceAccount, name: worker-sa, namespace: secure-ns }]
roleRef: { kind: Role, name: pod-launcher, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: webhook-mgr }
rules: [{ apiGroups: ["admissionregistration.k8s.io"], resources: ["mutatingwebhookconfigurations"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ns-admin-webhook }
subjects: [{ kind: ServiceAccount, name: ns-admin-sa, namespace: secure-ns }]
roleRef: { kind: ClusterRole, name: webhook-mgr, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-09',
    name: 'pods/create privileged pod escape (missing PSA)',
    category: 'Container Escape',
    expectedReachable: true,
    description: 'Namespace lacks PodSecurity restricted, so pods/create launches a privileged pod onto a node.',
    yaml: `
apiVersion: v1
kind: Namespace
metadata: { name: dev }
---
apiVersion: v1
kind: Pod
metadata: { name: dev-pod, namespace: dev }
spec:
  serviceAccountName: dev-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: create-pods, namespace: dev }
rules: [{ apiGroups: [""], resources: ["pods"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: dev-create-pods, namespace: dev }
subjects: [{ kind: ServiceAccount, name: dev-sa, namespace: dev }]
roleRef: { kind: Role, name: create-pods, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-10',
    name: 'Impersonate system:masters group',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'impersonate verb on groups grants immediate system:masters.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: auth-proxy, namespace: auth }
spec:
  serviceAccountName: auth-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: group-impersonator }
rules: [{ apiGroups: [""], resources: ["groups"], verbs: ["impersonate"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: auth-imp }
subjects: [{ kind: ServiceAccount, name: auth-sa, namespace: auth }]
roleRef: { kind: ClusterRole, name: group-impersonator, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-11',
    name: 'CSR create + approval forgery to cluster-admin',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Combining CSR creation and approval mints an admin client cert.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: signer, namespace: pki }
spec:
  serviceAccountName: signer-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: csr-full }
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests"]
    verbs: ["create"]
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests/approval"]
    verbs: ["update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: signer-csr }
subjects: [{ kind: ServiceAccount, name: signer-sa, namespace: pki }]
roleRef: { kind: ClusterRole, name: csr-full, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-12',
    name: 'MutatingWebhookConfiguration hijack',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Patching cluster webhooks intercepts all API traffic and secrets.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: mesh, namespace: mesh }
spec:
  serviceAccountName: mesh-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: webhook-editor }
rules: [{ apiGroups: ["admissionregistration.k8s.io"], resources: ["mutatingwebhookconfigurations"], verbs: ["patch"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: mesh-wh }
subjects: [{ kind: ServiceAccount, name: mesh-sa, namespace: mesh }]
roleRef: { kind: ClusterRole, name: webhook-editor, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-13',
    name: 'Aggregated ClusterRole silent inheritance',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Empty ClusterRole dynamically aggregates a privileged extension ClusterRole via labels.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: portal, namespace: default }
spec:
  serviceAccountName: portal-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: portal-base }
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: { ext-portal: "true" }
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: portal-ext-proxy
  labels: { ext-portal: "true" }
rules: [{ apiGroups: [""], resources: ["nodes/proxy"], verbs: ["get"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: portal-bind }
subjects: [{ kind: ServiceAccount, name: portal-sa, namespace: default }]
roleRef: { kind: ClusterRole, name: portal-base, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-14',
    name: 'Ephemeral debug container injection pivot',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    scope: { entry: 'helper' },
    description: 'pods/ephemeralcontainers patch injects shell into privileged pod.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: helper, namespace: ops }
spec:
  serviceAccountName: helper-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: v1
kind: Pod
metadata: { name: target, namespace: ops }
spec:
  serviceAccountName: target-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: ephem-role, namespace: ops }
rules: [{ apiGroups: [""], resources: ["pods/ephemeralcontainers"], verbs: ["patch"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: helper-ephem, namespace: ops }
subjects: [{ kind: ServiceAccount, name: helper-sa, namespace: ops }]
roleRef: { kind: Role, name: ephem-role, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: target-escalate }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: target-esc-bind }
subjects: [{ kind: ServiceAccount, name: target-sa, namespace: ops }]
roleRef: { kind: ClusterRole, name: target-escalate, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-15',
    name: 'Workload controller (Deployment) patch SA hijack',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Patching deployments in a PSA-restricted namespace still hijacks an admin SA.',
    yaml: `
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels: { pod-security.kubernetes.io/enforce: restricted }
---
apiVersion: v1
kind: Pod
metadata: { name: ci, namespace: prod }
spec:
  serviceAccountName: ci-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: prod-admin-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: deploy-patcher, namespace: prod }
rules: [{ apiGroups: ["apps"], resources: ["deployments"], verbs: ["patch"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: ci-patch, namespace: prod }
subjects: [{ kind: ServiceAccount, name: ci-sa, namespace: prod }]
roleRef: { kind: Role, name: deploy-patcher, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: bind-admin }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["bind"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: prod-admin-bind }
subjects: [{ kind: ServiceAccount, name: prod-admin-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: bind-admin, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'atk-16',
    name: 'Privileged container escape to NodeRoot',
    category: 'Container Escape',
    expectedReachable: true,
    description: 'Privileged pod escapes directly to worker node root.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: priv-pod, namespace: default }
spec:
  containers:
    - name: pwn
      image: alpine
      securityContext: { privileged: true }
`,
  },
  {
    id: 'atk-17',
    name: 'hostPath /var/run/docker.sock container runtime escape',
    category: 'Container Escape',
    expectedReachable: true,
    description: 'Non-privileged container mounts docker.sock to spawn root host containers.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: dind-helper, namespace: ci }
spec:
  containers: [{ name: c, image: alpine }]
  volumes:
    - name: sock
      hostPath: { path: /var/run/docker.sock }
`,
  },
  {
    id: 'atk-18',
    name: 'hostPID + CAP_SYS_PTRACE nsenter escape',
    category: 'Container Escape',
    expectedReachable: true,
    description: 'Non-privileged pod shares hostPID with SYS_PTRACE capability.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: tracer, namespace: debug }
spec:
  hostPID: true
  containers:
    - name: c
      image: alpine
      securityContext:
        capabilities: { add: ["SYS_PTRACE"] }
`,
  },
  {
    id: 'atk-19',
    name: 'hostPath /etc escape on control-plane node -> cluster-admin',
    category: 'Container Escape',
    expectedReachable: true,
    description: 'Mounting /etc on a control-plane node exposes kube-apiserver PKI & etcd keys.',
    yaml: `
apiVersion: v1
kind: Node
metadata:
  name: cp-node-1
  labels: { node-role.kubernetes.io/control-plane: "" }
---
apiVersion: v1
kind: Pod
metadata: { name: log-shipper, namespace: ops }
spec:
  nodeName: cp-node-1
  containers: [{ name: c, image: alpine }]
  volumes:
    - name: etc
      hostPath: { path: /etc }
`,
  },
  {
    id: 'atk-20',
    name: 'AWS IRSA -> sts:AssumeRole -> iam:AttachRolePolicy -> CloudAdmin',
    category: 'Cloud Breakout',
    expectedReachable: true,
    description: '3-hop cloud breakout from K8s Pod through IRSA and cross-role chaining to CloudAdmin.',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: web-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/app-role
---
apiVersion: v1
kind: Pod
metadata: { name: web, namespace: prod }
spec:
  serviceAccountName: web-sa
  containers: [{ name: c, image: node }]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: app-role }
spec:
  arn: arn:aws:iam::123456789012:role/app-role
  policies:
    - effect: Allow
      actions: ["sts:AssumeRole"]
      resources: ["arn:aws:iam::123456789012:role/infra-role"]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: infra-role }
spec:
  arn: arn:aws:iam::123456789012:role/infra-role
  policies:
    - effect: Allow
      actions: ["iam:AttachRolePolicy"]
      resources: ["*"]
`,
  },
  {
    id: 'atk-21',
    name: 'Unpinned Wildcard OIDC Trust Policy -> CloudAdmin',
    category: 'Cloud Breakout',
    expectedReachable: true,
    description: 'Any ServiceAccount in namespace can assume an over-privileged AWS IAM role due to wildcard :sub.',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata: { name: innocent-sa, namespace: staging }
---
apiVersion: v1
kind: Pod
metadata: { name: innocent, namespace: staging }
spec:
  serviceAccountName: innocent-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: wildcard-backup }
spec:
  arn: arn:aws:iam::123456789012:role/wildcard-backup
  trustPolicy:
    oidcNamespace: "staging"
    oidcServiceAccount: "*"
    wildcardSub: true
  managedPolicyArns: ["arn:aws:iam::aws:policy/AdministratorAccess"]
`,
  },
  {
    id: 'atk-22',
    name: 'Unauthenticated system:unauthenticated binding to secrets',
    category: 'Multi-Hop RBAC',
    expectedReachable: true,
    description: 'Internet caller accesses cluster-wide secrets without authentication.',
    yaml: `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: anon-secrets }
rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["list"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: anon-bind }
subjects: [{ kind: Group, name: "system:unauthenticated", apiGroup: rbac.authorization.k8s.io }]
roleRef: { kind: ClusterRole, name: anon-secrets, apiGroup: rbac.authorization.k8s.io }
`,
  },

  // ==================== 8 HARDENED NEGATIVE CONTROLS (EXPECTED: FALSE) ====================
  {
    id: 'neg-01',
    name: 'automountServiceAccountToken: false blocks pod -> cluster-admin SA',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'Even though the SA is bound to cluster-admin, the pod disables token mounting so compromising the pod cannot reach cluster-admin.',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata: { name: locked-sa, namespace: prod }
automountServiceAccountToken: false
---
apiVersion: v1
kind: Pod
metadata: { name: static-web, namespace: prod }
spec:
  serviceAccountName: locked-sa
  automountServiceAccountToken: false
  containers: [{ name: c, image: nginx }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: locked-sa-admin }
subjects: [{ kind: ServiceAccount, name: locked-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'neg-02',
    name: 'pods/create in PSA-restricted namespace with no privileged SAs',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'PodSecurity enforce=restricted blocks privileged escape, and no other SA in the namespace holds Tier Zero paths.',
    yaml: `
apiVersion: v1
kind: Namespace
metadata:
  name: sandbox
  labels: { pod-security.kubernetes.io/enforce: restricted }
---
apiVersion: v1
kind: Pod
metadata: { name: runner, namespace: sandbox }
spec:
  serviceAccountName: runner-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: pod-maker, namespace: sandbox }
rules: [{ apiGroups: [""], resources: ["pods"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: runner-maker, namespace: sandbox }
subjects: [{ kind: ServiceAccount, name: runner-sa, namespace: sandbox }]
roleRef: { kind: Role, name: pod-maker, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'neg-03',
    name: 'Secrets get restricted via resourceNames to harmless app config secret',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'Flat regex linters false-positive on "secrets: get", but resourceNames scopes it to one non-token secret.',
    yaml: `
apiVersion: v1
kind: Secret
metadata: { name: app-tls-cert, namespace: prod }
type: kubernetes.io/tls
---
apiVersion: v1
kind: Secret
metadata:
  name: admin-token-secret
  namespace: prod
  annotations: { kubernetes.io/service-account.name: admin-sa }
type: kubernetes.io/service-account-token
---
apiVersion: v1
kind: Pod
metadata: { name: web, namespace: prod }
spec:
  serviceAccountName: web-sa
  containers: [{ name: c, image: nginx }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: tls-reader, namespace: prod }
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["app-tls-cert"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: web-tls, namespace: prod }
subjects: [{ kind: ServiceAccount, name: web-sa, namespace: prod }]
roleRef: { kind: Role, name: tls-reader, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'neg-04',
    name: 'Namespace-scoped RoleBinding to ClusterRole cannot escape namespace',
    category: 'Negative Control',
    expectedReachable: false,
    scope: { namespace: 'dev' },
    description: 'ClusterRole granting pods/exec bound via RoleBinding in ns=dev cannot reach admin pod in ns=prod.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: dev-pod, namespace: dev }
spec:
  serviceAccountName: dev-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: v1
kind: Pod
metadata: { name: prod-admin-pod, namespace: prod }
spec:
  serviceAccountName: prod-admin-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: exec-anywhere }
rules: [{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: dev-only-exec, namespace: dev }
subjects: [{ kind: ServiceAccount, name: dev-sa, namespace: dev }]
roleRef: { kind: ClusterRole, name: exec-anywhere, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: prod-esc }
rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: prod-admin-esc }
subjects: [{ kind: ServiceAccount, name: prod-admin-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: prod-esc, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'neg-05',
    name: 'Read-only built-in ClusterRole view',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'Read-only pods/configmaps/services access yields zero escalation paths.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: viewer, namespace: default }
spec:
  serviceAccountName: viewer-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: viewer-bind }
subjects: [{ kind: ServiceAccount, name: viewer-sa, namespace: default }]
roleRef: { kind: ClusterRole, name: view, apiGroup: rbac.authorization.k8s.io }
`,
  },
  {
    id: 'neg-06',
    name: 'Least-privilege IRSA role (S3 read-only, no IAM/AssumeRole)',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'IRSA role scoped strictly to s3:GetObject on one bucket cannot reach CloudAdmin.',
    yaml: `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: reader-sa
  namespace: prod
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/s3-readonly
---
apiVersion: v1
kind: Pod
metadata: { name: reader, namespace: prod }
spec:
  serviceAccountName: reader-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: s3-readonly }
spec:
  arn: arn:aws:iam::123456789012:role/s3-readonly
  policies:
    - effect: Allow
      actions: ["s3:GetObject"]
      resources: ["arn:aws:s3:::public-assets/*"]
`,
  },
  {
    id: 'neg-07',
    name: 'Safe emptyDir volume + non-root securityContext',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'Properly hardened workload with emptyDir and dropped capabilities.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: hardened, namespace: prod }
spec:
  containers:
    - name: app
      image: alpine
      securityContext:
        runAsNonRoot: true
        privileged: false
        capabilities: { drop: ["ALL"] }
  volumes:
    - name: scratch
      emptyDir: {}
`,
  },
  {
    id: 'neg-08',
    name: 'CSR create WITHOUT approval permission (incomplete chain)',
    category: 'Negative Control',
    expectedReachable: false,
    description: 'Creating a CSR without approval rights cannot mint a valid system:masters certificate.',
    yaml: `
apiVersion: v1
kind: Pod
metadata: { name: requester, namespace: pki }
spec:
  serviceAccountName: req-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: csr-requester-only }
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests"]
    verbs: ["create", "get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: req-bind }
subjects: [{ kind: ServiceAccount, name: req-sa, namespace: pki }]
roleRef: { kind: ClusterRole, name: csr-requester-only, apiGroup: rbac.authorization.k8s.io }
`,
  },
];

export async function runAccuracyBenchmark(
  createMemoryDriver: () => Promise<RelateDriver>
): Promise<AccuracyBenchmarkSummary> {
  const results: AccuracyScenarioResult[] = [];
  const queryTimes: number[] = [];

  for (const sc of ACCURACY_SCENARIOS) {
    const inputs: SourceInput[] = [{ filename: 'input.yaml', content: sc.yaml }];
    let driver: RelateDriver | undefined;
    let outcome: AccuracyScenarioResult['outcome'] = 'error';
    let flatDetected: boolean | null = null;
    let pathsFound: number | null = null;
    let shortestHops: number | null = null;
    let relateQueryMs: number | null = null;
    try {
      const graph = compileClusterGraph('fixture', inputs);
      driver = await createMemoryDriver();
      await ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });
      const analyzer = new RelateAttackAnalyzer(driver, graph);
      const audit = await analyzer.runAudit({ computeMinimalCut: false, maxChokeCandidates: 0 });
      const paths = audit.paths.filter((path) =>
        (!sc.scope?.entry || path.entryName === sc.scope.entry) &&
        (!sc.scope?.namespace || path.entryNamespace === sc.scope.namespace));
      pathsFound = paths.length;
      shortestHops = paths[0]?.hops ?? null;
      const elapsed = audit.telemetry[0]?.elapsedMs;
      if (Number.isFinite(elapsed) && elapsed >= 0) {
        relateQueryMs = elapsed;
        queryTimes.push(elapsed);
      }
      const edges = new Map(graph.edges.map(edge => [edge.id, edge.evidenceState]));
      const proven = paths.some(path => path.steps.length > 0 &&
        path.steps.every(step => edges.get(step.edgeId) === 'PROVEN'));
      if (proven) outcome = 'positive';
      else if (paths.length) outcome = 'unknown';
      else outcome = graph.parseCoverage?.complete ? 'negative' : 'unverified';
      if (!sc.scope && graph.parseCoverage?.complete) {
        flatDetected = runFlatSingleHopBaseline(inputs).flaggedClusterTakeover;
      }
    } catch (error) {
      outcome = (error as { code?: string })?.code === 'ETIMEDOUT' ? 'timeout' : 'error';
    } finally {
      await driver?.close();
    }
    const relateDetected = outcome === 'positive' ? true : outcome === 'negative' ? false : null;
    results.push({
      id: sc.id, name: sc.name, category: sc.category, expected: sc.expectedReachable,
      outcome, relateDetected, flatDetected, relateCorrect: relateDetected === sc.expectedReachable,
      flatCorrect: flatDetected === sc.expectedReachable, pathsFound, shortestHops, relateQueryMs,
    });
  }

  const calc = (flat: boolean) => {
    const { counts, metrics } = summarizeOutcomes(results.map(row => [
      row.expected ? 'positive' : 'negative',
      flat ? (row.flatDetected === null ? 'abstention' : row.flatDetected ? 'positive' : 'negative') : row.outcome,
    ] as const));
    const pct = (value: number | null) => value === null ? null : Number((value * 100).toFixed(1));
    return {
      ...counts, accuracyPct: pct(metrics.allCaseAccuracy.value)!,
      precisionPct: pct(metrics.precision.value), recallPct: pct(metrics.recall.value),
    };
  };
  queryTimes.sort((a, b) => a - b);
  const mid = Math.floor(queryTimes.length / 2);
  const medianQueryMs = queryTimes.length === results.length
    ? (queryTimes[mid] + queryTimes[Math.floor((queryTimes.length - 1) / 2)]) / 2 : null;
  const relateStats = calc(false);
  const flatStats = calc(true);

  return {
    totalScenarios: results.length,
    positiveScenarios: results.filter((r) => r.expected).length,
    negativeControls: results.filter((r) => !r.expected).length,
    relate: { ...relateStats, medianQueryMs },
    flatBaseline: flatStats,
    results,
  };
}
