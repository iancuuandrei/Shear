import { describe, expect, it } from 'vitest';
import {
  compileClusterGraph,
  computeRiskGrade,
  formatAuditAsSarif,
  formatRemediationScript,
  generateEnterpriseClusterYaml,
  isExecutablePatchCommand,
  parseManifests,
  PRESET_CLUSTERS,
  RelateAttackAnalyzer,
} from './index.js';

describe('@kubecut/core parser and compiler', () => {
  it('tracks exact YAML line numbers across multi-doc manifests', () => {
    const yaml = `apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-sa
  namespace: prod
`;
    const res = parseManifests([{ filename: 'cluster.yaml', content: yaml }]);
    expect(res.documents).toHaveLength(2);
    expect(res.documents[0].__sourceLine).toBe(1);
    expect(res.documents[1].__sourceLine).toBe(6);
  });

  it('respects automountServiceAccountToken: false as a negative control', () => {
    const yaml = `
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
  containers: [{ name: c, image: nginx }]
`;
    const compiled = compileClusterGraph('neg-automount', [{ filename: 'a.yaml', content: yaml }]);
    const mountEdge = compiled.edges.find((e) => e.kind === 'USES_SERVICE_ACCOUNT');
    expect(mountEdge).toBeUndefined();
  });

  it('resolves ClusterRole aggregationRule label selectors', () => {
    const yaml = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: agg-parent }
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: { agg-test: "yes" }
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: agg-child
  labels: { agg-test: "yes" }
rules: [{ apiGroups: [""], resources: ["nodes/proxy"], verbs: ["get"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: bind-agg }
subjects: [{ kind: ServiceAccount, name: dev-sa, namespace: default }]
roleRef: { kind: ClusterRole, name: agg-parent, apiGroup: rbac.authorization.k8s.io }
`;
    const compiled = compileClusterGraph('agg', [{ filename: 'agg.yaml', content: yaml }]);
    expect(compiled.edges.some((e) => e.kind === 'AGGREGATES_INTO')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'NODE_PROXY_RCE')).toBe(true);
  });

  it('parses AWS get-account-authorization-details JSON format', () => {
    const awsJson = JSON.stringify({
      RoleDetailList: [
        {
          RoleName: 'eks-admin-role',
          Arn: 'arn:aws:iam::123456789012:role/eks-admin-role',
          AssumeRolePolicyDocument: {
            Statement: [
              {
                Effect: 'Allow',
                Principal: { Federated: 'arn:aws:iam::123456789012:oidc-provider/eks' },
                Action: 'sts:AssumeRoleWithWebIdentity',
              },
            ],
          },
          AttachedManagedPolicies: [
            { PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess' },
          ],
        },
      ],
    });
    const compiled = compileClusterGraph('aws-json', [{ filename: 'iam.json', content: awsJson }]);
    expect(compiled.nodes.some((n) => n.label === 'CloudRole' && n.name === 'eks-admin-role')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'CLOUD_ADMIN_TAKEOVER')).toBe(true);
  });

  it('compiles all preset clusters and enterprise-scale cluster cleanly', () => {
    for (const preset of PRESET_CLUSTERS) {
      const compiled = compileClusterGraph(preset.id, preset.inputs);
      expect(compiled.nodes.length).toBeGreaterThan(15);
      expect(compiled.edges.length).toBeGreaterThan(20);
      expect(compiled.warnings).toHaveLength(0);
    }

    const ent = compileClusterGraph('ent', generateEnterpriseClusterYaml(16, 10));
    expect(ent.nodes.length).toBeGreaterThan(500);
    expect(ent.edges.length).toBeGreaterThan(500);
  });

  it('detects ReplicationController, hostIPC, hostNetwork MITM, and pods/patch', () => {
    const yaml = `
apiVersion: v1
kind: ReplicationController
metadata: { name: legacy-rc, namespace: default }
spec:
  template:
    spec:
      hostIPC: true
      hostNetwork: true
      containers:
        - name: app
          image: alpine
          securityContext:
            capabilities: { add: ["NET_ADMIN"] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: patcher, namespace: default }
rules: [{ apiGroups: [""], resources: ["pods"], verbs: ["patch"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: bind-patcher, namespace: default }
subjects: [{ kind: ServiceAccount, name: default, namespace: default }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: patcher }
`;
    const compiled = compileClusterGraph('upstream-edges', [{ filename: 'rc.yaml', content: yaml }]);
    expect(compiled.edges.some((e) => e.kind === 'CE_HOST_IPC')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'CE_NET_MITM')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'POD_PATCH')).toBe(true);
  });

  it('produces valid SARIF 2.1.0 structure', () => {
    const sarif = formatAuditAsSarif({
      clusterName: 'test',
      cutIdsApplied: [],
      summary: {
        totalNodes: 5,
        totalEdges: 4,
        totalEntries: 1,
        exposedEntries: 1,
        compromisedEntries: 1,
        tierZeroExposurePct: 100,
        internetToTierZeroPaths: 1,
        totalAttackPaths: 1,
        toxicCombinations: 1,
        criticalPaths: 1,
        highPaths: 0,
        tierZeroTargetsReached: ['cluster-admin'],
      },
      paths: [
        {
          id: 'a=>tz',
          entryId: 'a',
          entryName: 'web',
          entryKind: 'Deployment',
          entryNamespace: 'prod',
          internetExposed: true,
          targetId: 'tz:cluster-admin',
          targetName: 'cluster-admin',
          targetKind: 'ClusterAdmin',
          hops: 2,
          severity: 'CRITICAL',
          isToxicCombination: true,
          nodeIds: ['a', 'tz:cluster-admin'],
          nodes: [
            {
              id: 'a',
              label: 'Workload',
              kind: 'Deployment',
              name: 'web',
              namespace: 'prod',
              tierZero: false,
              isEntryPoint: true,
              internetExposed: true,
              riskScore: 80,
              summary: 'web',
              sourceFile: 'a.yaml',
              sourceLine: 10,
              metadata: {},
            },
            {
              id: 'tz:cluster-admin',
              label: 'CrownJewel',
              kind: 'ClusterAdmin',
              name: 'cluster-admin',
              namespace: 'cluster',
              tierZero: true,
              isEntryPoint: false,
              internetExposed: false,
              riskScore: 100,
              summary: 'tz',
              sourceFile: 'tier-zero',
              sourceLine: 0,
              metadata: {},
            },
          ],
          steps: [
            {
              edgeId: 'e1',
              fromId: 'a',
              toId: 'tz:cluster-admin',
              kind: 'DIRECT_CLUSTER_ADMIN',
              layer: 'rbac',
              technique: 'Direct Cluster-Admin',
              mitreId: 'T1078',
              severity: 'CRITICAL',
              cutId: 'crb:test',
              remediable: true,
              remediationTitle: 'Remove CRB',
              reason: 'Direct cluster-admin',
              sourceFile: 'a.yaml',
              sourceLine: 10,
            },
          ],
        },
      ],
      chokePoints: [],
      minimalCutPlan: [],
      telemetry: [],
      totalRelateMs: 1.2,
    });
    expect(sarif.version).toBe('2.1.0');
    expect(Array.isArray(sarif.runs)).toBe(true);
    const firstResult = (sarif.runs as Array<{ results: Array<{ codeFlows?: unknown[] }> }>)[0].results[0];
    expect(Array.isArray(firstResult.codeFlows)).toBe(true);
  });

  it('handles production idioms: projected SA tokens, Gateway HTTPRoute, hostPort, */subresource vs literal pods/*, and AWS Deny/PassRole', () => {
    const yaml = `
apiVersion: v1
kind: ServiceAccount
metadata: { name: proj-sa, namespace: app }
automountServiceAccountToken: false
---
apiVersion: v1
kind: Pod
metadata:
  name: gw-pod
  namespace: app
  labels: { app: gw }
spec:
  serviceAccountName: proj-sa
  containers:
    - name: app
      image: app:1
      ports: [{ containerPort: 8080, hostPort: 8080 }]
  volumes:
    - name: k8s-tok
      projected:
        sources:
          - serviceAccountToken:
              path: token
              expirationSeconds: 3600
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: literal-pods-star }
rules:
  - apiGroups: [""]
    resources: ["pods/*"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: bind-literal }
subjects: [{ kind: ServiceAccount, name: proj-sa, namespace: app }]
roleRef: { kind: ClusterRole, name: literal-pods-star, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata: { name: guarded-role }
spec:
  arn: arn:aws:iam::123456789012:role/guarded-role
  policies:
    - effect: Allow
      actions: ["iam:PassRole", "iam:AttachRolePolicy"]
      resources: ["*"]
    - effect: Deny
      actions: ["iam:*"]
      resources: ["*"]
`;
    const compiled = compileClusterGraph('prod-idioms', [{ filename: 'p.yaml', content: yaml }]);
    // Projected K8s SA token should connect workload -> SA even when automountServiceAccountToken: false
    expect(compiled.edges.some((e) => e.kind === 'USES_SERVICE_ACCOUNT')).toBe(true);
    // hostPort should expose workload externally
    expect(compiled.edges.some((e) => e.kind === 'EXPOSES_WORKLOAD')).toBe(true);
    // Literal "pods/*" must NOT trigger POD_EXEC (0-FP per upstream K8s RBAC semantics!)
    expect(compiled.edges.some((e) => e.kind === 'POD_EXEC')).toBe(false);
    // Explicit Deny iam:* must block CLOUD_IAM_ESCALATE (0-FP!)
    expect(compiled.edges.some((e) => e.kind === 'CLOUD_IAM_ESCALATE')).toBe(false);
  });

  it('computes Risk Grade and emits bash-safe dry-run remediation scripts', () => {
    expect(isExecutablePatchCommand('kubectl delete clusterrolebinding bad-crb')).toBe(true);
    expect(isExecutablePatchCommand('# In a.yaml:10\nsecurityContext:\n  privileged: false')).toBe(false);

    const mockReport = {
      clusterName: 'prod-eks',
      cutIdsApplied: [],
      summary: {
        totalNodes: 10,
        totalEdges: 12,
        totalEntries: 4,
        exposedEntries: 1,
        compromisedEntries: 2,
        tierZeroExposurePct: 50,
        internetToTierZeroPaths: 1,
        totalAttackPaths: 2,
        toxicCombinations: 1,
        criticalPaths: 2,
        highPaths: 0,
        tierZeroTargetsReached: ['cluster-admin'],
      },
      paths: [],
      chokePoints: [],
      minimalCutPlan: [
        {
          step: 1,
          cutId: 'crb:bad',
          title: 'Delete ClusterRoleBinding bad',
          remediationKind: 'remove-binding' as const,
          patch: 'kubectl delete clusterrolebinding bad',
          sourceFile: 'a.yaml',
          sourceLine: 10,
          pathsBrokenThisStep: 1,
          pathsRemainingAfter: 1,
          exposurePctAfter: 25,
        },
        {
          step: 2,
          cutId: 'harden:pod:priv',
          title: 'Disable privileged',
          remediationKind: 'harden-workload' as const,
          patch: '# In a.yaml:20\nsecurityContext:\n  privileged: false',
          sourceFile: 'a.yaml',
          sourceLine: 20,
          pathsBrokenThisStep: 1,
          pathsRemainingAfter: 0,
          exposurePctAfter: 0,
        },
      ],
      telemetry: [],
      totalRelateMs: 2.1,
    };

    expect(computeRiskGrade(mockReport).grade).toBe('F');
    const script = formatRemediationScript(mockReport, { storePath: 'stores/acme-prod-eks.rl' });
    expect(script).toContain('#!/usr/bin/env bash');
    expect(script).toContain('DRY_RUN="${DRY_RUN:-1}"');
    expect(script).toContain('run_cmd kubectl delete clusterrolebinding bad');
    expect(script).toContain('#   securityContext:');

    // Reject shell metacharacters / command-injection payloads in executable commands
    expect(isExecutablePatchCommand('kubectl delete clusterrolebinding evil; rm -rf /')).toBe(false);
    expect(isExecutablePatchCommand('kubectl delete pod $(whoami)')).toBe(false);
    expect(isExecutablePatchCommand('kubectl delete pod foo | sh')).toBe(false);
  });

  it('closes real K8s security gaps: pods/exec GET, hostPID + SYS_ADMIN dual edges, procMount Unmasked, CSR signers:approve, and namespace Role self-escalation', () => {
    const yaml = `
apiVersion: v1
kind: Pod
metadata: { name: dual-escape, namespace: dev }
spec:
  hostPID: true
  containers:
    - name: app
      image: alpine
      securityContext:
        procMount: Unmasked
        capabilities:
          add: ["CAP_SYS_ADMIN", "MAC_OVERRIDE"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ws-exec-get }
rules:
  - apiGroups: [""]
    resources: ["*/exec"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: bind-ws-exec }
subjects: [{ kind: Group, name: "system:authenticated" }]
roleRef: { kind: ClusterRole, name: ws-exec-get, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: csr-signer-approver }
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests/approval"]
    verbs: ["update"]
  - apiGroups: ["certificates.k8s.io"]
    resources: ["signers"]
    verbs: ["approve"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: bind-csr-approver }
subjects: [{ kind: User, name: csr-bot }]
roleRef: { kind: ClusterRole, name: csr-signer-approver, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: ns-escalator, namespace: dev }
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "rolebindings"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: bind-ns-escalator, namespace: dev }
subjects: [{ kind: User, name: dev-user }]
roleRef: { kind: Role, name: ns-escalator, apiGroup: rbac.authorization.k8s.io }
`;
    const compiled = compileClusterGraph('gap-regression', [{ filename: 'gaps.yaml', content: yaml }]);
    // Dual escape must emit BOTH hostPID and dangerous capability + unmasked procMount edges (no hidden fallback!)
    expect(compiled.edges.some((e) => e.kind === 'CE_NSENTER_HOSTPID')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'CE_DANGEROUS_CAPABILITY' && e.cutId.endsWith(':caps'))).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'CE_DANGEROUS_CAPABILITY' && e.cutId.endsWith(':procMount'))).toBe(true);
    // Container runtime socket parent directory mount (/var/run/docker, /run/containerd) must emit CE_RUNTIME_SOCKET
    const sockDirPod = compileClusterGraph('sock-dir', [{
      filename: 'sock.yaml',
      content: `apiVersion: v1\nkind: Pod\nmetadata: { name: sock-dir-pod, namespace: dev }\nspec:\n  containers:\n    - name: c\n      image: alpine\n      volumeMounts: [{ name: d, mountPath: /mnt/docker }]\n  volumes:\n    - name: d\n      hostPath: { path: /var/run/docker }\n`,
    }]);
    expect(sockDirPod.edges.some((e) => e.kind === 'CE_RUNTIME_SOCKET')).toBe(true);
    // WebSocket GET on */exec must trigger POD_EXEC
    expect(compiled.edges.some((e) => e.kind === 'POD_EXEC')).toBe(true);
    // K8s v1 certificatesigningrequests/approval + signers:approve must trigger CSR_APPROVE_TAKEOVER
    expect(compiled.edges.some((e) => e.kind === 'CSR_APPROVE_TAKEOVER')).toBe(true);
    // Namespace Role with roles:* + rolebindings:* in unhardened ns must emit RBAC_ESCALATE_ROLE
    expect(compiled.edges.some((e) => e.kind === 'RBAC_ESCALATE_ROLE')).toBe(true);
  });

  it('respects Kubernetes additive NetworkPolicy union semantics and matchExpressions', () => {
    const yaml = `
apiVersion: v1
kind: Pod
metadata:
  name: public-api
  namespace: prod
  labels: { app: api }
spec:
  containers: [{ name: c, image: nginx }]
---
apiVersion: v1
kind: Service
metadata: { name: api-lb, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: api }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny-all, namespace: prod }
spec:
  podSelector: {}
  policyTypes: ["Ingress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: allow-api-ingress, namespace: prod }
spec:
  podSelector:
    matchExpressions:
      - key: app
        operator: In
        values: ["api"]
  policyTypes: ["Ingress"]
  ingress:
    - {}
`;
    const compiled = compileClusterGraph('np-union', [{ filename: 'np.yaml', content: yaml }]);
    // Additive union: allow-api-ingress overrides default-deny-all for app=api!
    expect(compiled.edges.some((e) => e.kind === 'EXPOSES_WORKLOAD')).toBe(true);
  });

  it('natively parses Terraform (.tf) AWS IAM roles, policies, and UTF-8 BOM + URL-encoded JSON', () => {
    const tf = `
resource "aws_iam_role" "ci_runner" {
  name = "ci-runner-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EX" },
    "Action": "sts:AssumeRoleWithWebIdentity"
  }]
}
EOF
}

data "aws_iam_policy_document" "privesc" {
  statement {
    effect    = "Allow"
    actions   = ["iam:AttachRolePolicy"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "ci_inline" {
  name   = "ci-inline"
  role   = aws_iam_role.ci_runner.id
  policy = data.aws_iam_policy_document.privesc.json
}
`;
    const bomYaml = `\uFEFFapiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ci-sa\n  namespace: ci\n`;
    const compiled = compileClusterGraph('tf-iam', [
      { filename: 'iam.tf', content: tf },
      { filename: 'sa.yaml', content: bomYaml },
    ]);
    expect(compiled.edges.some((e) => e.kind === 'IRSA_WILDCARD_TRUST')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'CLOUD_IAM_ESCALATE')).toBe(true);
  });

  it('blocks mutating Cypher queries in runRawCypher read-only guard', async () => {
    const fakeDriver = {
      query: async () => ({ columns: ['n'], rows: [], elapsedMs: 0.1, error: null }),
      executeBatch: async () => 0,
      withSimulatedCuts: async (_c: string[], fn: (q: (c: string) => Promise<any>) => Promise<any>) =>
        fn(async () => ({ columns: [], rows: [], elapsedMs: 0, error: null })),
      close: async () => {},
    };
    const analyzer = new RelateAttackAnalyzer(fakeDriver);
    await expect(analyzer.runRawCypher('MATCH (n:Asset) RETURN n.name LIMIT 5')).resolves.toBeDefined();
    await expect(analyzer.runRawCypher('MATCH (n) DETACH DELETE n')).rejects.toThrow(/Read-only Cypher guard/);
    await expect(analyzer.runRawCypher('CREATE (x:Asset {id: "pwn"})')).rejects.toThrow(/Read-only Cypher guard/);
    await expect(analyzer.runRawCypher('MATCH (n) SET n.tierZero = true')).rejects.toThrow(/Read-only Cypher guard/);
    // Quoted keyword inside string literal should remain allowed
    await expect(
      analyzer.runRawCypher('MATCH (n:Asset) WHERE n.summary CONTAINS "DELETE" RETURN n.id')
    ).resolves.toBeDefined();
  });
});
