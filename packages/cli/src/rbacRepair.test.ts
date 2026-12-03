import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runRbacRepair, verifyRbacRepair } from './rbacRepair.js';

const root = fileURLToPath(new URL('../../../examples/rbac-repair/', import.meta.url));
const original = readFileSync(join(root, 'access.yaml'), 'utf8');
const contract = readFileSync(join(root, 'contract.json'), 'utf8');

describe('RBAC repair of authored, namespaced manifests', () => {
  let dir: string, source: string, policy: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'shear-rbac-'));
    source = join(dir, 'source.yaml');
    policy = join(dir, 'contract.json');
    writeFileSync(source, original);
    writeFileSync(policy, contract);
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('preserves the required read, edits owning source, and verifies on a second invocation', () => {
    const b = runRbacRepair(source, policy);
    expect(b.plan).toMatchObject({ status: 'optimal', cost: 3, selectedCutIds: ['remove-update-grant'] });
    expect(b.patchedSource?.match(/# Role owned/g)).toHaveLength(1);
    expect(b.patchedSource?.split('---')[1]).toBe(original.split('---')[1]);
    expect(b.patchedSource).not.toContain('update');
    expect(readFileSync(source, 'utf8')).toBe(original);
    expect(verifyRbacRepair(source, policy, JSON.parse(JSON.stringify(b))).valid).toBe(true);
    expect(verifyRbacRepair(source, policy, { ...b, patchedSource: original }).valid).toBe(false);
    writeFileSync(policy, contract + '\n');
    expect(verifyRbacRepair(source, policy, b).valid).toBe(false);
    writeFileSync(policy, contract);
    writeFileSync(source, original + '# a new revision\n');
    expect(verifyRbacRepair(source, policy, b).valid).toBe(false);
  });

  it('picks the less expensive binding deletion when the protected request is removed', () => {
    const spec = JSON.parse(contract);
    spec.required = [];
    writeFileSync(policy, JSON.stringify(spec));
    const b = runRbacRepair(source, policy);
    expect(b.plan).toMatchObject({ status: 'optimal', cost: 1, selectedCutIds: ['unbind-release-bot'] });
    expect(b.patchedSource?.split('---')[0]).toBe(original.split('---')[0]);
    expect(b.patchedSource).not.toContain('name: release-bot');
    expect(verifyRbacRepair(source, policy, b).valid).toBe(true);
  });

  it('rejects unmodeled role references, group subjects, duplicate objects and scope expansion', () => {
    for (const invalid of [
      original.replace(/  kind: Role(\r?\n)/, '  kind: ClusterRole$1'),
      original.replace('kind: ServiceAccount', 'kind: Group'),
      original.replace(/  name: release-config(\r?\n)subjects:/, '  name: missing-role$1subjects:'),
      original + '---\n' + original,
    ]) {
      writeFileSync(source, invalid);
      expect(() => runRbacRepair(source, policy)).toThrow();
    }
    writeFileSync(source, original);
    const spec = JSON.parse(contract);
    spec.scope = 'entire-cluster';
    writeFileSync(policy, JSON.stringify(spec));
    expect(() => runRbacRepair(source, policy)).toThrow();
  });

  it('recognizes immutable parallel grants and a required request absent in the original', () => {
    const immutable = original
      .replaceAll('release-config', 'uneditable')
      .replaceAll('release-operators', 'uneditable-binding');
    writeFileSync(source, original + '---\n' + immutable);
    const noPlan = runRbacRepair(source, policy);
    expect(noPlan.plan.status).toBe('infeasible');
    expect(noPlan.patchedSource).toBeNull();
    expect(verifyRbacRepair(source, policy, noPlan).valid).toBe(true);
    writeFileSync(source, original);
    const spec = JSON.parse(contract);
    spec.required[0].name = 'another-configmap';
    writeFileSync(policy, JSON.stringify(spec));
    expect(runRbacRepair(source, policy).plan.status).toBe('infeasible');
  });

  it('returns a replayable budget exit and preserves byte-identical source for an already satisfied contract', () => {
    const bounded = runRbacRepair(source, policy, { timeBudgetMs: 0 });
    expect(bounded.plan.status).toBe('budget');
    expect(bounded.patchedSource).toBeNull();
    expect(verifyRbacRepair(source, policy, bounded).valid).toBe(true);
    const spec = JSON.parse(contract);
    spec.forbidden[0].name = 'other';
    writeFileSync(policy, JSON.stringify(spec));
    const empty = runRbacRepair(source, policy);
    expect(empty.plan).toMatchObject({ status: 'optimal', cost: 0, selectedCutIds: [] });
    expect(empty.patchedSource).toBe(original);
  });

  it('protects wildcard-covered names including a fresh OTHER even when one sentinel-like name survives an edit', () => {
    const [role, binding] = parseAllDocuments(original).map((doc) => doc.toJS());
    delete role.rules[1].resourceNames;
    role.rules.push({ ...role.rules[1], resourceNames: ['shear-other', 'shear-other-1'] });
    writeFileSync(source, [role, binding].map((d) => JSON.stringify(d)).join('\n---\n'));
    const spec = JSON.parse(contract);
    expect(runRbacRepair(source, policy).plan.status).toBe('optimal');
    spec.preserveOtherSupportedAccess = true;
    writeFileSync(policy, JSON.stringify(spec));
    const result = runRbacRepair(source, policy);
    expect(result.plan.status).toBe('infeasible');
    expect(verifyRbacRepair(source, policy, result).valid).toBe(true);
  });

  it('selects the higher-cost subject edit to preserve another identity sharing the same role', () => {
    const [role, binding] = parseAllDocuments(original).map((doc) => doc.toJS());
    const readRole = { ...role, metadata: { ...role.metadata, name: 'read-only' }, rules: [role.rules[0]] };
    const readBinding = {
      ...binding,
      metadata: { ...binding.metadata, name: 'independent-read' },
      roleRef: { ...binding.roleRef, name: 'read-only' },
    };
    binding.subjects = [...binding.subjects, { ...binding.subjects[0], name: 'restore-bot' }];
    writeFileSync(
      source,
      [role, binding, readRole, readBinding].map((d) => JSON.stringify(d)).join('\n---\n')
    );
    const spec = JSON.parse(contract);
    spec.required = [];
    spec.edits[0].cost = 7;
    spec.edits[1].cost = 1;
    writeFileSync(policy, JSON.stringify(spec));
    expect(runRbacRepair(source, policy).plan.selectedCutIds).toEqual(['remove-update-grant']);
    spec.preserveOtherSupportedAccess = true;
    writeFileSync(policy, JSON.stringify(spec));
    const protectedResult = runRbacRepair(source, policy);
    expect(protectedResult.plan).toMatchObject({
      status: 'optimal',
      cost: 7,
      selectedCutIds: ['unbind-release-bot'],
    });
    expect(verifyRbacRepair(source, policy, protectedResult).valid).toBe(true);
  });
});

describe('Full Kubernetes RBAC & mixed-manifest repair (supplied-kubernetes-rbac)', () => {
  let dir: string, source: string, policy: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'shear-k8s-rbac-'));
    source = join(dir, 'bundle.yaml');
    policy = join(dir, 'contract.json');
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const mixedManifest = `# Platform release bundle
apiVersion: v1
kind: Namespace
metadata:
  name: payments
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-api
  namespace: payments
spec:
  replicas: 2
  selector:
    matchLabels:
      app: billing-api
  template:
    metadata:
      labels:
        app: billing-api
    spec:
      serviceAccountName: release-bot
      containers:
        - name: api
          image: ghcr.io/acme/billing:1.4.2
---
# Cluster-wide role with combined resources, subresource, and nonResourceURL
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform:release-runner
  creationTimestamp: null
rules:
  - apiGroups: [""]
    resources: [configmaps, secrets]
    verbs: [get, update]
  - apiGroups: [""]
    resources: [pods/exec]
    verbs: [create]
  - nonResourceURLs: ["/metrics", "/livez/*"]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: platform:release-runner
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform:release-runner
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: payments:local-secrets
  namespace: payments
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments:local-secrets
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: payments:local-secrets
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
---
`;

  it('passes through non-RBAC docs byte-for-byte, cuts shadowed ClusterRole + Role, and uses remove-rule-resource', () => {
    writeFileSync(source, mixedManifest);
    const spec = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: [
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'secrets',
          verb: 'update',
          name: 'db-creds',
        },
      ],
      required: [
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'configmaps',
          verb: 'update',
          name: 'release-info',
        },
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'secrets',
          verb: 'get',
          name: 'db-creds',
        },
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'pods/exec',
          verb: 'create',
          name: 'billing-0',
        },
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          nonResourceURL: '/livez/ping',
          verb: 'get',
        },
      ],
    };
    writeFileSync(policy, JSON.stringify(spec));
    const b = runRbacRepair(source, policy);
    // Must remove `secrets` from ClusterRole rule 0 (cost 1, keeping `update configmaps`!)
    // AND remove `update` from Role payments:local-secrets rule 0 (cost 1, keeping `get secrets`!).
    expect(b.scope).toBe('supplied-kubernetes-rbac');
    expect(b.plan.status).toBe('optimal');
    expect(b.plan.cost).toBe(2);
    expect(b.plan.selectedCutIds?.map((id) => JSON.parse(id)[0]).sort()).toEqual(['resource', 'verb']);
    expect(verifyRbacRepair(source, policy, JSON.parse(JSON.stringify(b))).valid).toBe(true);

    // Verify Namespace, Deployment, and trailing empty doc are byte-for-byte unchanged.
    const origDocs = parseAllDocuments(mixedManifest, { uniqueKeys: true });
    const newDocs = parseAllDocuments(b.patchedSource!, { uniqueKeys: true });
    expect(newDocs.length).toBe(origDocs.length);
    const origStarts = origDocs.map((_, i) => (i === 0 ? 0 : origDocs[i - 1].range![2]));
    const newStarts = newDocs.map((_, i) => (i === 0 ? 0 : newDocs[i - 1].range![2]));
    for (const idx of [0, 1, 6]) {
      expect(b.patchedSource!.slice(newStarts[idx], newStarts[idx + 1])).toBe(
        mixedManifest.slice(origStarts[idx], origStarts[idx + 1])
      );
    }
  });

  it('enforces RoleBinding -> ClusterRole namespace isolation and excludes nonResourceURLs from RoleBindings', () => {
    const manifest = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: tenant-reader
rules:
  - apiGroups: [""]
    resources: [pods, "*/status"]
    verbs: [get, list]
  - nonResourceURLs: ["/metrics"]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: payments-reader
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: tenant-reader
subjects:
  - kind: ServiceAccount
    name: observer
`;
    writeFileSync(source, manifest);
    // SA namespace defaults to binding namespace (`payments`), grants pods & deployments/status in `payments` only.
    const allowedInPayments = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: [
        // Should NOT be allowed in operations (already satisfied at cost 0)
        {
          serviceAccount: { namespace: 'payments', name: 'observer' },
          namespace: 'operations',
          apiGroup: '',
          resource: 'pods',
          verb: 'get',
          name: 'p1',
        },
        // Should NOT be allowed cluster-scoped
        {
          serviceAccount: { namespace: 'payments', name: 'observer' },
          namespace: '',
          apiGroup: '',
          resource: 'pods',
          verb: 'list',
          name: '',
        },
        // nonResourceURLs on a ClusterRole bound via RoleBinding must NOT be granted!
        {
          serviceAccount: { namespace: 'payments', name: 'observer' },
          nonResourceURL: '/metrics',
          verb: 'get',
        },
        // `pods` rule must NOT grant `pods/exec`
        {
          serviceAccount: { namespace: 'payments', name: 'observer' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'pods/exec',
          verb: 'get',
          name: 'p1',
        },
      ],
      required: [
        {
          serviceAccount: { namespace: 'payments', name: 'observer' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'pods',
          verb: 'list',
          name: '',
        },
        {
          serviceAccount: { namespace: 'payments', name: 'observer' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'pods/status',
          verb: 'get',
          name: 'p1',
        },
      ],
      edits: [],
    };
    writeFileSync(policy, JSON.stringify(allowedInPayments));
    const res = runRbacRepair(source, policy);
    expect(res.plan).toMatchObject({ status: 'optimal', cost: 0, selectedCutIds: [] });
    expect(res.patchedSource).toBe(manifest);
    expect(verifyRbacRepair(source, policy, res).valid).toBe(true);
  });

  it('models ServiceAccount implicit Kubernetes groups and protects other callers under preserveOtherSupportedAccess', () => {
    const manifest = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: custom-crd-operator
rules:
  - apiGroups: ["argoproj.io"]
    resources: [rollouts, rollouts/status]
    verbs: [get, watch, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: all-auth-rollouts
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: custom-crd-operator
subjects:
  - kind: Group
    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
`;
    writeFileSync(source, manifest);
    // SA release-bot inherits Group system:authenticated in payments!
    // Forbid `update rollouts` for release-bot while preserving ALL other access across all API groups/resources/verbs/callers.
    const spec = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: [
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          namespace: 'payments',
          apiGroup: 'argoproj.io',
          resource: 'rollouts',
          verb: 'update',
          name: 'checkout',
        },
      ],
      required: [],
      preserveOtherSupportedAccess: true,
    };
    writeFileSync(policy, JSON.stringify(spec));
    // Any edit cutting `all-auth-rollouts` or `update` or `rollouts` also removes access for another SA/User or another rollout name -> infeasible!
    const rel = runRbacRepair(source, policy);
    expect(rel.plan.status).toBe('infeasible');
    expect(verifyRbacRepair(source, policy, rel).valid).toBe(true);

    // Without preserveOtherSupportedAccess, requiring `watch rollouts/status` for User alice picks `remove-rule-verb` (update, cost 1)
    // or `remove-rule-resource` (rollouts, cost 1), both preserving `watch rollouts/status` for alice!
    const targeted = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: spec.forbidden,
      required: [
        {
          subject: { kind: 'User', name: 'alice' },
          namespace: 'payments',
          apiGroup: 'argoproj.io',
          resource: 'rollouts/status',
          verb: 'watch',
          name: '',
        },
      ],
    };
    writeFileSync(policy, JSON.stringify(targeted));
    const ok = runRbacRepair(source, policy);
    expect(ok.plan.status).toBe('optimal');
    expect(ok.plan.cost).toBe(1);
    expect(verifyRbacRepair(source, policy, ok).valid).toBe(true);
  });

  it('protects arbitrary API groups/subresources under data-driven preserveOtherSupportedAccess by choosing surgical subject unlink', () => {
    const manifest = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: shared-lease-and-secret-ops
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: [leases]
    verbs: [get, watch]
  - apiGroups: [""]
    resources: [secrets]
    verbs: [update]
    resourceNames: [release-token]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: shared-ops
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: shared-lease-and-secret-ops
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
  - kind: ServiceAccount
    name: restore-bot
    namespace: operations
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: release-bot-leases
  namespace: payments
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: [leases]
    verbs: [get, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: release-bot-leases
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: release-bot-leases
subjects:
  - kind: ServiceAccount
    name: release-bot
    namespace: operations
`;
    writeFileSync(source, manifest);
    const spec = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: [
        {
          serviceAccount: { namespace: 'operations', name: 'release-bot' },
          namespace: 'payments',
          apiGroup: '',
          resource: 'secrets',
          verb: 'update',
          name: 'release-token',
        },
      ],
      required: [],
      preserveOtherSupportedAccess: true,
      editCosts: {
        'remove-rule-verb': 1,
        'remove-rule-resource': 1,
        'remove-role-rule': 2,
        'remove-binding-subject': 7,
      },
    };
    writeFileSync(policy, JSON.stringify(spec));
    // Editing the shared ClusterRole (cost 1 or 2) would break restore-bot's `update secrets/release-token`.
    // Unbinding release-bot from shared-ops (cost 7) preserves BOTH restore-bot's secret access AND release-bot's
    // `coordination.k8s.io/leases` get+watch via the independent RoleBinding!
    const res = runRbacRepair(source, policy);
    expect(res.plan.status).toBe('optimal');
    expect(res.plan.cost).toBe(7);
    expect(res.plan.selectedCutIds?.map((id) => JSON.parse(id)[0])).toEqual(['subject']);
    expect(verifyRbacRepair(source, policy, res).valid).toBe(true);
  });

  it('supports defaultNamespace for kubectl -n manifests and fails closed on aggregationRule, unresolved roles, and List wrappers', () => {
    const noNs = `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-reader
rules:
  - apiGroups: [""]
    resources: [configmaps]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: app-reader
subjects:
  - kind: ServiceAccount
    name: app
`;
    writeFileSync(source, noNs);
    const baseSpec = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: [
        {
          serviceAccount: { namespace: 'staging', name: 'app' },
          namespace: 'staging',
          apiGroup: '',
          resource: 'configmaps',
          verb: 'update',
          name: 'cfg',
        },
      ],
      required: [
        {
          serviceAccount: { namespace: 'staging', name: 'app' },
          namespace: 'staging',
          apiGroup: '',
          resource: 'configmaps',
          verb: 'get',
          name: 'cfg',
        },
      ],
    };
    // Without defaultNamespace -> fail closed
    writeFileSync(policy, JSON.stringify(baseSpec));
    expect(() => runRbacRepair(source, policy)).toThrow(/defaultNamespace/);

    // With defaultNamespace: 'staging' -> succeeds & verifies
    writeFileSync(policy, JSON.stringify({ ...baseSpec, defaultNamespace: 'staging' }));
    const res = runRbacRepair(source, policy);
    expect(res.plan).toMatchObject({ status: 'optimal', cost: 1 });
    expect(verifyRbacRepair(source, policy, res).valid).toBe(true);

    // Fail closed on aggregationRule, missing external roleRef, CRB SA without namespace, and List wrapping RBAC
    const badManifests = [
      `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: agg-role
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        rbac.example.com/agg: "true"
rules: []
`,
      `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-builtin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: app
    namespace: staging
`,
      `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cr1
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: crb1
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cr1
subjects:
  - kind: ServiceAccount
    name: missing-ns
`,
      `apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: hidden-in-list
    rules: []
`,
    ];
    for (const bad of badManifests) {
      writeFileSync(source, bad);
      expect(() => runRbacRepair(source, policy)).toThrow();
    }
  });
});
