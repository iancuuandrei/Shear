import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { NativeRelateDriver } from '../../cli/src/driver.js';
import { ingestGraphToRelate, RelateAttackAnalyzer } from './cypher/engine.js';
import { CYPHER_QUERIES } from './cypher/queries.js';
import { compileClusterGraph } from './engine/compiler.js';
import { runCostAwareMinimalCut } from './engine/costAwareSolver.js';
import { computeCutCostSpecs } from './engine/costModel.js';
import {
  computeActiveIncidentMultiplier,
  computeCutDisruptedRps,
  computeTrafficCostAdjustment,
  computeZeroDowntimePlanSummary,
  fuseRuntimeTelemetry,
} from './engine/ebpfFusion.js';
import { compileMeshPolicies } from './engine/meshCompiler.js';
import { parseRuntimeTelemetry } from './parser/ebpfParser.js';
import { parseManifests } from './parser/k8sParser.js';
import {
  bisectTemporalAttackPath,
  computeMinimalSurgicalRevert,
} from './temporal/temporalBisect.js';
import {
  buildTemporalLedger,
  ingestTemporalLedger,
  queryHistoryTimeline,
  queryPathsAtCommit,
} from './temporal/temporalLedger.js';
import type {
  GraphEdge,
  GraphNode,
  RuntimeTelemetrySummary,
  TemporalSnapshotInput,
} from './model/types.js';

const REPO_ROOT = path.resolve(__dirname, '../../..');

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
}

function readRepoGzFile(relPath: string): string {
  return zlib.gunzipSync(fs.readFileSync(path.join(REPO_ROOT, relPath))).toString('utf8');
}

function collectPlanOperators(planNode: unknown, out: string[] = []): string[] {
  if (!planNode || typeof planNode !== 'object') return out;
  const rec = planNode as { operator?: string; children?: unknown[] };
  if (rec.operator) out.push(rec.operator);
  if (Array.isArray(rec.children)) {
    for (const c of rec.children) collectPlanOperators(c, out);
  }
  return out;
}

const BASE_HARDENED_CLUSTER_YAML = `
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-sa
  namespace: prod
automountServiceAccountToken: false
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: release-sa
  namespace: prod
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: public-api
  namespace: prod
  labels: { app: public-api }
spec:
  template:
    metadata: { labels: { app: public-api } }
    spec:
      serviceAccountName: api-sa
      automountServiceAccountToken: false
      containers:
        - name: api
          image: acme/api:1.0.0
---
apiVersion: v1
kind: Service
metadata:
  name: public-api-lb
  namespace: prod
spec:
  type: LoadBalancer
  selector: { app: public-api }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: release-bot
  namespace: prod
  labels: { app: release-bot }
spec:
  template:
    metadata: { labels: { app: release-bot } }
    spec:
      serviceAccountName: release-sa
      automountServiceAccountToken: false
      containers:
        - name: bot
          image: acme/release-bot:2.0.0
`;

const STEPPING_STONE_EXEC_YAML = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: api-ops-admin
subjects:
  - kind: ServiceAccount
    name: api-sa
    namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
`;

const AUTOMOUNT_ENABLED_API_YAML = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-sa
  namespace: prod
automountServiceAccountToken: true
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: public-api
  namespace: prod
  labels: { app: public-api }
spec:
  template:
    metadata: { labels: { app: public-api } }
    spec:
      serviceAccountName: api-sa
      automountServiceAccountToken: true
      containers:
        - name: api
          image: acme/api:1.2.0
`;

describe('Wave-3 Track 2: Browser WASM Purity Guard (0 node:* imports)', () => {
  it('verifies zero node:* imports across all 5 pure-TS Wave-3 Track 2 modules', () => {
    const pureFiles = [
      'packages/core/src/temporal/temporalLedger.ts',
      'packages/core/src/temporal/temporalBisect.ts',
      'packages/core/src/parser/ebpfParser.ts',
      'packages/core/src/engine/meshCompiler.ts',
      'packages/core/src/engine/ebpfFusion.ts',
    ];
    for (const rel of pureFiles) {
      const src = readRepoFile(rel);
      expect(src, `${rel} must not import node:*`).not.toMatch(/from\s+['"]node:|require\(['"]node:/);
    }
  });
});

describe('Wave-3 Track 2A: Bitemporal .rl Ledger, Witness-Birth / O(log T) Bisect & Surgical Revert', () => {
  it('enforces Bitemporal Dual-Label Isolation (:Asset/:ATTACK = pure HEAD; :AssetHist/:ATTACK_HIST = retired) & PROFILE 0-warning contract', async () => {
    const tempPodYaml = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: legacy-sa
  namespace: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: retired-legacy-worker
  namespace: prod
  labels: { app: retired-legacy-worker }
spec:
  template:
    metadata: { labels: { app: retired-legacy-worker } }
    spec:
      serviceAccountName: legacy-sa
      containers: [{ name: legacy, image: acme/legacy:1.0 }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: retired-legacy-admin
subjects:
  - kind: ServiceAccount
    name: legacy-sa
    namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
`;
    const snapshots: TemporalSnapshotInput[] = [
      {
        seq: 1,
        sha: 'sha0001',
        author: 'alice@acme.io',
        timestamp: '2026-01-01T10:00:00Z',
        message: 'Initial baseline with retired-legacy-worker',
        inputs: [
          { filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML },
          { filename: 'legacy.yaml', content: tempPodYaml },
        ],
      },
      {
        seq: 2,
        sha: 'sha0002',
        author: 'bob@acme.io',
        timestamp: '2026-01-02T10:00:00Z',
        message: 'Retire legacy worker cleanly',
        inputs: [{ filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML }],
      },
      {
        seq: 3,
        sha: 'sha0003',
        author: 'carol@acme.io',
        timestamp: '2026-01-03T10:00:00Z',
        message: 'Add api-debug-exec while automount still disabled',
        inputs: [
          { filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML },
          { filename: 'rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
        ],
      },
    ];

    const ledger = buildTemporalLedger(snapshots, { clusterName: 'isolation-test' });
    expect(ledger.retiredNodes.some((n) => n.id.includes('retired-legacy-worker'))).toBe(true);
    expect(ledger.liveNodes.some((n) => n.id.includes('retired-legacy-worker'))).toBe(false);

    const drv = new NativeRelateDriver(':memory:');
    try {
      await ingestTemporalLedger(drv, ledger, { includeFulltext: false });

      // 1. Live HEAD v1/v2 query MUST NOT see retired-legacy-worker!
      const headAssets = await drv.query('MATCH (n:Asset) RETURN n.id AS id');
      expect(headAssets.rows.some((r) => String(r.id).includes('retired-legacy-worker'))).toBe(false);

      const headPaths = await drv.query(CYPHER_QUERIES.shortestPathsToTierZero);
      expect(headPaths.rows.some((r) => String(r.entryId).includes('retired-legacy-worker'))).toBe(false);

      // 2. Time-travel back to seq=1 MUST see retired-legacy-worker via :AssetHist & :ATTACK_HIST!
      const snap1 = await queryPathsAtCommit(drv, 1);
      expect(snap1.paths.some((p) => p.entryId.includes('retired-legacy-worker'))).toBe(true);

      const snap2 = await queryPathsAtCommit(drv, 2);
      expect(snap2.paths.some((p) => p.entryId.includes('retired-legacy-worker'))).toBe(false);

      // 3. Relate 1.5.0 PROFILE contract test: 0 warnings, 0 CartesianProduct, NodeByLabelScan(:TierZero)
      const prof = await drv.query(`PROFILE ${CYPHER_QUERIES.temporalSnapshotPaths}`, { seq: 1 });
      expect(prof.notifications ?? []).toHaveLength(0);
      const ops = collectPlanOperators((prof.plan as { root?: unknown } | undefined)?.root);
      expect(ops).not.toContain('CartesianProduct');
      expect(ops).toContain('NodeByLabelScan');
    } finally {
      await drv.close();
    }
  });

  it('pinpoints M*=2 -> 1 -> 0 decay + exact trigger commit + MVCC Minimal Surgical Revert (>=95% collateral preserved)', async () => {
    // 24 benign extra Deployments/Services in the guilty release PR #10 so reverting ONLY the 1 toxic change preserves >= 95%!
    const benignDeployments = Array.from({ length: 24 }, (_, idx) => `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: feature-svc-${idx + 1}
  namespace: prod
  labels: { app: feature-svc-${idx + 1} }
spec:
  template:
    metadata: { labels: { app: feature-svc-${idx + 1} } }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: app
          image: acme/feature:${idx + 1}.0.0
`).join('\n---\n');

    const snapshots: TemporalSnapshotInput[] = [];
    // Commits 1..4: Clean M* >= 2 baseline (no RBAC escalation on api-sa, automount: false)
    for (let seq = 1; seq <= 4; seq++) {
      snapshots.push({
        seq,
        sha: `sha000${seq}`,
        author: 'platform@acme.io',
        timestamp: `2026-01-0${seq}T09:00:00Z`,
        message: `Hardened baseline release #${seq}`,
        inputs: [{ filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML }],
      });
    }
    // Commit 5: Defense-in-depth decay (adds pods/exec RoleBinding on api-sa while automount: false still holds -> M* = 1!)
    snapshots.push({
      seq: 5,
      sha: 'sha0005',
      author: 'dev-decay@acme.io',
      timestamp: '2026-01-05T09:00:00Z',
      message: 'Add pods/exec debug binding (dormant while automount=false)',
      inputs: [
        { filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML },
        { filename: 'debug-rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
      ],
    });
    // Commits 6..9: Benign updates preserving M* = 1
    for (let seq = 6; seq <= 9; seq++) {
      snapshots.push({
        seq,
        sha: `sha000${seq}`,
        author: 'dev@acme.io',
        timestamp: `2026-01-0${seq}T09:00:00Z`,
        message: `Routine feature rollout #${seq}`,
        inputs: [
          { filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML },
          { filename: 'debug-rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
        ],
      });
    }
    // Commit 10: 25-resource release PR that adds 24 benign services + flips automountServiceAccountToken: true -> LIVE TAKEOVER (M* = 0)!
    const releasePrBase = BASE_HARDENED_CLUSTER_YAML.replace(
      /automountServiceAccountToken: false/g,
      'automountServiceAccountToken: true'
    );
    snapshots.push({
      seq: 10,
      sha: 'sha0010',
      author: 'release-bot@acme.io',
      timestamp: '2026-01-10T12:00:00Z',
      message: 'Q1 Mega-Release (24 new services + re-enable SA automount on public-api)',
      inputs: [
        { filename: 'base.yaml', content: releasePrBase },
        { filename: 'debug-rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
        { filename: 'features.yaml', content: benignDeployments },
      ],
    });
    // Commits 11..12: Post-breach commits
    for (let seq = 11; seq <= 12; seq++) {
      snapshots.push({
        seq,
        sha: `sha00${seq}`,
        author: 'ops@acme.io',
        timestamp: `2026-01-${seq}T12:00:00Z`,
        message: `Post-release patch #${seq}`,
        inputs: [
          { filename: 'base.yaml', content: releasePrBase },
          { filename: 'debug-rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
          { filename: 'features.yaml', content: benignDeployments },
        ],
      });
    }

    const ledger = buildTemporalLedger(snapshots, { clusterName: 'decay-bisect-test' });
    const drv = new NativeRelateDriver(':memory:');
    try {
      await ingestTemporalLedger(drv, ledger, { includeFulltext: false });

      const history = await queryHistoryTimeline(drv);
      expect(history.commitCount).toBe(12);
      expect(history.commits[3].securityMargin).toBeGreaterThanOrEqual(2);
      expect(history.commits[4].securityMargin).toBe(1); // Commit #5 dropped M* -> 1!
      expect(history.commits[9].securityMargin).toBe(0); // Commit #10 breached!

      // 1. Margin decay bisect pinpoints Commit #5
      const marginRes = await bisectTemporalAttackPath(drv, { mode: 'margin' });
      expect(marginRes.found).toBe(true);
      expect(marginRes.guiltyCommit?.seq).toBe(5);

      // 2a. Path bisect via Materialized Indexed Temporal Intervals (default) pinpoints Commit #10!
      const pathRes = await bisectTemporalAttackPath(drv, {
        mode: 'path',
        entryId: 'wl:prod/deployment/public-api',
        targetId: 'tz:cluster-admin',
        computeSurgicalRevert: true,
      });
      expect(pathRes.found).toBe(true);
      expect(pathRes.algorithm).toBe('indexed-intervals');
      expect(pathRes.nonMonotonicSafe).toBe(true);
      expect(pathRes.guiltyCommit?.seq).toBe(10);
      expect(pathRes.guiltyCommit?.sha).toBe('sha0010');
      expect(pathRes.cleanParentCommit?.seq).toBe(9);
      expect(pathRes.relateQueriesExecuted).toBeLessThanOrEqual(2);

      // 2b. Live-Cypher Witness-Birth Jump fallback (`useIntervalIndex: false`) also pinpoints Commit #10 in <= 2 queries!
      const liveJumpRes = await bisectTemporalAttackPath(drv, {
        mode: 'path',
        entryId: 'wl:prod/deployment/public-api',
        targetId: 'tz:cluster-admin',
        useIntervalIndex: false,
        computeSurgicalRevert: false,
      });
      expect(liveJumpRes.found).toBe(true);
      expect(liveJumpRes.algorithm).toBe('witness-birth-jump');
      expect(liveJumpRes.guiltyCommit?.seq).toBe(10);
      expect(liveJumpRes.relateQueriesExecuted).toBeLessThanOrEqual(2);

      // Precursor defense-in-depth decay attribution catches Commit #5!
      expect(pathRes.precursorDecayCommits.some((p) => p.seq === 5)).toBe(true);
      expect(pathRes.marginDecayCommit?.seq).toBe(5);

      // Minimal Surgical Revert verified via Relate MVCC preserving >= 95% of 25+ release resources!
      expect(pathRes.surgicalRevert).not.toBeNull();
      expect(pathRes.surgicalRevert!.verifiedViaRelateMvcc).toBe(true);
      expect(pathRes.surgicalRevert!.survivingIntroducedPaths).toBe(0);
      expect(pathRes.surgicalRevert!.collateralResourcesPreservedPct).toBeGreaterThanOrEqual(95.0);
    } finally {
      await drv.close();
    }
  });

  it('handles NON-MONOTONIC fix/regress timeline (LIVE 3..6 -> FIXED 7..12 -> RE-BROKEN 13..20) and O(log T) eval bound at T=64', async () => {
    const breachedYaml = BASE_HARDENED_CLUSTER_YAML.replace(
      /automountServiceAccountToken: false/g,
      'automountServiceAccountToken: true'
    );

    // 1. Non-monotonic 20-commit timeline
    const nonMonoSnaps: TemporalSnapshotInput[] = [];
    for (let seq = 1; seq <= 20; seq++) {
      const isLive = (seq >= 3 && seq <= 6) || seq >= 13;
      nonMonoSnaps.push({
        seq,
        sha: `nm-${String(seq).padStart(3, '0')}`,
        author: isLive ? 'oops@acme.io' : 'sec@acme.io',
        timestamp: `2026-02-${String(seq).padStart(2, '0')}T10:00:00Z`,
        message: isLive ? `Regression commit ${seq}` : `Clean commit ${seq}`,
        inputs: isLive
          ? [
              { filename: 'base.yaml', content: breachedYaml },
              { filename: 'rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
            ]
          : [{ filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML }],
      });
    }
    const nmLedger = buildTemporalLedger(nonMonoSnaps, { clusterName: 'non-monotonic' });
    const drv1 = new NativeRelateDriver(':memory:');
    try {
      await ingestTemporalLedger(drv1, nmLedger, { includeFulltext: false });

      // Default latest-regression mode MUST find commit #13 (NOT already-fixed #3!) in <= 2 queries!
      const latest = await bisectTemporalAttackPath(drv1, {
        mode: 'path',
        entryId: 'wl:prod/deployment/public-api',
        targetId: 'tz:cluster-admin',
        computeSurgicalRevert: false,
      });
      expect(latest.found).toBe(true);
      expect(latest.guiltyCommit?.seq).toBe(13);
      expect(latest.relateQueriesExecuted).toBeLessThanOrEqual(2);

      // Explicit first-introduction mode finds #3 on [1..6] via binary search
      const first = await bisectTemporalAttackPath(drv1, {
        mode: 'path',
        entryId: 'wl:prod/deployment/public-api',
        targetId: 'tz:cluster-admin',
        minSeq: 1,
        maxSeq: 6,
        preferFirstIntroduction: true,
        computeSurgicalRevert: false,
      });
      expect(first.found).toBe(true);
      expect(first.guiltyCommit?.seq).toBe(3);
    } finally {
      await drv1.close();
    }

    // 2. T = 64 commits exposure binary-search evaluation bound (<= ceil(log2(64)) + 1 = 7)
    const bigSnaps: TemporalSnapshotInput[] = [];
    for (let seq = 1; seq <= 64; seq++) {
      const breached = seq >= 47;
      bigSnaps.push({
        seq,
        sha: `b-${String(seq).padStart(3, '0')}`,
        author: 'eng@acme.io',
        timestamp: '2026-03-01T00:00:00Z',
        message: `Commit ${seq}`,
        inputs: breached
          ? [
              { filename: 'base.yaml', content: breachedYaml },
              { filename: 'rbac.yaml', content: STEPPING_STONE_EXEC_YAML },
            ]
          : [{ filename: 'base.yaml', content: BASE_HARDENED_CLUSTER_YAML }],
      });
    }
    const bigLedger = buildTemporalLedger(bigSnaps, { clusterName: 'bisect-64' });
    const drv2 = new NativeRelateDriver(':memory:');
    try {
      await ingestTemporalLedger(drv2, bigLedger, { includeFulltext: false });
      const res = await bisectTemporalAttackPath(drv2, {
        mode: 'exposure',
        computeSurgicalRevert: false,
      });
      expect(res.found).toBe(true);
      expect(res.guiltyCommit?.seq).toBe(47);
      expect(res.relateQueriesExecuted).toBeLessThanOrEqual(Math.ceil(Math.log2(64)) + 1);
    } finally {
      await drv2.close();
    }
  });
});

describe('Wave-3 Track 2B: Istio & Cilium L7 Policy Engine (Unit + Real Upstream Corpora)', () => {
  it('enforces Resolution W3-R4 (Istio Gateway vs K8s Gateway API) and exposes Istio VirtualService routes', () => {
    const manifest = `
apiVersion: v1
kind: Namespace
metadata: { name: bookinfo }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: productpage-v1
  namespace: bookinfo
  labels: { app: productpage }
spec:
  template:
    metadata: { labels: { app: productpage } }
    spec:
      containers: [{ name: productpage, image: istio/examples-bookinfo-productpage-v1:1.20.0 }]
---
apiVersion: v1
kind: Service
metadata:
  name: productpage
  namespace: bookinfo
spec:
  selector: { app: productpage }
  ports: [{ port: 9080 }]
---
# K8s Gateway API (MUST NOT be misparsed as Istio Gateway!)
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: k8s-native-gw
  namespace: bookinfo
spec:
  gatewayClassName: envoy
---
apiVersion: networking.istio.io/v1
kind: Gateway
metadata:
  name: bookinfo-gateway
  namespace: bookinfo
spec:
  selector: { istio: ingressgateway }
  servers:
    - port: { number: 80, name: http, protocol: HTTP }
      hosts: ["*"]
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata:
  name: bookinfo
  namespace: bookinfo
spec:
  hosts: ["*"]
  gateways: ["bookinfo-gateway"]
  http:
    - match: [{ uri: { exact: /productpage } }]
      route: [{ destination: { host: productpage, port: { number: 9080 } } }]
`;
    const inputs = [{ filename: 'istio-gw.yaml', content: manifest }];
    const parsed = parseManifests(inputs);
    const compiled = compileClusterGraph('bookinfo-gw', inputs);
    // compileClusterGraph automatically wires compileMeshPolicies; calling again is cleanly idempotent
    const res = compileMeshPolicies(compiled, parsed.documents);

    expect(
      compiled.edges.filter(
        (e) => e.kind === 'ISTIO_GATEWAY_EXPOSE' || e.kind === 'MESH_L7_EXPOSURE_GATE'
      ).length
    ).toBeGreaterThanOrEqual(2);
    expect(compiled.edges.some((e) => e.kind === 'ISTIO_GATEWAY_EXPOSE')).toBe(true);
    expect(compiled.edges.some((e) => e.kind === 'MESH_L7_EXPOSURE_GATE')).toBe(true);
    expect(res.postures['wl:bookinfo/deployment/productpage-v1']?.istioExposedVirtualServices).toHaveLength(1);
  });

  it('evaluates REAL Istio Bookinfo strict mTLS/Authz (0 FP suppression) AND legacy permissive allow-all bypass', () => {
    const strictAuthzYaml = readRepoFile('benchmarks/corpora/istio-mesh/security/bookinfo-authz-strict.yaml');
    const legacyPermissiveYaml = readRepoFile('benchmarks/corpora/istio-mesh/security/legacy-permissive-allow-all.yaml');

    const workloadsYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: bookinfo }
---
apiVersion: v1
kind: Namespace
metadata: { name: legacy-mesh }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: details-v1
  namespace: bookinfo
  labels: { app: details }
spec:
  template:
    metadata: { labels: { app: details } }
    spec:
      containers: [{ name: details, image: istio/details:1.20 }]
---
apiVersion: v1
kind: Service
metadata:
  name: details-lb
  namespace: bookinfo
spec:
  type: LoadBalancer
  selector: { app: details }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-app
  namespace: legacy-mesh
  labels: { app: legacy-app }
spec:
  template:
    metadata: { labels: { app: legacy-app } }
    spec:
      hostNetwork: true
      containers: [{ name: app, image: acme/legacy:1.0 }]
`;
    const inputs = [
      { filename: 'workloads.yaml', content: workloadsYaml },
      { filename: 'bookinfo-authz-strict.yaml', content: strictAuthzYaml },
      { filename: 'legacy-permissive-allow-all.yaml', content: legacyPermissiveYaml },
    ];
    const parsed = parseManifests(inputs);
    const compiled = compileClusterGraph('istio-real-corpus', inputs);
    const res = compileMeshPolicies(compiled, parsed.documents);

    // Bookinfo details-v1 has STRICT mTLS + deny-all + SPIFFE-principal-only details-viewer -> external exposure SUPPRESSED (0 FP)!
    const detailsPosture = res.postures['wl:bookinfo/deployment/details-v1'];
    expect(detailsPosture.mtlsMode).toBe('STRICT');
    expect(detailsPosture.istioExternalDenied).toBe(true);
    expect(
      compiled.edges.some((e) => e.from === 'entry:internet' && e.to === 'wl:bookinfo/deployment/details-v1')
    ).toBe(false);

    // legacy-mesh has PERMISSIVE mTLS + allow-all rules:[{}] + hostNetwork -> BOTH ISTIO_AUTHZ_BYPASS & ISTIO_SIDECAR_BYPASS caught!
    const legacyPosture = res.postures['wl:legacy-mesh/deployment/legacy-app'];
    expect(legacyPosture.mtlsMode).toBe('PERMISSIVE');
    expect(legacyPosture.istioSidecarBypassed).toBe(true);
    expect(
      compiled.edges.some(
        (e) => e.kind === 'ISTIO_AUTHZ_BYPASS' && e.to === 'wl:legacy-mesh/deployment/legacy-app'
      )
    ).toBe(true);
    expect(
      compiled.edges.some(
        (e) => e.kind === 'ISTIO_SIDECAR_BYPASS' && e.to === 'wl:legacy-mesh/deployment/legacy-app'
      )
    ).toBe(true);

    // Also verify PERMISSIVE mTLS + DENY-by-principal plaintext bypass warning & ISTIO_AUTHZ_BYPASS edge
    const permissiveDenyInputs = [
      {
        filename: 'perm-deny.yaml',
        content: `
apiVersion: v1
kind: Namespace
metadata: { name: billing }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-api
  namespace: billing
  labels: { app: billing-api }
spec:
  template:
    metadata: { labels: { app: billing-api } }
    spec:
      containers: [{ name: api, image: acme/billing:1.0 }]
---
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default, namespace: billing }
spec:
  mtls: { mode: PERMISSIVE }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: deny-untrusted-sa, namespace: billing }
spec:
  selector: { matchLabels: { app: billing-api } }
  action: DENY
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/dev/sa/untrusted"]
`,
      },
    ];
    const pdParsed = parseManifests(permissiveDenyInputs);
    const pdCompiled = compileClusterGraph('permissive-deny', permissiveDenyInputs);
    const pdRes = compileMeshPolicies(pdCompiled, pdParsed.documents);
    expect(pdRes.postures['wl:billing/deployment/billing-api'].istioAuthzPermissiveBypass).toBe(true);
    expect(
      pdCompiled.edges.some(
        (e) => e.kind === 'ISTIO_AUTHZ_BYPASS' && e.remediationKind === 'enforce-istio-mtls'
      )
    ).toBe(true);
  });

  it('evaluates REAL Cilium from_world_deny.yaml (ingressDeny precedence), l7-policy.yaml, :8443 isolation & IMDS egress block', () => {
    const worldDenyYaml = readRepoFile('benchmarks/corpora/cilium-policies/l3/entities/from_world_deny.yaml');
    const l7PolicyYaml = readRepoFile('benchmarks/corpora/cilium-policies/getting-started/l7-policy.yaml');

    const clusterYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: default }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-server
  namespace: default
  labels: { id: web-server }
spec:
  template:
    metadata: { labels: { id: web-server } }
    spec:
      hostNetwork: true
      containers: [{ name: web, image: nginx:1.25 }]
---
apiVersion: v1
kind: Service
metadata:
  name: web-server-lb
  namespace: default
spec:
  type: LoadBalancer
  selector: { id: web-server }
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: isolate-8443-and-imds
  namespace: default
spec:
  endpointSelector:
    matchLabels: { id: web-server }
  ingress:
    - fromEntities: ["kube-apiserver"]
      toPorts:
        - ports: [{ port: "8443", protocol: TCP }]
  egressDeny:
    - toCIDR: ["169.254.169.254/32"]
`;
    const inputs = [
      { filename: 'cluster.yaml', content: clusterYaml },
      { filename: 'from_world_deny.yaml', content: worldDenyYaml },
      { filename: 'l7-policy.yaml', content: l7PolicyYaml },
    ];
    const parsed = parseManifests(inputs);
    const compiled = compileClusterGraph('cilium-real-corpus', inputs);
    const res = compileMeshPolicies(compiled, parsed.documents);

    const posture = res.postures['wl:default/deployment/web-server'];
    // CiliumClusterwideNetworkPolicy ingressDeny(world) overrides ingress(all) -> world DENIED!
    expect(posture.ciliumWorldDenied).toBe(true);
    expect(
      compiled.edges.some((e) => e.from === 'entry:internet' && e.to === 'wl:default/deployment/web-server')
    ).toBe(false);
    // L7 HTTP rules from real l7-policy.yaml parsed cleanly
    expect(posture.ciliumL7HttpRules.some((r) => r.method === 'GET' && r.path === '/public')).toBe(true);
    // IMDS egressDeny 169.254.169.254/32 blocks CE_HOST_NETWORK_IMDS!
    expect(posture.ciliumImdsEgressBlocked).toBe(true);
    expect(
      compiled.edges.some(
        (e) => e.kind === 'CE_HOST_NETWORK_IMDS' && e.from === 'wl:default/deployment/web-server'
      )
    ).toBe(false);
  });
});

describe('Wave-3 Track 2C: Real Hubble/Tetragon/Falco Parsing & 4,200 RPS Zero-Downtime Minimal Cuts', () => {
  it('parses ALL 2,400 REAL Hubble flows + Tetragon exec/kprobe + Falco alerts from benchmarks/corpora/ebpf-runtime-traces/', () => {
    const hubbleJsonl = readRepoGzFile('benchmarks/corpora/ebpf-runtime-traces/hubble-prod-flows.jsonl.gz');
    const tetragonJsonl = readRepoFile('benchmarks/corpora/ebpf-runtime-traces/tetragon-prod-events.jsonl');
    const falcoJsonl = readRepoFile('benchmarks/corpora/ebpf-runtime-traces/falco-prod-alerts.jsonl');

    const telemetry = parseRuntimeTelemetry(
      [
        { filename: 'hubble-prod-flows.jsonl', content: hubbleJsonl },
        { filename: 'tetragon-prod-events.jsonl', content: tetragonJsonl },
        { filename: 'falco-prod-alerts.jsonl', content: falcoJsonl },
      ],
      { windowSeconds: 60 }
    );

    expect(telemetry.hubbleEventsParsed).toBe(2400);
    expect(telemetry.tetragonEventsParsed).toBe(3);
    expect(telemetry.falcoAlertsParsed).toBe(2);

    const frontend = telemetry.byWorkload['wl:prod/deployment/frontend'];
    expect(frontend).toBeDefined();
    expect(frontend.externalIngressRps).toBeGreaterThan(0);
    expect(frontend.saTokenReadObserved).toBe(false);
    expect(frontend.runtimeLoadedLibraryHints).toContain('node');

    const legacyAdmin = telemetry.byWorkload['wl:prod/deployment/legacy-admin'];
    expect(legacyAdmin).toBeDefined();
    expect(legacyAdmin.saTokenReadObserved).toBe(true);
    expect(legacyAdmin.kubeApiRps).toBeGreaterThan(0);

    const debugPriv = telemetry.byWorkload['wl:ops/deployment/debug-priv-daemon'];
    expect(debugPriv).toBeDefined();
    expect(debugPriv.maxAlertPriority).toBe('CRITICAL');
    expect(debugPriv.activeAlertCount).toBeGreaterThanOrEqual(2); // Falco + Tetragon commit_creds!
  });

  it('proves 4,200 RPS checkout zero-downtime minimal cut (0 RPS disrupted, 100.0% live RPS preserved) + hard SLA + Falco 3.0x boost', async () => {
    const checkoutClusterYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: checkout-sa, namespace: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: release-sa, namespace: prod }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: prod
  labels: { app: checkout }
spec:
  template:
    metadata: { labels: { app: checkout } }
    spec:
      serviceAccountName: checkout-sa
      containers:
        - name: checkout
          image: acme/checkout:3.0.0
---
apiVersion: v1
kind: Service
metadata:
  name: checkout-lb
  namespace: prod
spec:
  type: LoadBalancer
  selector: { app: checkout }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: release-bot
  namespace: prod
  labels: { app: release-bot }
spec:
  template:
    metadata: { labels: { app: release-bot } }
    spec:
      serviceAccountName: release-sa
      containers:
        - name: bot
          image: acme/release-bot:2.0.0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: checkout-debug-exec
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: checkout-debug-binding
  namespace: prod
subjects:
  - kind: ServiceAccount
    name: checkout-sa
    namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: checkout-debug-exec
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: release-bot-admin
subjects:
  - kind: ServiceAccount
    name: release-sa
    namespace: prod
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
`;
    const compiled = compileClusterGraph('checkout-zero-downtime', [
      { filename: 'checkout.yaml', content: checkoutClusterYaml },
    ]);

    // Simulated Hubble (4,200 live RPS on checkout, 0 kube-apiserver calls) + Tetragon (0 SA token reads) + Falco alert on release-bot
    const telemetry: RuntimeTelemetrySummary = {
      windowSeconds: 60,
      hubbleEventsParsed: 252000,
      tetragonEventsParsed: 400,
      falcoAlertsParsed: 1,
      flows: [
        {
          srcWorkloadId: 'entry:internet',
          dstWorkloadId: 'wl:prod/deployment/checkout',
          dstPort: 443,
          forwardedCount: 252000,
          droppedCount: 0,
          observedRps: 4200,
          httpMethodsPaths: ['GET /api/cart', 'POST /api/checkout'],
        },
      ],
      byWorkload: {
        'wl:prod/deployment/checkout': {
          workloadId: 'wl:prod/deployment/checkout',
          externalIngressRps: 4200,
          internalInboundRps: 0,
          kubeApiRps: 0,
          saTokenReadObserved: false,
          executedBinaries: ['/usr/local/bin/node'],
          accessedSensitiveFiles: [],
          runtimeLoadedLibraryHints: ['node', 'openssl'],
          activeAlertCount: 0,
          maxAlertPriority: 'NONE',
          falcoRulesTriggered: [],
          policyDroppedInboundCount: 0,
        },
        'wl:prod/deployment/release-bot': {
          workloadId: 'wl:prod/deployment/release-bot',
          externalIngressRps: 0,
          internalInboundRps: 0,
          kubeApiRps: 0,
          saTokenReadObserved: false,
          executedBinaries: ['/bin/sh'],
          accessedSensitiveFiles: ['/var/run/secrets/kubernetes.io/serviceaccount/token'],
          runtimeLoadedLibraryHints: [],
          activeAlertCount: 1,
          maxAlertPriority: 'CRITICAL',
          falcoRulesTriggered: ['Terminal shell in container'],
          policyDroppedInboundCount: 0,
        },
      },
    };

    const fuseRes = fuseRuntimeTelemetry(compiled, telemetry);
    expect(fuseRes.edgesAnnotated).toBeGreaterThan(0);
    expect(fuseRes.activeIncidentWorkloads).toBe(1);

    // Verify exact traffic disruption math on restrict-ingress (4,200 RPS -> ~1,160.8) vs disable-automount (0 RPS -> 0.975)
    const baseSpecs = computeCutCostSpecs(compiled.edges);
    const edgesByCut = new Map<string, GraphEdge[]>();
    for (const e of compiled.edges) {
      const list = edgesByCut.get(e.cutId) ?? [];
      list.push(e);
      edgesByCut.set(e.cutId, list);
    }

    const ingressCutId = 'expose:svc/prod/checkout-lb';
    const automountCutId = 'automount:prod/deployment/checkout';
    const ingressAdj = computeTrafficCostAdjustment(
      ingressCutId,
      edgesByCut.get(ingressCutId) ?? [],
      baseSpecs.get(ingressCutId)!.effectiveCost,
      telemetry
    );
    const automountAdj = computeTrafficCostAdjustment(
      automountCutId,
      edgesByCut.get(automountCutId) ?? [],
      baseSpecs.get(automountCutId)!.effectiveCost,
      telemetry
    );

    expect(ingressAdj.disruptedRps).toBe(4200);
    expect(ingressAdj.adjustedCost).toBeGreaterThan(1000);
    expect(automountAdj.disruptedRps).toBe(0);
    expect(automountAdj.runtimeMultiplier).toBe(0.65);
    expect(automountAdj.adjustedCost).toBeLessThan(2.0);

    // Feed zero-downtime SLA overrides (`maxDisruptedRps: 0`) into real Relate MVCC `runCostAwareMinimalCut`!
    const costOverrides: Record<string, number> = {};
    for (const [cid, spec] of baseSpecs.entries()) {
      const adj = computeTrafficCostAdjustment(cid, edgesByCut.get(cid) ?? [], spec.effectiveCost, telemetry, 0);
      if (Number.isFinite(adj.adjustedCost)) {
        costOverrides[cid] = adj.adjustedCost;
      } else {
        costOverrides[cid] = 0; // Signals Infinity in computeCutCostSpecs override
      }
    }

    const drv = new NativeRelateDriver(':memory:');
    try {
      await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
      const analyzer = new RelateAttackAnalyzer(drv, compiled);
      const { nodeCache, edgeCache, cutFromMap } = await analyzer.getCacheMaps();
      const plan = await runCostAwareMinimalCut(drv, nodeCache, edgeCache, cutFromMap, null, {
        objective: 'triage',
        costOverrides,
      });

      // Reaches 0% Tier Zero exposure WITHOUT touching the 4,200 RPS customer LoadBalancer!
      expect(plan.steps.length).toBeGreaterThan(0);
      expect(plan.steps[plan.steps.length - 1].exposurePctAfter).toBe(0);
      expect(plan.steps.some((s) => s.cutId === ingressCutId)).toBe(false);

      const zdSummary = computeZeroDowntimePlanSummary(plan.steps, compiled.edges, telemetry);
      expect(zdSummary.totalClusterLiveRps).toBe(4200);
      expect(zdSummary.disruptedRpsTotal).toBe(0);
      expect(zdSummary.liveRpsPreservedPct).toBe(100.0);

      // Verify Falco CRITICAL 3.0x active-incident multiplier on paths touching release-bot
      const releaseEdge = compiled.edges.find((e) => e.from === 'wl:prod/deployment/release-bot');
      expect(releaseEdge).toBeDefined();
      expect(computeActiveIncidentMultiplier([releaseEdge!.id], edgeCache, telemetry)).toBe(3.0);

      // Now flip checkout to an ACTIVE K8s controller (saTokenReadObserved = true) -> automount MUST be blocked by SLA=0!
      telemetry.byWorkload['wl:prod/deployment/checkout'].saTokenReadObserved = true;
      const controllerAutomountCheck = computeTrafficCostAdjustment(
        automountCutId,
        edgesByCut.get(automountCutId) ?? [],
        baseSpecs.get(automountCutId)!.effectiveCost,
        telemetry,
        0
      );
      expect(controllerAutomountCheck.blockedBySla).toBe(true);
      expect(controllerAutomountCheck.adjustedCost).toBe(Number.POSITIVE_INFINITY);
      expect(computeCutDisruptedRps('rb:prod/checkout-debug-binding', edgesByCut.get('rb:prod/checkout-debug-binding') ?? [], telemetry).disruptedRps).toBe(0);
    } finally {
      await drv.close();
    }
  });
});
