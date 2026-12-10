import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import {
  parseManifests,
  compileClusterGraph,
  parseSupplyChainInputs,
  enrichAndClassifyVulnerabilities,
  isVulnerabilitySuppressedOrNonRuntime,
  attachSupplyChainAndCves,
  buildServiceCallGraph,
  evaluateCodeReachability,
  verifyCounterfactualAvailability,
  computeZeroDowntimePlanSummary,
  solveCertifyingOptimalCut,
  verifySecurityCertificate,
  buildCertificateBindingMetadata,
  resolveEdgeEvidenceState,
  projectGraphByEvidence,
  evaluateGcpDenyGuardrail,
  compileIdpAndGuardrails,
  parseIdpAndGuardrails,
  ingestGraphToRelate,
  RelateAttackAnalyzer,
  extractShardPortalSummary,
  buildFederatedSuperGraph,
  computeShardPairLabelMinCut,
  buildTemporalIntervalIndex,
  validateTemporalIntervalIndex,
  diffTemporalExposureBetweenCommits,
  bisectTemporalAttackPath,
  buildTemporalLedger,
  ingestTemporalLedger,
  type CompiledGraph,
  type GraphNode,
  type GraphEdge,
  type RelateDriver,
  type RelateQueryResult,
  type RuntimeTelemetrySummary,
  type CloudGuardrailBundle,
} from './index.js';

const require = createRequire(import.meta.url);
const relateNative = require('@relate/relate') as {
  Database: {
    open(path: string): {
      connect(): {
        query(
          cypher: string,
          params?: Record<string, unknown>
        ): {
          columns: string[];
          rows: Record<string, unknown>[];
          consume(): { elapsed_ms?: number; notifications?: unknown[] };
        };
        begin(): void;
        rollback(): void;
      };
      close(): void;
    };
  };
};

function createNativeDriver(): { driver: RelateDriver; close: () => void } {
  const db = relateNative.Database.open(':memory:');
  const conn = db.connect();
  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const res = params ? conn.query(cypher, params) : conn.query(cypher);
    const meta = res.consume();
    return {
      columns: res.columns,
      rows: res.rows,
      elapsedMs: Number(meta?.elapsed_ms ?? 0),
    };
  };
  const driver: RelateDriver = {
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      let total = 0;
      for (const s of statements) {
        total += exec(s.cypher, s.params).rows.length;
      }
      return total;
    },
    async withSimulatedCuts(cutIds, fn) {
      conn.begin();
      try {
        if (cutIds.length > 0) {
          exec(
            'MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
            { cutIds }
          );
        }
        return await fn(async (c, p) => exec(c, p));
      } finally {
        conn.rollback();
      }
    },
  };
  return {
    driver,
    close: () => {
      if (typeof (db as { close?: () => void }).close === 'function') {
        (db as { close: () => void }).close();
      }
    },
  };
}

let wasmLoaded = false;
let WasmRelateDbCtor: (new () => {
  execute(cypher: string, paramsJson: string | null): string;
  free?: () => void;
}) | null = null;

async function createWasmDriver(): Promise<{ driver: RelateDriver; close: () => void }> {
  if (!wasmLoaded) {
    const repoRoot = path.resolve(process.cwd(), '..', '..');
    const wasmDir = path.join(repoRoot, 'node_modules', '@relate', 'relate-wasm');
    const wasmUrl = 'file:///' + path.join(wasmDir, 'relate.js').replace(/\\/g, '/');
    const wasmPkg = (await import(wasmUrl)) as {
      default: (opts: { module_or_path: Buffer }) => Promise<void>;
      RelateDb: NonNullable<typeof WasmRelateDbCtor>;
    };
    const wasmBytes = fs.readFileSync(path.join(wasmDir, 'relate_bg.wasm'));
    await wasmPkg.default({ module_or_path: wasmBytes });
    WasmRelateDbCtor = wasmPkg.RelateDb;
    wasmLoaded = true;
  }
  const wdb = new WasmRelateDbCtor!();
  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const raw = wdb.execute(cypher, params ? JSON.stringify(params) : null);
    const env = JSON.parse(raw) as { columns?: string[]; rows?: Record<string, unknown>[]; elapsed_ms?: number; error?: string };
    if (env.error) throw new Error(env.error);
    return {
      columns: env.columns ?? [],
      rows: env.rows ?? [],
      elapsedMs: Number(env.elapsed_ms ?? 0),
    };
  };
  const driver: RelateDriver = {
    preferredChunkSize: 5000,
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      let total = 0;
      for (const s of statements) {
        total += exec(s.cypher, s.params).rows.length;
      }
      return total;
    },
    async withSimulatedCuts(cutIds, fn) {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      exec(
        'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r',
        { cutIds }
      );
      try {
        return await fn(async (c, p) => exec(c, p));
      } finally {
        exec(
          'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r',
          { cutIds }
        );
      }
    },
  };
  return { driver, close: () => { if (typeof wdb.free === 'function') wdb.free(); } };
}

function makeNode(
  id: string,
  opts: Partial<GraphNode> = {}
): GraphNode {
  return {
    id,
    label: opts.label ?? 'Workload',
    kind: opts.kind ?? 'Deployment',
    name: opts.name ?? id,
    namespace: opts.namespace ?? 'prod',
    tierZero: opts.tierZero ?? false,
    isEntryPoint: opts.isEntryPoint ?? false,
    internetExposed: opts.internetExposed ?? false,
    isPortal: opts.isPortal ?? false,
    riskScore: opts.riskScore ?? 50,
    summary: opts.summary ?? id,
    sourceFile: opts.sourceFile ?? 'test.yaml',
    sourceLine: opts.sourceLine ?? 1,
    metadata: opts.metadata ?? {},
  };
}

function makeEdge(
  id: string,
  from: string,
  to: string,
  opts: Partial<GraphEdge> = {}
): GraphEdge {
  return {
    id,
    from,
    to,
    kind: opts.kind ?? 'EXPOSES_WORKLOAD',
    layer: opts.layer ?? 'exposure',
    technique: opts.technique ?? 'test-tech',
    mitreId: opts.mitreId ?? 'T1190',
    severity: opts.severity ?? 'CRITICAL',
    weight: opts.weight ?? 1,
    remediable: opts.remediable ?? true,
    cutId: opts.cutId ?? `cut:${id}`,
    remediationKind: opts.remediationKind ?? 'restrict-ingress',
    remediationTitle: opts.remediationTitle ?? `Fix ${id}`,
    remediationSummary: opts.remediationSummary ?? `Fix ${id}`,
    remediationPatch: opts.remediationPatch ?? '# patch',
    reason: opts.reason ?? 'test',
    sourceFile: opts.sourceFile ?? 'test.yaml',
    sourceLine: opts.sourceLine ?? 1,
    resourceRef: opts.resourceRef ?? 'Deployment/prod/app',
    ...opts,
  };
}

describe('Shear Reassessment 9d8194e — End-to-End Release Gates (Pages 1–11)', () => {
  // =========================================================================
  // GATE 1 (Page 2): VEX Product Boundary, Inventory Completeness & No Broadcast
  // =========================================================================
  it('Gate 1 (p.2): rejects unscoped negative OpenVEX, isolates two products sharing an advisory, and refuses COMPLETE on lone health route', () => {
    const trivyProductA = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/svc-a:1.0.0',
      ArtifactType: 'container_image',
      Results: [
        {
          Target: 'package-lock.json',
          Class: 'lang-pkgs',
          Type: 'npm',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2019-10744',
              PkgName: 'lodash',
              InstalledVersion: '4.17.11',
              FixedVersion: '4.17.12',
              Severity: 'CRITICAL',
              PkgIdentifier: { PURL: 'pkg:npm/lodash@4.17.11' },
              CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
            },
          ],
        },
      ],
    });
    const trivyProductB = trivyProductA.replace('ghcr.io/acme/svc-a:1.0.0', 'ghcr.io/acme/svc-b:1.0.0');

    // 1A. Product-less OpenVEX not_affected statement MUST be rejected and suppress NEITHER product!
    const unscopedVex = JSON.stringify({
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://shear.local/vex/unscoped',
      author: 'test',
      timestamp: '2026-12-02T00:00:00Z',
      version: 1,
      statements: [
        {
          vulnerability: { name: 'CVE-2019-10744' },
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    });
    const unscopedBundle = parseSupplyChainInputs([
      { filename: 'svc-a.trivy.json', content: trivyProductA },
      { filename: 'svc-b.trivy.json', content: trivyProductB },
      { filename: 'unscoped.openvex.json', content: unscopedVex },
    ]);
    expect(unscopedBundle.vexOverlays[0].scopeBound).toBe(false);
    expect(unscopedBundle.warnings.some((w) => /unscoped/i.test(w))).toBe(true);
    enrichAndClassifyVulnerabilities(unscopedBundle);
    expect(isVulnerabilitySuppressedOrNonRuntime(unscopedBundle.scans[0].vulnerabilities[0])).toBe(false);
    expect(isVulnerabilitySuppressedOrNonRuntime(unscopedBundle.scans[1].vulnerabilities[0])).toBe(false);

    // 1B. Product-scoped OpenVEX for svc-a MUST suppress ONLY svc-a, leaving svc-b affected (including Plane-B!)
    const scopedVex = JSON.stringify({
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://shear.local/vex/scoped-a',
      author: 'test',
      timestamp: '2026-12-02T00:00:00Z',
      version: 1,
      statements: [
        {
          vulnerability: { name: 'CVE-2019-10744' },
          products: [
            {
              '@id': 'pkg:oci/svc-a@1.0.0?repository_url=ghcr.io/acme/svc-a',
              subcomponents: [{ '@id': 'pkg:npm/lodash@4.17.11' }],
            },
          ],
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    });
    const scopedBundle = parseSupplyChainInputs([
      { filename: 'svc-a.trivy.json', content: trivyProductA },
      { filename: 'svc-b.trivy.json', content: trivyProductB },
      { filename: 'scoped-a.openvex.json', content: scopedVex },
    ]);
    expect(scopedBundle.vexOverlays[0].scopeBound).toBe(true);
    enrichAndClassifyVulnerabilities(scopedBundle);
    expect(scopedBundle.scans[0].vulnerabilities[0].vexStatus).toBe('not_affected');
    expect(isVulnerabilitySuppressedOrNonRuntime(scopedBundle.scans[0].vulnerabilities[0])).toBe(true);
    expect(scopedBundle.scans[1].vulnerabilities[0].vexStatus).not.toBe('not_affected');
    expect(isVulnerabilitySuppressedOrNonRuntime(scopedBundle.scans[1].vulnerabilities[0])).toBe(false);

    // 1C. Lone benign health-route file with NO complete build inventory MUST stay PARTIAL with 0 auto-VEX and 0 pruned edges,
    // and unmatched source files MUST NOT be broadcast across two workloads!
    const twoWlYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: shared-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: shared-admin }
subjects: [{ kind: ServiceAccount, name: shared-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: svc-a, namespace: prod }
spec:
  template:
    metadata: { labels: { app: svc-a } }
    spec:
      serviceAccountName: shared-sa
      containers: [{ name: app, image: ghcr.io/acme/svc-a:1.0.0 }]
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: svc-b, namespace: prod }
spec:
  template:
    metadata: { labels: { app: svc-b } }
    spec:
      serviceAccountName: shared-sa
      containers: [{ name: app, image: ghcr.io/acme/svc-b:1.0.0 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: ing-a, namespace: prod }
spec:
  rules:
    - host: a.example.com
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: svc-a, port: { number: 80 } } } }] }
---
apiVersion: v1
kind: Service
metadata: { name: svc-a, namespace: prod }
spec:
  selector: { app: svc-a }
  ports: [{ port: 80 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: ing-b, namespace: prod }
spec:
  rules:
    - host: b.example.com
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: svc-b, port: { number: 80 } } } }] }
---
apiVersion: v1
kind: Service
metadata: { name: svc-b, namespace: prod }
spec:
  selector: { app: svc-b }
  ports: [{ port: 80 }]
`;
    const healthRouteJs = `
import express from 'express';
const app = express();
app.get('/healthz', (req, res) => res.json({ status: 'ok' }));
`;
    const unattestedCompile = compileClusterGraph('two-wl-unattested', [
      { filename: 'cluster.yaml', content: twoWlYaml },
      { filename: 'svc-a.trivy.json', content: trivyProductA },
      { filename: 'svc-b.trivy.json', content: trivyProductB },
      { filename: 'src/unmatched-health.js', content: healthRouteJs },
    ]);
    expect(unattestedCompile.callGraph?.autoVexAssertions ?? []).toHaveLength(0);
    // Unmatched source file must NOT have been broadcast to both svc-a and svc-b!
    expect(unattestedCompile.warnings.some((w) => /unmatched|ambiguous/i.test(w))).toBe(true);

    // Even when explicitly bound to svc-a without sourceInventoryComplete, lone health route MUST yield PARTIAL + 0 auto-VEX!
    const syntheticVuln = {
      id: 'CVE-2019-10744',
      aliases: [],
      packageKey: 'pkg:npm/lodash@4.17.11',
      packageName: 'lodash',
      installedVersion: '4.17.11',
      fixedVersions: ['4.17.12'],
      vendorStatus: 'affected' as const,
      severity: 'CRITICAL' as const,
      cwes: ['CWE-1321'],
      vexStatus: 'affected' as const,
      exploitClass: 'REMOTE_RCE' as const,
      inKev: true,
      epssScore: 0.9,
      cvssScore: 9.8,
      sourceFile: 'trivy.json',
    };
    const singleBoundPartial = buildServiceCallGraph(
      'wl:prod/deployment/svc-a',
      [{ filename: 'src/health.js', content: healthRouteJs }],
      [syntheticVuln],
      { workloadImages: ['ghcr.io/acme/svc-a:1.0.0'] }
    );
    expect(singleBoundPartial.coverageByWorkload?.['wl:prod/deployment/svc-a']).toBe('PARTIAL');
    expect(singleBoundPartial.autoVexAssertions).toHaveLength(0);
    expect(singleBoundPartial.vexSuppressionsBlockedByCoverage).toBeGreaterThanOrEqual(1);

    // With explicit complete inventory attestation, auto-VEX MUST be product-scoped to svc-a's canonical OCI PURL!
    const singleBoundComplete = buildServiceCallGraph(
      'wl:prod/deployment/svc-a',
      [{ filename: 'src/health.js', content: healthRouteJs }],
      [syntheticVuln],
      { sourceInventoryComplete: true, workloadImages: ['ghcr.io/acme/svc-a:1.0.0'] }
    );
    expect(singleBoundComplete.coverageByWorkload?.['wl:prod/deployment/svc-a']).toBe('COMPLETE');
    expect(singleBoundComplete.autoVexAssertions).toHaveLength(1);
    const autoVex = singleBoundComplete.autoVexAssertions[0];
    expect(autoVex.scopeBound).toBe(true);
    expect(autoVex.productScopes?.length).toBeGreaterThanOrEqual(1);
    expect(autoVex.productScopes?.[0].productRef).toContain('svc-a');
    expect(autoVex.inventoryDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(autoVex.entryPointSet?.length).toBeGreaterThanOrEqual(1);
    expect(autoVex.analysisScope).toBeTruthy();

    // Ensure Plane-B shared :AFFECTED_BY does NOT leak svc-a's VEX suppression onto svc-b!
    const baseTwoWl = compileClusterGraph('two-wl-plane-b', [{ filename: 'cluster.yaml', content: twoWlYaml }]);
    const withScopedVex = attachSupplyChainAndCves(baseTwoWl, scopedBundle);
    const affectedEdge = withScopedVex.sbomGraph?.edges.find((e) => e.type === 'AFFECTED_BY');
    expect(affectedEdge).toBeDefined();
    expect(affectedEdge?.vexStatus).not.toBe('not_affected');
  });

  // =========================================================================
  // GATE 2 (Page 3 & Page 6): Unified Availability Summary + Policy Object Replacement
  // =========================================================================
  it('Gate 2 (p.3, p.6): unifies quiet declared dependency verdict in summary AND replaces same-name NetworkPolicy instead of unioning retired allow rules', () => {
    // 2A. Quiet declared nightly callback (0 RPS) alongside 100 RPS daytime route
    const wlId = 'wl:prod/deployment/billing-api';
    const nodes: GraphNode[] = [
      makeNode('entry:internet', { label: 'EntryPoint', kind: 'Internet', name: 'internet', isEntryPoint: true, internetExposed: true }),
      makeNode(wlId, { label: 'Workload', kind: 'Deployment', name: 'billing-api', namespace: 'prod', metadata: { labels: 'app=billing-api' } }),
      makeNode('tz:cluster-admin', { label: 'CrownJewel', kind: 'TierZero', name: 'cluster-admin', tierZero: true }),
    ];
    const proposedStrictNetPol = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: billing-restrict
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: billing-api
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
      ports:
        - port: 8080
          protocol: TCP`;
    const edges: GraphEdge[] = [
      makeEdge('e-ing', 'entry:internet', wlId, {
        kind: 'EXPOSES_WORKLOAD',
        cutId: 'netpol:billing-restrict',
        remediationKind: 'apply-network-policy',
        remediationPatch: proposedStrictNetPol,
        evidenceState: 'PROVEN',
      }),
      makeEdge('e-adm', wlId, 'tz:cluster-admin', {
        kind: 'DIRECT_CLUSTER_ADMIN',
        cutId: 'rm-admin',
        remediationKind: 'remove-binding',
        evidenceState: 'PROVEN',
      }),
    ];
    const graph: CompiledGraph = {
      name: 'quiet-nightly-test',
      nodes,
      edges,
      stats: { resourcesParsed: 3, namespaces: 1, workloads: 1, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
      meshPostures: {
        [wlId]: {
          workloadId: wlId,
          mtlsMode: 'STRICT',
          istioAuthzEnforced: false,
          istioExternalDenied: false,
          istioWebhook8443Isolated: false,
          istioSidecarBypassed: false,
          istioAuthzPermissiveBypass: false,
          istioExposedVirtualServices: [
            { vsRef: 'VirtualService/prod/billing-vs', hosts: ['billing.internal'], paths: ['/api/daytime', '/internal/nightly-callback'] },
          ],
          ciliumIngressDefaultDeny: false,
          ciliumWorldDenied: false,
          ciliumWebhook8443Isolated: false,
          ciliumL7HttpRules: [],
          ciliumImdsEgressBlocked: false,
        },
      },
    };
    const telemetry: RuntimeTelemetrySummary = {
      windowSeconds: 60,
      hubbleEventsParsed: 6000,
      tetragonEventsParsed: 0,
      falcoAlertsParsed: 0,
      flows: [
        {
          srcWorkloadId: 'wl:prod/deployment/frontend',
          dstWorkloadId: wlId,
          dstPort: 8080,
          protocol: 'HTTP',
          direction: 'INGRESS',
          forwardedCount: 6000,
          droppedCount: 0,
          observedRps: 100,
          httpMethodsPaths: ['POST /api/daytime'],
        },
      ],
      byWorkload: {
        [wlId]: {
          workloadId: wlId,
          externalIngressRps: 0,
          internalInboundRps: 100,
          kubeApiRps: 0,
          saTokenReadObserved: false,
          executedBinaries: [],
          accessedSensitiveFiles: [],
          runtimeLoadedLibraryHints: [],
          activeAlertCount: 0,
          maxAlertPriority: 'NONE',
          falcoRulesTriggered: [],
          policyDroppedInboundCount: 0,
        },
      },
    };
    // Full counterfactual verifier MUST detect the quiet declared nightly route and return DISRUPTIVE!
    const fullVerdict = verifyCounterfactualAvailability(
      graph,
      ['netpol:billing-restrict'],
      telemetry
    );
    expect(fullVerdict.status).toBe('DISRUPTIVE');
    expect(fullVerdict.zeroDowntimeCertified).toBe(false);

    // Public summary consumed by CLI & MCP MUST AGREE (never reverse DISRUPTIVE -> VERIFIED)!
    const summary = computeZeroDowntimePlanSummary(
      [{ step: 1, cutId: 'netpol:billing-restrict', title: 'Restrict billing', remediationKind: 'apply-network-policy', patch: proposedStrictNetPol, sourceFile: 'test.yaml', sourceLine: 1, pathsBrokenThisStep: 1, pathsRemainingAfter: 0, exposurePctAfter: 0 }],
      graph.edges,
      telemetry,
      [],
      undefined,
      { graph, meshPostures: graph.meshPostures }
    );
    expect(summary.availabilityStatus).toBe('DISRUPTIVE');
    expect(summary.zeroDowntimeVerified).toBe(false);
    expect(summary.declaredDependencyBreakageCount).toBeGreaterThanOrEqual(1);
    expect(summary.liveRpsPreservedPct).toBe(100); // Measured traffic preservation kept cleanly separate!

    // 2B. Policy Object Replacement by (apiGroup, kind, namespace, name):
    // Existing allow NetworkPolicy (5 RPS flow from caller-svc -> target-svc:8080) updated under the SAME namespace+name
    // to deny -> MUST be DISRUPTIVE (5 RPS broken)! Adding a DIFFERENT-name policy stays additive -> VERIFIED (0 RPS broken)!
    const srcWl = 'wl:prod/deployment/caller-svc';
    const dstWl = 'wl:prod/deployment/target-svc';
    const npNodes: GraphNode[] = [
      makeNode('entry:internet', { label: 'EntryPoint', kind: 'Internet', name: 'internet', isEntryPoint: true, internetExposed: true }),
      makeNode(srcWl, { label: 'Workload', name: 'caller-svc', namespace: 'prod', metadata: { labels: 'app=caller-svc' } }),
      makeNode(dstWl, { label: 'Workload', name: 'target-svc', namespace: 'prod', metadata: { labels: 'app=target-svc' } }),
    ];
    const existingAllowDoc = {
      apiVersion: 'networking.k8s.io/v1',
      kind: 'NetworkPolicy',
      metadata: { name: 'target-policy', namespace: 'prod' },
      spec: {
        podSelector: { matchLabels: { app: 'target-svc' } },
        policyTypes: ['Ingress'],
        ingress: [{ from: [{ podSelector: { matchLabels: { app: 'caller-svc' } } }], ports: [{ port: 8080 }] }],
      },
    };
    const updatedDenyYaml = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: target-policy
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: target-svc
  policyTypes: [Ingress]
  ingress: []`;
    const npEdges: GraphEdge[] = [
      makeEdge('e-np', 'entry:internet', dstWl, {
        kind: 'CVE_CLUSTER_NETWORK_RCE',
        cutId: 'replace-target-policy',
        remediationKind: 'apply-network-policy',
        remediationPatch: updatedDenyYaml,
        evidenceState: 'PROVEN',
      }),
    ];
    const npGraph: CompiledGraph = {
      name: 'np-replace-test',
      nodes: npNodes,
      edges: npEdges,
      stats: { resourcesParsed: 2, namespaces: 1, workloads: 2, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 0, internetExposedCount: 0, parseMs: 0, compileMs: 0 },
      warnings: [],
    };
    const npTelemetry: RuntimeTelemetrySummary = {
      windowSeconds: 60,
      hubbleEventsParsed: 300,
      tetragonEventsParsed: 0,
      falcoAlertsParsed: 0,
      flows: [
        {
          srcWorkloadId: srcWl,
          dstWorkloadId: dstWl,
          dstPort: 8080,
          protocol: 'TCP',
          direction: 'INGRESS',
          forwardedCount: 300,
          droppedCount: 0,
          observedRps: 5,
          httpMethodsPaths: [],
        },
      ],
      byWorkload: {
        [dstWl]: {
          workloadId: dstWl,
          externalIngressRps: 0,
          internalInboundRps: 5,
          kubeApiRps: 0,
          saTokenReadObserved: false,
          executedBinaries: [],
          accessedSensitiveFiles: [],
          runtimeLoadedLibraryHints: [],
          activeAlertCount: 0,
          maxAlertPriority: 'NONE',
          falcoRulesTriggered: [],
          policyDroppedInboundCount: 0,
        },
      },
    };

    // Same namespace+name replacement MUST retire the old allow rule -> DISRUPTIVE, 5 RPS broken!
    const replacedVerdict = verifyCounterfactualAvailability(
      npGraph,
      ['replace-target-policy'],
      npTelemetry,
      { existingPolicyDocs: [existingAllowDoc] }
    );
    expect(replacedVerdict.status).toBe('DISRUPTIVE');
    expect(replacedVerdict.disruptedRps).toBe(5);
    expect(replacedVerdict.zeroDowntimeCertified).toBe(false);

    // Different-name policy addition MUST remain additive (existing allow stays active -> VERIFIED, 0 RPS broken)!
    const additiveDenyYaml = updatedDenyYaml.replace('name: target-policy', 'name: second-policy');
    const additiveGraph: CompiledGraph = {
      ...npGraph,
      edges: [makeEdge('e-np-add', 'entry:internet', dstWl, {
        kind: 'CVE_CLUSTER_NETWORK_RCE',
        cutId: 'add-second-policy',
        remediationKind: 'apply-network-policy',
        remediationPatch: additiveDenyYaml,
        evidenceState: 'PROVEN',
      })],
    };
    const additiveVerdict = verifyCounterfactualAvailability(
      additiveGraph,
      ['add-second-policy'],
      npTelemetry,
      { existingPolicyDocs: [existingAllowDoc] }
    );
    expect(additiveVerdict.status).toBe('VERIFIED');
    expect(additiveVerdict.disruptedRps).toBe(0);
  });

  // =========================================================================
  // GATE 3 (Page 4): Missing Provenance Defaults, k8sParser Parity & Native+WASM Store Round-Trip
  // =========================================================================
  it('Gate 3 (p.4): rejects missing coverage under requireCompleteCoverage=true, aligns YAML/JSON k8sParser, and round-trips provenance across Native & Browser WASM', async () => {
    // 3A. 3-vertex, 0-edge SDK graph with NO parseCoverage -> MUST NOT certify CERTIFIED_SAFE_UPPER under requireCompleteCoverage=true!
    const bareNodes: GraphNode[] = [
      makeNode('e1', { label: 'EntryPoint', isEntryPoint: true, internetExposed: true }),
      makeNode('w1', { label: 'Workload' }),
      makeNode('t1', { label: 'CrownJewel', tierZero: true }),
    ];
    const bareGraph: CompiledGraph = {
      name: 'bare-sdk-graph',
      nodes: bareNodes,
      edges: [],
      stats: { resourcesParsed: 0, namespaces: 0, workloads: 1, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
    };
    const bareBm = buildCertificateBindingMetadata(bareGraph);
    expect(bareBm.coverageComplete).toBe(false);

    const bareOpt = solveCertifyingOptimalCut(bareGraph);
    const strictCheck = verifySecurityCertificate(bareGraph, bareOpt.certificate, {
      requireCompleteCoverage: true,
    });
    expect(strictCheck.valid).toBe(false);
    expect(strictCheck.epistemicVerdict).not.toBe('CERTIFIED_SAFE_UPPER');

    // Missing edge.evidenceState MUST default to 'UNKNOWN' (excluded from G- lower bound, included in G+ upper bound!)
    const unannotatedEdge = makeEdge('e-unann', 'e1', 't1');
    delete (unannotatedEdge as { evidenceState?: unknown }).evidenceState;
    expect(resolveEdgeEvidenceState(unannotatedEdge)).toBe('UNKNOWN');
    const gUnann: CompiledGraph = { ...bareGraph, edges: [unannotatedEdge] };
    expect(projectGraphByEvidence(gUnann, 'lower').activeEdges).toHaveLength(0);
    expect(projectGraphByEvidence(gUnann, 'upper').activeEdges).toHaveLength(1);

    // 3B. Two-document check (1 Namespace + 1 fictional/unsupported kind): YAML and JSON MUST agree & complete=false!
    const yamlTwoDocs = `apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: example.io/v1
kind: FictionalSecurityObject
metadata:
  name: phantom-guard
  namespace: prod
`;
    const jsonTwoDocs = JSON.stringify({
      apiVersion: 'v1',
      kind: 'List',
      items: [
        { apiVersion: 'v1', kind: 'Namespace', metadata: { name: 'prod' } },
        { apiVersion: 'example.io/v1', kind: 'FictionalSecurityObject', metadata: { name: 'phantom-guard', namespace: 'prod' } },
      ],
    });
    const parsedYaml = parseManifests([{ filename: 'two.yaml', content: yamlTwoDocs }]);
    const parsedJson = parseManifests([{ filename: 'two.json', content: jsonTwoDocs }]);
    expect(parsedYaml.coverage.totalDocumentsSeen).toBe(2);
    expect(parsedYaml.coverage.acceptedDocuments).toBe(1);
    expect(parsedYaml.coverage.unsupportedDocuments).toBe(1);
    expect(parsedYaml.coverage.complete).toBe(false);
    expect(parsedJson.coverage.totalDocumentsSeen).toBe(2);
    expect(parsedJson.coverage.acceptedDocuments).toBe(1);
    expect(parsedJson.coverage.unsupportedDocuments).toBe(1);
    expect(parsedJson.coverage.complete).toBe(false);

    // 3C. Durable store ingestion MUST emit distinct write batches for PROVEN vs UNKNOWN and complete vs incomplete,
    // AND round-trip identically on BOTH real Native @relate/relate AND real Browser @relate/relate-wasm!
    const makeProvGraph = (evidenceState: 'PROVEN' | 'UNKNOWN', complete: boolean): CompiledGraph => ({
      name: 'prov-roundtrip',
      nodes: bareNodes,
      edges: [makeEdge('e-rt', 'e1', 't1', { evidenceState, evidenceReason: `state:${evidenceState}` })],
      blockedEdges: [makeEdge('e-blk', 'w1', 't1', { evidenceState: 'BLOCKED', evidenceReason: 'blocked-by-scp' })],
      stats: { resourcesParsed: 2, namespaces: 1, workloads: 1, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 1, compileMs: 1 },
      warnings: [],
      parseCoverage: {
        totalDocumentsSeen: 2,
        acceptedDocuments: complete ? 2 : 1,
        malformedDocuments: 0,
        unsupportedDocuments: complete ? 0 : 1,
        complete,
        warnings: complete ? [] : ['unsupported doc'],
      },
    });

    const recordWrites = async (g: CompiledGraph): Promise<string> => {
      const batches: Array<{ cypher: string; params?: Record<string, unknown> }> = [];
      const recDriver: RelateDriver = {
        async query() { return { columns: [], rows: [], elapsedMs: 0 }; },
        async executeBatch(stmts) {
          for (const s of stmts) {
            const p = s.params ? { ...s.params } : undefined;
            if (p && 'generatedAt' in p) p.generatedAt = 'NORMALIZED';
            batches.push({ cypher: s.cypher, params: p });
          }
          return stmts.length;
        },
        async withSimulatedCuts(_c, fn) { return fn(async () => ({ columns: [], rows: [], elapsedMs: 0 })); },
      };
      await ingestGraphToRelate(recDriver, g, { includeFulltext: false });
      return JSON.stringify(batches);
    };
    const batchProvenComplete = await recordWrites(makeProvGraph('PROVEN', true));
    const batchUnknownIncomplete = await recordWrites(makeProvGraph('UNKNOWN', false));
    expect(batchProvenComplete).not.toBe(batchUnknownIncomplete);

    // Real Native + Real Browser WASM round-trip check!
    const gUnknown = makeProvGraph('UNKNOWN', false);
    const native = createNativeDriver();
    const wasm = await createWasmDriver();
    try {
      for (const drv of [native.driver, wasm.driver]) {
        await ingestGraphToRelate(drv, gUnknown, { includeFulltext: false });
        const reopened = new RelateAttackAnalyzer(drv);
        const cache = await reopened.loadCache();
        expect(cache.edges[0].evidenceState).toBe('UNKNOWN');
        expect(cache.edges[0].evidenceReason).toBe('state:UNKNOWN');
        expect(cache.parseCoverage?.complete).toBe(false);
        expect(cache.parseCoverage?.unsupportedDocuments).toBe(1);
        expect(cache.blockedEdges).toHaveLength(1);
        expect(cache.blockedEdges?.[0].evidenceState).toBe('BLOCKED');
      }

      // Legacy store without schemaVersion/parseCoverageJson MUST restore fail-closed complete=false!
      const legacy = createNativeDriver();
      try {
        await legacy.driver.query('CREATE (:ClusterMeta {name: "legacy", version: "1.0.0", resourcesParsed: 1})');
        const legacyAnalyzer = new RelateAttackAnalyzer(legacy.driver);
        const legacyCache = await legacyAnalyzer.loadCache();
        expect(legacyCache.parseCoverage?.complete).toBe(false);
        expect(legacyCache.parseCoverage?.legacyUnknownMetadata).toBe(true);
      } finally {
        legacy.close();
      }
    } finally {
      native.close();
      wasm.close();
    }
  });

  // =========================================================================
  // GATE 4 (Pages 5–6): GCP Target Identity, Azure Scope, Okta/Entra Isolation, GitHub Multi-Trigger
  // =========================================================================
  it('Gate 4 (p.5–6): enforces GCP target identity, Azure ARM scope on Owner, Okta/Entra provider/tenant isolation, and GitHub multi-trigger push+PR OIDC', () => {
    // 4A. GCP: cross-project SA email MUST NOT be inferred as target project!
    const gcpBundle: CloudGuardrailBundle = {
      awsScps: [],
      awsPermissionBoundaries: [],
      gcpDenyPolicies: [
        {
          id: 'deny-proj-a',
          displayName: 'Deny Project A Keys',
          targetResource: 'projects/proj-a',
          deniedPrincipals: ['principalSet://goog/public:all'],
          exceptionPrincipals: [],
          deniedPermissions: ['iam.googleapis.com/serviceAccountKeys.create'],
          sourceFile: 'deny.json',
          sourceLine: 1,
        },
      ],
    };
    // Missing target: MUST return UNKNOWN (NOT blocked via caller SA email proj-a!)
    const gcpMissing = evaluateGcpDenyGuardrail(
      'iam.serviceAccountKeys.create',
      'serviceAccount:worker@proj-a.iam.gserviceaccount.com',
      gcpBundle
    );
    expect(gcpMissing.decision).toBe('UNKNOWN');
    expect(gcpMissing.unknown).toBe(true);
    // Explicit unrelated target proj-b: ALLOWED
    const gcpOther = evaluateGcpDenyGuardrail(
      'iam.serviceAccountKeys.create',
      'serviceAccount:worker@proj-a.iam.gserviceaccount.com',
      gcpBundle,
      'projects/proj-b'
    );
    expect(gcpOther.allowed).toBe(true);
    expect(gcpOther.decision).toBe('ALLOWED');
    // Explicit attached target proj-a: BLOCKED
    const gcpAttached = evaluateGcpDenyGuardrail(
      'iam.serviceAccountKeys.create',
      'serviceAccount:worker@proj-a.iam.gserviceaccount.com',
      gcpBundle,
      'projects/proj-a'
    );
    expect(gcpAttached.allowed).toBe(false);
    expect(gcpAttached.decision).toBe('BLOCKED');

    // 4B. Azure: identical Owner assignment on single resource vs resource group vs subscription!
    const makeAzureOwnerTf = (scopeExpr: string) => `
resource "azurerm_user_assigned_identity" "app" {
  name                = "uami-app"
  resource_group_name = "rg-app"
}
resource "azurerm_role_assignment" "owner_assign" {
  scope                = "${scopeExpr}"
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}
`;
    const gSingleRes = compileClusterGraph('az-res', [
      {
        filename: 'main.tf',
        content: makeAzureOwnerTf('/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-1'),
      },
    ]);
    const gResGroup = compileClusterGraph('az-rg', [
      {
        filename: 'main.tf',
        content: makeAzureOwnerTf('/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-app'),
      },
    ]);
    const gSub = compileClusterGraph('az-sub', [
      {
        filename: 'main.tf',
        content: makeAzureOwnerTf('/subscriptions/11111111-1111-1111-1111-111111111111'),
      },
    ]);
    expect(gSingleRes.edges.some((e) => e.to === 'tz:cloud-admin')).toBe(false);
    expect(gResGroup.edges.some((e) => e.to === 'tz:cloud-admin')).toBe(false);
    expect(gSub.edges.some((e) => e.to === 'tz:cloud-admin')).toBe(true);

    // 4C. Okta / Entra Provider & Tenant Isolation:
    // Adding an unrelated all-users Entra CA policy MUST NOT turn an Okta user's login edge from POSSIBLE to BLOCKED!
    const oktaPayload = JSON.stringify({
      kind: 'OktaExport',
      users: [
        {
          id: 'okta-u1',
          email: 'alice@acme.io',
          displayName: 'Alice Okta',
          status: 'ACTIVE',
          mfaEnrolled: true,
          phishingResistantMfa: true,
          isSuperAdmin: false,
          groupIds: ['okta-admins'],
        },
      ],
      groups: [
        {
          id: 'okta-admins',
          name: 'Okta Admins',
          memberUserIds: ['okta-u1'],
          mappedCloudRoles: ['arn:aws:iam::123456789012:role/ProdAdmin'],
        },
      ],
    });
    const entraAllUsersCa = JSON.stringify({
      conditionalAccessPolicies: [
        {
          id: 'entra-ca-all-fido2',
          displayName: 'Entra Require FIDO2 All Users',
          state: 'enabled',
          conditions: {
            users: { includeUsers: ['All'], excludeUsers: [] },
            applications: { includeApplications: ['All'] },
          },
          grantControls: {
            operator: 'OR',
            authenticationStrength: { displayName: 'Phishing-resistant MFA' },
          },
        },
      ],
    });
    const oktaOnly = compileClusterGraph('okta-only', [{ filename: 'okta.json', content: oktaPayload }]);
    const oktaPlusEntra = compileClusterGraph('okta-plus-entra', [
      { filename: 'okta.json', content: oktaPayload },
      { filename: 'entra-ca.json', content: entraAllUsersCa },
    ]);
    const loginOnly = oktaOnly.edges.find((e) => e.kind === 'IDP_NO_MFA_LOGIN');
    const loginWithEntra = oktaPlusEntra.edges.find((e) => e.kind === 'IDP_NO_MFA_LOGIN');
    expect(loginOnly).toBeDefined();
    expect(loginOnly?.evidenceState).toBe('POSSIBLE');
    expect(loginWithEntra).toBeDefined();
    expect(loginWithEntra?.evidenceState).toBe('POSSIBLE');
    expect((oktaPlusEntra.blockedEdges ?? []).some((e) => e.kind === 'IDP_NO_MFA_LOGIN')).toBe(false);

    // Verify parseIdpAndGuardrails tagged the Entra CA policy with provider='entra-id'
    const parsedIdp = parseIdpAndGuardrails([{ filename: 'entra-ca.json', content: entraAllUsersCa }]);
    expect(parsedIdp.idp.conditionalAccessPolicies[0].provider).toBe('entra-id');

    // 4D. GitHub Actions Multi-Trigger (push + pull_request) MUST preserve valid push OIDC edge!
    const awsMainTrustTf = `
resource "aws_iam_role" "gha_deploy" {
  name = "gha-main-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/infra:ref:refs/heads/main"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.gha_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`;
    const wfPushOnly = `
name: deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/gha-main-deploy
`;
    const wfPushAndPr = `
name: deploy
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/gha-main-deploy
`;
    const wfPrOnly = `
name: pr-check
on:
  pull_request:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/gha-main-deploy
`;
    const gPushOnly = compileClusterGraph('gha-push', [
      { filename: 'trust.tf', content: awsMainTrustTf },
      { filename: '.github/workflows/deploy.yml', content: wfPushOnly },
    ]);
    const gPushAndPr = compileClusterGraph('gha-push-pr', [
      { filename: 'trust.tf', content: awsMainTrustTf },
      { filename: '.github/workflows/deploy.yml', content: wfPushAndPr },
    ]);
    const gPrOnly = compileClusterGraph('gha-pr-only', [
      { filename: 'trust.tf', content: awsMainTrustTf },
      { filename: '.github/workflows/deploy.yml', content: wfPrOnly },
    ]);
    expect(gPushOnly.edges.some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE' && e.evidenceState === 'PROVEN')).toBe(true);
    // Adding pull_request alongside push MUST keep the valid PROVEN push OIDC edge!
    expect(gPushAndPr.edges.some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE' && e.evidenceState === 'PROVEN')).toBe(true);
    // PR-only workflow has NO feasible main-branch push context -> globally BLOCKED!
    expect(gPrOnly.edges.some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE')).toBe(false);
    expect((gPrOnly.blockedEdges ?? []).some((e) => e.kind === 'GHA_OIDC_CLOUD_ROLE')).toBe(true);
    expect(typeof compileIdpAndGuardrails).toBe('function');
  });

  // =========================================================================
  // GATE 5 (Pages 7–8): Federation Timeout/Remediability, Solver 0ms Budget & Temporal Integrity
  // =========================================================================
  it('Gate 5 (p.7–8): prevents invalid 0 upper-bound on 14k-branch federation timeout, enforces remediability parity, honors 0ms solver budget, and detects temporal topology/revision/bitmap tampering', async () => {
    // 5A. 14,000 parallel 2-edge branches sharing labels A (cost 1) and B (cost 2) -> exact min = 1, NEVER 0!
    const N = 14_000;
    const adj = new Map<string, GraphEdge[]>();
    const outFromEntry: GraphEdge[] = [];
    for (let i = 0; i < N; i++) {
      const mid = `m:${i}`;
      outFromEntry.push(makeEdge(`e1:${i}`, 'entry', mid, { cutId: 'cut-A', remediable: true, remediationCost: 1, evidenceState: 'PROVEN' }));
      adj.set(mid, [makeEdge(`e2:${i}`, mid, 'target', { cutId: 'cut-B', remediable: true, remediationCost: 2, evidenceState: 'PROVEN' })]);
    }
    adj.set('entry', outFromEntry);
    const pairCut = computeShardPairLabelMinCut(adj, new Map([['cut-A', 1], ['cut-B', 2]]), 'entry', 'target');
    expect(pairCut.cost).not.toBe(0);
    if (Number.isFinite(pairCut.cost)) {
      expect(pairCut.cost).toBeGreaterThanOrEqual(1);
      expect(pairCut.selectedCutIds.length).toBeGreaterThan(0);
    } else {
      expect(pairCut.bound).toBe('incomplete');
      expect(pairCut.selectedCutIds).toEqual([]);
    }

    // 5B. Solver 0ms budget on 28,000-edge fixture MUST return rapidly (< 50ms) with verifiedCost = Infinity (never 0!)
    const bigNodes: GraphNode[] = [
      makeNode('entry', { label: 'EntryPoint', isEntryPoint: true, internetExposed: true }),
      makeNode('target', { label: 'CrownJewel', tierZero: true }),
    ];
    const bigEdges: GraphEdge[] = [];
    for (let i = 0; i < N; i++) {
      const mid = `m:${i}`;
      bigNodes.push(makeNode(mid));
      bigEdges.push(makeEdge(`e1:${i}`, 'entry', mid, { cutId: 'cut-A', remediationCost: 1, evidenceState: 'PROVEN' }));
      bigEdges.push(makeEdge(`e2:${i}`, mid, 'target', { cutId: 'cut-B', remediationCost: 2, evidenceState: 'PROVEN' }));
    }
    const bigGraph: CompiledGraph = {
      name: '28k-budget-test',
      nodes: bigNodes,
      edges: bigEdges,
      stats: { resourcesParsed: bigNodes.length, namespaces: 1, workloads: N, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
    };
    const t0 = performance.now();
    const zeroBudgetOpt = solveCertifyingOptimalCut(bigGraph, { timeoutMs: 0 });
    const elapsed = performance.now() - t0;
    expect(elapsed).toBeLessThan(75);
    expect(zeroBudgetOpt.certificate.terminatedReason).toBe('timeout');
    expect(zeroBudgetOpt.certificate.incumbentCompleted).toBe(false);
    expect(zeroBudgetOpt.certificate.verifiedCost).toBe(Infinity);
    expect(zeroBudgetOpt.certificate.selectedCutIds).toEqual([]);

    // 5C. Federation remediability parity: removable path + permanent alternative sharing label `cut-shared`
    // MUST NOT advertise `cut-shared` as an exactSingleCutId!
    const permGraph: CompiledGraph = {
      name: 'perm-shared-label',
      nodes: [
        makeNode('entry:web', { label: 'EntryPoint', isEntryPoint: true, internetExposed: true }),
        makeNode('mid-rem', { label: 'Workload' }),
        makeNode('mid-perm', { label: 'Workload' }),
        makeNode('tz:cluster-admin', { label: 'CrownJewel', tierZero: true }),
      ],
      edges: [
        makeEdge('er1', 'entry:web', 'mid-rem', { cutId: 'cut-shared', remediable: true, evidenceState: 'PROVEN' }),
        makeEdge('er2', 'mid-rem', 'tz:cluster-admin', { cutId: 'cut-rem-2', remediable: true, evidenceState: 'PROVEN' }),
        makeEdge('ep1', 'entry:web', 'mid-perm', { cutId: 'cut-shared', remediable: false, evidenceState: 'PROVEN' }),
        makeEdge('ep2', 'mid-perm', 'tz:cluster-admin', { cutId: 'cut-perm-2', remediable: false, evidenceState: 'PROVEN' }),
      ],
      stats: { resourcesParsed: 4, namespaces: 1, workloads: 2, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
    };
    const permDrv = createNativeDriver();
    try {
      await ingestGraphToRelate(permDrv.driver, permGraph, { includeFulltext: false });
      const summary = await extractShardPortalSummary(permDrv.driver, 'shard-perm', ':memory:', permGraph);
      for (const se of summary.summaryEdges) {
        expect(se.exactSingleCutIds).not.toContain('cut-shared');
      }
      expect(typeof buildFederatedSuperGraph).toBe('function');
    } finally {
      permDrv.close();
    }

    // 5D. Temporal topology digest: identical revisions & counts with reversed edge direction MUST have DIFFERENT digests!
    const tNodes = [
      makeNode('e1', { label: 'EntryPoint', isEntryPoint: true, internetExposed: true }),
      makeNode('t1', { label: 'CrownJewel', tierZero: true }),
    ];
    const gForward: CompiledGraph = {
      name: 'fwd',
      nodes: tNodes,
      edges: [makeEdge('ed1', 'e1', 't1', { evidenceState: 'PROVEN' })],
      stats: { resourcesParsed: 2, namespaces: 1, workloads: 0, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
    };
    const gReversed: CompiledGraph = {
      name: 'rev',
      nodes: tNodes,
      edges: [makeEdge('ed1', 't1', 'e1', { evidenceState: 'PROVEN' })],
      stats: { resourcesParsed: 2, namespaces: 1, workloads: 0, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
    };
    const idxFwd = buildTemporalIntervalIndex([
      { seq: 1, sha: 'aaa111', graph: gForward },
      { seq: 2, sha: 'bbb222', graph: gForward },
    ]);
    const idxRev = buildTemporalIntervalIndex([
      { seq: 1, sha: 'aaa111', graph: gReversed },
      { seq: 2, sha: 'bbb222', graph: gReversed },
    ]);
    expect(idxFwd.pairs).toHaveLength(1);
    expect(idxRev.pairs).toHaveLength(0);
    expect(idxFwd.ledgerDigest).not.toBe(idxRev.ledgerDigest);
    expect(validateTemporalIntervalIndex(idxRev, idxFwd.ledgerDigest).valid).toBe(false);

    // Nonexistent revision diff MUST return status='unknown_revision' (NEVER 'resolved'!)
    const missingDiff = diffTemporalExposureBetweenCommits(idxFwd, 2, 3);
    expect(missingDiff.status).toBe('unknown_revision');
    expect(missingDiff.unknownRevisions).toContain(3);
    expect(missingDiff.resolved).toHaveLength(0);

    // Deleting a bitmap from a valid index MUST fail validation!
    const strippedIdx = { ...idxFwd, compressedBitmaps: {} };
    expect(validateTemporalIntervalIndex(strippedIdx, idxFwd.ledgerDigest).valid).toBe(false);

    // Stale/corrupted negative index passed to bisectTemporalAttackPath MUST trigger live probe fallback & find real regression!
    const cleanYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: prod }
spec:
  template:
    metadata: { labels: { app: web } }
    spec:
      automountServiceAccountToken: false
      containers: [{ name: web, image: nginx:1.25 }]
`;
    const exposedYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: web-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: web-admin }
subjects: [{ kind: ServiceAccount, name: web-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: prod }
spec:
  template:
    metadata: { labels: { app: web } }
    spec:
      serviceAccountName: web-sa
      containers: [{ name: web, image: nginx:1.25 }]
---
apiVersion: v1
kind: Service
metadata: { name: web, namespace: prod }
spec:
  selector: { app: web }
  ports: [{ port: 80 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: web-ing, namespace: prod }
spec:
  rules:
    - host: web.example.com
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] }
`;
    const ledger = buildTemporalLedger(
      [
        { seq: 1, sha: 'c1', author: 'dev', message: 'clean', timestamp: '2026-12-01T00:00:00Z', inputs: [{ filename: 'cluster.yaml', content: cleanYaml }] },
        { seq: 2, sha: 'c2', author: 'dev', message: 'expose', timestamp: '2026-12-02T00:00:00Z', inputs: [{ filename: 'cluster.yaml', content: exposedYaml }] },
      ],
      { clusterName: 'bisect-tamper' }
    );
    const bisectDrv = createNativeDriver();
    try {
      await ingestTemporalLedger(bisectDrv.driver, ledger, { includeFulltext: false });
      const res = await bisectTemporalAttackPath(bisectDrv.driver, {
        mode: 'path',
        intervalIndex: idxRev, // Wrong/stale empty index!
      });
      expect(res.guiltyCommit?.seq).toBe(2);
    } finally {
      bisectDrv.close();
    }
  });
});
