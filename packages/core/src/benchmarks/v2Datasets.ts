import type {
  AttackEdgeKind,
  CompiledGraph,
  CutCategory,
  GraphDelta,
  GraphEdge,
  GraphNode,
  PortalNodeRef,
  PortalSummaryEdge,
  RemediationKind,
  SbomEdge,
  SbomInventoryGraph,
  SbomNode,
  Severity,
  ShardPortalSummary,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';

export interface BenchmarkSourceFile {
  filename: string;
  content: string;
}

export interface DualLayerHyperscaleOptions {
  namespaces: number;
  workloadsPerNs: number;
  uniqueImages: number;
  uniquePackages: number;
  uniqueCves: number;
  packagesPerImage: number;
  cvesPerPackageAvg: number;
}

export interface DualLayerHyperscaleFixture {
  tierName: string;
  graph: CompiledGraph;
  metrics: {
    planeANodes: number;
    planeAEdges: number;
    planeBNodes: number;
    planeBEdges: number;
    totalNodes: number;
    totalEdges: number;
    rawPackageRefs: number;
    uniquePackageNodes: number;
    purlDedupRatio: number;
    rawCveFindings: number;
    uniqueCveNodes: number;
    cveDedupRatio: number;
    kevCveCount: number;
  };
  sampleWorkloadIds: string[];
  sampleTargetNamespace: string;
}

export interface ZeroDayBenchmarkScenario {
  id: string;
  name: string;
  cveId: string;
  inKev: boolean;
  cvss: number;
  exploitClass: 'RCE' | 'CONTAINER_ESCAPE' | 'K8S_CLUSTER_NET_RCE';
  purlPrefix: string;
  hasDiamondDetour: boolean;
  expectedMinCutsToZero: number;
  expectedResidualExposurePct: number;
  graph: CompiledGraph;
}

export interface CicdCrossPlaneScenario {
  id: string;
  name: string;
  category: 'GitHub Actions -> Cloud OIDC' | 'GitHub Actions -> GitOps' | 'GitHub Actions -> Registry -> K8s' | 'GitOps Control Plane' | 'Negative Control';
  expectedReachable: boolean;
  repoName: string;
  inputs: BenchmarkSourceFile[];
}

export interface FederatedEstateFixture {
  clusterCount: number;
  nodesPerCluster: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  shards: ShardPortalSummary[];
  globalEdges: GraphEdge[];
  expectedGlobalHubCutId: string;
  expectedCompromisedClusters: number;
}

// ============================================================================
// Internal Graph Construction Helpers (Zero External Dependencies)
// ============================================================================

function makeNode(
  partial: Partial<GraphNode> & Pick<GraphNode, 'id' | 'label' | 'kind' | 'name'>
): GraphNode {
  return {
    namespace: '',
    tierZero: false,
    isEntryPoint: false,
    internetExposed: false,
    riskScore: partial.tierZero ? 100 : partial.internetExposed ? 75 : 30,
    summary: `${partial.kind}/${partial.name}`,
    sourceFile: 'synthetic-v2.yaml',
    sourceLine: 1,
    metadata: {},
    ...partial,
  };
}

function makeEdge(
  id: string,
  from: string,
  to: string,
  kind: AttackEdgeKind,
  opts: {
    cutId: string;
    remediable?: boolean;
    remediationKind?: RemediationKind | 'none';
    remediationTitle?: string;
    remediationSummary?: string;
    remediationPatch?: string;
    reason?: string;
    sourceFile?: string;
    sourceLine?: number;
    resourceRef?: string;
    severity?: Severity;
    weight?: number;
    remediationCost?: number;
    cutCategory?: CutCategory;
    patchAvailable?: boolean;
    isVirtualPatch?: boolean;
    cveId?: string;
    inKev?: boolean;
    epss?: number;
    cvss?: number;
  }
): GraphEdge {
  const tech = TECHNIQUES[kind];
  return {
    id,
    from,
    to,
    kind,
    layer: tech.layer,
    technique: tech.technique,
    mitreId: tech.mitreId,
    severity: opts.severity ?? tech.severity,
    weight: opts.weight ?? 1,
    remediable: opts.remediable ?? true,
    cutId: opts.cutId,
    remediationKind: opts.remediationKind ?? 'none',
    remediationTitle: opts.remediationTitle ?? tech.technique,
    remediationSummary: opts.remediationSummary ?? tech.description,
    remediationPatch: opts.remediationPatch ?? `# Remediate ${opts.cutId}`,
    reason: opts.reason ?? tech.description,
    sourceFile: opts.sourceFile ?? 'synthetic-v2.yaml',
    sourceLine: opts.sourceLine ?? 1,
    resourceRef: opts.resourceRef ?? opts.cutId,
    ...(opts.remediationCost !== undefined ? { remediationCost: opts.remediationCost } : {}),
    ...(opts.cutCategory !== undefined ? { cutCategory: opts.cutCategory } : {}),
    ...(opts.patchAvailable !== undefined ? { patchAvailable: opts.patchAvailable } : {}),
    ...(opts.isVirtualPatch !== undefined ? { isVirtualPatch: opts.isVirtualPatch } : {}),
    ...(opts.cveId !== undefined ? { cveId: opts.cveId } : {}),
    ...(opts.inKev !== undefined ? { inKev: opts.inKev } : {}),
    ...(opts.epss !== undefined ? { epss: opts.epss } : {}),
    ...(opts.cvss !== undefined ? { cvss: opts.cvss } : {}),
  };
}

function finalizeCompiledGraph(
  name: string,
  nodes: GraphNode[],
  edges: GraphEdge[],
  sbomGraph?: SbomInventoryGraph,
  workloadImages?: Record<string, string[]>
): CompiledGraph {
  const namespaces = new Set(nodes.map((n) => n.namespace).filter(Boolean));
  return {
    name,
    nodes,
    edges,
    stats: {
      resourcesParsed: nodes.length,
      namespaces: namespaces.size,
      workloads: nodes.filter((n) => n.label === 'Workload').length,
      principals: nodes.filter((n) => n.label === 'Principal').length,
      roles: nodes.filter((n) => n.label === 'Role').length,
      secrets: nodes.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      internetExposedCount: nodes.filter((n) => n.internetExposed).length,
      parseMs: 0,
      compileMs: 0,
    },
    warnings: [],
    ...(sbomGraph ? { sbomGraph } : {}),
    ...(workloadImages ? { workloadImages } : {}),
  };
}

// ============================================================================
// 1. Real-Composition Dual-Layer Hyperscale Generator (15k / 50k / 105k Nodes)
// ============================================================================

export const HYPERSCALE_PRESETS: Record<'15k' | '50k' | '105k', DualLayerHyperscaleOptions> = {
  // ~15,600 total nodes / ~27k edges (~1,800 Plane-A + ~13,800 Plane-B), ~8.7x PURL dedup, ~10x CVE dedup
  '15k': {
    namespaces: 18,
    workloadsPerNs: 18,
    uniqueImages: 100,
    uniquePackages: 8600,
    uniqueCves: 5200,
    packagesPerImage: 220,
    cvesPerPackageAvg: 1,
  },
  // ~50,700 total nodes / ~88k edges (~5,200 Plane-A + ~45,500 Plane-B), ~9.0x PURL dedup, ~11x CVE dedup
  '50k': {
    namespaces: 52,
    workloadsPerNs: 22,
    uniqueImages: 290,
    uniquePackages: 29000,
    uniqueCves: 16200,
    packagesPerImage: 220,
    cvesPerPackageAvg: 1,
  },
  // ~105,600 total nodes / ~179k edges (~10,300 Plane-A + ~95,300 Plane-B), ~9.7x PURL dedup, ~12x CVE dedup
  '105k': {
    namespaces: 100,
    workloadsPerNs: 24,
    uniqueImages: 540,
    uniquePackages: 62000,
    uniqueCves: 32800,
    packagesPerImage: 240,
    cvesPerPackageAvg: 1,
  },
};

const REAL_BASE_ECOSYSTEMS = [
  { eco: 'deb', prefix: 'pkg:deb/debian', pkgs: ['openssl', 'glibc', 'libxml2', 'curl', 'zlib1g', 'libssl3', 'expat', 'sqlite3'] },
  { eco: 'apk', prefix: 'pkg:apk/alpine', pkgs: ['musl', 'busybox', 'libcrypto3', 'nghttp2-libs', 'ca-certificates'] },
  { eco: 'golang', prefix: 'pkg:golang', pkgs: ['stdlib', 'golang.org/x/net', 'golang.org/x/crypto', 'google.golang.org/grpc', 'github.com/opencontainers/runc'] },
  { eco: 'maven', prefix: 'pkg:maven', pkgs: ['org.apache.logging.log4j/log4j-core', 'org.apache.tomcat.embed/tomcat-embed-core', 'org.springframework/spring-web', 'com.fasterxml.jackson.core/jackson-databind'] },
  { eco: 'npm', prefix: 'pkg:npm', pkgs: ['express', 'jsonwebtoken', 'lodash', 'axios', 'react-server-dom-webpack'] },
  { eco: 'pypi', prefix: 'pkg:pypi', pkgs: ['urllib3', 'cryptography', 'werkzeug', 'gunicorn', 'jinja2'] },
];

const ANCHOR_REAL_CVES: Array<{
  cveId: string;
  cvss: number;
  epss: number;
  inKev: boolean;
  exploitClass: 'REMOTE_RCE' | 'CONTAINER_ESCAPE' | 'K8S_CLUSTER_NET_RCE' | 'DOS_ONLY';
  patchAvailable: boolean;
  fixedVersion: string;
  pkgHint: string;
}> = [
  { cveId: 'CVE-2021-44228', cvss: 10.0, epss: 0.975, inKev: true, exploitClass: 'REMOTE_RCE', patchAvailable: true, fixedVersion: '2.17.1', pkgHint: 'log4j-core' },
  { cveId: 'CVE-2025-1974', cvss: 9.8, epss: 0.892, inKev: false, exploitClass: 'K8S_CLUSTER_NET_RCE', patchAvailable: true, fixedVersion: '1.11.5', pkgHint: 'ingress-nginx' },
  { cveId: 'CVE-2024-21626', cvss: 8.6, epss: 0.742, inKev: false, exploitClass: 'CONTAINER_ESCAPE', patchAvailable: true, fixedVersion: '1.1.12', pkgHint: 'runc' },
  { cveId: 'CVE-2022-0185', cvss: 8.4, epss: 0.815, inKev: true, exploitClass: 'CONTAINER_ESCAPE', patchAvailable: true, fixedVersion: '5.16.2', pkgHint: 'linux-kernel' },
  { cveId: 'CVE-2023-44487', cvss: 7.5, epss: 0.944, inKev: true, exploitClass: 'DOS_ONLY', patchAvailable: true, fixedVersion: '0.17.0', pkgHint: 'golang.org/x/net' },
  { cveId: 'CVE-2025-24813', cvss: 9.8, epss: 0.912, inKev: true, exploitClass: 'REMOTE_RCE', patchAvailable: true, fixedVersion: '10.1.35', pkgHint: 'tomcat-embed-core' },
  { cveId: 'CVE-2025-55182', cvss: 10.0, epss: 0.931, inKev: true, exploitClass: 'REMOTE_RCE', patchAvailable: true, fixedVersion: '19.1.2', pkgHint: 'react-server-dom-webpack' },
  { cveId: 'CVE-2024-23897', cvss: 9.8, epss: 0.961, inKev: true, exploitClass: 'REMOTE_RCE', patchAvailable: true, fixedVersion: '2.442', pkgHint: 'jenkins-cli' },
];

/**
 * Generates a deterministic Dual-Layer (Plane-A :Asset + Plane-B :SbomEntity) hyperscale graph
 * mirroring real enterprise PURL deduplication (4-10x) and CVE deduplication (6-20x).
 */
export function generateDualLayerHyperscale(
  presetOrOpts: '15k' | '50k' | '105k' | DualLayerHyperscaleOptions = '50k'
): DualLayerHyperscaleFixture {
  const tierName = typeof presetOrOpts === 'string' ? `hyperscale-${presetOrOpts}` : 'hyperscale-custom';
  const cfg = typeof presetOrOpts === 'string' ? HYPERSCALE_PRESETS[presetOrOpts] : presetOrOpts;

  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const workloadImages: Record<string, string[]> = {};
  let edgeSeq = 1;
  const nextEid = () => `he-${edgeSeq++}`;

  // Canonical Plane-A Anchors & Tier Zero Targets
  nodes.push(
    makeNode({ id: 'entry:internet', label: 'EntryPoint', kind: 'Internet', name: 'Public Internet', isEntryPoint: true, internetExposed: true, riskScore: 100 }),
    makeNode({ id: 'tz:cluster-admin', label: 'CrownJewel', kind: 'ClusterAdmin', name: 'cluster-admin', tierZero: true, riskScore: 100 }),
    makeNode({ id: 'tz:node-root', label: 'CrownJewel', kind: 'NodeRoot', name: 'node-root', tierZero: true, riskScore: 100 }),
    makeNode({ id: 'tz:cloud-admin', label: 'CrownJewel', kind: 'CloudAdmin', name: 'cloud-admin', tierZero: true, riskScore: 100 }),
    makeNode({ id: 'tz:cluster-secrets', label: 'CrownJewel', kind: 'ClusterSecrets', name: 'cluster-secrets', tierZero: true, riskScore: 100 }),
    makeNode({ id: 'node:cp-1', label: 'Node', kind: 'ControlPlaneNode', name: 'cp-1', riskScore: 95 }),
    makeNode({ id: 'node:worker-1', label: 'Node', kind: 'WorkerNode', name: 'worker-1', riskScore: 60 }),
    makeNode({ id: 'node:worker-2', label: 'Node', kind: 'WorkerNode', name: 'worker-2', riskScore: 60 }),
    makeNode({ id: 'sa:platform-ops/platform-admin', label: 'Principal', kind: 'ServiceAccount', name: 'platform-admin', namespace: 'platform-ops', riskScore: 95 }),
    makeNode({ id: 'wl:platform-ops/deployment/platform-controller', label: 'Workload', kind: 'Deployment', name: 'platform-controller', namespace: 'platform-ops', isEntryPoint: true, riskScore: 90 }),
    makeNode({ id: 'role:clusterrole/cluster-admin', label: 'Role', kind: 'ClusterRole', name: 'cluster-admin', riskScore: 100 }),
    makeNode({ id: 'cloud:arn:aws:iam::444455556666:role/ent-cloud-admin', label: 'CloudRole', kind: 'CloudIAMRole', name: 'ent-cloud-admin', isPortal: true, riskScore: 100 })
  );

  edges.push(
    makeEdge(nextEid(), 'node:cp-1', 'tz:cluster-admin', 'CONTROL_PLANE_TAKEOVER', { cutId: 'node:cp-1', remediable: false }),
    makeEdge(nextEid(), 'node:cp-1', 'tz:node-root', 'NODE_ROOT_TAKEOVER', { cutId: 'node:cp-1', remediable: false }),
    makeEdge(nextEid(), 'node:worker-1', 'tz:node-root', 'NODE_ROOT_TAKEOVER', { cutId: 'node:worker-1', remediable: false }),
    makeEdge(nextEid(), 'node:worker-2', 'tz:node-root', 'NODE_ROOT_TAKEOVER', { cutId: 'node:worker-2', remediable: false }),
    makeEdge(nextEid(), 'wl:platform-ops/deployment/platform-controller', 'sa:platform-ops/platform-admin', 'USES_SERVICE_ACCOUNT', {
      cutId: 'automount:platform-ops/platform-controller',
      remediationKind: 'disable-automount',
      cutCategory: 'identity',
    }),
    makeEdge(nextEid(), 'sa:platform-ops/platform-admin', 'role:clusterrole/cluster-admin', 'BOUND_TO_ROLE', {
      cutId: 'crb:platform-admin-binding',
      remediationKind: 'remove-binding',
      cutCategory: 'rbac',
    }),
    makeEdge(nextEid(), 'role:clusterrole/cluster-admin', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', {
      cutId: 'crb:platform-admin-binding',
      remediationKind: 'remove-binding',
      cutCategory: 'rbac',
    }),
    makeEdge(nextEid(), 'sa:platform-ops/platform-admin', 'cloud:arn:aws:iam::444455556666:role/ent-cloud-admin', 'IRSA_ASSUME_CLOUD_ROLE', {
      cutId: 'irsa:platform-ops/platform-admin',
      remediationKind: 'pin-irsa-trust',
      cutCategory: 'cloud-iam',
    }),
    makeEdge(nextEid(), 'cloud:arn:aws:iam::444455556666:role/ent-cloud-admin', 'tz:cloud-admin', 'CLOUD_ADMIN_TAKEOVER', {
      cutId: 'cloud-admin:ent-cloud-admin',
      remediationKind: 'least-privilege-cloud-iam',
      cutCategory: 'cloud-iam',
    })
  );

  const allWorkloadIds: string[] = [];
  const imageRefs: string[] = [];
  for (let i = 0; i < cfg.uniqueImages; i++) {
    const family = ['bank-of-anthos/frontend', 'bank-of-anthos/ledgerwriter', 'online-boutique/checkout', 'online-boutique/adservice', 'juice-shop/web', 'cncf/ingress-nginx', 'cncf/argocd', 'cncf/flux-controller'][i % 8];
    imageRefs.push(`registry.prod.internal/${family}:v${1 + (i % 5)}.${i % 20}.0`);
  }

  // Generate Plane-A multi-tenant workloads, SAs, Secrets, Roles, Pipelines
  for (let nsIdx = 0; nsIdx < cfg.namespaces; nsIdx++) {
    const ns = `ns-${String(nsIdx + 1).padStart(3, '0')}`;
    const deployerSaId = `sa:${ns}/${ns}-deployer`;
    const deployerWlId = `wl:${ns}/deployment/${ns}-deployer`;
    const deployerRoleId = `role:${ns}/${ns}-deployer-exec`;

    nodes.push(
      makeNode({ id: deployerSaId, label: 'Principal', kind: 'ServiceAccount', name: `${ns}-deployer`, namespace: ns }),
      makeNode({ id: deployerWlId, label: 'Workload', kind: 'Deployment', name: `${ns}-deployer`, namespace: ns, isEntryPoint: true }),
      makeNode({ id: deployerRoleId, label: 'Role', kind: 'Role', name: `${ns}-deployer-exec`, namespace: ns })
    );
    allWorkloadIds.push(deployerWlId);
    workloadImages[deployerWlId] = [imageRefs[nsIdx % cfg.uniqueImages]];

    edges.push(
      makeEdge(nextEid(), deployerWlId, deployerSaId, 'USES_SERVICE_ACCOUNT', {
        cutId: `automount:${ns}/${ns}-deployer`,
        remediationKind: 'disable-automount',
        cutCategory: 'identity',
      })
    );

    // Every 8th namespace has a cross-namespace SRE exec choke point into platform-ops!
    if (nsIdx % 8 === 0) {
      edges.push(
        makeEdge(nextEid(), deployerSaId, deployerRoleId, 'BOUND_TO_ROLE', {
          cutId: 'rb:platform-ops/shared-sre-exec',
          remediationKind: 'remove-binding',
          cutCategory: 'rbac',
        }),
        makeEdge(nextEid(), deployerRoleId, 'wl:platform-ops/deployment/platform-controller', 'POD_EXEC', {
          cutId: 'rb:platform-ops/shared-sre-exec',
          remediationKind: 'narrow-role-rule',
          cutCategory: 'rbac',
        })
      );
    }

    for (let wIdx = 0; wIdx < cfg.workloadsPerNs; wIdx++) {
      const wlName = `svc-${nsIdx + 1}-${wIdx + 1}`;
      const wlId = `wl:${ns}/deployment/${wlName}`;
      const saId = `sa:${ns}/${wlName}-sa`;
      const secId = `secret:${ns}/${wlName}-cfg`;
      const isPublic = wIdx === 0 && nsIdx % 4 === 0;
      const isHardened = wIdx % 3 === 0 && !isPublic;

      nodes.push(
        makeNode({
          id: wlId,
          label: 'Workload',
          kind: 'Deployment',
          name: wlName,
          namespace: ns,
          isEntryPoint: true,
          internetExposed: false, // In CVE-gated dual-layer mode, toxic exposure flows through ExposureGate!
          metadata: { hasPublicIngress: isPublic, hardened: isHardened },
        }),
        makeNode({ id: saId, label: 'Principal', kind: 'ServiceAccount', name: `${wlName}-sa`, namespace: ns }),
        makeNode({ id: secId, label: 'Secret', kind: 'Secret', name: `${wlName}-cfg`, namespace: ns })
      );

      allWorkloadIds.push(wlId);
      workloadImages[wlId] = [imageRefs[(nsIdx * cfg.workloadsPerNs + wIdx) % cfg.uniqueImages]];

      if (!isHardened) {
        edges.push(
          makeEdge(nextEid(), wlId, saId, 'USES_SERVICE_ACCOUNT', {
            cutId: `automount:${ns}/${wlName}`,
            remediationKind: 'disable-automount',
            cutCategory: 'identity',
          })
        );
      }

      // Connect public workloads via serial ExposureGate -> CVE_EXPLOIT_RCE -> Workload
      if (isPublic) {
        const gateId = `gate:expose/${ns}/${wlName}`;
        const anchor = ANCHOR_REAL_CVES[nsIdx % ANCHOR_REAL_CVES.length];
        nodes.push(
          makeNode({
            id: gateId,
            label: 'ExposureGate',
            kind: 'ExposureGate',
            name: `ingress-${wlName}`,
            namespace: ns,
            metadata: { gateType: 'internet-cve' },
          })
        );
        edges.push(
          makeEdge(nextEid(), 'entry:internet', gateId, 'EXPOSES_WORKLOAD', {
            cutId: `vpatch:netpol:${ns}/${wlName}`,
            remediationKind: 'apply-network-policy',
            cutCategory: 'virtual-patch',
            isVirtualPatch: true,
            remediationCost: 4.0,
          }),
          makeEdge(nextEid(), gateId, wlId, 'CVE_EXPLOIT_RCE', {
            cutId: `pkg-upgrade:${anchor.cveId}:${ns}/${wlName}`,
            remediationKind: 'upgrade-package',
            cutCategory: 'software-patch',
            patchAvailable: anchor.patchAvailable,
            cveId: anchor.cveId,
            inKev: anchor.inKev,
            epss: anchor.epss,
            cvss: anchor.cvss,
            remediationCost: 8.0,
          })
        );
      }

      // Some services can exec into their team deployer (multi-hop lateral chain!)
      if (wIdx <= 1 && nsIdx % 8 === 0) {
        const devRoleId = `role:${ns}/${wlName}-dev`;
        nodes.push(makeNode({ id: devRoleId, label: 'Role', kind: 'Role', name: `${wlName}-dev`, namespace: ns }));
        edges.push(
          makeEdge(nextEid(), saId, devRoleId, 'BOUND_TO_ROLE', {
            cutId: `rb:${ns}/${wlName}-dev`,
            remediationKind: 'remove-binding',
            cutCategory: 'rbac',
          }),
          makeEdge(nextEid(), devRoleId, deployerWlId, 'POD_EXEC', {
            cutId: `rb:${ns}/${wlName}-dev`,
            remediationKind: 'narrow-role-rule',
            cutCategory: 'rbac',
          })
        );
      } else if (wIdx === 2 && nsIdx % 10 === 1) {
        // Privileged container escape to worker node
        edges.push(
          makeEdge(nextEid(), wlId, 'node:worker-1', 'CE_PRIVILEGED', {
            cutId: `harden:${ns}/${wlName}:privileged`,
            remediationKind: 'harden-workload',
            cutCategory: 'workload',
          })
        );
      }
    }
  }

  // ============================================================================
  // Plane B (:SbomEntity ONLY — Image, Package, CVE — ZERO :Asset/:ATTACK!)
  // ============================================================================
  const sbomNodes: SbomNode[] = [];
  const sbomEdges: SbomEdge[] = [];

  // 1. Image nodes
  const imageNodeIds: string[] = [];
  for (let i = 0; i < cfg.uniqueImages; i++) {
    const imgId = `img:sha256:${String(i + 1).padStart(12, '0')}abcdef0123456789`;
    imageNodeIds.push(imgId);
    sbomNodes.push({
      id: imgId,
      label: 'Image',
      name: imageRefs[i],
      digest: `sha256:${String(i + 1).padStart(12, '0')}abcdef0123456789`,
    });
  }

  // 2. Deduplicated Package (PURL) nodes
  const pkgNodeIds: string[] = [];
  for (let p = 0; p < cfg.uniquePackages; p++) {
    const ecoBucket = REAL_BASE_ECOSYSTEMS[p % REAL_BASE_ECOSYSTEMS.length];
    const basePkg = ecoBucket.pkgs[p % ecoBucket.pkgs.length];
    const ver = `${1 + (p % 6)}.${(p * 7) % 24}.${p % 15}`;
    const purl = `${ecoBucket.prefix}/${basePkg}-${Math.floor(p / 30)}@${ver}`;
    const pid = `pkg:${p}`;
    pkgNodeIds.push(pid);
    sbomNodes.push({
      id: pid,
      label: 'Package',
      name: `${basePkg}-${Math.floor(p / 30)}`,
      version: ver,
      ecosystem: ecoBucket.eco,
      purl,
    });
  }

  // 3. Deduplicated CVE nodes (first 8 are our real verified anchor CVEs!)
  const cveNodeIds: string[] = [];
  let kevCveCount = 0;
  for (let c = 0; c < cfg.uniqueCves; c++) {
    if (c < ANCHOR_REAL_CVES.length) {
      const a = ANCHOR_REAL_CVES[c];
      const cid = `cve:${a.cveId}`;
      cveNodeIds.push(cid);
      if (a.inKev) kevCveCount++;
      sbomNodes.push({
        id: cid,
        label: 'CVE',
        name: a.cveId,
        cveId: a.cveId,
        cvss: a.cvss,
        epss: a.epss,
        inKev: a.inKev,
        patchAvailable: a.patchAvailable,
        fixedVersion: a.fixedVersion,
        exploitClass: a.exploitClass,
      });
    } else {
      const year = 2020 + (c % 7);
      const num = 10000 + c;
      const cveId = `CVE-${year}-${num}`;
      const cid = `cve:${cveId}`;
      cveNodeIds.push(cid);
      const isKev = c % 250 === 0; // ~0.4% real-world KEV ratio
      if (isKev) kevCveCount++;
      // Calibrated to empirical 18-image Trivy production distribution:
      // ~6% Critical (>=9.0), ~30% High (7.0-8.9), ~64% Medium/Low (<7.0)
      const cvssBucket = (c * 37) % 100;
      const cvss = isKev
        ? Number((9.0 + (c % 9) / 10).toFixed(1))
        : cvssBucket < 6
          ? Number((9.0 + (c % 10) / 10).toFixed(1))
          : cvssBucket < 36
            ? Number((7.0 + ((c * 7) % 20) / 10).toFixed(1))
            : Number((3.5 + ((c * 11) % 35) / 10).toFixed(1));
      const epss = Number((isKev ? 0.72 + (c % 25) / 100 : ((c * 17) % 45) / 1000).toFixed(4));
      const exploitClass =
        c % 11 === 0 ? 'DOS_ONLY' : cvss >= 9.0 ? 'REMOTE_RCE' : cvss >= 7.5 ? 'AUTH_BYPASS' : 'INFO_ONLY';
      sbomNodes.push({
        id: cid,
        label: 'CVE',
        name: cveId,
        cveId,
        cvss,
        epss,
        inKev: isKev,
        patchAvailable: c % 9 !== 0,
        fixedVersion: c % 9 !== 0 ? '2.0.1' : '',
        exploitClass,
      });
    }
  }

  // 4. RUNS_IMAGE edges (Workload -> Image)
  for (let w = 0; w < allWorkloadIds.length; w++) {
    const imgId = imageNodeIds[w % cfg.uniqueImages];
    sbomEdges.push({
      type: 'RUNS_IMAGE',
      from: allWorkloadIds[w],
      to: imgId,
      containerName: 'app',
      matchTier: 1,
    });
  }

  // 5. CONTAINS_PKG edges (Image -> Package) with realistic shared base-layer hub distribution!
  //    Shared OS base packages (first 8% of uniquePackages) appear across many images (base-layer sharing),
  //    while app-specific packages are distributed across service images (~220-240 pkgs/image).
  const sharedBaseCount = Math.max(40, Math.floor(cfg.uniquePackages * 0.08));
  const perImgBudget = Math.max(20, cfg.packagesPerImage);
  const sharedPerImg = Math.min(sharedBaseCount, Math.floor(perImgBudget * 0.35));
  const appPerImg = perImgBudget - sharedPerImg;

  let imageContainsEdges = 0;
  let devExcluded = 0;
  for (let i = 0; i < cfg.uniqueImages; i++) {
    const imgId = imageNodeIds[i];
    // Shared OS/runtime base packages
    for (let s = 0; s < sharedPerImg; s++) {
      const pid = pkgNodeIds[(i * 7 + s) % sharedBaseCount];
      sbomEdges.push({
        type: 'CONTAINS_PKG',
        from: imgId,
        to: pid,
        direct: s < 12,
        depth: s < 12 ? 1 : 2,
        runtimeScope: 'runtime',
      });
      imageContainsEdges++;
    }
    // App-layer packages
    const appPool = cfg.uniquePackages - sharedBaseCount;
    for (let a = 0; a < appPerImg; a++) {
      const pid = pkgNodeIds[sharedBaseCount + ((i * 97 + a * 13) % appPool)];
      const isDev = a % 15 === 0;
      if (isDev) devExcluded++;
      sbomEdges.push({
        type: 'CONTAINS_PKG',
        from: imgId,
        to: pid,
        direct: a < 10,
        depth: a < 10 ? 1 : 3,
        runtimeScope: isDev ? 'dev' : 'runtime',
      });
      imageContainsEdges++;
    }
  }

  // 6. AFFECTED_BY edges (Package -> CVE) — realistic container vulnerability concentration:
  //    only ~20% of packages carry CVEs (primarily shared OS/runtime libs + select app deps),
  //    keeping total edge density ~1.7x-1.8x nodes (~178k edges @ 105k nodes).
  let affectedEdges = 0;
  let vexSuppressed = 0;
  let dosFiltered = 0;
  const vulnPkgPoolSize = Math.max(200, Math.floor(cfg.uniquePackages * 0.22));
  for (let c = 0; c < cfg.uniqueCves; c++) {
    const cid = cveNodeIds[c];
    const cveMeta = sbomNodes[cfg.uniqueImages + cfg.uniquePackages + c];
    const fanIn = c < ANCHOR_REAL_CVES.length ? 3 : c % 10 === 0 ? 2 : Math.max(1, cfg.cvesPerPackageAvg);
    for (let k = 0; k < fanIn; k++) {
      const pid = pkgNodeIds[(c * 19 + k * 31) % vulnPkgPoolSize];
      const isVexNotAffected = c >= ANCHOR_REAL_CVES.length && (c + k) % 5 === 0;
      if (isVexNotAffected) vexSuppressed++;
      if (cveMeta.exploitClass === 'DOS_ONLY') dosFiltered++;
      sbomEdges.push({
        type: 'AFFECTED_BY',
        from: pid,
        to: cid,
        cutId: `pkg-upgrade:${cveMeta.cveId}`,
        patchAvailable: cveMeta.patchAvailable ?? true,
        fixedVersion: cveMeta.fixedVersion ?? '2.0.1',
        vexStatus: isVexNotAffected ? 'not_affected' : 'affected',
        vexJustification: isVexNotAffected ? 'vulnerable_code_not_in_execute_path' : undefined,
        reachability: isVexNotAffected ? 'UNREACHABLE' : c < ANCHOR_REAL_CVES.length ? 'IMPORT_REACHABLE' : 'PACKAGE_PRESENT',
      });
      affectedEdges++;
    }
  }

  // Un-deduplicated per-workload package & CVE counts (what naive container-by-container scanners emit)
  const avgWorkloadsPerImage = Math.max(1, allWorkloadIds.length / cfg.uniqueImages);
  const rawPackageRefs = Math.round(imageContainsEdges * avgWorkloadsPerImage);
  const avgImagesPerPkg = Math.max(1, imageContainsEdges / cfg.uniquePackages);
  const rawCveFindings = Math.round(affectedEdges * avgImagesPerPkg * avgWorkloadsPerImage);

  const sbomGraph: SbomInventoryGraph = {
    nodes: sbomNodes,
    edges: sbomEdges,
    stats: {
      images: cfg.uniqueImages,
      packages: cfg.uniquePackages,
      cves: cfg.uniqueCves,
      affectedEdges,
      vexSuppressed,
      devExcluded,
      dosFiltered,
    },
  };

  const graph = finalizeCompiledGraph(tierName, nodes, edges, sbomGraph, workloadImages);
  const totalNodes = nodes.length + sbomNodes.length;
  const totalEdges = edges.length + sbomEdges.length;

  return {
    tierName,
    graph,
    metrics: {
      planeANodes: nodes.length,
      planeAEdges: edges.length,
      planeBNodes: sbomNodes.length,
      planeBEdges: sbomEdges.length,
      totalNodes,
      totalEdges,
      rawPackageRefs,
      uniquePackageNodes: cfg.uniquePackages,
      purlDedupRatio: Number((rawPackageRefs / Math.max(1, cfg.uniquePackages)).toFixed(2)),
      rawCveFindings,
      uniqueCveNodes: cfg.uniqueCves,
      cveDedupRatio: Number((rawCveFindings / Math.max(1, cfg.uniqueCves)).toFixed(2)),
      kevCveCount,
    },
    sampleWorkloadIds: allWorkloadIds.slice(0, 20),
    sampleTargetNamespace: 'ns-001',
  };
}

/**
 * Generates 50 deterministic GraphDelta admission/PR mutations (25 PASS + 25 FAIL)
 * for benchmarking RelateSpeculativeBorrowChecker latency & concurrency on 15k-105k graphs.
 */
export function generateBorrowCheckerMutations(
  count = 50
): Array<{ id: string; expectedVerdict: 'PASS' | 'FAIL'; delta: GraphDelta }> {
  const out: Array<{ id: string; expectedVerdict: 'PASS' | 'FAIL'; delta: GraphDelta }> = [];
  for (let i = 0; i < count; i++) {
    const risky = i % 2 === 1;
    const wlId = `wl:ns-001/deployment/pr-mut-${i}`;
    const saId = `sa:ns-001/pr-mut-${i}-sa`;
    const roleId = `role:ns-001/pr-mut-${i}-role`;

    if (!risky) {
      // Hardened least-privilege Deployment (0 path to Tier Zero -> PASS!)
      out.push({
        id: `mut-pass-${i}`,
        expectedVerdict: 'PASS',
        delta: {
          resourceKey: `Deployment/ns-001/pr-mut-${i}`,
          removeNodeIds: [],
          removeEdges: [],
          upsertNodes: [
            makeNode({ id: wlId, label: 'Workload', kind: 'Deployment', name: `pr-mut-${i}`, namespace: 'ns-001', isEntryPoint: true }),
            makeNode({ id: saId, label: 'Principal', kind: 'ServiceAccount', name: `pr-mut-${i}-sa`, namespace: 'ns-001' }),
          ],
          addEdges: [
            makeEdge(`mut-e-pass-${i}`, wlId, saId, 'USES_SERVICE_ACCOUNT', {
              cutId: `automount:ns-001/pr-mut-${i}`,
              remediationKind: 'disable-automount',
            }),
          ],
        },
      });
    } else {
      // Risky PR introducing a new pods/exec pivot into platform-controller -> cluster-admin (FAIL!)
      out.push({
        id: `mut-fail-${i}`,
        expectedVerdict: 'FAIL',
        delta: {
          resourceKey: `RoleBinding/ns-001/pr-mut-${i}-rb`,
          removeNodeIds: [],
          removeEdges: [],
          upsertNodes: [
            makeNode({ id: wlId, label: 'Workload', kind: 'Deployment', name: `pr-mut-${i}`, namespace: 'ns-001', isEntryPoint: true, internetExposed: i % 4 === 1 }),
            makeNode({ id: saId, label: 'Principal', kind: 'ServiceAccount', name: `pr-mut-${i}-sa`, namespace: 'ns-001' }),
            makeNode({ id: roleId, label: 'Role', kind: 'Role', name: `pr-mut-${i}-role`, namespace: 'ns-001' }),
          ],
          addEdges: [
            makeEdge(`mut-e-f1-${i}`, wlId, saId, 'USES_SERVICE_ACCOUNT', {
              cutId: `automount:ns-001/pr-mut-${i}`,
              remediationKind: 'disable-automount',
            }),
            makeEdge(`mut-e-f2-${i}`, saId, roleId, 'BOUND_TO_ROLE', {
              cutId: `rb:ns-001/pr-mut-${i}-rb`,
              remediationKind: 'remove-binding',
            }),
            makeEdge(`mut-e-f3-${i}`, roleId, 'wl:platform-ops/deployment/platform-controller', 'POD_EXEC', {
              cutId: `rb:ns-001/pr-mut-${i}-rb`,
              remediationKind: 'narrow-role-rule',
            }),
          ],
        },
      });
    }
  }
  return out;
}

// ============================================================================
// 2. 12 Real-World KEV & Non-KEV Zero-Day Virtual-Patch Scenarios (w/ Detours)
// ============================================================================

function buildZeroDayScenario(spec: {
  id: string;
  name: string;
  cveId: string;
  inKev: boolean;
  cvss: number;
  epss: number;
  exploitClass: 'RCE' | 'CONTAINER_ESCAPE' | 'K8S_CLUSTER_NET_RCE';
  purlPrefix: string;
  pkgName: string;
  pkgVersion: string;
  hasDiamondDetour: boolean;
  expectedMinCutsToZero: number;
}): ZeroDayBenchmarkScenario {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const ns = 'prod';
  const wlId = `wl:${ns}/deployment/target-app`;
  const saId = `sa:${ns}/target-app-sa`;
  const roleId = `role:clusterrole/target-elevated`;
  const nodeId = 'node:prod-worker-1';
  const cloudId = 'cloud:arn:aws:iam::111122223333:role/prod-app-irsa';
  const tzAdmin = 'tz:cluster-admin';
  const tzNode = 'tz:node-root';
  const tzCloud = 'tz:cloud-admin';
  const tzSec = 'tz:cluster-secrets';

  nodes.push(
    makeNode({ id: 'entry:internet', label: 'EntryPoint', kind: 'Internet', name: 'Public Internet', isEntryPoint: true, internetExposed: true }),
    makeNode({ id: 'entry:cluster-pod-network', label: 'EntryPoint', kind: 'ClusterNetwork', name: 'Cluster Pod Network', isEntryPoint: true, metadata: { external: true } }),
    makeNode({ id: wlId, label: 'Workload', kind: 'Deployment', name: 'target-app', namespace: ns, isEntryPoint: true, internetExposed: false }),
    makeNode({ id: saId, label: 'Principal', kind: 'ServiceAccount', name: 'target-app-sa', namespace: ns }),
    makeNode({ id: roleId, label: 'Role', kind: 'ClusterRole', name: 'target-elevated' }),
    makeNode({ id: nodeId, label: 'Node', kind: 'WorkerNode', name: 'prod-worker-1' }),
    makeNode({ id: cloudId, label: 'CloudRole', kind: 'CloudIAMRole', name: 'prod-app-irsa' }),
    makeNode({ id: tzAdmin, label: 'CrownJewel', kind: 'ClusterAdmin', name: 'cluster-admin', tierZero: true }),
    makeNode({ id: tzNode, label: 'CrownJewel', kind: 'NodeRoot', name: 'node-root', tierZero: true }),
    makeNode({ id: tzCloud, label: 'CrownJewel', kind: 'CloudAdmin', name: 'cloud-admin', tierZero: true }),
    makeNode({ id: tzSec, label: 'CrownJewel', kind: 'ClusterSecrets', name: 'cluster-secrets', tierZero: true })
  );

  // Plane B SBOM record linking target-app -> unpatchable zero-day package -> CVE!
  const imgId = `img:${spec.id}`;
  const pkgId = `pkg:${spec.id}`;
  const cveNodeId = `cve:${spec.cveId}`;
  const sbomGraph: SbomInventoryGraph = {
    nodes: [
      { id: imgId, label: 'Image', name: `acme/${spec.id}:1.0.0`, digest: `sha256:${spec.id.padEnd(64, '0')}` },
      { id: pkgId, label: 'Package', name: spec.pkgName, version: spec.pkgVersion, purl: `${spec.purlPrefix}@${spec.pkgVersion}` },
      {
        id: cveNodeId,
        label: 'CVE',
        name: spec.cveId,
        cveId: spec.cveId,
        cvss: spec.cvss,
        epss: spec.epss,
        inKev: spec.inKev,
        patchAvailable: false,
        fixedVersion: '',
        exploitClass: spec.exploitClass === 'RCE' ? 'REMOTE_RCE' : spec.exploitClass,
      },
    ],
    edges: [
      { type: 'RUNS_IMAGE', from: wlId, to: imgId, containerName: 'app', matchTier: 1 },
      { type: 'CONTAINS_PKG', from: imgId, to: pkgId, direct: true, depth: 1, runtimeScope: 'runtime' },
      { type: 'AFFECTED_BY', from: pkgId, to: cveNodeId, cutId: `pkg-upgrade:${spec.cveId}`, patchAvailable: false, fixedVersion: '', vexStatus: 'affected', reachability: 'IMPORT_REACHABLE' },
    ],
    stats: { images: 1, packages: 1, cves: 1, affectedEdges: 1, vexSuppressed: 0, devExcluded: 0, dosFiltered: 0 },
  };

  if (spec.exploitClass === 'K8S_CLUSTER_NET_RCE') {
    // CVE-2025-1974 IngressNightmare topology (Resolution C6!)
    const gateId = `gate:webhook/${ns}/target-app`;
    nodes.push(makeNode({ id: gateId, label: 'ExposureGate', kind: 'ExposureGate', name: 'webhook-8443', namespace: ns }));
    edges.push(
      makeEdge(`${spec.id}-e1`, 'entry:cluster-pod-network', gateId, 'EXPOSES_WORKLOAD', {
        cutId: `vpatch:netpol:${ns}/target-app:8443`,
        remediationKind: 'apply-network-policy',
        remediationTitle: 'Apply NetworkPolicy restricting admission webhook :8443 to kube-apiserver',
        cutCategory: 'virtual-patch',
        isVirtualPatch: true,
        remediationCost: 4.0,
      }),
      makeEdge(`${spec.id}-e2`, gateId, wlId, 'CVE_CLUSTER_NETWORK_RCE', {
        cutId: `pkg-upgrade:${spec.cveId}`,
        remediable: false,
        patchAvailable: false,
        cveId: spec.cveId,
        inKev: spec.inKev,
        cvss: spec.cvss,
        epss: spec.epss,
        cutCategory: 'software-patch',
      }),
      makeEdge(`${spec.id}-e3`, wlId, saId, 'USES_SERVICE_ACCOUNT', {
        cutId: `automount:${ns}/target-app`,
        remediationKind: 'disable-automount',
        cutCategory: 'identity',
        remediationCost: 1.5,
      }),
      makeEdge(`${spec.id}-e4`, saId, roleId, 'BOUND_TO_ROLE', {
        cutId: `crb:${spec.id}-secrets`,
        remediationKind: 'remove-binding',
        cutCategory: 'rbac',
        remediationCost: 2.0,
      }),
      makeEdge(`${spec.id}-e5`, roleId, tzSec, 'SECRET_EXFIL_CLUSTER', {
        cutId: `rule:${spec.id}-secrets`,
        remediationKind: 'narrow-role-rule',
        cutCategory: 'rbac',
        remediationCost: 2.0,
      })
    );
    if (spec.hasDiamondDetour) {
      // Parallel detour: ALSO exposed via public Ingress AND static SA token Secret bypasses automount!
      const pubGateId = `gate:expose/${ns}/target-app`;
      const secTokId = `secret:${ns}/legacy-sa-token`;
      nodes.push(
        makeNode({ id: pubGateId, label: 'ExposureGate', kind: 'ExposureGate', name: 'public-ingress', namespace: ns }),
        makeNode({ id: secTokId, label: 'Secret', kind: 'Secret', name: 'legacy-sa-token', namespace: ns })
      );
      edges.push(
        makeEdge(`${spec.id}-d1`, 'entry:internet', pubGateId, 'EXPOSES_WORKLOAD', {
          cutId: `restrict:ingress:${ns}/target-app`,
          remediationKind: 'restrict-ingress',
          cutCategory: 'virtual-patch',
          isVirtualPatch: true,
          remediationCost: 30.0,
        }),
        makeEdge(`${spec.id}-d2`, pubGateId, wlId, 'CVE_EXPLOIT_RCE', {
          cutId: `pkg-upgrade:${spec.cveId}`,
          remediable: false,
          patchAvailable: false,
          cveId: spec.cveId,
          cvss: spec.cvss,
          cutCategory: 'software-patch',
        }),
        makeEdge(`${spec.id}-d3`, wlId, secTokId, 'POD_MOUNT_SECRET', {
          cutId: `secret:${ns}/legacy-sa-token`,
          remediationKind: 'harden-workload',
          cutCategory: 'identity',
          remediationCost: 2.5,
        }),
        makeEdge(`${spec.id}-d4`, secTokId, saId, 'SECRET_READ_SA_TOKEN', {
          cutId: `secret:${ns}/legacy-sa-token`,
          remediationKind: 'harden-workload',
          cutCategory: 'identity',
          remediationCost: 2.5,
        })
      );
    }
  } else if (spec.exploitClass === 'CONTAINER_ESCAPE') {
    // CVE-2024-21626 runc / CVE-2022-0185 Linux kernel escape -> RuntimeGate -> Node -> NodeRoot!
    const rtGateId = `gate:rt/${ns}/target-app`;
    nodes.push(makeNode({ id: rtGateId, label: 'RuntimeGate', kind: 'RuntimeGate', name: 'seccomp-mac-gate', namespace: ns }));
    edges.push(
      makeEdge(`${spec.id}-e1`, wlId, rtGateId, 'CVE_CONTAINER_ESCAPE', {
        cutId: `pkg-upgrade:${spec.cveId}`,
        remediable: false,
        patchAvailable: false,
        cveId: spec.cveId,
        inKev: spec.inKev,
        cvss: spec.cvss,
        epss: spec.epss,
        cutCategory: 'software-patch',
      }),
      makeEdge(`${spec.id}-e2`, rtGateId, nodeId, 'RUNTIME_MAC_BYPASS', {
        cutId: `vpatch:seccomp-mac:${ns}/target-app`,
        remediationKind: 'enforce-runtime-mac',
        remediationTitle: 'Enforce seccompProfile: RuntimeDefault, drop ALL capabilities & runAsNonRoot',
        cutCategory: 'virtual-patch',
        isVirtualPatch: true,
        remediationCost: 4.0,
      }),
      makeEdge(`${spec.id}-e3`, nodeId, tzNode, 'NODE_ROOT_TAKEOVER', {
        cutId: `node:${nodeId}`,
        remediable: false,
      })
    );
    if (spec.hasDiamondDetour) {
      // Parallel container runtime socket mount bypasses seccomp virtual patch!
      edges.push(
        makeEdge(`${spec.id}-d1`, wlId, nodeId, 'CE_RUNTIME_SOCKET', {
          cutId: `harden:${ns}/target-app:socket`,
          remediationKind: 'harden-workload',
          remediationTitle: 'Remove hostPath /run/containerd/containerd.sock mount',
          cutCategory: 'workload',
          remediationCost: 6.0,
        })
      );
    }
  } else {
    // Remote RCE (Log4Shell, Tomcat, React RSC, Jenkins CLI, tj-actions)
    const gateId = `gate:expose/${ns}/target-app`;
    nodes.push(makeNode({ id: gateId, label: 'ExposureGate', kind: 'ExposureGate', name: 'internet-exposure-gate', namespace: ns }));
    edges.push(
      makeEdge(`${spec.id}-e1`, 'entry:internet', gateId, 'EXPOSES_WORKLOAD', {
        cutId: `vpatch:netpol:${ns}/target-app`,
        remediationKind: 'apply-network-policy',
        remediationTitle: 'Apply default-deny ingress/egress NetworkPolicy isolating vulnerable service',
        cutCategory: 'virtual-patch',
        isVirtualPatch: true,
        remediationCost: 4.0,
      }),
      makeEdge(`${spec.id}-e2`, gateId, wlId, 'CVE_EXPLOIT_RCE', {
        cutId: `pkg-upgrade:${spec.cveId}`,
        remediable: false,
        patchAvailable: false,
        cveId: spec.cveId,
        inKev: spec.inKev,
        cvss: spec.cvss,
        epss: spec.epss,
        cutCategory: 'software-patch',
      }),
      makeEdge(`${spec.id}-e3`, wlId, saId, 'USES_SERVICE_ACCOUNT', {
        cutId: `automount:${ns}/target-app`,
        remediationKind: 'disable-automount',
        cutCategory: 'identity',
        remediationCost: 1.5,
      }),
      makeEdge(`${spec.id}-e4`, saId, cloudId, 'IRSA_ASSUME_CLOUD_ROLE', {
        cutId: `irsa:${ns}/target-app-sa`,
        remediationKind: 'pin-irsa-trust',
        cutCategory: 'cloud-iam',
        remediationCost: 2.5,
      }),
      makeEdge(`${spec.id}-e5`, cloudId, tzCloud, 'CLOUD_ADMIN_TAKEOVER', {
        cutId: `cloud-admin:${spec.id}`,
        remediationKind: 'least-privilege-cloud-iam',
        cutCategory: 'cloud-iam',
        remediationCost: 6.0,
      })
    );
    if (spec.hasDiamondDetour) {
      // Parallel RBAC escalation path to cluster-admin in addition to AWS IRSA -> cloud-admin!
      edges.push(
        makeEdge(`${spec.id}-d1`, saId, roleId, 'BOUND_TO_ROLE', {
          cutId: `crb:${spec.id}-admin`,
          remediationKind: 'remove-binding',
          cutCategory: 'rbac',
          remediationCost: 2.0,
        }),
        makeEdge(`${spec.id}-d2`, roleId, tzAdmin, 'DIRECT_CLUSTER_ADMIN', {
          cutId: `crb:${spec.id}-admin`,
          remediationKind: 'remove-binding',
          cutCategory: 'rbac',
          remediationCost: 2.0,
        })
      );
    }
  }

  return {
    id: spec.id,
    name: spec.name,
    cveId: spec.cveId,
    inKev: spec.inKev,
    cvss: spec.cvss,
    exploitClass: spec.exploitClass,
    purlPrefix: spec.purlPrefix,
    hasDiamondDetour: spec.hasDiamondDetour,
    expectedMinCutsToZero: spec.expectedMinCutsToZero,
    expectedResidualExposurePct: 0,
    graph: finalizeCompiledGraph(spec.id, nodes, edges, sbomGraph),
  };
}

export const ZERO_DAY_VIRTUAL_PATCH_SCENARIOS: ZeroDayBenchmarkScenario[] = [
  buildZeroDayScenario({
    id: 'zd-01-ingress-nightmare',
    name: 'CVE-2025-1974 IngressNightmare (non-KEV) webhook RCE -> cluster-secrets',
    cveId: 'CVE-2025-1974',
    inKev: false,
    cvss: 9.8,
    epss: 0.892,
    exploitClass: 'K8S_CLUSTER_NET_RCE',
    purlPrefix: 'pkg:golang/k8s.io/ingress-nginx',
    pkgName: 'ingress-nginx',
    pkgVersion: '1.11.0',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-02-ingress-nightmare-diamond',
    name: 'CVE-2025-1974 IngressNightmare Diamond (webhook + public Ingress + static SA token)',
    cveId: 'CVE-2025-1974',
    inKev: false,
    cvss: 9.8,
    epss: 0.892,
    exploitClass: 'K8S_CLUSTER_NET_RCE',
    purlPrefix: 'pkg:golang/k8s.io/ingress-nginx',
    pkgName: 'ingress-nginx',
    pkgVersion: '1.11.4',
    hasDiamondDetour: true,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-03-runc-leaky-vessels',
    name: 'CVE-2024-21626 runc Leaky Vessels (non-KEV) -> node-root',
    cveId: 'CVE-2024-21626',
    inKev: false,
    cvss: 8.6,
    epss: 0.742,
    exploitClass: 'CONTAINER_ESCAPE',
    purlPrefix: 'pkg:golang/github.com/opencontainers/runc',
    pkgName: 'runc',
    pkgVersion: '1.1.11',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-04-runc-diamond-socket',
    name: 'CVE-2024-21626 runc Escape + Parallel containerd.sock Mount Diamond',
    cveId: 'CVE-2024-21626',
    inKev: false,
    cvss: 8.6,
    epss: 0.742,
    exploitClass: 'CONTAINER_ESCAPE',
    purlPrefix: 'pkg:golang/github.com/opencontainers/runc',
    pkgName: 'runc',
    pkgVersion: '1.1.11',
    hasDiamondDetour: true,
    expectedMinCutsToZero: 2,
  }),
  buildZeroDayScenario({
    id: 'zd-05-log4shell-irsa',
    name: 'CVE-2021-44228 Log4Shell (KEV Ransomware) -> AWS IRSA -> cloud-admin',
    cveId: 'CVE-2021-44228',
    inKev: true,
    cvss: 10.0,
    epss: 0.975,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:maven/org.apache.logging.log4j/log4j-core',
    pkgName: 'log4j-core',
    pkgVersion: '2.14.1',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-06-log4shell-dual-tz',
    name: 'CVE-2021-44228 Log4Shell Diamond (AWS IRSA cloud-admin + CRB cluster-admin)',
    cveId: 'CVE-2021-44228',
    inKev: true,
    cvss: 10.0,
    epss: 0.975,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:maven/org.apache.logging.log4j/log4j-core',
    pkgName: 'log4j-core',
    pkgVersion: '2.14.1',
    hasDiamondDetour: true,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-07-kernel-fsconfig',
    name: 'CVE-2022-0185 Linux Kernel fsconfig Escape (KEV) -> node-root',
    cveId: 'CVE-2022-0185',
    inKev: true,
    cvss: 8.4,
    epss: 0.815,
    exploitClass: 'CONTAINER_ESCAPE',
    purlPrefix: 'pkg:deb/debian/linux-image',
    pkgName: 'linux-image',
    pkgVersion: '5.15.0',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-08-tomcat-rce',
    name: 'CVE-2025-24813 Apache Tomcat RCE (KEV) -> AWS IRSA -> cloud-admin',
    cveId: 'CVE-2025-24813',
    inKev: true,
    cvss: 9.8,
    epss: 0.912,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:maven/org.apache.tomcat.embed/tomcat-embed-core',
    pkgName: 'tomcat-embed-core',
    pkgVersion: '10.1.34',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-09-tomcat-diamond',
    name: 'CVE-2025-24813 Apache Tomcat RCE Diamond (IRSA + CRB cluster-admin)',
    cveId: 'CVE-2025-24813',
    inKev: true,
    cvss: 9.8,
    epss: 0.912,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:maven/org.apache.tomcat.embed/tomcat-embed-core',
    pkgName: 'tomcat-embed-core',
    pkgVersion: '10.1.34',
    hasDiamondDetour: true,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-10-react-rsc-rce',
    name: 'CVE-2025-55182 React Server Components RCE (KEV Ransomware) -> cloud-admin',
    cveId: 'CVE-2025-55182',
    inKev: true,
    cvss: 10.0,
    epss: 0.931,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:npm/react-server-dom-webpack',
    pkgName: 'react-server-dom-webpack',
    pkgVersion: '19.1.0',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-11-jenkins-cli-rce',
    name: 'CVE-2024-23897 Jenkins CLI RCE (KEV Ransomware) Diamond -> cloud-admin & cluster-admin',
    cveId: 'CVE-2024-23897',
    inKev: true,
    cvss: 9.8,
    epss: 0.961,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:maven/org.jenkins-ci.main/jenkins-core',
    pkgName: 'jenkins-core',
    pkgVersion: '2.441',
    hasDiamondDetour: true,
    expectedMinCutsToZero: 1,
  }),
  buildZeroDayScenario({
    id: 'zd-12-spring4shell-rce',
    name: 'CVE-2022-22965 Spring4Shell (KEV) -> cloud-admin',
    cveId: 'CVE-2022-22965',
    inKev: true,
    cvss: 9.8,
    epss: 0.972,
    exploitClass: 'RCE',
    purlPrefix: 'pkg:maven/org.springframework/spring-beans',
    pkgName: 'spring-beans',
    pkgVersion: '5.3.17',
    hasDiamondDetour: false,
    expectedMinCutsToZero: 1,
  }),
];

// ============================================================================
// 3. 20 Paired Cross-Plane CI/CD -> OIDC -> Cloud IAM -> K8s/GitOps Scenarios
// ============================================================================

const WILDCARD_GITHUB_OIDC_TF = `
resource "aws_iam_role" "gha_deploy_admin" {
  name = "gha-deploy-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/*"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.gha_deploy_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`;

const PINNED_MAIN_GITHUB_OIDC_TF = `
resource "aws_iam_role" "gha_prod_main_only" {
  name = "gha-prod-main-only"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.gha_prod_main_only.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`;

const PINNED_ENV_GITHUB_OIDC_TF = `
resource "aws_iam_role" "gha_prod_env_only" {
  name = "gha-prod-env-only"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:acme/app:environment:production"
        }
      }
    }]
  })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.gha_prod_env_only.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`;

export const CICD_CROSS_PLANE_SCENARIOS: CicdCrossPlaneScenario[] = [
  // --- 10 True Positive Cross-Plane Attack Chains ---
  {
    id: 'cicd-tp-01',
    name: 'pull_request_target Pwn Request + id-token: write + wildcard AWS OIDC -> cloud-admin',
    category: 'GitHub Actions -> Cloud OIDC',
    expectedReachable: true,
    repoName: 'acme/app',
    inputs: [
      {
        filename: '.github/workflows/pr-preview.yml',
        content: `name: PR Preview
on:
  pull_request_target:
permissions:
  id-token: write
  contents: read
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/gha-deploy-admin
      - run: npm test
`,
      },
      { filename: 'infra/oidc.tf', content: WILDCARD_GITHUB_OIDC_TF },
    ],
  },
  {
    id: 'cicd-tp-02',
    name: 'workflow_run artifact poisoning + contents: write -> ArgoCD default AppProject -> cluster-admin',
    category: 'GitHub Actions -> GitOps',
    expectedReachable: true,
    repoName: 'acme/gitops',
    inputs: [
      {
        filename: '.github/workflows/promote.yml',
        content: `name: Promote
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  promote:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      - run: ./apply-release.sh
`,
      },
      {
        filename: 'gitops/argocd-app.yaml',
        content: `apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: prod-platform
  namespace: argocd
spec:
  project: default
  source:
    repoURL: https://github.com/acme/gitops.git
    path: manifests
  destination:
    server: https://kubernetes.default.svc
    namespace: prod
`,
      },
    ],
  },
  {
    id: 'cicd-tp-03',
    name: 'GHSL script injection -> docker/build-push-action -> privileged prod pod -> node-root',
    category: 'GitHub Actions -> Registry -> K8s',
    expectedReachable: true,
    repoName: 'acme/payments',
    inputs: [
      {
        filename: '.github/workflows/release.yml',
        content: `name: Release
on:
  issues:
    types: [opened]
permissions:
  packages: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Building for \${{ github.event.issue.title }}"
      - uses: docker/build-push-action@v5
        with:
          push: true
          tags: ghcr.io/acme/payments:v2.4.0
`,
      },
      {
        filename: 'k8s/payments.yaml',
        content: `apiVersion: apps/v1
kind: Deployment
metadata: { name: payments-api, namespace: prod }
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/acme/payments:v2.4.0
          securityContext:
            privileged: true
`,
      },
    ],
  },
  {
    id: 'cicd-tp-04',
    name: 'CVE-2025-30066 unpinned tj-actions/changed-files + id-token: write -> wildcard OIDC -> cloud-admin',
    category: 'GitHub Actions -> Cloud OIDC',
    expectedReachable: true,
    repoName: 'acme/infra',
    inputs: [
      {
        filename: '.github/workflows/deploy.yml',
        content: `name: Deploy
on: [push]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tj-actions/changed-files@v45
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/gha-deploy-admin
      - run: terraform apply -auto-approve
`,
      },
      { filename: 'infra/oidc.tf', content: WILDCARD_GITHUB_OIDC_TF },
    ],
  },
  {
    id: 'cicd-tp-05',
    name: 'CVE-2025-30154 unpinned reviewdog/action-setup + contents: write -> Flux default controller admin -> cluster-admin',
    category: 'GitHub Actions -> GitOps',
    expectedReachable: true,
    repoName: 'acme/cluster-config',
    inputs: [
      {
        filename: '.github/workflows/lint.yml',
        content: `name: Lint
on: [push]
permissions:
  contents: write
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: reviewdog/action-setup@v1
      - run: echo ok
`,
      },
      {
        filename: 'flux/sync.yaml',
        content: `apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: { name: cluster-config, namespace: flux-system }
spec:
  url: https://github.com/acme/cluster-config
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: { name: prod-sync, namespace: flux-system }
spec:
  sourceRef:
    kind: GitRepository
    name: cluster-config
`,
      },
    ],
  },
  {
    id: 'cicd-tp-06',
    name: 'Self-hosted runner on pull_request + id-token: write + wildcard OIDC -> cloud-admin',
    category: 'GitHub Actions -> Cloud OIDC',
    expectedReachable: true,
    repoName: 'acme/app',
    inputs: [
      {
        filename: '.github/workflows/pr-selfhosted.yml',
        content: `name: Self-Hosted PR
on: [pull_request]
permissions:
  id-token: write
jobs:
  test:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/gha-deploy-admin
      - run: pytest
`,
      },
      { filename: 'infra/oidc.tf', content: WILDCARD_GITHUB_OIDC_TF },
    ],
  },
  {
    id: 'cicd-tp-07',
    name: 'pull_request_target + GITHUB_ENV injection + contents: write -> ArgoCD wildcard AppProject -> cluster-admin',
    category: 'GitHub Actions -> GitOps',
    expectedReachable: true,
    repoName: 'acme/platform',
    inputs: [
      {
        filename: '.github/workflows/env-inject.yml',
        content: `name: PR Env
on: [pull_request_target]
permissions:
  contents: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: echo "PR_TITLE=\${{ github.event.pull_request.title }}" >> $GITHUB_ENV
`,
      },
      {
        filename: 'gitops/project.yaml',
        content: `apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: { name: platform-proj, namespace: argocd }
spec:
  sourceRepos: ["*"]
  destinations: [{ server: "*", namespace: "*" }]
  clusterResourceWhitelist: [{ group: "*", kind: "*" }]
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: { name: platform-app, namespace: argocd }
spec:
  project: platform-proj
  source:
    repoURL: https://github.com/acme/platform
  destination:
    server: https://kubernetes.default.svc
    namespace: platform
`,
      },
    ],
  },
  {
    id: 'cicd-tp-08',
    name: 'ArgoCD ApplicationSet unfiltered Pull Request generator -> unrestricted AppProject -> cluster-admin',
    category: 'GitOps Control Plane',
    expectedReachable: true,
    repoName: 'acme/previews',
    inputs: [
      {
        filename: 'gitops/appset-pr.yaml',
        content: `apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata: { name: pr-previews, namespace: argocd }
spec:
  generators:
    - pullRequest:
        github:
          owner: acme
          repo: previews
  template:
    spec:
      project: default
      source:
        repoURL: https://github.com/acme/previews
      destination:
        server: https://kubernetes.default.svc
        namespace: previews
`,
      },
    ],
  },
  {
    id: 'cicd-tp-09',
    name: 'ArgoCD anonymous access enabled + policy.default: role:admin -> cluster-admin',
    category: 'GitOps Control Plane',
    expectedReachable: true,
    repoName: 'acme/argocd-config',
    inputs: [
      {
        filename: 'gitops/argocd-cm.yaml',
        content: `apiVersion: v1
kind: ConfigMap
metadata: { name: argocd-cm, namespace: argocd }
data:
  users.anonymous.enabled: "true"
---
apiVersion: v1
kind: ConfigMap
metadata: { name: argocd-rbac-cm, namespace: argocd }
data:
  policy.default: role:admin
`,
      },
    ],
  },
  {
    id: 'cicd-tp-10',
    name: 'Flux cross-namespace Kustomization sourceRef (no --no-cross-namespace-refs) -> cluster-admin',
    category: 'GitOps Control Plane',
    expectedReachable: true,
    repoName: 'acme/tenant-a',
    inputs: [
      {
        filename: 'flux/cross-ns.yaml',
        content: `apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: { name: shared-platform-repo, namespace: flux-system }
spec:
  url: https://github.com/acme/tenant-a
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: { name: tenant-a-cross, namespace: tenant-a }
spec:
  sourceRef:
    kind: GitRepository
    name: shared-platform-repo
    namespace: flux-system
`,
      },
    ],
  },

  // --- 10 Hardened Negative Controls (0 False Positives!) ---
  {
    id: 'cicd-tn-01',
    name: 'Hardened OIDC StringEquals pinned strictly to refs/heads/main blocks PR takeover',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/app',
    inputs: [
      {
        filename: '.github/workflows/pr-check.yml',
        content: `name: PR Check
on: [pull_request]
permissions:
  id-token: write
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm test
`,
      },
      { filename: 'infra/oidc-main.tf', content: PINNED_MAIN_GITHUB_OIDC_TF },
    ],
  },
  {
    id: 'cicd-tn-02',
    name: 'Hardened OIDC StringEquals pinned to environment:production blocks unapproved PRs',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/app',
    inputs: [
      {
        filename: '.github/workflows/pr-lint.yml',
        content: `name: PR Lint
on: [pull_request]
permissions:
  id-token: write
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm run lint
`,
      },
      { filename: 'infra/oidc-env.tf', content: PINNED_ENV_GITHUB_OIDC_TF },
    ],
  },
  {
    id: 'cicd-tn-03',
    name: 'Safe step.env variable indirection prevents GHSL script injection',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/safe-app',
    inputs: [
      {
        filename: '.github/workflows/safe-env.yml',
        content: `name: Safe Env
on: [issues]
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - env:
          ISSUE_TITLE: \${{ github.event.issue.title }}
        run: echo "$ISSUE_TITLE"
`,
      },
    ],
  },
  {
    id: 'cicd-tn-04',
    name: 'pull_request_target without untrusted PR head checkout + contents: read',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/safe-app',
    inputs: [
      {
        filename: '.github/workflows/safe-prt.yml',
        content: `name: Safe PRT
on: [pull_request_target]
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: echo "checking base branch only"
`,
      },
    ],
  },
  {
    id: 'cicd-tn-05',
    name: 'SHA-pinned actions + read-only permissions + zero secrets/OIDC',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/pinned-app',
    inputs: [
      {
        filename: '.github/workflows/ci.yml',
        content: `name: Pinned CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8
      - run: npm test
`,
      },
    ],
  },
  {
    id: 'cicd-tn-06',
    name: 'Hardened ArgoCD AppProject (clusterResourceWhitelist: [], PSA-restricted namespace, read-only SA)',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/payments-gitops',
    inputs: [
      {
        filename: 'gitops/locked-argocd.yaml',
        content: `apiVersion: v1
kind: Namespace
metadata:
  name: payments
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: { name: payments-locked, namespace: argocd }
spec:
  sourceRepos: ["https://github.com/acme/payments-gitops"]
  destinations: [{ server: "https://kubernetes.default.svc", namespace: "payments" }]
  clusterResourceWhitelist: []
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: { name: payments-app, namespace: argocd }
spec:
  project: payments-locked
  source:
    repoURL: https://github.com/acme/payments-gitops
  destination:
    server: https://kubernetes.default.svc
    namespace: payments
`,
      },
    ],
  },
  {
    id: 'cicd-tn-07',
    name: 'Hardened Flux2 Multi-Tenancy Kustomization with scoped serviceAccountName & read-only Role',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/tenant-safe',
    inputs: [
      {
        filename: 'flux/multi-tenant-safe.yaml',
        content: `apiVersion: v1
kind: Namespace
metadata:
  name: tenant-safe
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: tenant-safe-reconciler, namespace: tenant-safe }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: tenant-cm-reader, namespace: tenant-safe }
rules: [{ apiGroups: [""], resources: ["configmaps"], verbs: ["get", "list"] }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: tenant-safe-rb, namespace: tenant-safe }
subjects: [{ kind: ServiceAccount, name: tenant-safe-reconciler, namespace: tenant-safe }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: tenant-cm-reader }
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: { name: tenant-safe-repo, namespace: tenant-safe }
spec:
  url: https://github.com/acme/tenant-safe
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: { name: tenant-safe-sync, namespace: tenant-safe }
spec:
  serviceAccountName: tenant-safe-reconciler
  sourceRef:
    kind: GitRepository
    name: tenant-safe-repo
`,
      },
    ],
  },
  {
    id: 'cicd-tn-08',
    name: 'Flux kustomize-controller hardened with --no-cross-namespace-refs=true + scoped SA',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/flux-locked',
    inputs: [
      {
        filename: 'flux/controller-hardened.yaml',
        content: `apiVersion: apps/v1
kind: Deployment
metadata: { name: kustomize-controller, namespace: flux-system }
spec:
  template:
    spec:
      automountServiceAccountToken: false
      containers:
        - name: manager
          image: ghcr.io/fluxcd/kustomize-controller:v1.10.2
          args: ["--no-cross-namespace-refs=true"]
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: tenant-b-sa, namespace: tenant-b }
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: { name: shared-repo, namespace: flux-system }
spec:
  url: https://github.com/acme/flux-locked
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: { name: tenant-b-sync, namespace: tenant-b }
spec:
  serviceAccountName: tenant-b-sa
  sourceRef:
    kind: GitRepository
    name: shared-repo
    namespace: flux-system
`,
      },
    ],
  },
  {
    id: 'cicd-tn-09',
    name: 'docker/build-push-action with push: false dry-run does NOT supply prod image',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/payments-dryrun',
    inputs: [
      {
        filename: '.github/workflows/pr-docker.yml',
        content: `name: PR Docker Build
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - uses: docker/build-push-action@2cdde995de11925a030ce8070c3d77a52ffcf1c0
        with:
          push: false
          tags: ghcr.io/acme/payments:v2.4.0
`,
      },
    ],
  },
  {
    id: 'cicd-tn-10',
    name: 'ArgoCD anonymous disabled + policy.default: role:readonly',
    category: 'Negative Control',
    expectedReachable: false,
    repoName: 'acme/argocd-safe',
    inputs: [
      {
        filename: 'gitops/argocd-safe.yaml',
        content: `apiVersion: v1
kind: ConfigMap
metadata: { name: argocd-cm, namespace: argocd }
data:
  users.anonymous.enabled: "false"
---
apiVersion: v1
kind: ConfigMap
metadata: { name: argocd-rbac-cm, namespace: argocd }
data:
  policy.default: role:readonly
`,
      },
    ],
  },
];

// ============================================================================
// 4. Multi-Cluster Federation Portal Estate Generator (10 / 25 / 50 / 100 Clusters)
// ============================================================================

/**
 * Generates N realistic ShardPortalSummary objects (10 -> 100 clusters = 100k -> 1,000,000
 * effective assets) plus cross-account/cross-cluster GLOBAL_TRUST edges for benchmarking
 * buildFederatedSuperGraph() & analyzeFederatedSuperGraph().
 */
export function generateFederatedEstate(
  clusterCount: number,
  nodesPerCluster = 10000
): FederatedEstateFixture {
  const shards: ShardPortalSummary[] = [];
  const globalEdges: GraphEdge[] = [];

  const globalCiRoleId = 'cloud:arn:aws:iam::999900001111:role/org-shared-cicd-deployer';
  const globalRegId = 'reg:ghcr.io/acme/platform-base:v3.2';
  const globalOrgAdminId = 'cloud:arn:aws:iam::999900009999:role/org-root-admin';
  const globalHubCutId = 'global:sts-assume:org-shared-cicd-deployer';

  let compromisedClusters = 0;
  let geSeq = 1;

  for (let i = 0; i < clusterCount; i++) {
    const shardId = `cluster-${String(i + 1).padStart(3, '0')}`;
    const clusterRoleId = `cloud:arn:aws:iam::${100000000000 + i}:role/${shardId}-eks-admin`;
    const localAppEntry = `wl:${shardId}:edge/deployment/api-gw`;
    const localTzAdmin = `tz:${shardId}:cluster-admin`;
    const localTzSecrets = `tz:${shardId}:cluster-secrets`;

    const isCiHubCluster = i === 0;
    const isCompromisedViaCi = i > 0 && i % 3 !== 0; // ~66% reachable via shared CI/CD role
    const isIsolatedControl = i > 0 && i % 5 === 0; // hardened negative-control clusters

    const portals: PortalNodeRef[] = [
      { id: clusterRoleId, label: 'CloudRole', kind: 'CloudIAMRole', name: `${shardId}-eks-admin`, portalKind: 'cloud-iam' },
      { id: globalRegId, label: 'RegistryImage', kind: 'RegistryImage', name: 'ghcr.io/acme/platform-base:v3.2', portalKind: 'registry' },
    ];
    if (isCiHubCluster) {
      portals.push({
        id: globalCiRoleId,
        label: 'CloudRole',
        kind: 'CloudIAMRole',
        name: 'org-shared-cicd-deployer',
        portalKind: 'cloud-iam',
      });
    }

    const summaryEdges: PortalSummaryEdge[] = [];

    if (isCiHubCluster) {
      // Entry workload in CI cluster can reach shared org CI/CD CloudRole & shared registry!
      summaryEdges.push(
        {
          id: `pe-${shardId}-out-ci`,
          shardId,
          kind: 'PORTAL_OUT',
          fromId: 'entry:internet',
          toId: globalCiRoleId,
          hopWeight: 3,
          witnessEdgeIds: [`w-${shardId}-1`, `w-${shardId}-2`, `w-${shardId}-3`],
          pathCutIds: [`irsa:${shardId}/ci-runner`, `restrict:ingress:${shardId}/ci`],
          exactSingleCutIds: [`irsa:${shardId}/ci-runner`],
          minCutCost: 2.5,
        },
        {
          id: `pe-${shardId}-out-reg`,
          shardId,
          kind: 'PORTAL_OUT',
          fromId: localAppEntry,
          toId: globalRegId,
          hopWeight: 2,
          witnessEdgeIds: [`w-${shardId}-r1`, `w-${shardId}-r2`],
          pathCutIds: [`gha:push:${shardId}`],
          exactSingleCutIds: [`gha:push:${shardId}`],
          minCutCost: 2.5,
        }
      );
    } else if (!isIsolatedControl) {
      // Inbound from cluster's AWS EKS admin role -> local cluster-admin
      summaryEdges.push({
        id: `pe-${shardId}-in-admin`,
        shardId,
        kind: 'PORTAL_IN',
        fromId: clusterRoleId,
        toId: localTzAdmin,
        hopWeight: 2,
        witnessEdgeIds: [`w-${shardId}-in1`, `w-${shardId}-in2`],
        pathCutIds: [`crb:${shardId}/eks-admin-map`],
        exactSingleCutIds: [`crb:${shardId}/eks-admin-map`],
        minCutCost: 2.0,
      });

      // Every 4th cluster also has a portal-in from shared registry -> cluster-secrets
      if (i % 4 === 1) {
        summaryEdges.push({
          id: `pe-${shardId}-in-reg`,
          shardId,
          kind: 'PORTAL_IN',
          fromId: globalRegId,
          toId: localTzSecrets,
          hopWeight: 3,
          witnessEdgeIds: [`w-${shardId}-rg1`, `w-${shardId}-rg2`, `w-${shardId}-rg3`],
          pathCutIds: [`automount:${shardId}/base-app`],
          exactSingleCutIds: [`automount:${shardId}/base-app`],
          minCutCost: 1.5,
        });
      }

      // Cross-account trust from org shared CI role -> this cluster's EKS admin role!
      if (isCompromisedViaCi) {
        compromisedClusters++;
        globalEdges.push(
          makeEdge(`ge-${geSeq++}`, globalCiRoleId, clusterRoleId, 'GLOBAL_TRUST', {
            cutId: globalHubCutId,
            remediationKind: 'pin-irsa-trust',
            remediationTitle: 'Revoke wildcard sts:AssumeRole from org-shared-cicd-deployer to prod EKS accounts',
            cutCategory: 'cloud-iam',
            remediationCost: 2.5,
          })
        );
      }
    }

    shards.push({
      shardId,
      storePath: `stores/fleet/${shardId}.rl`,
      effectiveNodes: nodesPerCluster,
      effectiveEdges: Math.round(nodesPerCluster * 1.65),
      entries: isCiHubCluster
        ? [
            { id: 'entry:internet', internetExposed: true, namespace: '' },
            { id: localAppEntry, internetExposed: false, namespace: 'edge' },
          ]
        : [{ id: localAppEntry, internetExposed: false, namespace: 'edge' }],
      portals,
      tierZeros: [
        { id: localTzAdmin, name: `${shardId}/cluster-admin` },
        { id: localTzSecrets, name: `${shardId}/cluster-secrets` },
      ],
      summaryEdges,
      extractedMs: 1.4,
    });
  }

  // Global Org Root Cloud Admin path from shared CI role
  globalEdges.push(
    makeEdge(`ge-${geSeq++}`, globalCiRoleId, globalOrgAdminId, 'GLOBAL_TRUST', {
      cutId: globalHubCutId,
      remediationKind: 'least-privilege-cloud-iam',
      cutCategory: 'cloud-iam',
      remediationCost: 2.5,
    }),
    makeEdge(`ge-${geSeq++}`, globalOrgAdminId, 'tz:org:cloud-admin', 'CLOUD_ADMIN_TAKEOVER', {
      cutId: 'global:org-root-admin',
      remediationKind: 'least-privilege-cloud-iam',
      cutCategory: 'cloud-iam',
      remediationCost: 6.0,
    })
  );

  return {
    clusterCount,
    nodesPerCluster,
    totalEffectiveAssets: clusterCount * nodesPerCluster,
    totalEffectiveEdges: clusterCount * Math.round(nodesPerCluster * 1.65) + globalEdges.length,
    shards,
    globalEdges,
    expectedGlobalHubCutId: globalHubCutId,
    expectedCompromisedClusters: compromisedClusters,
  };
}
