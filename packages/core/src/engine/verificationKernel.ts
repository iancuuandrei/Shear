import type {
  CertificateBindingMetadata,
  CompiledGraph,
  EdgeEvidenceState,
  EvidenceProjectionMode,
  GraphEdge,
  GraphNode,
  OptimalityDualWitness,
  RemediationKind,
  RemediationOptimalityCertificate,
  SeparationPartitionCertificate,
} from '../model/types.js';

// ============================================================================
// Standalone Small-TCB Linear-Time Verification Kernel (0 External Runtime Imports)
//
// Architectural invariants:
// - ZERO imports from certifyingOptimizer, unboundedReachability,
//   costAwareSolver, parallelSafeCelf, dinicMinCut, or costModel.
// - Pure TypeScript / Browser WASM safe (no Node built-ins or Node global byte buffers).
// - Strict O(|V| + |E|) separation certificate verification with ZERO BFS/DFS.
// ============================================================================

export const KERNEL_CERTIFICATE_VERSION = 'shear-cert-v2';
export const KERNEL_COST_UNIT_SCALE = 1_000_000;
export const KERNEL_MAX_SAFE_COST_UNITS = Number.MAX_SAFE_INTEGER;
export const KERNEL_MAX_SAFE_TOTAL_COST = Math.floor(
  Number.MAX_SAFE_INTEGER / KERNEL_COST_UNIT_SCALE
);
export const KERNEL_COMPILER_VERSION = 'shear-v1.0';
export const KERNEL_MODEL_VERSION = 'evidence-ir-v1';

const DUAL_TOL = 1e-5;
const COST_TOL = 1e-6;
const MAJOR_SEMVER_RE = /\b(\d+)\.\d+\.\d+[^0-9]+(?:->|to|=>)\s*(\d+)\.\d+\.\d+/i;

const KERNEL_DEFAULT_BASE_COSTS: Record<RemediationKind | 'none', number> = {
  'disable-automount': 1.5,
  'remove-binding': 2.0,
  'narrow-role-rule': 2.0,
  'pin-irsa-trust': 2.5,
  'pin-cicd-oidc': 2.5,
  'pin-wif-condition': 2.5,
  'harden-cicd': 2.5,
  'harden-gitops': 2.5,
  'harden-cloud-data': 2.5,
  'enforce-idp-mfa': 2.0,
  'restrict-cloud-scp-boundary': 2.5,
  'apply-istio-authz': 3.0,
  'enforce-istio-mtls': 3.0,
  'apply-cilium-l7-policy': 3.0,
  'code-refactor-vuln-call': 3.0,
  'apply-network-policy': 4.0,
  'enforce-psa': 4.0,
  'enforce-runtime-mac': 4.0,
  'upgrade-package': 4.0,
  'upgrade-base-image': 6.0,
  'harden-workload': 6.0,
  'least-privilege-cloud-iam': 6.0,
  'upgrade-node-runtime': 10.0,
  'restrict-ingress': 30.0,
  'isolate-node': 40.0,
  none: Number.POSITIVE_INFINITY,
};

export type KernelGraphInput = Pick<CompiledGraph, 'nodes' | 'edges'> &
  Partial<
    Pick<
      CompiledGraph,
      'name' | 'stats' | 'warnings' | 'blockedEdges' | 'parseCoverage'
    >
  >;

export interface EvidenceCounts {
  proven: number;
  possible: number;
  unknown: number;
  blocked: number;
}

export interface EvidenceProjectionResult {
  mode: EvidenceProjectionMode;
  projectedGraph: CompiledGraph;
  activeEdges: GraphEdge[];
  excludedUncertainEdges: GraphEdge[];
  blockedEdges: GraphEdge[];
  evidenceCounts: EvidenceCounts;
}

export interface EvidenceGapAnalysisResult {
  lowerReachablePairs: number;
  upperReachablePairs: number;
  provenPairs: string[];
  upperOnlyPairs: string[];
  gapSize: number;
  unresolvedGapEdges: GraphEdge[];
  evidenceCounts: EvidenceCounts;
}

export interface SeparationBuildOptions {
  excludedCutIds?: Iterable<string>;
  ineligibleCutIds?: Iterable<string>;
  /** Optional cancellation predicate checked during BFS/per-target construction. */
  checkInterrupt?: () => boolean;
}

export interface SeparationVerifyOptions {
  excludedCutIds?: Iterable<string>;
  ineligibleCutIds?: Iterable<string>;
}

export interface SeparationVerificationResult {
  valid: boolean;
  checkedNodes: number;
  checkedEdges: number;
  crossingEdgeIds: string[];
  verifiedResidualPairs: number;
  errors: string[];
}

export interface PathWitnessInput {
  entryId: string;
  targetId: string;
  nodeIds: string[];
  edgeIds: string[];
  cutIds?: string[];
}

export interface PathWitnessVerifyOptions {
  excludedCutIds?: Iterable<string>;
  ineligibleCutIds?: Iterable<string>;
  /** Optional pre-indexed maps for O(hops) amortized batch verification. */
  nodeById?: ReadonlyMap<string, GraphNode>;
  edgeById?: ReadonlyMap<string, GraphEdge>;
}

export interface PathWitnessVerificationResult {
  valid: boolean;
  hops: number;
  actualCutIds: string[];
  errors: string[];
}

export type EpistemicVerdict =
  | 'CERTIFIED_SAFE_UPPER'
  | 'CERTIFIED_SAFE_LOWER_ONLY'
  | 'PARTIAL_OR_UNVERIFIED';

export interface SecurityKernelVerifyOptions {
  /** Use checked integer millionths for dual capacity and bound arithmetic. */
  exactDualUnits?: boolean;
  cutWeights?: Record<string, number>;
  excludedCutIds?: Iterable<string>;
  objective?: 'min-cost' | 'unweighted';
  /** Expected projection mode. If supplied, rejects certificates created for a different mode. */
  projectionMode?: EvidenceProjectionMode;
  /** Require valid optimality proof (defaults to `true` when `certificate.provenOptimal === true`). */
  requireOptimality?: boolean;
  /** Require `certificate.separationCertificate` to be present and verified (default: false; always verified when present). */
  requireSeparationCertificate?: boolean;
  /** Require `certificate.bindingMetadata.coverageComplete === true` (default: false). */
  requireCompleteCoverage?: boolean;
  /** Optional expected snapshot digest bound into `bindingMetadata.snapshotDigest`. */
  expectedSnapshotDigest?: string;
  /** Optional expected compiler version bound into `bindingMetadata.compilerVersion`. */
  expectedCompilerVersion?: string;
  /** Optional expected model version bound into `bindingMetadata.modelVersion`. */
  expectedModelVersion?: string;
  /** Optional expected threat model version bound into `bindingMetadata.threatModelVersion`. */
  expectedThreatModelVersion?: string;
}

export interface SecurityKernelVerificationResult {
  valid: boolean;
  feasibilityValid: boolean;
  separationValid: boolean;
  scopeValid: boolean;
  dualProofValid: boolean;
  optimalityValid: boolean;
  bindingValid: boolean;
  epistemicVerdict: EpistemicVerdict;
  verifiedResidualPairs: number;
  recomputedCost: number;
  errors: string[];
}

function codepointCmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function unitsToDecimal(units: number): number {
  if (!Number.isFinite(units) || units === 0) return 0;
  return Number((units / KERNEL_COST_UNIT_SCALE).toFixed(6));
}

// ============================================================================
// Self-Contained Pure-TypeScript SHA-256 (Browser WASM pure)
// ============================================================================

const KERNEL_SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function encodeUtf8Bytes(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let cp = input.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < input.length) {
      const lo = input.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      }
    }
    if (cp < 0x80) {
      bytes.push(cp);
    } else if (cp < 0x800) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    }
  }
  return new Uint8Array(bytes);
}

export function kernelSha256Hex(input: string): string {
  const msg = encodeUtf8Bytes(input);
  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;

  const bitLenHi = Math.floor(bitLen / 0x100000000);
  const bitLenLo = bitLen >>> 0;
  padded[paddedLen - 8] = (bitLenHi >>> 24) & 0xff;
  padded[paddedLen - 7] = (bitLenHi >>> 16) & 0xff;
  padded[paddedLen - 6] = (bitLenHi >>> 8) & 0xff;
  padded[paddedLen - 5] = bitLenHi & 0xff;
  padded[paddedLen - 4] = (bitLenLo >>> 24) & 0xff;
  padded[paddedLen - 3] = (bitLenLo >>> 16) & 0xff;
  padded[paddedLen - 2] = (bitLenLo >>> 8) & 0xff;
  padded[paddedLen - 1] = bitLenLo & 0xff;

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      const j = offset + i * 4;
      w[i] =
        ((padded[j] << 24) |
          (padded[j + 1] << 16) |
          (padded[j + 2] << 8) |
          padded[j + 3]) >>>
        0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + KERNEL_SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = [h0, h1, h2, h3, h4, h5, h6, h7];
  let hex = '';
  for (let i = 0; i < 8; i++) {
    hex += out[i].toString(16).padStart(8, '0');
  }
  return hex;
}

// ============================================================================
// Evidence State Helpers & G- / G+ Graph Projections
// ============================================================================

export function resolveEdgeEvidenceState(edge: Pick<GraphEdge, 'evidenceState'>): EdgeEvidenceState {
  return edge.evidenceState ?? 'UNKNOWN';
}

export function isEdgeActiveInProjection(
  edge: Pick<GraphEdge, 'evidenceState'>,
  mode: EvidenceProjectionMode
): boolean {
  const state = resolveEdgeEvidenceState(edge);
  if (mode === 'lower') {
    return state === 'PROVEN';
  }
  return state !== 'BLOCKED';
}

function isUnremovableEdge(
  edge: Pick<GraphEdge, 'remediable' | 'cutId'>,
  excludedSet: ReadonlySet<string>,
  ineligibleSet: ReadonlySet<string>
): boolean {
  if (edge.remediable === false) return true;
  if (!edge.cutId) return true;
  if (excludedSet.has(edge.cutId)) return true;
  if (ineligibleSet.has(edge.cutId)) return true;
  return false;
}

/**
 * Self-contained canonical SHA-256 digest binding a graph's topology, entry/TierZero roles,
 * active edges under `projectionMode`, evidence states, cut labels, and remediability flags.
 *
 * Invariant: `computeKernelGraphDigest(graph.nodes, graph.edges, mode)` is identical whether
 * called on the original graph or on `projectGraphByEvidence(graph, mode).projectedGraph`.
 */
export function computeKernelGraphDigest(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  projectionMode: EvidenceProjectionMode = 'active'
): string {
  const normNodes = nodes
    .map((n) => [n.id, n.isEntryPoint ? 1 : 0, n.tierZero ? 1 : 0] as const)
    .sort((a, b) => {
      const c = codepointCmp(a[0], b[0]);
      if (c !== 0) return c;
      if (a[1] !== b[1]) return a[1] - b[1];
      return a[2] - b[2];
    });

  const normEdges: Array<readonly [string, string, string, string, number, EdgeEvidenceState]> = [];
  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    if (!isEdgeActiveInProjection(e, projectionMode)) continue;
    normEdges.push([
      e.id,
      e.from,
      e.to,
      e.cutId ?? '',
      e.remediable !== false ? 1 : 0,
      resolveEdgeEvidenceState(e),
    ]);
  }
  normEdges.sort((a, b) => {
    let c = codepointCmp(a[0], b[0]);
    if (c !== 0) return c;
    c = codepointCmp(a[1], b[1]);
    if (c !== 0) return c;
    c = codepointCmp(a[2], b[2]);
    if (c !== 0) return c;
    c = codepointCmp(a[3], b[3]);
    if (c !== 0) return c;
    if (a[4] !== b[4]) return a[4] - b[4];
    return codepointCmp(a[5], b[5]);
  });

  return `sha256:${kernelSha256Hex(
    JSON.stringify({
      v: 'shear-kernel-v1',
      projectionMode,
      nodes: normNodes,
      edges: normEdges,
    })
  )}`;
}

/**
 * Computes the canonical `shear-cert-v2` graph digest independently of `certifyingOptimizer.ts`.
 */
function computeKernelCanonicalV2GraphDigest(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[]
): string {
  const normNodes = nodes
    .map((n) => [n.id, n.isEntryPoint ? 1 : 0, n.tierZero ? 1 : 0] as const)
    .sort((a, b) => {
      const c = codepointCmp(a[0], b[0]);
      if (c !== 0) return c;
      if (a[1] !== b[1]) return a[1] - b[1];
      return a[2] - b[2];
    });

  const normEdges = edges
    .map(
      (e) =>
        [e.id, e.from, e.to, e.cutId ?? '', e.remediable !== false ? 1 : 0] as const
    )
    .sort((a, b) => {
      let c = codepointCmp(a[0], b[0]);
      if (c !== 0) return c;
      c = codepointCmp(a[1], b[1]);
      if (c !== 0) return c;
      c = codepointCmp(a[2], b[2]);
      if (c !== 0) return c;
      c = codepointCmp(a[3], b[3]);
      if (c !== 0) return c;
      return a[4] - b[4];
    });

  return `sha256:${kernelSha256Hex(
    JSON.stringify({
      v: KERNEL_CERTIFICATE_VERSION,
      nodes: normNodes,
      edges: normEdges,
    })
  )}`;
}

function computeKernelWeightsDigest(params: {
  eligibleWeightUnits: ReadonlyMap<string, number>;
  ineligibleCutIds: readonly string[];
  excludedCutIds: readonly string[];
  objective: 'min-cost' | 'unweighted';
  costUnitScale?: number;
  certificateVersion?: string;
}): string {
  const eligible = [...params.eligibleWeightUnits.entries()].sort((a, b) =>
    codepointCmp(a[0], b[0])
  );
  const ineligible = [...new Set(params.ineligibleCutIds)].sort(codepointCmp);
  const excluded = [...new Set(params.excludedCutIds)].sort(codepointCmp);

  return `sha256:${kernelSha256Hex(
    JSON.stringify({
      v: params.certificateVersion ?? KERNEL_CERTIFICATE_VERSION,
      objective: params.objective,
      costUnitScale: params.costUnitScale ?? KERNEL_COST_UNIT_SCALE,
      excluded,
      ineligible,
      eligible,
    })
  )}`;
}

/**
 * Computes a deterministic snapshot digest over the full graph (nodes, active edges, blocked edges,
 * and parse coverage status) for `CertificateBindingMetadata.snapshotDigest`.
 */
export function computeKernelSnapshotDigest(graph: KernelGraphInput): string {
  const normNodes = graph.nodes
    .map((n) => [n.id, n.isEntryPoint ? 1 : 0, n.tierZero ? 1 : 0] as const)
    .sort((a, b) => {
      const c = codepointCmp(a[0], b[0]);
      if (c !== 0) return c;
      if (a[1] !== b[1]) return a[1] - b[1];
      return a[2] - b[2];
    });

  const allEdgeTuples: Array<readonly [string, string, string, string, number, EdgeEvidenceState]> = [];
  const seenBlocked = new Set<string>();
  for (let i = 0; i < graph.edges.length; i++) {
    const e = graph.edges[i];
    const st = resolveEdgeEvidenceState(e);
    if (st === 'BLOCKED') seenBlocked.add(e.id);
    allEdgeTuples.push([e.id, e.from, e.to, e.cutId ?? '', e.remediable !== false ? 1 : 0, st]);
  }
  const blockedList = graph.blockedEdges ?? [];
  for (let i = 0; i < blockedList.length; i++) {
    const e = blockedList[i];
    if (seenBlocked.has(e.id)) continue;
    seenBlocked.add(e.id);
    allEdgeTuples.push([
      e.id,
      e.from,
      e.to,
      e.cutId ?? '',
      e.remediable !== false ? 1 : 0,
      'BLOCKED',
    ]);
  }
  allEdgeTuples.sort((a, b) => {
    let c = codepointCmp(a[0], b[0]);
    if (c !== 0) return c;
    c = codepointCmp(a[1], b[1]);
    if (c !== 0) return c;
    c = codepointCmp(a[2], b[2]);
    if (c !== 0) return c;
    c = codepointCmp(a[3], b[3]);
    if (c !== 0) return c;
    if (a[4] !== b[4]) return a[4] - b[4];
    return codepointCmp(a[5], b[5]);
  });

  const cov = graph.parseCoverage
    ? {
        totalDocumentsSeen: graph.parseCoverage.totalDocumentsSeen,
        acceptedDocuments: graph.parseCoverage.acceptedDocuments,
        malformedDocuments: graph.parseCoverage.malformedDocuments,
        unsupportedDocuments: graph.parseCoverage.unsupportedDocuments,
        complete: graph.parseCoverage.complete,
      }
    : null;

  return `sha256:${kernelSha256Hex(
    JSON.stringify({
      v: 'shear-snapshot-v1',
      nodes: normNodes,
      edges: allEdgeTuples,
      parseCoverage: cov,
    })
  )}`;
}

/**
 * Projects a compiled graph onto one of the 3 evidence projections:
 * - `'lower'` ($G^-$): ONLY `PROVEN` edges (sound lower bound on attack reachability).
 * - `'upper'` ($G^+$): `PROVEN | POSSIBLE | UNKNOWN` edges (sound upper bound excluding `BLOCKED`).
 * - `'active'`: equivalent to `'upper'` over `graph.edges`.
 */
export function projectGraphByEvidence(
  graph: KernelGraphInput,
  mode: EvidenceProjectionMode
): EvidenceProjectionResult {
  const activeEdges: GraphEdge[] = [];
  const excludedUncertainEdges: GraphEdge[] = [];
  const blockedEdges: GraphEdge[] = [];
  const seenBlockedIds = new Set<string>();
  const evidenceCounts: EvidenceCounts = {
    proven: 0,
    possible: 0,
    unknown: 0,
    blocked: 0,
  };

  for (let i = 0; i < graph.edges.length; i++) {
    const e = graph.edges[i];
    const state = resolveEdgeEvidenceState(e);
    if (state === 'PROVEN') {
      evidenceCounts.proven++;
      activeEdges.push(e);
    } else if (state === 'POSSIBLE') {
      evidenceCounts.possible++;
      if (mode === 'lower') {
        excludedUncertainEdges.push(e);
      } else {
        activeEdges.push(e);
      }
    } else if (state === 'UNKNOWN') {
      evidenceCounts.unknown++;
      if (mode === 'lower') {
        excludedUncertainEdges.push(e);
      } else {
        activeEdges.push(e);
      }
    } else {
      // BLOCKED
      if (!seenBlockedIds.has(e.id)) {
        seenBlockedIds.add(e.id);
        blockedEdges.push(e);
        evidenceCounts.blocked++;
      }
    }
  }

  const graphBlocked = graph.blockedEdges ?? [];
  for (let i = 0; i < graphBlocked.length; i++) {
    const e = graphBlocked[i];
    if (!seenBlockedIds.has(e.id)) {
      seenBlockedIds.add(e.id);
      blockedEdges.push(e);
      evidenceCounts.blocked++;
    }
  }

  const defaultStats: CompiledGraph['stats'] = graph.stats ?? {
    resourcesParsed: graph.nodes.length,
    namespaces: 0,
    workloads: 0,
    principals: 0,
    roles: 0,
    secrets: 0,
    cloudRoles: 0,
    tierZeroCount: graph.nodes.filter((n) => n.tierZero).length,
    internetExposedCount: graph.nodes.filter((n) => n.internetExposed).length,
    parseMs: 0,
    compileMs: 0,
  };

  const projectedGraph: CompiledGraph = {
    ...(graph as Partial<CompiledGraph>),
    name: graph.name ?? 'projected',
    nodes: graph.nodes,
    edges: activeEdges,
    stats: defaultStats,
    warnings: graph.warnings ?? [],
    blockedEdges,
  };

  return {
    mode,
    projectedGraph,
    activeEdges,
    excludedUncertainEdges,
    blockedEdges,
    evidenceCounts,
  };
}

/**
 * Builds canonical `CertificateBindingMetadata` for a graph with optional caller overrides.
 */
export function buildCertificateBindingMetadata(
  graph: KernelGraphInput,
  overrides?: Partial<CertificateBindingMetadata>
): CertificateBindingMetadata {
  const proj = projectGraphByEvidence(graph, 'active');
  const cov = graph.parseCoverage;
  return {
    snapshotDigest: overrides?.snapshotDigest ?? computeKernelSnapshotDigest(graph),
    compilerVersion: overrides?.compilerVersion ?? KERNEL_COMPILER_VERSION,
    modelVersion: overrides?.modelVersion ?? KERNEL_MODEL_VERSION,
    ...(overrides?.threatModelVersion !== undefined
      ? { threatModelVersion: overrides.threatModelVersion }
      : {}),
    coverageComplete: overrides?.coverageComplete ?? (cov ? cov.complete : false),
    malformedDocuments: overrides?.malformedDocuments ?? (cov ? cov.malformedDocuments : 0),
    unsupportedDocuments: overrides?.unsupportedDocuments ?? (cov ? cov.unsupportedDocuments : 0),
    evidenceCounts: overrides?.evidenceCounts ?? proj.evidenceCounts,
  };
}

// ============================================================================
// Self-Contained Evidence Gap Analysis: R(G-) vs R(G+)
// ============================================================================

interface IndexedNodes {
  nodeCount: number;
  nodeIds: string[];
  idToIdx: Map<string, number>;
  isEntry: Uint8Array;
  isTierZero: Uint8Array;
  entryIndices: number[];
  targetIndices: number[];
  duplicateNodeIds: string[];
}

function indexDeclaredNodes(nodes: readonly GraphNode[]): IndexedNodes {
  const idToIdx = new Map<string, number>();
  const duplicateSet = new Set<string>();
  const nodeIds: string[] = [];

  for (let i = 0; i < nodes.length; i++) {
    const id = nodes[i].id;
    if (idToIdx.has(id)) {
      duplicateSet.add(id);
      continue;
    }
    idToIdx.set(id, nodeIds.length);
    nodeIds.push(id);
  }

  const nodeCount = nodeIds.length;
  const isEntry = new Uint8Array(nodeCount);
  const isTierZero = new Uint8Array(nodeCount);
  const entryIndices: number[] = [];
  const targetIndices: number[] = [];

  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    const idx = idToIdx.get(n.id)!;
    if (n.isEntryPoint && isEntry[idx] === 0) {
      isEntry[idx] = 1;
      entryIndices.push(idx);
    }
    if (n.tierZero && isTierZero[idx] === 0) {
      isTierZero[idx] = 1;
      targetIndices.push(idx);
    }
  }

  entryIndices.sort((a, b) => codepointCmp(nodeIds[a], nodeIds[b]));
  targetIndices.sort((a, b) => codepointCmp(nodeIds[a], nodeIds[b]));

  return {
    nodeCount,
    nodeIds,
    idToIdx,
    isEntry,
    isTierZero,
    entryIndices,
    targetIndices,
    duplicateNodeIds: [...duplicateSet].sort(codepointCmp),
  };
}

function buildReverseAdj(
  nodeCount: number,
  idToIdx: ReadonlyMap<string, number>,
  edges: readonly GraphEdge[],
  predicate?: (e: GraphEdge) => boolean
): { revHead: Int32Array; revFrom: Int32Array; revEdgeIdx: Int32Array } {
  const counts = new Int32Array(nodeCount);
  const uList: number[] = [];
  const vList: number[] = [];
  const eIdxList: number[] = [];

  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    if (predicate && !predicate(e)) continue;
    if (e.from === e.to) continue;
    const u = idToIdx.get(e.from);
    const v = idToIdx.get(e.to);
    if (u === undefined || v === undefined) continue;
    counts[v]++;
    uList.push(u);
    vList.push(v);
    eIdxList.push(i);
  }

  const revHead = new Int32Array(nodeCount + 1);
  for (let v = 0; v < nodeCount; v++) {
    revHead[v + 1] = revHead[v] + counts[v];
  }
  const revFrom = new Int32Array(uList.length);
  const revEdgeIdx = new Int32Array(uList.length);
  const writePos = new Int32Array(revHead.subarray(0, nodeCount));

  for (let i = 0; i < uList.length; i++) {
    const pos = writePos[vList[i]]++;
    revFrom[pos] = uList[i];
    revEdgeIdx[pos] = eIdxList[i];
  }

  return { revHead, revFrom, revEdgeIdx };
}

function buildForwardAdj(
  nodeCount: number,
  idToIdx: ReadonlyMap<string, number>,
  edges: readonly GraphEdge[],
  predicate?: (e: GraphEdge) => boolean
): { fwdHead: Int32Array; fwdTo: Int32Array } {
  const counts = new Int32Array(nodeCount);
  const uList: number[] = [];
  const vList: number[] = [];

  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    if (predicate && !predicate(e)) continue;
    if (e.from === e.to) continue;
    const u = idToIdx.get(e.from);
    const v = idToIdx.get(e.to);
    if (u === undefined || v === undefined) continue;
    counts[u]++;
    uList.push(u);
    vList.push(v);
  }

  const fwdHead = new Int32Array(nodeCount + 1);
  for (let u = 0; u < nodeCount; u++) {
    fwdHead[u + 1] = fwdHead[u] + counts[u];
  }
  const fwdTo = new Int32Array(uList.length);
  const writePos = new Int32Array(fwdHead.subarray(0, nodeCount));

  for (let i = 0; i < uList.length; i++) {
    fwdTo[writePos[uList[i]]++] = vList[i];
  }

  return { fwdHead, fwdTo };
}

/**
 * Computes exact reachability on $G^-$ (`PROVEN` only) and $G^+$ (`PROVEN | POSSIBLE | UNKNOWN`)
 * via self-contained reverse BFS from targets, asserts $R(G^-) \subseteq R(G^+)$, and identifies
 * the exact `POSSIBLE`/`UNKNOWN` edges participating in $R(G^+) \setminus R(G^-)$.
 */
export function computeEvidenceGapAnalysis(
  graph: KernelGraphInput
): EvidenceGapAnalysisResult {
  const lowerProj = projectGraphByEvidence(graph, 'lower');
  const upperProj = projectGraphByEvidence(graph, 'upper');
  const indexed = indexDeclaredNodes(graph.nodes);
  const { nodeCount, nodeIds, idToIdx, isEntry, targetIndices } = indexed;

  const lowerRev = buildReverseAdj(nodeCount, idToIdx, lowerProj.activeEdges);
  const upperRev = buildReverseAdj(nodeCount, idToIdx, upperProj.activeEdges);
  const upperFwd = buildForwardAdj(nodeCount, idToIdx, upperProj.activeEdges);

  const visitedLower = new Int32Array(nodeCount);
  const visitedUpper = new Int32Array(nodeCount);
  const visitedFwd = new Int32Array(nodeCount);
  const queue = new Int32Array(nodeCount + 1);

  const provenPairSet = new Set<string>();
  const upperPairSet = new Set<string>();
  const upperOnlyPairs: string[] = [];
  const gapEdgeById = new Map<string, GraphEdge>();

  // Pre-collect uncertain edges (POSSIBLE | UNKNOWN) with declared endpoints
  const uncertainEdges: Array<{ edge: GraphEdge; u: number; v: number }> = [];
  for (let i = 0; i < upperProj.activeEdges.length; i++) {
    const e = upperProj.activeEdges[i];
    const st = resolveEdgeEvidenceState(e);
    if (st !== 'POSSIBLE' && st !== 'UNKNOWN') continue;
    const u = idToIdx.get(e.from);
    const v = idToIdx.get(e.to);
    if (u === undefined || v === undefined) continue;
    uncertainEdges.push({ edge: e, u, v });
  }

  let stampLower = 0;
  let stampUpper = 0;
  let stampFwd = 0;

  for (let ti = 0; ti < targetIndices.length; ti++) {
    const t = targetIndices[ti];
    const targetId = nodeIds[t];

    // 1. Reverse BFS on G- from target t
    stampLower++;
    visitedLower[t] = stampLower;
    let qh = 0;
    let qt = 0;
    queue[qt++] = t;
    while (qh < qt) {
      const v = queue[qh++];
      for (let ei = lowerRev.revHead[v]; ei < lowerRev.revHead[v + 1]; ei++) {
        const u = lowerRev.revFrom[ei];
        if (visitedLower[u] === stampLower) continue;
        visitedLower[u] = stampLower;
        if (isEntry[u] === 1 && u !== t) {
          provenPairSet.add(`${nodeIds[u]}=>${targetId}`);
        }
        queue[qt++] = u;
      }
    }

    // 2. Reverse BFS on G+ from target t
    stampUpper++;
    visitedUpper[t] = stampUpper;
    qh = 0;
    qt = 0;
    queue[qt++] = t;
    const gapEntriesForTarget: number[] = [];

    while (qh < qt) {
      const v = queue[qh++];
      for (let ei = upperRev.revHead[v]; ei < upperRev.revHead[v + 1]; ei++) {
        const u = upperRev.revFrom[ei];
        if (visitedUpper[u] === stampUpper) continue;
        visitedUpper[u] = stampUpper;
        if (isEntry[u] === 1 && u !== t) {
          const pairKey = `${nodeIds[u]}=>${targetId}`;
          upperPairSet.add(pairKey);
          if (visitedLower[u] !== stampLower) {
            upperOnlyPairs.push(pairKey);
            gapEntriesForTarget.push(u);
          }
        }
        queue[qt++] = u;
      }
    }

    // 3. Identify exact POSSIBLE/UNKNOWN edges on paths from gapEntriesForTarget -> t in G+
    if (gapEntriesForTarget.length > 0 && uncertainEdges.length > 0) {
      stampFwd++;
      qh = 0;
      qt = 0;
      for (let i = 0; i < gapEntriesForTarget.length; i++) {
        const s = gapEntriesForTarget[i];
        if (visitedFwd[s] !== stampFwd) {
          visitedFwd[s] = stampFwd;
          queue[qt++] = s;
        }
      }
      while (qh < qt) {
        const u = queue[qh++];
        if (u === t) continue; // Do not walk past target t
        for (let ei = upperFwd.fwdHead[u]; ei < upperFwd.fwdHead[u + 1]; ei++) {
          const v = upperFwd.fwdTo[ei];
          if (visitedFwd[v] === stampFwd) continue;
          visitedFwd[v] = stampFwd;
          queue[qt++] = v;
        }
      }

      for (let i = 0; i < uncertainEdges.length; i++) {
        const { edge, u, v } = uncertainEdges[i];
        if (visitedFwd[u] === stampFwd && visitedUpper[v] === stampUpper) {
          if (!gapEdgeById.has(edge.id)) {
            gapEdgeById.set(edge.id, edge);
          }
        }
      }
    }
  }

  // Assert monotonicity invariant: R(G-) ⊆ R(G+)
  for (const pair of provenPairSet) {
    if (!upperPairSet.has(pair)) {
      throw new Error(
        `Evidence projection monotonicity violated: proven pair "${pair}" in R(G-) missing from R(G+)`
      );
    }
  }

  const provenPairs = [...provenPairSet].sort(codepointCmp);
  upperOnlyPairs.sort(codepointCmp);
  const unresolvedGapEdges = [...gapEdgeById.values()].sort((a, b) => codepointCmp(a.id, b.id));

  return {
    lowerReachablePairs: provenPairs.length,
    upperReachablePairs: upperPairSet.size,
    provenPairs,
    upperOnlyPairs,
    gapSize: upperOnlyPairs.length,
    unresolvedGapEdges,
    evidenceCounts: upperProj.evidenceCounts,
  };
}

// ============================================================================
// Separation Partition Certificate Builder (O(|V| + |E|) forward BFS)
// & Linear-Time Certificate Verifier (STRICT O(|V| + |E|), ZERO BFS / ZERO DFS!)
// ============================================================================

/**
 * Builds an explicit `SeparationPartitionCertificate` proving that `selectedCutIds` separates
 * all remediable `(entry, target)` pairs in `G_mode \ Cut(selectedCutIds)`.
 *
 * - Complete separation (zero residual pairs): single forward BFS from `Entries` yields `S`
 *   with `Entries ⊆ S`, `Targets ⊆ T`, and zero active non-cut edges crossing `S -> T`.
 * - Residual irremediable pairs (permanent / excluded / ineligible edges): builds `perTargetPartitions`
 *   recording one shortest permanent-only witness per irremediable `(entry, target)` pair and a
 *   clean separation partition `S_t` for the remaining remediable entries `Entries \ (Irrem(t) ∪ {t})`.
 */
export function buildSeparationPartitionCertificate(
  graph: KernelGraphInput,
  selectedCutIds: Iterable<string>,
  mode?: EvidenceProjectionMode,
  options?: Omit<SeparationBuildOptions, 'checkInterrupt'> & { checkInterrupt?: undefined }
): SeparationPartitionCertificate;
export function buildSeparationPartitionCertificate(
  graph: KernelGraphInput,
  selectedCutIds: Iterable<string>,
  mode: EvidenceProjectionMode | undefined,
  options: SeparationBuildOptions | undefined,
  checkInterrupt?: () => boolean
): SeparationPartitionCertificate | undefined;
export function buildSeparationPartitionCertificate(
  graph: KernelGraphInput,
  selectedCutIds: Iterable<string>,
  mode?: EvidenceProjectionMode,
  options?: SeparationBuildOptions
): SeparationPartitionCertificate | undefined;
export function buildSeparationPartitionCertificate(
  graph: KernelGraphInput,
  selectedCutIds: Iterable<string>,
  mode: EvidenceProjectionMode = 'active',
  options?: SeparationBuildOptions,
  checkInterrupt?: () => boolean
): SeparationPartitionCertificate | undefined {
  const interrupt = checkInterrupt ?? options?.checkInterrupt;
  if (interrupt?.()) return undefined;

  const selectedCutSet = new Set<string>(selectedCutIds);
  const excludedSet = new Set<string>(options?.excludedCutIds ?? []);
  const ineligibleSet = new Set<string>(options?.ineligibleCutIds ?? []);

  const indexed = indexDeclaredNodes(graph.nodes);
  if (interrupt?.()) return undefined;
  const { nodeCount, nodeIds, idToIdx, isEntry, isTierZero, entryIndices, targetIndices } = indexed;

  // Active edges surviving Cut(selectedCutIds) under the unified permanent-edge rule
  const isSurvivingEdge = (e: GraphEdge): boolean => {
    if (!isEdgeActiveInProjection(e, mode)) return false;
    if (
      e.remediable !== false &&
      e.cutId &&
      selectedCutSet.has(e.cutId) &&
      !excludedSet.has(e.cutId) &&
      !ineligibleSet.has(e.cutId)
    ) {
      return false;
    }
    return true;
  };

  const fwd = buildForwardAdj(nodeCount, idToIdx, graph.edges, isSurvivingEdge);
  if (interrupt?.()) return undefined;

  // Single O(|V| + |E|) forward BFS from all Entries on G_mode \ Cut(selectedCutIds)
  const visited = new Int32Array(nodeCount);
  const queue = new Int32Array(nodeCount + 1);
  let stamp = 1;
  let qh = 0;
  let qt = 0;
  let anyTargetReached = false;

  for (let i = 0; i < entryIndices.length; i++) {
    const eIdx = entryIndices[i];
    if (visited[eIdx] !== stamp) {
      visited[eIdx] = stamp;
      queue[qt++] = eIdx;
      if (isTierZero[eIdx] === 1) {
        anyTargetReached = true;
      }
    }
  }

  let bfsSteps = 0;
  while (qh < qt) {
    if (interrupt && (bfsSteps++ & 255) === 0 && interrupt()) return undefined;
    const u = queue[qh++];
    for (let ei = fwd.fwdHead[u]; ei < fwd.fwdHead[u + 1]; ei++) {
      const v = fwd.fwdTo[ei];
      if (visited[v] === stamp) continue;
      visited[v] = stamp;
      if (isTierZero[v] === 1) {
        anyTargetReached = true;
      }
      queue[qt++] = v;
    }
  }

  if (interrupt?.()) return undefined;

  const globalSourceSide: string[] = [];
  for (let i = 0; i < nodeCount; i++) {
    if (visited[i] === stamp) {
      globalSourceSide.push(nodeIds[i]);
    }
  }
  globalSourceSide.sort(codepointCmp);

  if (!anyTargetReached) {
    return {
      sourceSideNodeIds: globalSourceSide,
      projectionMode: mode,
    };
  }

  // Residual permanent/irremediable edges (or self-entry-target): construct per-target partitions + witnesses
  const permRev = buildReverseAdj(
    nodeCount,
    idToIdx,
    graph.edges,
    (e) => isEdgeActiveInProjection(e, mode) && isUnremovableEdge(e, excludedSet, ineligibleSet)
  );
  if (interrupt?.()) return undefined;

  const permVisited = new Int32Array(nodeCount);
  const permNextNode = new Int32Array(nodeCount);
  const permNextEdgeIdx = new Int32Array(nodeCount);
  let permStamp = 0;

  const perTargetPartitions: NonNullable<SeparationPartitionCertificate['perTargetPartitions']> = [];

  for (let ti = 0; ti < targetIndices.length; ti++) {
    if (interrupt?.()) return undefined;
    const t = targetIndices[ti];
    const targetId = nodeIds[t];

    // 1. Shortest permanent-only reverse BFS from target t
    permStamp++;
    permVisited[t] = permStamp;
    permNextNode[t] = -1;
    permNextEdgeIdx[t] = -1;
    qh = 0;
    qt = 0;
    queue[qt++] = t;

    const irremEntrySet = new Set<number>();
    const irremEntryIndices: number[] = [];

    let revSteps = 0;
    while (qh < qt) {
      if (interrupt && (revSteps++ & 255) === 0 && interrupt()) return undefined;
      const v = queue[qh++];
      for (let ei = permRev.revHead[v]; ei < permRev.revHead[v + 1]; ei++) {
        const u = permRev.revFrom[ei];
        if (permVisited[u] === permStamp) continue;
        permVisited[u] = permStamp;
        permNextNode[u] = v;
        permNextEdgeIdx[u] = permRev.revEdgeIdx[ei];
        if (isEntry[u] === 1 && u !== t) {
          irremEntrySet.add(u);
          irremEntryIndices.push(u);
        }
        queue[qt++] = u;
      }
    }

    irremEntryIndices.sort((a, b) => codepointCmp(nodeIds[a], nodeIds[b]));

    const irremediableWitnesses: Array<{
      entryId: string;
      targetId: string;
      nodeIds: string[];
      edgeIds: string[];
    }> = [];

    for (let i = 0; i < irremEntryIndices.length; i++) {
      if (interrupt && (i & 63) === 0 && interrupt()) return undefined;
      const startIdx = irremEntryIndices[i];
      const wNodeIds: string[] = [nodeIds[startIdx]];
      const wEdgeIds: string[] = [];
      let cur = startIdx;
      while (cur !== t && cur >= 0) {
        const nxt = permNextNode[cur];
        const edgeIdx = permNextEdgeIdx[cur];
        if (nxt < 0 || edgeIdx < 0) break;
        wEdgeIds.push(graph.edges[edgeIdx].id);
        wNodeIds.push(nodeIds[nxt]);
        cur = nxt;
      }
      irremediableWitnesses.push({
        entryId: nodeIds[startIdx],
        targetId,
        nodeIds: wNodeIds,
        edgeIds: wEdgeIds,
      });
    }

    // 2. Forward BFS on G_mode \ Cut(selectedCutIds) from Entries \ (Irrem(t) ∪ {t})
    stamp++;
    qh = 0;
    qt = 0;
    for (let i = 0; i < entryIndices.length; i++) {
      const eIdx = entryIndices[i];
      if (eIdx === t || irremEntrySet.has(eIdx)) continue;
      if (visited[eIdx] !== stamp) {
        visited[eIdx] = stamp;
        queue[qt++] = eIdx;
      }
    }

    let fwdSteps = 0;
    while (qh < qt) {
      if (interrupt && (fwdSteps++ & 255) === 0 && interrupt()) return undefined;
      const u = queue[qh++];
      for (let ei = fwd.fwdHead[u]; ei < fwd.fwdHead[u + 1]; ei++) {
        const v = fwd.fwdTo[ei];
        if (visited[v] === stamp) continue;
        visited[v] = stamp;
        queue[qt++] = v;
      }
    }

    const targetSourceSide: string[] = [];
    for (let i = 0; i < nodeCount; i++) {
      if (visited[i] === stamp) {
        targetSourceSide.push(nodeIds[i]);
      }
    }
    targetSourceSide.sort(codepointCmp);

    perTargetPartitions.push({
      targetId,
      sourceSideNodeIds: targetSourceSide,
      irremediableWitnesses,
    });
  }

  return {
    sourceSideNodeIds: globalSourceSide,
    perTargetPartitions,
    projectionMode: mode,
  };
}

/**
 * Verifies a `SeparationPartitionCertificate` in **STRICT $O(|V| + |E|)$ TIME WITH ZERO BFS / ZERO DFS**.
 *
 * - Rejects duplicate node IDs, undeclared endpoints, duplicate or undeclared partition members.
 * - Rejects excluded or ineligible cuts in `selectedCutIds`.
 * - Verifies `Entries ⊆ S`, `Targets ⊆ T`, and scans every active edge in `cert.projectionMode`
 *   to guarantee zero active non-cut edges cross `S -> T`.
 * - When `cert.perTargetPartitions` is present, verifies every target partition and checks every
 *   irremediable witness in $O(\text{hops})$ using ONLY active unremovable edges.
 */
export function verifySeparationCertificate(
  graph: KernelGraphInput,
  selectedCutIds: Iterable<string>,
  cert: SeparationPartitionCertificate,
  options?: SeparationVerifyOptions
): SeparationVerificationResult {
  const errors: string[] = [];
  const crossingEdgeIds: string[] = [];
  const selectedCutSet = new Set<string>(selectedCutIds);
  const excludedSet = new Set<string>(options?.excludedCutIds ?? []);
  const ineligibleSet = new Set<string>(options?.ineligibleCutIds ?? []);

  const mode = cert.projectionMode;
  if (mode !== 'lower' && mode !== 'upper' && mode !== 'active') {
    errors.push(`Invalid separationCertificate.projectionMode: "${String(mode)}"`);
    return {
      valid: false,
      checkedNodes: 0,
      checkedEdges: 0,
      crossingEdgeIds,
      verifiedResidualPairs: 0,
      errors,
    };
  }

  for (const cid of selectedCutSet) {
    if (excludedSet.has(cid)) {
      errors.push(`Selected cutId "${cid}" is excluded and cannot be used to separate graph`);
    }
    if (ineligibleSet.has(cid)) {
      errors.push(`Selected cutId "${cid}" is ineligible and cannot be used to separate graph`);
    }
  }

  // Step 1 (O(|V|)): Index declared nodes and reject duplicate node IDs
  const nodeIndex = new Map<string, number>();
  const duplicateNodeSet = new Set<string>();
  const n = graph.nodes.length;
  for (let i = 0; i < n; i++) {
    const id = graph.nodes[i].id;
    if (nodeIndex.has(id)) {
      duplicateNodeSet.add(id);
    } else {
      nodeIndex.set(id, i);
    }
  }
  if (duplicateNodeSet.size > 0) {
    for (const dup of [...duplicateNodeSet].sort(codepointCmp)) {
      errors.push(`Duplicate node ID declared in graph: "${dup}"`);
    }
    return {
      valid: false,
      checkedNodes: n,
      checkedEdges: 0,
      crossingEdgeIds,
      verifiedResidualPairs: 0,
      errors,
    };
  }

  // Validate cert.sourceSideNodeIds (reject duplicate or undeclared IDs) and populate inS
  if (!Array.isArray(cert.sourceSideNodeIds)) {
    errors.push('separationCertificate.sourceSideNodeIds must be an array');
    return {
      valid: false,
      checkedNodes: n,
      checkedEdges: 0,
      crossingEdgeIds,
      verifiedResidualPairs: 0,
      errors,
    };
  }

  const inS = new Uint8Array(n);
  for (let i = 0; i < cert.sourceSideNodeIds.length; i++) {
    const id = cert.sourceSideNodeIds[i];
    const idx = nodeIndex.get(id);
    if (idx === undefined) {
      errors.push(`separationCertificate.sourceSideNodeIds contains undeclared node ID "${id}"`);
      continue;
    }
    if (inS[idx] === 1) {
      errors.push(`separationCertificate.sourceSideNodeIds contains duplicate node ID "${id}"`);
      continue;
    }
    inS[idx] = 1;
  }

  const isEdgeCut = (e: GraphEdge): boolean =>
    e.remediable !== false &&
    Boolean(e.cutId) &&
    selectedCutSet.has(e.cutId) &&
    !excludedSet.has(e.cutId) &&
    !ineligibleSet.has(e.cutId);

  // Fast Path: Global zero-residual separation (NO perTargetPartitions)
  if (cert.perTargetPartitions === undefined) {
    // Step 2 (O(|V|)): Assert Entries ⊆ S AND Targets ⊆ T
    for (let i = 0; i < n; i++) {
      const node = graph.nodes[i];
      if (node.isEntryPoint && inS[i] !== 1) {
        errors.push(`Entry node "${node.id}" is missing from source-side partition S`);
      }
      if (node.tierZero && inS[i] !== 0) {
        errors.push(`TierZero target "${node.id}" appears inside source-side partition S`);
      }
    }

    // Step 3 (O(|E|)): Scan EVERY active edge in cert.projectionMode
    let checkedEdges = 0;
    for (let i = 0; i < graph.edges.length; i++) {
      const e = graph.edges[i];
      if (!isEdgeActiveInProjection(e, mode)) continue;
      checkedEdges++;
      const u = nodeIndex.get(e.from);
      const v = nodeIndex.get(e.to);
      if (u === undefined || v === undefined) {
        errors.push(
          `Active edge "${e.id}" references undeclared endpoint (${e.from} -> ${e.to})`
        );
        continue;
      }
      if (isEdgeCut(e)) continue;
      if (inS[u] === 1 && inS[v] === 0) {
        crossingEdgeIds.push(e.id);
        errors.push(
          `Active non-cut edge "${e.id}" (${e.from} -> ${e.to}) crosses separation boundary S -> T`
        );
        return {
          valid: false,
          checkedNodes: n,
          checkedEdges,
          crossingEdgeIds,
          verifiedResidualPairs: 0,
          errors,
        };
      }
    }

    return {
      valid: errors.length === 0 && crossingEdgeIds.length === 0,
      checkedNodes: n,
      checkedEdges,
      crossingEdgeIds,
      verifiedResidualPairs: 0,
      errors,
    };
  }

  // Step 4: Per-target partitions + O(hops) irremediable witness verification (ZERO BFS/DFS)
  if (!Array.isArray(cert.perTargetPartitions)) {
    errors.push('separationCertificate.perTargetPartitions must be an array when present');
    return {
      valid: false,
      checkedNodes: n,
      checkedEdges: 0,
      crossingEdgeIds,
      verifiedResidualPairs: 0,
      errors,
    };
  }

  // Pre-collect active edges and index by ID in a single O(|E|) pass
  const activeEdges: Array<{ edge: GraphEdge; u: number; v: number; cut: boolean }> = [];
  const edgeById = new Map<string, GraphEdge>();
  let checkedEdges = 0;
  for (let i = 0; i < graph.edges.length; i++) {
    const e = graph.edges[i];
    if (!isEdgeActiveInProjection(e, mode)) continue;
    checkedEdges++;
    edgeById.set(e.id, e);
    const u = nodeIndex.get(e.from);
    const v = nodeIndex.get(e.to);
    if (u === undefined || v === undefined) {
      errors.push(`Active edge "${e.id}" references undeclared endpoint (${e.from} -> ${e.to})`);
      continue;
    }
    activeEdges.push({ edge: e, u, v, cut: isEdgeCut(e) });
  }

  // Verify every declared TierZero target has exactly one partition entry
  const expectedTargets = new Set<string>();
  const entryIndices: number[] = [];
  for (let i = 0; i < n; i++) {
    if (graph.nodes[i].tierZero) expectedTargets.add(graph.nodes[i].id);
    if (graph.nodes[i].isEntryPoint) entryIndices.push(i);
  }

  const seenTargets = new Set<string>();
  const inSt = new Int32Array(n);
  let stamp = 0;
  let verifiedResidualPairs = 0;

  for (let pi = 0; pi < cert.perTargetPartitions.length; pi++) {
    const pt = cert.perTargetPartitions[pi];
    const tIdx = nodeIndex.get(pt.targetId);
    if (tIdx === undefined || !graph.nodes[tIdx].tierZero) {
      errors.push(
        `perTargetPartitions[${pi}]: targetId "${pt.targetId}" is not a declared TierZero target`
      );
      continue;
    }
    if (seenTargets.has(pt.targetId)) {
      errors.push(`perTargetPartitions[${pi}]: duplicate partition for target "${pt.targetId}"`);
      continue;
    }
    seenTargets.add(pt.targetId);

    // Populate S_t in O(|S_t|), rejecting duplicates and undeclared nodes
    stamp++;
    if (!Array.isArray(pt.sourceSideNodeIds)) {
      errors.push(`perTargetPartitions[${pi}]: sourceSideNodeIds must be an array`);
      continue;
    }
    for (let i = 0; i < pt.sourceSideNodeIds.length; i++) {
      const id = pt.sourceSideNodeIds[i];
      const idx = nodeIndex.get(id);
      if (idx === undefined) {
        errors.push(
          `perTargetPartitions[${pi}]: undeclared node ID "${id}" in sourceSideNodeIds`
        );
        continue;
      }
      if (inSt[idx] === stamp) {
        errors.push(
          `perTargetPartitions[${pi}]: duplicate node ID "${id}" in sourceSideNodeIds`
        );
        continue;
      }
      inSt[idx] = stamp;
    }

    // Verify every claimed irremediable witness in O(hops) using ONLY active unremovable edges
    const irremEntries = new Set<string>();
    const witnesses = Array.isArray(pt.irremediableWitnesses) ? pt.irremediableWitnesses : [];
    for (let wi = 0; wi < witnesses.length; wi++) {
      const w = witnesses[wi];
      const ctx = `perTargetPartitions[${pi}].irremediableWitnesses[${wi}]`;
      if (w.targetId !== pt.targetId) {
        errors.push(`${ctx}: targetId "${w.targetId}" does not match partition target "${pt.targetId}"`);
        continue;
      }
      if (w.entryId === w.targetId) {
        errors.push(`${ctx}: trivial self-loop entryId === targetId ("${w.entryId}")`);
        continue;
      }
      const eIdx = nodeIndex.get(w.entryId);
      if (eIdx === undefined || !graph.nodes[eIdx].isEntryPoint) {
        errors.push(`${ctx}: entryId "${w.entryId}" is not a declared entry point`);
        continue;
      }
      if (irremEntries.has(w.entryId)) {
        errors.push(`${ctx}: duplicate irremediable witness for (${w.entryId} => ${w.targetId})`);
        continue;
      }
      if (
        !Array.isArray(w.nodeIds) ||
        !Array.isArray(w.edgeIds) ||
        w.nodeIds.length < 2 ||
        w.edgeIds.length !== w.nodeIds.length - 1
      ) {
        errors.push(`${ctx}: malformed nodeIds/edgeIds`);
        continue;
      }
      if (w.nodeIds[0] !== w.entryId || w.nodeIds[w.nodeIds.length - 1] !== w.targetId) {
        errors.push(`${ctx}: witness endpoints do not match entryId/targetId`);
        continue;
      }

      let witnessOk = true;
      for (let si = 0; si < w.edgeIds.length; si++) {
        const edge = edgeById.get(w.edgeIds[si]);
        if (!edge) {
          errors.push(`${ctx}: edge "${w.edgeIds[si]}" is missing or inactive in mode "${mode}"`);
          witnessOk = false;
          break;
        }
        if (edge.from !== w.nodeIds[si] || edge.to !== w.nodeIds[si + 1]) {
          errors.push(
            `${ctx}: edge "${edge.id}" (${edge.from} -> ${edge.to}) breaks continuity at step ${si} (${w.nodeIds[si]} -> ${w.nodeIds[si + 1]})`
          );
          witnessOk = false;
          break;
        }
        if (!nodeIndex.has(edge.from) || !nodeIndex.has(edge.to)) {
          errors.push(`${ctx}: edge "${edge.id}" references undeclared endpoint`);
          witnessOk = false;
          break;
        }
        if (!isUnremovableEdge(edge, excludedSet, ineligibleSet)) {
          errors.push(
            `${ctx}: edge "${edge.id}" (cutId="${edge.cutId}") is remediable/eligible and cannot appear in an irremediable witness`
          );
          witnessOk = false;
          break;
        }
      }

      if (witnessOk) {
        irremEntries.add(w.entryId);
        verifiedResidualPairs++;
      }
    }

    // Verify Entries \ (Irrem(t) ∪ {t}) ⊆ S_t
    for (let i = 0; i < entryIndices.length; i++) {
      const eIdx = entryIndices[i];
      const eId = graph.nodes[eIdx].id;
      if (eIdx === tIdx || irremEntries.has(eId)) continue;
      if (inSt[eIdx] !== stamp) {
        errors.push(
          `perTargetPartitions[${pi}]: remediable entry "${eId}" is missing from S_t for target "${pt.targetId}"`
        );
      }
    }

    // Verify t ∉ S_t
    if (inSt[tIdx] === stamp) {
      errors.push(
        `perTargetPartitions[${pi}]: target "${pt.targetId}" appears inside its own source-side partition S_t`
      );
    }

    // Verify ZERO active non-cut edges cross S_t -> T_t
    for (let i = 0; i < activeEdges.length; i++) {
      const a = activeEdges[i];
      if (a.cut) continue;
      if (inSt[a.u] === stamp && inSt[a.v] !== stamp) {
        crossingEdgeIds.push(a.edge.id);
        errors.push(
          `perTargetPartitions[${pi}]: active non-cut edge "${a.edge.id}" (${a.edge.from} -> ${a.edge.to}) crosses S_t -> T_t for target "${pt.targetId}"`
        );
        return {
          valid: false,
          checkedNodes: n,
          checkedEdges,
          crossingEdgeIds,
          verifiedResidualPairs,
          errors,
        };
      }
    }
  }

  for (const tId of expectedTargets) {
    if (!seenTargets.has(tId)) {
      errors.push(`perTargetPartitions is missing partition entry for TierZero target "${tId}"`);
    }
  }

  return {
    valid: errors.length === 0 && crossingEdgeIds.length === 0,
    checkedNodes: n,
    checkedEdges,
    crossingEdgeIds,
    verifiedResidualPairs,
    errors,
  };
}

// ============================================================================
// Independent O(hops) Path Witness Verification
// ============================================================================

/**
 * Independently verifies a concrete attack path witness in $O(\text{hops})$ (when `nodeById` and
 * `edgeById` are provided, or $O(|V|+|E|)$ once to index):
 * - Validates `entryId` has `isEntryPoint`, `targetId` has `tierZero`, `entryId !== targetId`.
 * - Validates consecutive endpoints `e.from === nodeIds[i] && e.to === nodeIds[i+1]`.
 * - Validates every edge is active in `mode`.
 * - Validates `cutIds` (when provided) matches the witness edges' eligible remediable `cutId`s.
 */
export function verifyPathWitness(
  graph: KernelGraphInput,
  witness: PathWitnessInput,
  mode: EvidenceProjectionMode = 'active',
  options?: PathWitnessVerifyOptions
): PathWitnessVerificationResult {
  const errors: string[] = [];

  if (!Array.isArray(witness.nodeIds) || !Array.isArray(witness.edgeIds) || witness.nodeIds.length < 2) {
    errors.push('Malformed witness: nodeIds must have length >= 2 and edgeIds must be an array');
    return { valid: false, hops: 0, actualCutIds: [], errors };
  }
  if (witness.edgeIds.length !== witness.nodeIds.length - 1) {
    errors.push(
      `Malformed witness: edgeIds.length (${witness.edgeIds.length}) !== nodeIds.length - 1 (${witness.nodeIds.length - 1})`
    );
    return { valid: false, hops: witness.edgeIds.length, actualCutIds: [], errors };
  }
  if (witness.nodeIds[0] !== witness.entryId || witness.nodeIds[witness.nodeIds.length - 1] !== witness.targetId) {
    errors.push('Witness endpoints do not match entryId/targetId');
    return { valid: false, hops: witness.edgeIds.length, actualCutIds: [], errors };
  }
  if (witness.entryId === witness.targetId) {
    errors.push(`Trivial self-loop witness: entryId === targetId ("${witness.entryId}")`);
    return { valid: false, hops: witness.edgeIds.length, actualCutIds: [], errors };
  }

  const nodeById =
    options?.nodeById ?? new Map<string, GraphNode>(graph.nodes.map((n) => [n.id, n]));
  const edgeById =
    options?.edgeById ?? new Map<string, GraphEdge>(graph.edges.map((e) => [e.id, e]));
  const excludedSet =
    options?.excludedCutIds instanceof Set
      ? options.excludedCutIds
      : new Set<string>(options?.excludedCutIds ?? []);
  const ineligibleSet =
    options?.ineligibleCutIds instanceof Set
      ? options.ineligibleCutIds
      : new Set<string>(options?.ineligibleCutIds ?? []);

  const entryNode = nodeById.get(witness.entryId);
  const targetNode = nodeById.get(witness.targetId);
  if (!entryNode || !entryNode.isEntryPoint) {
    errors.push(`Witness entryId "${witness.entryId}" is not a declared entry point`);
  }
  if (!targetNode || !targetNode.tierZero) {
    errors.push(`Witness targetId "${witness.targetId}" is not a declared TierZero target`);
  }

  const actualCutSet = new Set<string>();
  for (let i = 0; i < witness.edgeIds.length; i++) {
    const edgeId = witness.edgeIds[i];
    const edge = edgeById.get(edgeId);
    if (!edge) {
      errors.push(`Witness edge "${edgeId}" does not exist in graph`);
      continue;
    }
    if (!isEdgeActiveInProjection(edge, mode)) {
      errors.push(
        `Witness edge "${edgeId}" (evidenceState="${resolveEdgeEvidenceState(edge)}") is inactive in projectionMode "${mode}"`
      );
      continue;
    }
    const fromId = witness.nodeIds[i];
    const toId = witness.nodeIds[i + 1];
    if (!nodeById.has(fromId) || !nodeById.has(toId)) {
      errors.push(`Witness step ${i} references undeclared vertex (${fromId} -> ${toId})`);
      continue;
    }
    if (edge.from !== fromId || edge.to !== toId) {
      errors.push(
        `Witness edge "${edge.id}" (${edge.from} -> ${edge.to}) breaks continuity at step ${i} (${fromId} -> ${toId})`
      );
      continue;
    }
    if (!isUnremovableEdge(edge, excludedSet, ineligibleSet)) {
      actualCutSet.add(edge.cutId);
    }
  }

  const actualCutIds = [...actualCutSet].sort(codepointCmp);

  if (witness.cutIds !== undefined) {
    const declaredCuts = [...new Set(witness.cutIds)].sort(codepointCmp);
    if (
      declaredCuts.length !== actualCutIds.length ||
      declaredCuts.some((c, idx) => c !== actualCutIds[idx])
    ) {
      errors.push(
        `Witness cutIds=[${declaredCuts.join(',')}] does not match path remediable cuts=[${actualCutIds.join(',')}]`
      );
    }
  }

  return {
    valid: errors.length === 0,
    hops: witness.edgeIds.length,
    actualCutIds,
    errors,
  };
}

// ============================================================================
// Standalone Weight Resolution & Hypercube Partition Proof Checker
// ============================================================================

function isMajorBreakingUpgrade(edge: GraphEdge): boolean {
  if (edge.remediationKind !== 'upgrade-package') return false;
  const text = `${edge.remediationTitle} ${edge.remediationSummary}`;
  if (/\bmajor\b|\bbreaking\b/i.test(text)) return true;
  const m = MAJOR_SEMVER_RE.exec(text);
  if (m && Number(m[2]) > Number(m[1])) return true;
  return false;
}

function quantizePositiveFiniteWeight(
  cutId: string,
  value: number,
  errors: string[]
): number | null {
  if (typeof value !== 'number' || Number.isNaN(value) || !Number.isFinite(value)) {
    errors.push(`Invalid non-finite/NaN weight for cutId "${cutId}": ${String(value)}`);
    return null;
  }
  if (value <= 0) {
    errors.push(
      `Non-positive weight for cutId "${cutId}": ${value} (must be >= ${1 / KERNEL_COST_UNIT_SCALE})`
    );
    return null;
  }
  if (value < 1 / KERNEL_COST_UNIT_SCALE) {
    errors.push(
      `Weight underflows COST_UNIT_SCALE (${KERNEL_COST_UNIT_SCALE}) for cutId "${cutId}": ${value} rounds to 0`
    );
    return null;
  }
  const scaled = value * KERNEL_COST_UNIT_SCALE;
  if (!Number.isFinite(scaled) || scaled > KERNEL_MAX_SAFE_COST_UNITS) {
    errors.push(
      `Weight overflows safe fixed-point integer domain for cutId "${cutId}": ${value} (max <= ${KERNEL_MAX_SAFE_TOTAL_COST})`
    );
    return null;
  }
  const units = Math.round(scaled);
  if (units <= 0 || !Number.isSafeInteger(units)) {
    errors.push(
      `Weight for cutId "${cutId}" (${value}) could not be represented as a safe positive integer unit`
    );
    return null;
  }
  return units;
}

interface KernelResolvedWeights {
  objective: 'min-cost' | 'unweighted';
  eligibleWeightUnits: Map<string, number>;
  excludedCutIds: string[];
  ineligibleCutIds: string[];
  invalidDomainErrors: string[];
}

function resolveKernelFixedPointWeights(
  edges: readonly GraphEdge[],
  options?: {
    cutWeights?: Record<string, number>;
    excludedCutIds?: Iterable<string>;
    objective?: 'min-cost' | 'unweighted';
  }
): KernelResolvedWeights {
  const objective: 'min-cost' | 'unweighted' = options?.objective ?? 'min-cost';
  const cutWeights = options?.cutWeights;
  const excludedCutIds = [...new Set(options?.excludedCutIds ?? [])].sort(codepointCmp);
  const excludedSet = new Set(excludedCutIds);
  const ineligibleSet = new Set<string>();
  const invalidDomainErrors: string[] = [];

  if (cutWeights) {
    for (const [cutId, ov] of Object.entries(cutWeights)) {
      if (ov === Number.POSITIVE_INFINITY) {
        if (!excludedSet.has(cutId)) ineligibleSet.add(cutId);
        continue;
      }
      quantizePositiveFiniteWeight(cutId, ov, invalidDomainErrors);
    }
  }

  const grouped = new Map<
    string,
    {
      sample: GraphEdge;
      affectedAssets: Set<string>;
      anyRemediable: boolean;
      anyPatchUnavailable: boolean;
      anyInfiniteEdgeCost: boolean;
      hasExplicitEdgeCost: boolean;
      maxFiniteEdgeCost?: number;
      hasInvalidEdgeCost: boolean;
      hasRealRemediationKind: boolean;
    }
  >();

  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    if (!e.cutId) continue;
    let g = grouped.get(e.cutId);
    if (!g) {
      g = {
        sample: e,
        affectedAssets: new Set<string>(),
        anyRemediable: false,
        anyPatchUnavailable: false,
        anyInfiniteEdgeCost: false,
        hasExplicitEdgeCost: false,
        maxFiniteEdgeCost: undefined,
        hasInvalidEdgeCost: false,
        hasRealRemediationKind: false,
      };
      grouped.set(e.cutId, g);
    }
    if (e.from && e.from !== 'entry:internet' && !e.from.startsWith('gate:')) {
      g.affectedAssets.add(e.from);
    }
    if (e.to && !e.to.startsWith('tz:') && !e.to.startsWith('gate:')) {
      g.affectedAssets.add(e.to);
    }
    if (e.remediable !== false) g.anyRemediable = true;
    if (e.patchAvailable === false) g.anyPatchUnavailable = true;
    if (e.remediationCost !== undefined) {
      if (e.remediationCost === Number.POSITIVE_INFINITY) {
        g.anyInfiniteEdgeCost = true;
      } else if (
        typeof e.remediationCost !== 'number' ||
        Number.isNaN(e.remediationCost) ||
        e.remediationCost <= 0 ||
        !Number.isFinite(e.remediationCost)
      ) {
        if (e.remediable !== false) {
          g.hasInvalidEdgeCost = true;
          invalidDomainErrors.push(
            `Edge "${e.id}" (cutId="${e.cutId}") has invalid remediationCost=${String(e.remediationCost)}`
          );
        }
      } else {
        g.hasExplicitEdgeCost = true;
        if (g.maxFiniteEdgeCost === undefined || e.remediationCost > g.maxFiniteEdgeCost) {
          g.maxFiniteEdgeCost = e.remediationCost;
        }
      }
    }
    if (e.remediationKind && e.remediationKind !== 'none') {
      g.hasRealRemediationKind = true;
    }
  }

  const eligibleWeightUnits = new Map<string, number>();

  for (const [cutId, g] of grouped.entries()) {
    if (excludedSet.has(cutId)) continue;
    if (!g.anyRemediable) {
      ineligibleSet.add(cutId);
      continue;
    }

    const hasOverride = Boolean(
      cutWeights && Object.prototype.hasOwnProperty.call(cutWeights, cutId)
    );
    if (hasOverride) {
      const ov = cutWeights![cutId];
      if (ov === Number.POSITIVE_INFINITY) {
        ineligibleSet.add(cutId);
        continue;
      }
      if (objective === 'unweighted') {
        eligibleWeightUnits.set(cutId, KERNEL_COST_UNIT_SCALE);
        continue;
      }
      const units = quantizePositiveFiniteWeight(cutId, ov, []);
      if (units !== null) {
        eligibleWeightUnits.set(cutId, units);
      }
      continue;
    }

    if (g.anyPatchUnavailable || g.anyInfiniteEdgeCost) {
      ineligibleSet.add(cutId);
      continue;
    }

    if (objective === 'unweighted') {
      eligibleWeightUnits.set(cutId, KERNEL_COST_UNIT_SCALE);
      continue;
    }

    if (g.hasInvalidEdgeCost) {
      continue;
    }

    if (g.hasExplicitEdgeCost && g.maxFiniteEdgeCost !== undefined) {
      const units = quantizePositiveFiniteWeight(cutId, g.maxFiniteEdgeCost, invalidDomainErrors);
      if (units !== null) {
        eligibleWeightUnits.set(cutId, units);
      }
      continue;
    }

    if (g.hasRealRemediationKind) {
      const sample = g.sample;
      const baseCost = isMajorBreakingUpgrade(sample)
        ? 14.0
        : (KERNEL_DEFAULT_BASE_COSTS[sample.remediationKind] ?? 4.0);
      if (!Number.isFinite(baseCost)) {
        ineligibleSet.add(cutId);
        continue;
      }
      const blastRadiusCount = Math.max(0, g.affectedAssets.size - 1);
      const scale = 1 + 0.25 * Math.log(1 + blastRadiusCount);
      const effectiveCost = Number((baseCost * scale).toFixed(4));
      if (!Number.isFinite(effectiveCost)) {
        ineligibleSet.add(cutId);
        continue;
      }
      const units = quantizePositiveFiniteWeight(cutId, effectiveCost, invalidDomainErrors);
      if (units !== null) {
        eligibleWeightUnits.set(cutId, units);
      }
      continue;
    }

    eligibleWeightUnits.set(cutId, KERNEL_COST_UNIT_SCALE);
  }

  let totalUnits = 0;
  for (const units of eligibleWeightUnits.values()) {
    if (totalUnits > KERNEL_MAX_SAFE_COST_UNITS - units) {
      invalidDomainErrors.push(
        `Cumulative cut weights overflow safe fixed-point integer range (max total cost <= ${KERNEL_MAX_SAFE_TOTAL_COST})`
      );
      break;
    }
    totalUnits += units;
  }

  return {
    objective,
    eligibleWeightUnits,
    excludedCutIds,
    ineligibleCutIds: [...ineligibleSet].sort(codepointCmp),
    invalidDomainErrors,
  };
}

function verifyKernelPartitionCoversHypercube(
  leaves: Array<{ fixedIn: Set<string>; fixedOut: Set<string> }>
): boolean {
  if (leaves.length === 0) return false;

  for (let i = 0; i < leaves.length; i++) {
    if (leaves[i].fixedIn.size === 0 && leaves[i].fixedOut.size === 0) {
      return true;
    }
  }

  const firstVars: string[] = [];
  for (const v of leaves[0].fixedIn) firstVars.push(v);
  for (const v of leaves[0].fixedOut) firstVars.push(v);

  let splitVar: string | null = null;
  for (let i = 0; i < firstVars.length; i++) {
    const candidate = firstVars[i];
    let presentInAll = true;
    for (let j = 1; j < leaves.length; j++) {
      if (!leaves[j].fixedIn.has(candidate) && !leaves[j].fixedOut.has(candidate)) {
        presentInAll = false;
        break;
      }
    }
    if (presentInAll) {
      splitVar = candidate;
      break;
    }
  }

  if (splitVar === null) return false;

  const inBranch: Array<{ fixedIn: Set<string>; fixedOut: Set<string> }> = [];
  const outBranch: Array<{ fixedIn: Set<string>; fixedOut: Set<string> }> = [];

  for (let i = 0; i < leaves.length; i++) {
    const leaf = leaves[i];
    if (leaf.fixedIn.has(splitVar)) {
      const nextIn = new Set(leaf.fixedIn);
      nextIn.delete(splitVar);
      inBranch.push({ fixedIn: nextIn, fixedOut: new Set(leaf.fixedOut) });
    } else if (leaf.fixedOut.has(splitVar)) {
      const nextOut = new Set(leaf.fixedOut);
      nextOut.delete(splitVar);
      outBranch.push({ fixedIn: new Set(leaf.fixedIn), fixedOut: nextOut });
    }
  }

  if (inBranch.length === 0 || outBranch.length === 0) return false;
  return (
    verifyKernelPartitionCoversHypercube(inBranch) &&
    verifyKernelPartitionCoversHypercube(outBranch)
  );
}

/**
 * Fallback self-contained exact reachability check used ONLY when a legacy certificate omits
 * `separationCertificate` (when `separationCertificate` IS present, `verifySecurityCertificate`
 * performs ZERO BFS/DFS!).
 */
function countResidualPairsFallback(
  indexed: IndexedNodes,
  activeEdges: readonly GraphEdge[],
  cutSet: ReadonlySet<string>,
  excludedSet: ReadonlySet<string>,
  ineligibleSet: ReadonlySet<string>
): { residualPairs: number; irremediablePairSet: Set<string> } {
  const { nodeCount, nodeIds, idToIdx, isEntry, targetIndices } = indexed;
  const survivingRev = buildReverseAdj(nodeCount, idToIdx, activeEdges, (e) => {
    if (
      e.remediable !== false &&
      e.cutId &&
      cutSet.has(e.cutId) &&
      !excludedSet.has(e.cutId) &&
      !ineligibleSet.has(e.cutId)
    ) {
      return false;
    }
    return true;
  });
  const permRev = buildReverseAdj(nodeCount, idToIdx, activeEdges, (e) =>
    isUnremovableEdge(e, excludedSet, ineligibleSet)
  );

  const visited = new Int32Array(nodeCount);
  const queue = new Int32Array(nodeCount + 1);
  let stamp = 0;
  let residualPairs = 0;
  const irremediablePairSet = new Set<string>();

  for (let ti = 0; ti < targetIndices.length; ti++) {
    const t = targetIndices[ti];
    const targetId = nodeIds[t];

    stamp++;
    visited[t] = stamp;
    let qh = 0;
    let qt = 0;
    queue[qt++] = t;
    while (qh < qt) {
      const v = queue[qh++];
      for (let ei = survivingRev.revHead[v]; ei < survivingRev.revHead[v + 1]; ei++) {
        const u = survivingRev.revFrom[ei];
        if (visited[u] === stamp) continue;
        visited[u] = stamp;
        if (isEntry[u] === 1 && u !== t) residualPairs++;
        queue[qt++] = u;
      }
    }

    stamp++;
    visited[t] = stamp;
    qh = 0;
    qt = 0;
    queue[qt++] = t;
    while (qh < qt) {
      const v = queue[qh++];
      for (let ei = permRev.revHead[v]; ei < permRev.revHead[v + 1]; ei++) {
        const u = permRev.revFrom[ei];
        if (visited[u] === stamp) continue;
        visited[u] = stamp;
        if (isEntry[u] === 1 && u !== t) {
          irremediablePairSet.add(`${nodeIds[u]}=>${targetId}`);
        }
        queue[qt++] = u;
      }
    }
  }

  return { residualPairs, irremediablePairSet };
}

// ============================================================================
// Unified Standalone Security Certificate Verification Kernel
// ============================================================================

/**
 * Unified standalone small-TCB verification kernel for a `RemediationOptimalityCertificate`:
 *
 * 1. **Graph integrity**: rejects duplicate node IDs and active edges with undeclared endpoints.
 * 2. **Provenance & coverage binding (`bindingValid`)**: checks `bindingMetadata` snapshot digest,
 *    compiler/model versions, and `coverageComplete` consistency.
 * 3. **Scope & fixed-point cost (`scopeValid`, `feasibilityValid`)**: recomputes canonical digests
 *    (`graphDigest`, `weightsDigest`, `projectionGraphDigest`), validates `excludedCutIds`,
 *    `ineligibleCutIds`, `objective`, `costUnitScale`, `projectionMode`, and fixed-point cost.
 * 4. **Linear-time separation (`separationValid`)**: runs strict $O(|V|+|E|)$ zero-BFS/DFS
 *    `verifySeparationCertificate` whenever `certificate.separationCertificate` is present.
 * 5. **Optimality proof (`dualProofValid`, `optimalityValid`)**: verifies LP dual packing witnesses
 *    via `verifyPathWitness` and hypercube partition completeness on `branchProofNodes`.
 * 6. **Epistemic verdict (`epistemicVerdict`)**:
 *    - `'CERTIFIED_SAFE_UPPER'` iff `valid && separationValid && residual === 0 && mode !== 'lower' && Boolean(bindingMetadata?.coverageComplete) && graph.parseCoverage?.complete === true`
 *    - `'CERTIFIED_SAFE_LOWER_ONLY'` iff `valid && separationValid && residual === 0 && mode === 'lower'`
 *    - `'PARTIAL_OR_UNVERIFIED'` otherwise.
 */
export function verifySecurityCertificate(
  graph: KernelGraphInput,
  certificate: RemediationOptimalityCertificate,
  options?: SecurityKernelVerifyOptions
): SecurityKernelVerificationResult {
  const feasibilityErrors: string[] = [];
  const separationErrors: string[] = [];
  const scopeErrors: string[] = [];
  const dualErrors: string[] = [];
  const bindingErrors: string[] = [];

  const objective: 'min-cost' | 'unweighted' = options?.objective ?? 'min-cost';
  const requireOptimality = options?.requireOptimality ?? Boolean(certificate.provenOptimal);

  // Determine effective projection mode & verify mode binding
  const rawMode = options?.projectionMode ?? certificate.projectionMode ?? 'active';
  const mode: EvidenceProjectionMode =
    rawMode === 'lower' || rawMode === 'upper' || rawMode === 'active' ? rawMode : 'active';
  if (
    certificate.projectionMode !== undefined &&
    certificate.projectionMode !== 'lower' &&
    certificate.projectionMode !== 'upper' &&
    certificate.projectionMode !== 'active'
  ) {
    scopeErrors.push(`Invalid certificate.projectionMode: "${String(certificate.projectionMode)}"`);
  }
  if (
    options?.projectionMode !== undefined &&
    certificate.projectionMode !== undefined &&
    certificate.projectionMode !== options.projectionMode
  ) {
    scopeErrors.push(
      `Projection mode mismatch: certificate="${certificate.projectionMode}", expected="${options.projectionMode}"`
    );
  }

  const proj = projectGraphByEvidence(graph, mode);
  const activeEdges = proj.activeEdges;

  // --- 1. Graph Integrity ---
  const indexed = indexDeclaredNodes(graph.nodes);
  for (let i = 0; i < indexed.duplicateNodeIds.length; i++) {
    feasibilityErrors.push(`Duplicate node ID declared in graph: "${indexed.duplicateNodeIds[i]}"`);
  }
  for (let i = 0; i < activeEdges.length; i++) {
    const e = activeEdges[i];
    const missingFrom = !indexed.idToIdx.has(e.from);
    const missingTo = !indexed.idToIdx.has(e.to);
    if (missingFrom || missingTo) {
      const desc =
        missingFrom && missingTo
          ? `from="${e.from}" and to="${e.to}"`
          : missingFrom
            ? `from="${e.from}"`
            : `to="${e.to}"`;
      feasibilityErrors.push(`Active edge "${e.id}" references undeclared endpoint ${desc}`);
    }
  }

  // --- 2. Binding Metadata Verification ---
  const bm = certificate.bindingMetadata;
  const requiresBinding = Boolean(
    options?.requireCompleteCoverage ||
      options?.expectedSnapshotDigest !== undefined ||
      options?.expectedCompilerVersion !== undefined ||
      options?.expectedModelVersion !== undefined ||
      options?.expectedThreatModelVersion !== undefined
  );
  if (requiresBinding && !bm) {
    bindingErrors.push('Missing certificate.bindingMetadata required by verification policy');
  }
  if (
    options?.requireCompleteCoverage &&
    (graph.parseCoverage === undefined || !graph.parseCoverage.complete || !bm?.coverageComplete)
  ) {
    bindingErrors.push(
      'requireCompleteCoverage=true requires explicit parseCoverage with complete=true'
    );
  }
  if (bm) {
    if (typeof bm.snapshotDigest !== 'string' || bm.snapshotDigest.length === 0) {
      bindingErrors.push('bindingMetadata.snapshotDigest must be a non-empty string');
    } else if (
      options?.expectedSnapshotDigest !== undefined &&
      bm.snapshotDigest !== options.expectedSnapshotDigest
    ) {
      bindingErrors.push(
        `bindingMetadata.snapshotDigest mismatch: certificate="${bm.snapshotDigest}", expected="${options.expectedSnapshotDigest}"`
      );
    }
    if (
      options?.expectedCompilerVersion !== undefined &&
      bm.compilerVersion !== options.expectedCompilerVersion
    ) {
      bindingErrors.push(
        `bindingMetadata.compilerVersion mismatch: certificate="${bm.compilerVersion}", expected="${options.expectedCompilerVersion}"`
      );
    }
    if (
      options?.expectedModelVersion !== undefined &&
      bm.modelVersion !== options.expectedModelVersion
    ) {
      bindingErrors.push(
        `bindingMetadata.modelVersion mismatch: certificate="${bm.modelVersion}", expected="${options.expectedModelVersion}"`
      );
    }
    if (
      options?.expectedThreatModelVersion !== undefined &&
      bm.threatModelVersion !== options.expectedThreatModelVersion
    ) {
      bindingErrors.push(
        `bindingMetadata.threatModelVersion mismatch: certificate="${String(bm.threatModelVersion)}", expected="${options.expectedThreatModelVersion}"`
      );
    }
    if (graph.parseCoverage === undefined && bm.coverageComplete) {
      bindingErrors.push(
        'bindingMetadata.coverageComplete claims true, but graph.parseCoverage is missing'
      );
    } else if (graph.parseCoverage !== undefined && !graph.parseCoverage.complete && bm.coverageComplete) {
      bindingErrors.push(
        'bindingMetadata.coverageComplete claims true, but graph.parseCoverage.complete is false'
      );
    }
    if (
      !bm.evidenceCounts ||
      bm.evidenceCounts.proven < 0 ||
      bm.evidenceCounts.possible < 0 ||
      bm.evidenceCounts.unknown < 0 ||
      bm.evidenceCounts.blocked < 0
    ) {
      bindingErrors.push('bindingMetadata.evidenceCounts contains invalid negative or missing counts');
    }
  }

  // --- 3. Scope & Fixed-Point Cost Validation ---
  const resolvedWeights = resolveKernelFixedPointWeights(activeEdges, {
    cutWeights: options?.cutWeights,
    excludedCutIds: options?.excludedCutIds,
    objective,
  });
  for (let i = 0; i < resolvedWeights.invalidDomainErrors.length; i++) {
    feasibilityErrors.push(resolvedWeights.invalidDomainErrors[i]);
  }

  const excludedSet = new Set(resolvedWeights.excludedCutIds);
  const ineligibleSet = new Set(resolvedWeights.ineligibleCutIds);

  const expectedGraphDigest = computeKernelCanonicalV2GraphDigest(graph.nodes, activeEdges);
  const expectedProjectionGraphDigest = computeKernelGraphDigest(graph.nodes, graph.edges, mode);
  const expectedWeightsDigest = computeKernelWeightsDigest({
    eligibleWeightUnits: resolvedWeights.eligibleWeightUnits,
    ineligibleCutIds: resolvedWeights.ineligibleCutIds,
    excludedCutIds: resolvedWeights.excludedCutIds,
    objective: resolvedWeights.objective,
    costUnitScale: KERNEL_COST_UNIT_SCALE,
    certificateVersion: KERNEL_CERTIFICATE_VERSION,
  });

  if (certificate.certificateVersion !== KERNEL_CERTIFICATE_VERSION) {
    scopeErrors.push(
      `Certificate version mismatch: expected "${KERNEL_CERTIFICATE_VERSION}", got "${String(certificate.certificateVersion)}"`
    );
  }
  if (certificate.graphDigest !== expectedGraphDigest) {
    scopeErrors.push(
      `Graph digest mismatch: certificate="${String(certificate.graphDigest)}", expected="${expectedGraphDigest}"`
    );
  }
  if (
    certificate.projectionGraphDigest !== undefined &&
    certificate.projectionGraphDigest !== expectedProjectionGraphDigest
  ) {
    scopeErrors.push(
      `Projection graph digest mismatch: certificate="${certificate.projectionGraphDigest}", expected="${expectedProjectionGraphDigest}"`
    );
  }
  if (certificate.weightsDigest !== expectedWeightsDigest) {
    scopeErrors.push(
      `Weights/scope digest mismatch: certificate="${String(certificate.weightsDigest)}", expected="${expectedWeightsDigest}"`
    );
  }
  if (certificate.objective !== undefined && certificate.objective !== objective) {
    scopeErrors.push(
      `Objective mismatch: certificate="${certificate.objective}", expected="${objective}"`
    );
  }
  if (
    certificate.costUnitScale !== undefined &&
    certificate.costUnitScale !== KERNEL_COST_UNIT_SCALE
  ) {
    scopeErrors.push(
      `costUnitScale mismatch: certificate=${certificate.costUnitScale}, expected=${KERNEL_COST_UNIT_SCALE}`
    );
  }

  const certExcluded = [...new Set(certificate.excludedCutIds ?? [])].sort(codepointCmp);
  if (
    certExcluded.length !== resolvedWeights.excludedCutIds.length ||
    certExcluded.some((c, i) => c !== resolvedWeights.excludedCutIds[i])
  ) {
    scopeErrors.push(
      `Excluded cut scope mismatch: certificate=[${certExcluded.join(',')}], expected=[${resolvedWeights.excludedCutIds.join(',')}]`
    );
  }

  if (certificate.ineligibleCutIds !== undefined) {
    const certIneligible = [...new Set(certificate.ineligibleCutIds)].sort(codepointCmp);
    if (
      certIneligible.length !== resolvedWeights.ineligibleCutIds.length ||
      certIneligible.some((c, i) => c !== resolvedWeights.ineligibleCutIds[i])
    ) {
      scopeErrors.push(
        `Ineligible cut scope mismatch: certificate=[${certIneligible.join(',')}], expected=[${resolvedWeights.ineligibleCutIds.join(',')}]`
      );
    }
  }

  if (certificate.incumbentCompleted === false) {
    feasibilityErrors.push('Certificate did not complete a feasible incumbent (incumbentCompleted=false)');
  }
  if (certificate.terminatedReason === 'invalid-domain') {
    feasibilityErrors.push('Certificate terminated with invalid-domain error');
  }

  // Selected cut validation & exact fixed-point cost recomputation
  const selectedSet = new Set<string>();
  let recomputedCostUnits = 0;
  for (let i = 0; i < certificate.selectedCutIds.length; i++) {
    const cutId = certificate.selectedCutIds[i];
    if (selectedSet.has(cutId)) {
      feasibilityErrors.push(`Duplicate cutId in selectedCutIds: "${cutId}"`);
      continue;
    }
    selectedSet.add(cutId);
    if (excludedSet.has(cutId)) {
      feasibilityErrors.push(`Selected cutId "${cutId}" is excluded by problem constraints`);
      continue;
    }
    if (ineligibleSet.has(cutId)) {
      feasibilityErrors.push(`Selected cutId "${cutId}" is ineligible (non-remediable or infinite cost)`);
      continue;
    }
    const units = resolvedWeights.eligibleWeightUnits.get(cutId);
    if (units === undefined || units <= 0) {
      feasibilityErrors.push(`Selected cutId "${cutId}" is missing or has invalid cost`);
    } else {
      recomputedCostUnits += units;
    }
  }
  const recomputedCost = unitsToDecimal(recomputedCostUnits);

  if (Math.abs(recomputedCost - certificate.verifiedCost) > 1e-5) {
    feasibilityErrors.push(
      `Cost mismatch: certificate.verifiedCost=${certificate.verifiedCost}, recomputed=${recomputedCost}`
    );
  }

  // Bound arithmetic consistency
  if (!Number.isFinite(certificate.lowerBound) || certificate.lowerBound < -COST_TOL) {
    feasibilityErrors.push(`Invalid lowerBound: ${certificate.lowerBound}`);
  }
  if (certificate.lowerBound > recomputedCost + DUAL_TOL) {
    feasibilityErrors.push(
      `Invalid lowerBound: certificate.lowerBound=${certificate.lowerBound} > recomputedCost=${recomputedCost}`
    );
  }
  if (certificate.lowerBound > certificate.verifiedCost + DUAL_TOL) {
    feasibilityErrors.push(
      `Inconsistent certificate: lowerBound=${certificate.lowerBound} > certificate.verifiedCost=${certificate.verifiedCost}`
    );
  }
  if (!Number.isFinite(certificate.optimalityGap) || certificate.optimalityGap < -COST_TOL) {
    feasibilityErrors.push(`Invalid optimalityGap: ${certificate.optimalityGap}`);
  }
  const expectedGap = Math.max(0, certificate.verifiedCost - certificate.lowerBound);
  if (Math.abs(certificate.optimalityGap - expectedGap) > 1e-4) {
    feasibilityErrors.push(
      `Inconsistent optimalityGap: certificate=${certificate.optimalityGap}, expected=${expectedGap}`
    );
  }
  if (certificate.provenOptimal && certificate.optimalityGap > 1e-5) {
    feasibilityErrors.push(
      `Certificate claims provenOptimal=true with non-zero optimalityGap=${certificate.optimalityGap}`
    );
  }

  // --- 4. Linear-Time Separation Verification (ZERO BFS/DFS when separationCertificate present!) ---
  let verifiedResidualPairs = 0;
  let minimumAchievableResidual = 0;
  let irremediablePairSet = new Set<string>();

  if (certificate.separationCertificate !== undefined) {
    const sepCert = certificate.separationCertificate;
    if (sepCert.projectionMode !== mode) {
      const msg = `separationCertificate.projectionMode ("${sepCert.projectionMode}") does not match verification mode ("${mode}")`;
      separationErrors.push(msg);
      scopeErrors.push(msg);
    }
    const sepRes = verifySeparationCertificate(graph, certificate.selectedCutIds, sepCert, {
      excludedCutIds: resolvedWeights.excludedCutIds,
      ineligibleCutIds: resolvedWeights.ineligibleCutIds,
    });
    if (!sepRes.valid) {
      for (let i = 0; i < sepRes.errors.length; i++) {
        separationErrors.push(sepRes.errors[i]);
        feasibilityErrors.push(sepRes.errors[i]);
      }
    }
    verifiedResidualPairs = sepRes.verifiedResidualPairs;
    minimumAchievableResidual = sepRes.verifiedResidualPairs;
    if (sepCert.perTargetPartitions) {
      for (let pi = 0; pi < sepCert.perTargetPartitions.length; pi++) {
        const ws = sepCert.perTargetPartitions[pi].irremediableWitnesses ?? [];
        for (let wi = 0; wi < ws.length; wi++) {
          irremediablePairSet.add(`${ws[wi].entryId}=>${ws[wi].targetId}`);
        }
      }
    }
  } else {
    if (options?.requireSeparationCertificate) {
      const msg = 'Missing required separationCertificate';
      separationErrors.push(msg);
      feasibilityErrors.push(msg);
    }
    // Standalone feasibility check for legacy certificates without separationCertificate
    const fb = countResidualPairsFallback(
      indexed,
      activeEdges,
      selectedSet,
      excludedSet,
      ineligibleSet
    );
    verifiedResidualPairs = fb.residualPairs;
    irremediablePairSet = fb.irremediablePairSet;
    minimumAchievableResidual = fb.irremediablePairSet.size;
  }

  if (verifiedResidualPairs !== certificate.residualReachablePairs) {
    feasibilityErrors.push(
      `Residual reachable pairs mismatch: certificate=${certificate.residualReachablePairs}, verified=${verifiedResidualPairs}`
    );
  }
  if (verifiedResidualPairs !== minimumAchievableResidual) {
    feasibilityErrors.push(
      `Infeasible remediation: residualReachablePairs=${verifiedResidualPairs} exceeds minimumAchievableResidual=${minimumAchievableResidual}`
    );
  }
  if (
    certificate.zeroResidualAchieved !== undefined &&
    certificate.zeroResidualAchieved !== (verifiedResidualPairs === 0)
  ) {
    feasibilityErrors.push(
      `zeroResidualAchieved mismatch: certificate=${certificate.zeroResidualAchieved}, verified=${verifiedResidualPairs === 0}`
    );
  }
  if (
    certificate.minimumAchievableResidual !== undefined &&
    certificate.minimumAchievableResidual !== minimumAchievableResidual
  ) {
    feasibilityErrors.push(
      `minimumAchievableResidual mismatch: certificate=${certificate.minimumAchievableResidual}, verified=${minimumAchievableResidual}`
    );
  }
  if (
    certificate.remediationComplete !== undefined &&
    certificate.remediationComplete !==
      (verifiedResidualPairs === 0 &&
        Boolean(certificate.provenOptimal) &&
        Boolean(certificate.unboundedReachabilityCertified))
  ) {
    feasibilityErrors.push(
      'remediationComplete flag inconsistent with residualReachablePairs/provenOptimal/unboundedReachabilityCertified'
    );
  }

  // --- 5. Independent LP Dual Packing & Hypercube Branch-Proof Verification ---
  const nodeById = new Map<string, GraphNode>();
  for (let i = 0; i < graph.nodes.length; i++) {
    if (!nodeById.has(graph.nodes[i].id)) {
      nodeById.set(graph.nodes[i].id, graph.nodes[i]);
    }
  }
  const edgeById = new Map<string, GraphEdge>();
  for (let i = 0; i < graph.edges.length; i++) {
    edgeById.set(graph.edges[i].id, graph.edges[i]);
  }

  const exactDual = options?.exactDualUnits === true;
  const dualTolerance = exactDual ? 0 : DUAL_TOL;
  function proofAmount(value: number): number {
    if (!exactDual) return value;
    const units = Math.round(value * KERNEL_COST_UNIT_SCALE);
    if (!Number.isSafeInteger(units) || units < 0 || units / KERNEL_COST_UNIT_SCALE !== value) {
      dualErrors.push('Proof amount is outside the exact fixed-point domain');
      return NaN;
    }
    return units;
  }
  const requiredCostAmount = exactDual ? recomputedCostUnits : recomputedCost;
  const validateSingleDualWitness = (
    w: OptimalityDualWitness,
    contextLabel: string
  ): { ok: boolean; actualCutIds: string[] } => {
    if (!Number.isFinite(w.dualWeight) || w.dualWeight < -COST_TOL) {
      dualErrors.push(`${contextLabel}: negative or non-finite dualWeight=${w.dualWeight}`);
      return { ok: false, actualCutIds: [] };
    }
    const wRes = verifyPathWitness(graph, w, mode, {
      excludedCutIds: excludedSet,
      ineligibleCutIds: ineligibleSet,
      nodeById,
      edgeById,
    });
    if (!wRes.valid) {
      for (let i = 0; i < wRes.errors.length; i++) {
        dualErrors.push(`${contextLabel}: ${wRes.errors[i]}`);
      }
      return { ok: false, actualCutIds: [] };
    }
    if (irremediablePairSet.has(`${w.entryId}=>${w.targetId}`)) {
      dualErrors.push(
        `${contextLabel}: pair (${w.entryId} => ${w.targetId}) has a permanent-only shortcut bypass and cannot serve as a dual witness`
      );
      return { ok: false, actualCutIds: [] };
    }
    if (wRes.actualCutIds.length === 0) {
      dualErrors.push(`${contextLabel}: witness path contains zero eligible remediable cuts`);
      return { ok: false, actualCutIds: [] };
    }
    return { ok: true, actualCutIds: wRes.actualCutIds };
  };

  const validateDualPacking = (
    witnesses: readonly OptimalityDualWitness[],
    fixedInSet: ReadonlySet<string>,
    fixedOutSet: ReadonlySet<string>,
    contextLabel: string
  ): { ok: boolean; dualSum: number } => {
    const usedByCut = new Map<string, number>();
    let dualSum = 0;
    let ok = true;

    for (let i = 0; i < witnesses.length; i++) {
      const w = witnesses[i];
      const vRes = validateSingleDualWitness(w, `${contextLabel}[${i}]`);
      if (!vRes.ok) {
        ok = false;
        continue;
      }
      const amount = proofAmount(w.dualWeight);
      let freeCount = 0;
      for (let ci = 0; ci < vRes.actualCutIds.length; ci++) {
        const cid = vRes.actualCutIds[ci];
        if (fixedInSet.has(cid)) {
          dualErrors.push(
            `${contextLabel}[${i}]: dual witness is already covered by fixedIn cut "${cid}"`
          );
          ok = false;
        } else if (!fixedOutSet.has(cid)) {
          freeCount++;
          usedByCut.set(cid, (usedByCut.get(cid) ?? 0) + amount);
        }
      }
      if (freeCount === 0 && amount > (exactDual ? 0 : COST_TOL)) {
        dualErrors.push(
          `${contextLabel}[${i}]: positive dualWeight=${w.dualWeight} assigned to witness with 0 free cuts`
        );
        ok = false;
      }
      dualSum += amount;
      if (exactDual && !Number.isSafeInteger(dualSum)) {
        dualErrors.push(contextLabel + ': dual sum exceeds exact integer domain');
        return { ok: false, dualSum: NaN };
      }
    }

    for (const [cid, usedVal] of usedByCut.entries()) {
      const capUnits = resolvedWeights.eligibleWeightUnits.get(cid);
      const cap = (capUnits ?? 0) / (exactDual ? 1 : KERNEL_COST_UNIT_SCALE);
      if (usedVal > cap + dualTolerance) {
        dualErrors.push(
          `${contextLabel}: dual capacity violated on cut "${cid}" (sum=${usedVal} > w=${cap})`
        );
        ok = false;
      }
    }

    return { ok, dualSum };
  };

  const hasBranchProof = Boolean(
    certificate.branchProofNodes && certificate.branchProofNodes.length > 0
  );

  if (hasBranchProof) {
    const leaves = certificate.branchProofNodes!;
    const partitionLeaves: Array<{ fixedIn: Set<string>; fixedOut: Set<string> }> = [];

    for (let li = 0; li < leaves.length; li++) {
      const leaf = leaves[li];
      const label = `branchProofNodes[${li}]`;
      const fixedInSet = new Set<string>();
      const fixedOutSet = new Set<string>();
      let fixedInUnits = 0;

      for (let i = 0; i < leaf.fixedIn.length; i++) {
        const cid = leaf.fixedIn[i];
        if (fixedInSet.has(cid)) {
          dualErrors.push(`${label}: duplicate fixedIn cut "${cid}"`);
        }
        fixedInSet.add(cid);
        const u = resolvedWeights.eligibleWeightUnits.get(cid);
        if (u === undefined) {
          dualErrors.push(`${label}: fixedIn cut "${cid}" is not an eligible cut`);
        } else {
          fixedInUnits += u;
        }
      }
      for (let i = 0; i < leaf.fixedOut.length; i++) {
        const cid = leaf.fixedOut[i];
        if (fixedOutSet.has(cid)) {
          dualErrors.push(`${label}: duplicate fixedOut cut "${cid}"`);
        }
        if (fixedInSet.has(cid)) {
          dualErrors.push(`${label}: cut "${cid}" appears in both fixedIn and fixedOut`);
        }
        if (!resolvedWeights.eligibleWeightUnits.has(cid)) {
          dualErrors.push(`${label}: fixedOut cut "${cid}" is not an eligible cut`);
        }
        fixedOutSet.add(cid);
      }

      partitionLeaves.push({ fixedIn: fixedInSet, fixedOut: fixedOutSet });
      const fixedInCost = fixedInUnits / (exactDual ? 1 : KERNEL_COST_UNIT_SCALE);

      if (leaf.status === 'infeasible') {
        const wList = leaf.dualWitnesses ?? [];
        let foundBlocking = false;
        for (let wi = 0; wi < wList.length; wi++) {
          const vRes = validateSingleDualWitness(wList[wi], `${label}.infeasible[${wi}]`);
          if (!vRes.ok) continue;
          let allOut = true;
          for (let ci = 0; ci < vRes.actualCutIds.length; ci++) {
            const cid = vRes.actualCutIds[ci];
            if (fixedInSet.has(cid) || !fixedOutSet.has(cid)) {
              allOut = false;
              break;
            }
          }
          if (allOut) {
            foundBlocking = true;
            break;
          }
        }
        if (!foundBlocking) {
          dualErrors.push(
            `${label}: status='infeasible' lacks a valid blocking path witness with all cuts in fixedOut`
          );
        }
      } else if (leaf.status === 'incumbent') {
        if (fixedInCost < requiredCostAmount - dualTolerance) {
          dualErrors.push(
            `${label}: status='incumbent' has fixedInCost=${fixedInCost} < recomputedCost=${recomputedCost}`
          );
        }
      } else if (leaf.status === 'fathomed-by-bound') {
        const wList = leaf.dualWitnesses ?? [];
        const packRes = validateDualPacking(wList, fixedInSet, fixedOutSet, `${label}.dual`);
        if (packRes.dualSum < proofAmount(leaf.dualLowerBound) - dualTolerance) {
          dualErrors.push(
            `${label}: leaf dualWitnesses sum (${packRes.dualSum}) < dualLowerBound (${leaf.dualLowerBound})`
          );
        }
        if (packRes.dualSum < requiredCostAmount - fixedInCost - dualTolerance) {
          dualErrors.push(
            `${label}: fixedInCost (${fixedInCost}) + dualSum (${packRes.dualSum}) = ${fixedInCost + packRes.dualSum} < recomputedCost (${recomputedCost})`
          );
        }
      } else {
        dualErrors.push(`${label}: unknown branch proof status "${String(leaf.status)}"`);
      }
    }

    if (!verifyKernelPartitionCoversHypercube(partitionLeaves)) {
      dualErrors.push(
        `branchProofNodes (${leaves.length} leaves) does not form a complete partition of the root search space`
      );
    }
  } else {
    if (certificate.dualWitnesses === undefined) {
      if (certificate.lowerBound > COST_TOL || requireOptimality) {
        dualErrors.push(
          `Missing dualWitnesses for root-certified lowerBound=${certificate.lowerBound}`
        );
      }
    } else {
      const packRes = validateDualPacking(
        certificate.dualWitnesses,
        new Set(),
        new Set(),
        'dualWitnesses'
      );
      const targetBound = requireOptimality
        ? Math.max(certificate.lowerBound, recomputedCost)
        : certificate.lowerBound;
      if (packRes.dualSum < proofAmount(targetBound) - dualTolerance) {
        dualErrors.push(
          `Root dualWitnesses sum (${packRes.dualSum}) < required lower bound (${targetBound})`
        );
      }
    }
  }

  const feasibilityValid = feasibilityErrors.length === 0;
  const separationValid =
    certificate.separationCertificate !== undefined && separationErrors.length === 0;
  const scopeValid = scopeErrors.length === 0;
  const dualProofValid = dualErrors.length === 0;
  const bindingValid = bindingErrors.length === 0;
  const optimalityValid =
    Boolean(certificate.provenOptimal) &&
    scopeValid &&
    dualProofValid &&
    certificate.optimalityGap <= 1e-5;

  const errors = [
    ...feasibilityErrors,
    ...separationErrors.filter((e) => !feasibilityErrors.includes(e)),
    ...scopeErrors,
    ...dualErrors,
    ...bindingErrors,
  ];
  if (requireOptimality && !optimalityValid) {
    errors.push(
      `Optimality requirement not met (provenOptimal=${Boolean(certificate.provenOptimal)}, scopeValid=${scopeValid}, dualProofValid=${dualProofValid})`
    );
  }

  const separationOk = options?.requireSeparationCertificate
    ? separationValid
    : separationErrors.length === 0;
  const valid =
    feasibilityValid &&
    separationOk &&
    scopeValid &&
    dualProofValid &&
    bindingValid &&
    (!requireOptimality || optimalityValid);

  // --- 6. Epistemic Verdict ---
  let epistemicVerdict: EpistemicVerdict = 'PARTIAL_OR_UNVERIFIED';
  if (valid && separationValid && verifiedResidualPairs === 0) {
    if (mode === 'lower') {
      epistemicVerdict = 'CERTIFIED_SAFE_LOWER_ONLY';
    } else if (bm && bm.coverageComplete && graph.parseCoverage?.complete === true) {
      epistemicVerdict = 'CERTIFIED_SAFE_UPPER';
    }
  }

  return {
    valid,
    feasibilityValid,
    separationValid,
    scopeValid,
    dualProofValid,
    optimalityValid,
    bindingValid,
    epistemicVerdict,
    verifiedResidualPairs,
    recomputedCost,
    errors,
  };
}
