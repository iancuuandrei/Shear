import type {
  AvailabilityStatus,
  CertificateBindingMetadata,
  CompiledGraph,
  EvidenceProjectionMode,
  GraphEdge,
  OptimalityDualWitness,
  RemediationOptimalityCertificate,
} from '../model/types.js';
import { computeCutCostSpecs } from './costModel.js';
import {
  computeExactUnboundedReachability,
  validateGraphIntegrity,
  type UndeclaredEndpointEdge,
} from './unboundedReachability.js';
import {
  buildCertificateBindingMetadata,
  buildSeparationPartitionCertificate,
  computeKernelGraphDigest,
  projectGraphByEvidence,
} from './verificationKernel.js';

export const CERTIFICATE_VERSION = 'shear-cert-v2';
export const COST_UNIT_SCALE = 1_000_000;
export const MAX_SAFE_COST_UNITS = Number.MAX_SAFE_INTEGER;
export const MAX_SAFE_TOTAL_COST = Math.floor(Number.MAX_SAFE_INTEGER / COST_UNIT_SCALE);

const INF_DIST = 0x3fffffff;
const DEFAULT_MAX_BRANCH_NODES = 20_000;
const DEFAULT_TIMEOUT_MS = 2_500;
const MAX_BRUTE_FORCE_CUTS = 20;
const DUAL_TOL = 1e-5;
const COST_TOL = 1e-6;

export type BranchProofLeaf = NonNullable<RemediationOptimalityCertificate['branchProofNodes']>[number];

export interface CertifyingOptimizerOptions {
  /** Explicit positive finite cost per cutId (`Infinity` classifies cut as ineligible). */
  cutWeights?: Record<string, number>;
  /** Cut IDs forbidden from selection (e.g., blocked by strict zero-disruption availability constraints). */
  excludedCutIds?: Iterable<string>;
  /** Optimization objective (`'min-cost'` default or `'unweighted'` unit cut weights). */
  objective?: 'min-cost' | 'unweighted';
  /** Optional warm-start incumbent cut IDs (e.g., Safe-CELF output). Validated, repaired if needed, and pruned. */
  initialIncumbentCutIds?: string[];
  /** Maximum Branch-and-Bound nodes to explore before stopping with a certified global lower bound (default: 20000). */
  maxBranchNodes?: number;
  /** Maximum wall-clock milliseconds for the entire solve (including preprocessing & B&B; default: 2500). */
  timeoutMs?: number;
  /** Alias for `timeoutMs` for ergonomic end-to-end deadline budgeting. */
  timeBudgetMs?: number;
  /** Optional cancellation signal checked across preprocessing, seeding, incumbent repair, and B&B. */
  signal?: AbortSignal;
  /** Throw immediately if graph integrity fails (duplicate node IDs or undeclared edge endpoints). */
  strictValidation?: boolean;
  /** Optional callback resolving the availability verification status of the final selected cut set. */
  availabilityStatusResolver?: (cutIds: string[]) => AvailabilityStatus;
  /** Evidence projection mode (`'lower'` = G- PROVEN only, `'upper'` = G+ PROVEN|POSSIBLE|UNKNOWN, `'active'` default). */
  projectionMode?: EvidenceProjectionMode;
  /** Attach an O(|V|+|E|) linear-time verifiable `SeparationPartitionCertificate` onto completed certificates (default: true). */
  includeSeparationCertificate?: boolean;
  /** Optional provenance/binding metadata overrides attached to `certificate.bindingMetadata`. */
  bindingMetadata?: Partial<CertificateBindingMetadata>;
}

export interface CertifyingOptimizerResult {
  selectedCutIds: string[];
  certificate: RemediationOptimalityCertificate;
  /** Compact inclusion-minimal family of path cut constraints that certified optimality. */
  lazyWitnessConstraints: string[][];
  /** Reachable `(entryId, targetId)` pairs connected exclusively by non-remediable, excluded, or ineligible edges. */
  irremediablePairs: Array<{ entryId: string; targetId: string }>;
  /** Graph integrity errors (duplicate node IDs or edges with undeclared endpoints). */
  invalidGraphErrors?: string[];
  /** Edges ignored due to referencing undeclared endpoints (identical to `unboundedReachability`). */
  undeclaredEndpointEdges?: UndeclaredEndpointEdge[];
  /** Numeric domain validation errors when `certificate.terminatedReason === 'invalid-domain'`. */
  domainErrors?: string[];
}

export interface VerifyCertificateOptions {
  cutWeights?: Record<string, number>;
  excludedCutIds?: Iterable<string>;
  objective?: 'min-cost' | 'unweighted';
  /** Optional expected evidence projection mode (`'lower' | 'upper' | 'active'`). */
  projectionMode?: EvidenceProjectionMode;
  /** Require valid optimality proof (defaults to `true` when `certificate.provenOptimal === true`). */
  requireOptimality?: boolean;
}

export interface CertificateVerificationResult {
  valid: boolean;
  feasibilityValid: boolean;
  optimalityValid: boolean;
  scopeValid: boolean;
  dualProofValid: boolean;
  actualResidualReachablePairs: number;
  recomputedCost: number;
  /** Alias of `recomputedCost` retained for backwards compatibility. */
  verifiedCost: number;
  errors: string[];
}

interface ResolvedWeights {
  objective: 'min-cost' | 'unweighted';
  eligibleWeightUnits: Map<string, number>;
  excludedCutIds: string[];
  ineligibleCutIds: string[];
  invalidDomainErrors: string[];
}

interface CompiledLabelGraph {
  nodeCount: number;
  nodeIds: string[];
  isEntry: Uint8Array;
  isTierZero: Uint8Array;
  entryIndices: number[];
  targetIndices: number[];
  hasSelfEntryTarget: boolean;
  /** Deterministically sorted selectable cut IDs (`0 .. cutCount - 1`). */
  cutIds: string[];
  cutIdxById: Map<string, number>;
  /** Exact positive integer fixed-point weights in `COST_UNIT_SCALE` units. */
  cutWeightUnits: Float64Array;
  /** CSR reverse adjacency: for node `v`, incoming edges are `[revHead[v], revHead[v + 1])`. */
  revHead: Int32Array;
  revFrom: Int32Array;
  /** `-1` for permanent/non-removable edge; `0 .. cutCount - 1` for removable edge. */
  revCutIdx: Int32Array;
  /** Real `GraphEdge.id` for each reverse CSR arc (for concrete path witness reconstruction). */
  revEdgeId: string[];
  edgeCount: number;
  invalidGraphErrors: string[];
  undeclaredEndpointEdges: UndeclaredEndpointEdge[];
}

interface WitnessPath {
  entryIdx: number;
  targetIdx: number;
  nodeIds: string[];
  edgeIds: string[];
  cutIndices: number[];
}

interface BnBNode {
  /** `0` = free, `1` = fixed in, `-1` = fixed out. */
  state: Int8Array;
  currentCostUnits: number;
  lowerBoundUnits: number;
  dualLowerBoundUnits: number;
  dualWitnesses: OptimalityDualWitness[];
  depth: number;
}

type InterruptReason = 'timeout' | 'aborted' | null;
type CheckInterruptFn = () => InterruptReason;

function codepointCmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareCutLists(a: string[], b: string[]): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    const cmp = codepointCmp(a[i], b[i]);
    if (cmp !== 0) return cmp;
  }
  return 0;
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function unitsToDecimal(units: number): number {
  if (!Number.isFinite(units) || units === 0) return 0;
  return Number((units / COST_UNIT_SCALE).toFixed(6));
}

// ============================================================================
// Pure-TypeScript SHA-256 (0 node:* imports, 0 Buffer references — WASM pure)
// ============================================================================

const SHA256_K = new Uint32Array([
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

function sha256Hex(input: string): string {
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
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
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

function computeCanonicalGraphDigestChecked(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'>,
  checkInterrupt?: CheckInterruptFn
): string | null {
  if (checkInterrupt && checkInterrupt() !== null) return null;
  const normNodes: Array<readonly [string, number, number]> = new Array(graph.nodes.length);
  for (let i = 0; i < graph.nodes.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const n = graph.nodes[i];
    normNodes[i] = [n.id, n.isEntryPoint ? 1 : 0, n.tierZero ? 1 : 0];
  }
  if (checkInterrupt && checkInterrupt() !== null) return null;
  normNodes.sort((a, b) => {
    const c = codepointCmp(a[0], b[0]);
    if (c !== 0) return c;
    if (a[1] !== b[1]) return a[1] - b[1];
    return a[2] - b[2];
  });
  if (checkInterrupt && checkInterrupt() !== null) return null;

  const normEdges: Array<readonly [string, string, string, string, number]> = new Array(
    graph.edges.length
  );
  for (let i = 0; i < graph.edges.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const e = graph.edges[i];
    normEdges[i] = [e.id, e.from, e.to, e.cutId ?? '', e.remediable !== false ? 1 : 0];
  }
  if (checkInterrupt && checkInterrupt() !== null) return null;
  normEdges.sort((a, b) => {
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
  if (checkInterrupt && checkInterrupt() !== null) return null;

  return `sha256:${sha256Hex(
    JSON.stringify({
      v: CERTIFICATE_VERSION,
      nodes: normNodes,
      edges: normEdges,
    })
  )}`;
}

/**
 * Computes a deterministic canonical SHA-256 digest of graph topology, entry/TierZero roles,
 * edge endpoints, cut labels, and remediability flags.
 */
export function computeCanonicalGraphDigest(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'>
): string {
  return computeCanonicalGraphDigestChecked(graph)!;
}

/**
 * Computes a deterministic canonical SHA-256 digest binding resolved fixed-point weights,
 * ineligible cuts, excluded cuts, optimization objective, cost unit scale, and certificate version.
 */
export function computeWeightsDigest(params: {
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

  return `sha256:${sha256Hex(
    JSON.stringify({
      v: params.certificateVersion ?? CERTIFICATE_VERSION,
      objective: params.objective,
      costUnitScale: params.costUnitScale ?? COST_UNIT_SCALE,
      excluded,
      ineligible,
      eligible,
    })
  )}`;
}

function validateAndQuantizePositiveFiniteWeight(
  cutId: string,
  value: number,
  errors: string[]
): number | null {
  if (typeof value !== 'number' || Number.isNaN(value) || !Number.isFinite(value)) {
    errors.push(`Invalid non-finite/NaN weight for cutId "${cutId}": ${String(value)}`);
    return null;
  }
  if (value <= 0) {
    errors.push(`Non-positive weight for cutId "${cutId}": ${value} (must be >= ${1 / COST_UNIT_SCALE})`);
    return null;
  }
  if (value < 1 / COST_UNIT_SCALE) {
    errors.push(
      `Weight underflows COST_UNIT_SCALE (${COST_UNIT_SCALE}) for cutId "${cutId}": ${value} rounds to 0`
    );
    return null;
  }
  const scaled = value * COST_UNIT_SCALE;
  if (!Number.isFinite(scaled) || scaled > MAX_SAFE_COST_UNITS) {
    errors.push(
      `Weight overflows safe fixed-point integer domain for cutId "${cutId}": ${value} (max <= ${MAX_SAFE_TOTAL_COST})`
    );
    return null;
  }
  const units = Math.round(scaled);
  if (units <= 0 || !Number.isSafeInteger(units)) {
    errors.push(`Weight for cutId "${cutId}" (${value}) could not be represented as a safe positive integer unit`);
    return null;
  }
  return units;
}

/**
 * Resolves exact fixed-point integer weights (`COST_UNIT_SCALE = 1_000_000`) and partitions every
 * `cutId` into eligible, excluded, or ineligible (infinite cost / unpatchable / non-remediable).
 *
 * - Infinite costs (`Infinity` override, `patchAvailable === false`, `remediationCost === Infinity`,
 *   or `effectiveCost === Infinity` from `computeCutCostSpecs`) ALWAYS classify as ineligible — NEVER
 *   falling back to unit weight `1`.
 * - Positive finite weights that underflow `COST_UNIT_SCALE` (e.g. `1e-10`) or overflow safe integer
 *   bounds produce explicit `invalidDomainErrors`.
 */
function resolveFixedPointWeightsChecked(
  edges: readonly GraphEdge[],
  options?: {
    cutWeights?: Record<string, number>;
    excludedCutIds?: Iterable<string>;
    objective?: 'min-cost' | 'unweighted';
  },
  checkInterrupt?: CheckInterruptFn
): ResolvedWeights | null {
  if (checkInterrupt && checkInterrupt() !== null) return null;
  const objective: 'min-cost' | 'unweighted' = options?.objective ?? 'min-cost';
  const cutWeights = options?.cutWeights;
  const excludedCutIds = [...new Set(options?.excludedCutIds ?? [])].sort(codepointCmp);
  const excludedSet = new Set(excludedCutIds);
  const ineligibleSet = new Set<string>();
  const invalidDomainErrors: string[] = [];

  // Pre-validate every caller-supplied explicit cutWeight (catches underflow/overflow/NaN/<=0 early)
  if (cutWeights) {
    let cwIdx = 0;
    for (const [cutId, ov] of Object.entries(cutWeights)) {
      if ((cwIdx++ & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
      if (ov === Number.POSITIVE_INFINITY) {
        if (!excludedSet.has(cutId)) ineligibleSet.add(cutId);
        continue;
      }
      validateAndQuantizePositiveFiniteWeight(cutId, ov, invalidDomainErrors);
    }
  }

  const grouped = new Map<
    string,
    {
      anyRemediable: boolean;
      anyPatchUnavailable: boolean;
      anyInfiniteEdgeCost: boolean;
      hasExplicitEdgeCost: boolean;
      maxFiniteEdgeCost?: number;
      hasInvalidEdgeCost: boolean;
      hasRealRemediationKind: boolean;
    }
  >();

  const edgesWithCutId: GraphEdge[] = [];
  for (let i = 0; i < edges.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const e = edges[i];
    if (!e.cutId) continue;
    edgesWithCutId.push(e);
    let g = grouped.get(e.cutId);
    if (!g) {
      g = {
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

  let needsCostSpecs = false;
  if (objective === 'min-cost') {
    let gIdx = 0;
    for (const [cutId, g] of grouped.entries()) {
      if ((gIdx++ & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
      if (!g.anyRemediable || g.anyPatchUnavailable || g.anyInfiniteEdgeCost) continue;
      if (excludedSet.has(cutId)) continue;
      if (cutWeights && Object.prototype.hasOwnProperty.call(cutWeights, cutId)) continue;
      if (!g.hasExplicitEdgeCost && g.hasRealRemediationKind) {
        needsCostSpecs = true;
        break;
      }
    }
  }

  if (checkInterrupt && checkInterrupt() !== null) return null;
  const costSpecs = needsCostSpecs ? computeCutCostSpecs(edgesWithCutId) : undefined;
  if (checkInterrupt && checkInterrupt() !== null) return null;
  const eligibleWeightUnits = new Map<string, number>();

  let grIdx = 0;
  for (const [cutId, g] of grouped.entries()) {
    if ((grIdx++ & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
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
        eligibleWeightUnits.set(cutId, COST_UNIT_SCALE);
        continue;
      }
      const units = validateAndQuantizePositiveFiniteWeight(cutId, ov, []);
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
      eligibleWeightUnits.set(cutId, COST_UNIT_SCALE);
      continue;
    }

    if (g.hasInvalidEdgeCost) {
      continue;
    }

    if (g.hasExplicitEdgeCost && g.maxFiniteEdgeCost !== undefined) {
      const units = validateAndQuantizePositiveFiniteWeight(
        cutId,
        g.maxFiniteEdgeCost,
        invalidDomainErrors
      );
      if (units !== null) {
        eligibleWeightUnits.set(cutId, units);
      }
      continue;
    }

    if (g.hasRealRemediationKind) {
      const spec = costSpecs?.get(cutId);
      if (!spec || !Number.isFinite(spec.effectiveCost)) {
        // Infinite effective cost from operational cost model -> strictly ineligible (NEVER unit 1!)
        ineligibleSet.add(cutId);
        continue;
      }
      const units = validateAndQuantizePositiveFiniteWeight(
        cutId,
        spec.effectiveCost,
        invalidDomainErrors
      );
      if (units !== null) {
        eligibleWeightUnits.set(cutId, units);
      }
      continue;
    }

    // Synthetic edge with no explicit cost, no override, and no real RemediationKind -> unit cost 1
    eligibleWeightUnits.set(cutId, COST_UNIT_SCALE);
  }

  // Verify cumulative sum of all eligible cuts stays within exact safe integer arithmetic bounds
  let totalUnits = 0;
  for (const units of eligibleWeightUnits.values()) {
    if (totalUnits > MAX_SAFE_COST_UNITS - units) {
      invalidDomainErrors.push(
        `Cumulative cut weights overflow safe fixed-point integer range (max total cost <= ${MAX_SAFE_TOTAL_COST})`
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

function resolveFixedPointWeights(
  edges: readonly GraphEdge[],
  options?: {
    cutWeights?: Record<string, number>;
    excludedCutIds?: Iterable<string>;
    objective?: 'min-cost' | 'unweighted';
  }
): ResolvedWeights {
  return resolveFixedPointWeightsChecked(edges, options)!;
}

/**
 * Compiles `graph` into a compact CSR reverse adjacency structure with typed arrays.
 * NEVER invents undeclared vertices: edges referencing undeclared `from`/`to` endpoints are
 * dropped identically to `unboundedReachability.ts` and reported via `undeclaredEndpointEdges`.
 */
function compileLabelGraph(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'>,
  resolvedWeights: ResolvedWeights,
  checkInterrupt?: CheckInterruptFn
): CompiledLabelGraph | null {
  if (checkInterrupt && checkInterrupt() !== null) return null;
  const integrity = validateGraphIntegrity(graph.nodes, graph.edges);
  if (checkInterrupt && checkInterrupt() !== null) return null;
  const idToIdx = new Map<string, number>();
  const nodeIds: string[] = [];

  for (let i = 0; i < graph.nodes.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const id = graph.nodes[i].id;
    if (idToIdx.has(id)) continue;
    idToIdx.set(id, nodeIds.length);
    nodeIds.push(id);
  }

  const nodeCount = nodeIds.length;
  const isEntry = new Uint8Array(nodeCount);
  const isTierZero = new Uint8Array(nodeCount);
  const entryIndices: number[] = [];
  const targetIndices: number[] = [];
  let hasSelfEntryTarget = false;

  for (let i = 0; i < graph.nodes.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const n = graph.nodes[i];
    const idx = idToIdx.get(n.id)!;
    if (n.isEntryPoint && isEntry[idx] === 0) {
      isEntry[idx] = 1;
      entryIndices.push(idx);
    }
    if (n.tierZero && isTierZero[idx] === 0) {
      isTierZero[idx] = 1;
      targetIndices.push(idx);
    }
    if (isEntry[idx] === 1 && isTierZero[idx] === 1) {
      hasSelfEntryTarget = true;
    }
  }

  // Collect selectable cut IDs that appear on at least one valid non-self-loop remediable edge
  const activeCutIdSet = new Set<string>();
  for (let i = 0; i < graph.edges.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const e = graph.edges[i];
    if (e.from === e.to) continue;
    if (!idToIdx.has(e.from) || !idToIdx.has(e.to)) continue;
    if (e.remediable !== false && e.cutId && resolvedWeights.eligibleWeightUnits.has(e.cutId)) {
      activeCutIdSet.add(e.cutId);
    }
  }

  const cutIds = [...activeCutIdSet].sort(codepointCmp);
  const cutIdxById = new Map<string, number>();
  const cutWeightUnits = new Float64Array(cutIds.length);
  for (let i = 0; i < cutIds.length; i++) {
    cutIdxById.set(cutIds[i], i);
    cutWeightUnits[i] = resolvedWeights.eligibleWeightUnits.get(cutIds[i])!;
  }

  // Deduplicate parallel edges per (u, v, cutIdx); permanent edge dominates removable edges on (u, v)
  const permanentPairs = new Set<string>();
  const rawArcs: Array<{ from: number; to: number; cutIdx: number; edgeId: string }> = [];
  for (let i = 0; i < graph.edges.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const e = graph.edges[i];
    if (e.from === e.to) continue;
    const u = idToIdx.get(e.from);
    const v = idToIdx.get(e.to);
    if (u === undefined || v === undefined) continue;
    const cIdx =
      e.remediable !== false && e.cutId ? (cutIdxById.get(e.cutId) ?? -1) : -1;
    if (cIdx === -1) {
      permanentPairs.add(`${u}:${v}`);
    }
    rawArcs.push({ from: u, to: v, cutIdx: cIdx, edgeId: e.id });
  }

  const seenArcs = new Set<string>();
  const filteredFrom: number[] = [];
  const filteredTo: number[] = [];
  const filteredCut: number[] = [];
  const filteredEdgeId: string[] = [];

  for (let i = 0; i < rawArcs.length; i++) {
    if ((i & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
    const a = rawArcs[i];
    const pairKey = `${a.from}:${a.to}`;
    if (a.cutIdx >= 0 && permanentPairs.has(pairKey)) continue;
    const arcKey = `${pairKey}:${a.cutIdx}`;
    if (seenArcs.has(arcKey)) continue;
    seenArcs.add(arcKey);
    filteredFrom.push(a.from);
    filteredTo.push(a.to);
    filteredCut.push(a.cutIdx);
    filteredEdgeId.push(a.edgeId);
  }

  const edgeCount = filteredFrom.length;
  const revCounts = new Int32Array(nodeCount);
  for (let i = 0; i < edgeCount; i++) {
    revCounts[filteredTo[i]]++;
  }

  const revHead = new Int32Array(nodeCount + 1);
  for (let v = 0; v < nodeCount; v++) {
    revHead[v + 1] = revHead[v] + revCounts[v];
  }

  const revFrom = new Int32Array(edgeCount);
  const revCutIdx = new Int32Array(edgeCount);
  const revEdgeId: string[] = new Array(edgeCount);
  const writePos = new Int32Array(revHead.subarray(0, nodeCount));

  for (let i = 0; i < edgeCount; i++) {
    const v = filteredTo[i];
    const pos = writePos[v]++;
    revFrom[pos] = filteredFrom[i];
    revCutIdx[pos] = filteredCut[i];
    revEdgeId[pos] = filteredEdgeId[i];
  }

  return {
    nodeCount,
    nodeIds,
    isEntry,
    isTierZero,
    entryIndices,
    targetIndices,
    hasSelfEntryTarget,
    cutIds,
    cutIdxById,
    cutWeightUnits,
    revHead,
    revFrom,
    revCutIdx,
    revEdgeId,
    edgeCount,
    invalidGraphErrors: integrity.errors,
    undeclaredEndpointEdges: integrity.undeclaredEndpointEdges,
  };
}

/**
 * Computes the exact set of irremediable `(entry, target)` pairs reachable using ONLY permanent
 * edges (`revCutIdx === -1`). Unbounded reverse BFS cleanly handles arbitrary lengths and cycles.
 */
function computeIrremediablePairs(
  cg: CompiledLabelGraph,
  checkInterrupt?: CheckInterruptFn
): {
  irremEntryMaskByTargetPos: Uint8Array[];
  irremediablePairs: Array<{ entryId: string; targetId: string }>;
} | null {
  const { nodeCount, nodeIds, isEntry, targetIndices, revHead, revFrom, revCutIdx } = cg;
  const irremEntryMaskByTargetPos: Uint8Array[] = [];
  const irremediablePairs: Array<{ entryId: string; targetId: string }> = [];

  const visited = new Int32Array(nodeCount);
  const queue = new Int32Array(nodeCount + 1);
  let stamp = 0;

  for (let ti = 0; ti < targetIndices.length; ti++) {
    if (checkInterrupt && checkInterrupt() !== null) return null;
    const t = targetIndices[ti];
    const mask = new Uint8Array(nodeCount);
    irremEntryMaskByTargetPos.push(mask);

    stamp++;
    visited[t] = stamp;
    let qh = 0;
    let qt = 0;
    queue[qt++] = t;
    let steps = 0;

    while (qh < qt) {
      if ((++steps & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
      const v = queue[qh++];
      const start = revHead[v];
      const end = revHead[v + 1];
      for (let ei = start; ei < end; ei++) {
        if (revCutIdx[ei] !== -1) continue; // Permanent edges ONLY
        const u = revFrom[ei];
        if (visited[u] === stamp) continue;
        visited[u] = stamp;
        queue[qt++] = u;
        if (isEntry[u] === 1 && u !== t) {
          mask[u] = 1;
          irremediablePairs.push({ entryId: nodeIds[u], targetId: nodeIds[t] });
        }
      }
    }
  }

  irremediablePairs.sort((a, b) =>
    a.entryId !== b.entryId
      ? codepointCmp(a.entryId, b.entryId)
      : codepointCmp(a.targetId, b.targetId)
  );

  return { irremEntryMaskByTargetPos, irremediablePairs };
}

/**
 * Counts the exact number of reachable `(entry, target)` pairs (`entry !== target`) in `cg`
 * after removing all edges whose `cutIdx` has `cutRemoved[cutIdx] === 1`.
 * Returns `null` if interrupted before finishing.
 */
function countReachablePairsExact(
  cg: CompiledLabelGraph,
  cutRemoved: Uint8Array,
  checkInterrupt?: CheckInterruptFn
): number | null {
  const { nodeCount, isEntry, targetIndices, revHead, revFrom, revCutIdx } = cg;
  const visited = new Int32Array(nodeCount);
  const queue = new Int32Array(nodeCount + 1);
  let stamp = 0;
  let totalPairs = 0;

  for (let ti = 0; ti < targetIndices.length; ti++) {
    if (checkInterrupt && checkInterrupt() !== null) return null;
    const t = targetIndices[ti];
    stamp++;
    visited[t] = stamp;
    let qh = 0;
    let qt = 0;
    queue[qt++] = t;
    let steps = 0;

    while (qh < qt) {
      if ((++steps & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
      const v = queue[qh++];
      const start = revHead[v];
      const end = revHead[v + 1];
      for (let ei = start; ei < end; ei++) {
        const c = revCutIdx[ei];
        if (c >= 0 && cutRemoved[c] === 1) continue;
        const u = revFrom[ei];
        if (visited[u] === stamp) continue;
        visited[u] = stamp;
        queue[qt++] = u;
        if (isEntry[u] === 1 && u !== t) {
          totalPairs++;
        }
      }
    }
  }

  return totalPairs;
}

/**
 * Reusable exact unbounded Reverse 0-1 BFS Separation Oracle returning concrete path witnesses
 * `(entryIdx, targetIdx, nodeIds, edgeIds, cutIndices)`.
 */
class SeparationOracle {
  private readonly cg: CompiledLabelGraph;
  private readonly irremMasks: Uint8Array[];
  private readonly canUseMultiTarget: boolean;
  private readonly dist: Int32Array;
  private readonly settled: Int32Array;
  private readonly parentNode: Int32Array;
  private readonly parentCut: Int32Array;
  private readonly parentArc: Int32Array;
  private readonly deque: Int32Array;
  private readonly cutSeenStamp: Int32Array;
  private readonly allowedMask: Uint8Array;
  private stamp = 0;
  private cutStamp = 0;
  private lastViolatedTargetPos = 0;

  constructor(
    cg: CompiledLabelGraph,
    irremMasks: Uint8Array[],
    irremediablePairCount: number
  ) {
    this.cg = cg;
    this.irremMasks = irremMasks;
    this.canUseMultiTarget = irremediablePairCount === 0 && !cg.hasSelfEntryTarget;
    const n = cg.nodeCount;
    this.dist = new Int32Array(n);
    this.settled = new Int32Array(n);
    this.parentNode = new Int32Array(n);
    this.parentCut = new Int32Array(n);
    this.parentArc = new Int32Array(n);
    this.deque = new Int32Array(2 * n + 8);
    this.cutSeenStamp = new Int32Array(cg.cutIds.length);
    this.allowedMask = new Uint8Array(cg.cutIds.length);
  }

  private reconstructWitness(entryIdx: number, targetIdx: number): WitnessPath {
    this.cutStamp++;
    const mark = this.cutStamp;
    const cuts: number[] = [];
    const nodeIds: string[] = [];
    const edgeIds: string[] = [];
    let cur = entryIdx;
    while (cur !== -1) {
      nodeIds.push(this.cg.nodeIds[cur]);
      const nxt = this.parentNode[cur];
      if (nxt !== -1) {
        const arcIdx = this.parentArc[cur];
        edgeIds.push(this.cg.revEdgeId[arcIdx]);
        const c = this.parentCut[cur];
        if (c >= 0 && this.cutSeenStamp[c] !== mark) {
          this.cutSeenStamp[c] = mark;
          cuts.push(c);
        }
      }
      cur = nxt;
    }
    cuts.sort((a, b) => a - b);
    return { entryIdx, targetIdx, nodeIds, edgeIds, cutIndices: cuts };
  }

  /**
   * Strengthens a witness path to an inclusion-minimal concrete path witness for target `targetPos`
   * by testing whether any remediable entry still reaches `target` using `K \ {c}` + permanent edges.
   */
  private minimizeWitnessForTarget(
    targetPos: number,
    initial: WitnessPath,
    checkInterrupt?: CheckInterruptFn
  ): WitnessPath {
    const { nodeCount, edgeCount, targetIndices, isEntry, revHead, revFrom, revCutIdx } = this.cg;
    if (
      initial.cutIndices.length <= 1 ||
      initial.cutIndices.length > 12 ||
      nodeCount + edgeCount > 5_000
    ) {
      return initial;
    }

    const t = targetIndices[targetPos];
    const irremMask = this.irremMasks[targetPos];
    const allowed = this.allowedMask;

    let current = initial;
    for (let i = 0; i < current.cutIndices.length; i++) allowed[current.cutIndices[i]] = 1;

    let idx = 0;
    while (idx < current.cutIndices.length && current.cutIndices.length > 1) {
      if (checkInterrupt && checkInterrupt() !== null) break;
      const candidate = current.cutIndices[idx];
      allowed[candidate] = 0;

      this.stamp++;
      const curStamp = this.stamp;
      const deque = this.deque;
      const settled = this.settled;
      const parentNode = this.parentNode;
      const parentCut = this.parentCut;
      const parentArc = this.parentArc;

      let qh = 0;
      let qt = 0;
      settled[t] = curStamp;
      parentNode[t] = -1;
      parentCut[t] = -1;
      parentArc[t] = -1;
      deque[qt++] = t;

      let foundEntry = -1;
      let pops = 0;
      let interrupted = false;
      while (qh < qt) {
        if ((++pops & 255) === 0 && checkInterrupt && checkInterrupt() !== null) {
          interrupted = true;
          break;
        }
        const v = deque[qh++];
        const start = revHead[v];
        const end = revHead[v + 1];
        for (let ei = start; ei < end; ei++) {
          const c = revCutIdx[ei];
          if (c >= 0 && allowed[c] === 0) continue;
          const u = revFrom[ei];
          if (settled[u] === curStamp) continue;
          settled[u] = curStamp;
          parentNode[u] = v;
          parentCut[u] = c;
          parentArc[u] = ei;
          if (isEntry[u] === 1 && u !== t && irremMask[u] === 0) {
            foundEntry = u;
            qh = qt;
            break;
          }
          deque[qt++] = u;
        }
      }

      if (interrupted) {
        allowed[candidate] = 1;
        break;
      }

      if (foundEntry !== -1) {
        for (let i = 0; i < current.cutIndices.length; i++) allowed[current.cutIndices[i]] = 0;
        current = this.reconstructWitness(foundEntry, t);
        for (let i = 0; i < current.cutIndices.length; i++) allowed[current.cutIndices[i]] = 1;
        idx = 0;
      } else {
        allowed[candidate] = 1;
        idx++;
      }
    }

    for (let i = 0; i < current.cutIndices.length; i++) allowed[current.cutIndices[i]] = 0;
    return current;
  }

  private findForSingleTarget(
    targetPos: number,
    cutRemoved: Uint8Array,
    checkInterrupt?: CheckInterruptFn
  ): WitnessPath | null {
    const { targetIndices, isEntry, revHead, revFrom, revCutIdx } = this.cg;
    const t = targetIndices[targetPos];
    const irremMask = this.irremMasks[targetPos];

    const dist = this.dist;
    const settled = this.settled;
    const parentNode = this.parentNode;
    const parentCut = this.parentCut;
    const parentArc = this.parentArc;
    const deque = this.deque;
    const cap = deque.length;

    dist.fill(INF_DIST);
    this.stamp++;
    const curStamp = this.stamp;

    let head = 0;
    let tail = 0;
    dist[t] = 0;
    parentNode[t] = -1;
    parentCut[t] = -1;
    parentArc[t] = -1;
    deque[tail] = t;
    tail = (tail + 1) % cap;
    let pops = 0;

    while (head !== tail) {
      if ((++pops & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
      const v = deque[head];
      head = (head + 1) % cap;
      if (settled[v] === curStamp) continue;
      settled[v] = curStamp;
      const dv = dist[v];

      if (isEntry[v] === 1 && v !== t && irremMask[v] === 0) {
        const rawWitness = this.reconstructWitness(v, t);
        return this.minimizeWitnessForTarget(targetPos, rawWitness, checkInterrupt);
      }

      const start = revHead[v];
      const end = revHead[v + 1];
      for (let ei = start; ei < end; ei++) {
        const c = revCutIdx[ei];
        if (c >= 0 && cutRemoved[c] === 1) continue;
        const u = revFrom[ei];
        if (settled[u] === curStamp) continue;
        const w = c < 0 ? 0 : 1;
        const nd = dv + w;
        if (nd < dist[u]) {
          dist[u] = nd;
          parentNode[u] = v;
          parentCut[u] = c;
          parentArc[u] = ei;
          if (w === 0) {
            head = (head - 1 + cap) % cap;
            deque[head] = u;
          } else {
            deque[tail] = u;
            tail = (tail + 1) % cap;
          }
        }
      }
    }

    return null;
  }

  /**
   * Exact unbounded separation oracle: finds a surviving remediable concrete path witness in
   * `G \ E(cutRemoved)`, or returns `null` proving ZERO remediable paths survive.
   */
  findSurvivingWitnessPath(
    cutRemoved: Uint8Array,
    checkInterrupt?: CheckInterruptFn
  ): WitnessPath | null {
    const { targetIndices, isEntry, revHead, revFrom, revCutIdx } = this.cg;
    if (targetIndices.length === 0 || this.cg.entryIndices.length === 0) return null;
    if (checkInterrupt && checkInterrupt() !== null) return null;

    if (this.canUseMultiTarget) {
      const dist = this.dist;
      const settled = this.settled;
      const parentNode = this.parentNode;
      const parentCut = this.parentCut;
      const parentArc = this.parentArc;
      const deque = this.deque;
      const cap = deque.length;

      dist.fill(INF_DIST);
      this.stamp++;
      const curStamp = this.stamp;

      let head = 0;
      let tail = 0;
      for (let ti = 0; ti < targetIndices.length; ti++) {
        const t = targetIndices[ti];
        dist[t] = 0;
        parentNode[t] = -1;
        parentCut[t] = -1;
        parentArc[t] = -1;
        deque[tail] = t;
        tail = (tail + 1) % cap;
      }

      let pops = 0;
      while (head !== tail) {
        if ((++pops & 255) === 0 && checkInterrupt && checkInterrupt() !== null) return null;
        const v = deque[head];
        head = (head + 1) % cap;
        if (settled[v] === curStamp) continue;
        settled[v] = curStamp;
        const dv = dist[v];

        if (isEntry[v] === 1) {
          let root = v;
          while (parentNode[root] !== -1) root = parentNode[root];
          const targetPos = targetIndices.indexOf(root);
          const rawWitness = this.reconstructWitness(v, root);
          return targetPos >= 0
            ? this.minimizeWitnessForTarget(targetPos, rawWitness, checkInterrupt)
            : rawWitness;
        }

        const start = revHead[v];
        const end = revHead[v + 1];
        for (let ei = start; ei < end; ei++) {
          const c = revCutIdx[ei];
          if (c >= 0 && cutRemoved[c] === 1) continue;
          const u = revFrom[ei];
          if (settled[u] === curStamp) continue;
          const w = c < 0 ? 0 : 1;
          const nd = dv + w;
          if (nd < dist[u]) {
            dist[u] = nd;
            parentNode[u] = v;
            parentCut[u] = c;
            parentArc[u] = ei;
            if (w === 0) {
              head = (head - 1 + cap) % cap;
              deque[head] = u;
            } else {
              deque[tail] = u;
              tail = (tail + 1) % cap;
            }
          }
        }
      }
      return null;
    }

    const numTargets = targetIndices.length;
    let bestWitness: WitnessPath | null = null;
    let bestWeightSum = Number.POSITIVE_INFINITY;
    const scanAll = numTargets <= 8;

    for (let offset = 0; offset < numTargets; offset++) {
      if (checkInterrupt && checkInterrupt() !== null) return null;
      const ti = (this.lastViolatedTargetPos + offset) % numTargets;
      const w = this.findForSingleTarget(ti, cutRemoved, checkInterrupt);
      if (checkInterrupt && checkInterrupt() !== null) return null;
      if (w) {
        let wSum = 0;
        for (let i = 0; i < w.cutIndices.length; i++) {
          wSum += this.cg.cutWeightUnits[w.cutIndices[i]];
        }
        if (
          !bestWitness ||
          w.cutIndices.length < bestWitness.cutIndices.length ||
          (w.cutIndices.length === bestWitness.cutIndices.length && wSum < bestWeightSum)
        ) {
          bestWitness = w;
          bestWeightSum = wSum;
          this.lastViolatedTargetPos = ti;
        }
        if (bestWitness.cutIndices.length === 1 || !scanAll) {
          return bestWitness;
        }
      }
    }

    return bestWitness;
  }
}

interface PackedCutSolution {
  selected: number[];
  costUnits: number;
  witnesses: OptimalityDualWitness[];
  /** Rows after this index can subsume earlier disjoint rows. */
  disjointCount: number;
}

/**
 * Some paths share a label whose cost exceeds the cheapest edit on either path.
 * Spend residual label capacity on additional witnesses, then try complementary
 * slackness: tight labels covering every positive dual row exactly once.
 * Failure to find such a cover says nothing about feasibility or optimality.
 */
function completePathPacking(
  cg: CompiledLabelGraph,
  oracle: SeparationOracle,
  witnesses: OptimalityDualWitness[],
  costUnits: number,
  witnessArcs: number,
  checkInterrupt: CheckInterruptFn
): PackedCutSolution | null {
  const disjointCount = witnesses.length;
  const slack = cg.cutWeightUnits.slice();
  const tight = new Uint8Array(slack.length);
  const rowsByCut = new Map<number, number[]>();
  const charge = (labels: number[], units: number, row: number): void => {
    for (const cut of labels) {
      slack[cut] -= units;
      if (slack[cut] === 0) tight[cut] = 1;
      const rows = rowsByCut.get(cut);
      if (rows) rows.push(row);
      else rowsByCut.set(cut, [row]);
    }
  };
  for (let i = 0; i < witnesses.length; i++) {
    if ((i & 255) === 0 && checkInterrupt() !== null) return null;
    const row = witnesses[i];
    const labels = row.cutIds.map(id => cg.cutIdxById.get(id)!);
    // Initial rows have disjoint labels and were charged their minimum weight.
    let units = Infinity;
    for (const cut of labels) units = Math.min(units, cg.cutWeightUnits[cut]);
    charge(labels, units, i);
  }

  // Limit additional full-graph oracle calls before handing a coupled instance
  // to branch-and-cut. The cap changes search effort only.
  const maxExtraWitnesses = 8;
  for (let i = 0; ; i++) {
    const path = oracle.findSurvivingWitnessPath(tight, checkInterrupt);
    if (checkInterrupt() !== null) return null;
    if (!path) break;
    witnessArcs += path.edgeIds.length;
    if (i === maxExtraWitnesses || witnessArcs > 4 * cg.edgeCount) return null;
    let units = Infinity;
    for (const cut of path.cutIndices) units = Math.min(units, slack[cut]);
    if (!Number.isFinite(units) || units <= 0) return null;
    charge(path.cutIndices, units, witnesses.length);
    costUnits += units;
    witnesses.push(witnessToDualObject(path, cg, units));
  }

  const candidates = [...rowsByCut.keys()].filter(cut => tight[cut]);
  candidates.sort((a, b) => rowsByCut.get(b)!.length - rowsByCut.get(a)!.length || a - b);
  const covered = new Uint8Array(witnesses.length);
  const mask = new Uint8Array(slack.length);
  const selected: number[] = [];
  let selectedCost = 0;
  let rowsCovered = 0;
  for (const cut of candidates) {
    if (checkInterrupt() !== null) return null;
    const rows = rowsByCut.get(cut)!;
    if (rows.some(row => covered[row])) continue;
    for (const row of rows) covered[row] = 1;
    mask[cut] = 1;
    rowsCovered += rows.length;
    selectedCost += cg.cutWeightUnits[cut];
    selected.push(cut);
  }
  if (rowsCovered !== witnesses.length || selectedCost !== costUnits) return null;
  if (oracle.findSurvivingWitnessPath(mask, checkInterrupt) || checkInterrupt() !== null) return null;
  return { selected: selected.sort((a, b) => a - b), costUnits, witnesses, disjointCount };
}

/**
 * Pack paths with disjoint sets of selectable labels in one reverse BFS level graph.
 * A feasible cut pays at least the cheapest label on each packed path. If the set
 * of those cheapest labels also separates the full graph, its cost attains that bound.
 * Shared permanent edges and repeated occurrences of a label on one path are allowed.
 */
function tryPackedPathCertificate(
  cg: CompiledLabelGraph,
  first: WitnessPath,
  oracle: SeparationOracle,
  checkInterrupt: CheckInterruptFn
): PackedCutSolution | null {
  const { nodeCount, revHead, revFrom, revCutIdx } = cg;
  const packed = new Uint8Array(cg.cutIds.length);
  const selectedMask = new Uint8Array(cg.cutIds.length);
  let firstCheapest = first.cutIndices[0];
  for (const cut of first.cutIndices) {
    packed[cut] = 1;
    if (cg.cutWeightUnits[cut] < cg.cutWeightUnits[firstCheapest]) firstCheapest = cut;
  }
  selectedMask[firstCheapest] = 1;
  const selected = [firstCheapest];
  let costUnits = cg.cutWeightUnits[firstCheapest];
  const witnesses = [witnessToDualObject(first, cg, costUnits)];

  const level = new Int32Array(nodeCount).fill(-1);
  const queue = new Int32Array(nodeCount);
  let tail = 0;
  for (const target of cg.targetIndices) {
    level[target] = 0;
    queue[tail++] = target;
  }
  let work = 0;
  for (let head = 0; head < tail; head++) {
    const node = queue[head];
    for (let arc = revHead[node]; arc < revHead[node + 1]; arc++) {
      if ((++work & 255) === 0 && checkInterrupt() !== null) return null;
      const cut = revCutIdx[arc];
      if (cut >= 0 && packed[cut]) continue;
      const from = revFrom[arc];
      if (level[from] < 0) {
        level[from] = level[node] + 1;
        queue[tail++] = from;
      }
    }
  }

  // Current arcs only advance. A suffix that was exhausted cannot become viable
  // as additional labels are blocked. Levels make this traversal acyclic.
  const next = revHead.slice(0, nodeCount);
  const nodes = queue;
  const arcs = new Int32Array(nodeCount);
  let witnessArcs = first.edgeIds.length;
  for (const target of cg.targetIndices) {
    let depth = 0;
    nodes[0] = target;
    while (depth >= 0) {
      if ((++work & 255) === 0 && checkInterrupt() !== null) return null;
      const node = nodes[depth];
      if (!cg.isEntry[node]) {
        const arc = next[node];
        if (arc === revHead[node + 1]) {
          if (--depth >= 0) next[nodes[depth]]++;
        } else {
          const from = revFrom[arc];
          const cut = revCutIdx[arc];
          if (level[from] === level[node] + 1 && (cut < 0 || !packed[cut])) {
            arcs[depth] = arc;
            nodes[++depth] = from;
          } else {
            next[node]++;
          }
        }
        continue;
      }

      // Avoid quadratic proof output on long shared permanent trunks. The
      // general solver remains available if the bounded packing does not close.
      witnessArcs += depth;
      if (witnessArcs > 4 * cg.edgeCount) return null;
      const nodeIds = [cg.nodeIds[node]];
      const edgeIds: string[] = [];
      const labels: number[] = [];
      let cheapest = -1;
      let resumeDepth = -1;
      for (let d = depth - 1; d >= 0; d--) {
        if ((++work & 255) === 0 && checkInterrupt() !== null) return null;
        const arc = arcs[d];
        edgeIds.push(cg.revEdgeId[arc]);
        nodeIds.push(cg.nodeIds[nodes[d]]);
        const cut = revCutIdx[arc];
        if (cut < 0) continue;
        resumeDepth = d;
        if (packed[cut]) continue; // repeated label within this path
        packed[cut] = 1;
        labels.push(cut);
        if (cheapest < 0 || cg.cutWeightUnits[cut] < cg.cutWeightUnits[cheapest] ||
            (cg.cutWeightUnits[cut] === cg.cutWeightUnits[cheapest] && cut < cheapest)) {
          cheapest = cut;
        }
      }
      if (cheapest < 0) return null;
      selected.push(cheapest);
      selectedMask[cheapest] = 1;
      costUnits += cg.cutWeightUnits[cheapest];
      witnesses.push({
        entryId: cg.nodeIds[node],
        targetId: cg.nodeIds[target],
        nodeIds,
        edgeIds,
        cutIds: labels.sort((a, b) => a - b).map(c => cg.cutIds[c]),
        dualWeight: unitsToDecimal(cg.cutWeightUnits[cheapest]),
      });
      depth = resumeDepth;
      next[nodes[depth]]++;
    }
  }

  // The level graph can omit routes of different lengths. Only the unbounded
  // full-graph oracle can establish that the primal candidate is feasible.
  const surviving = oracle.findSurvivingWitnessPath(selectedMask, checkInterrupt);
  if (checkInterrupt() !== null) return null;
  if (surviving) return completePathPacking(cg, oracle, witnesses, costUnits, witnessArcs, checkInterrupt);
  return { selected: selected.sort((a, b) => a - b), costUnits, witnesses, disjointCount: witnesses.length };
}

/** Checks if sorted array `a` is a subset of sorted array `b` in O(|a| + |b|). */
function isSortedSubset<T extends number | string>(a: readonly T[], b: readonly T[]): boolean {
  if (a.length > b.length) return false;
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      i++;
      j++;
    } else if (a[i] > b[j]) {
      j++;
    } else {
      return false;
    }
  }
  return i === a.length;
}

/**
 * Maintains an inclusion-minimal antichain of concrete path witness constraints.
 */
class ConstraintPool {
  readonly constraints: number[][] = [];
  readonly witnesses: WitnessPath[] = [];
  lazyAddedCount = 0;

  add(witness: WitnessPath): boolean {
    const cuts = witness.cutIndices;
    if (cuts.length === 0) return false;
    for (let i = 0; i < this.constraints.length; i++) {
      if (isSortedSubset(this.constraints[i], cuts)) {
        return false;
      }
    }
    let write = 0;
    for (let i = 0; i < this.constraints.length; i++) {
      const existing = this.constraints[i];
      if (!isSortedSubset(cuts, existing)) {
        this.constraints[write] = existing;
        this.witnesses[write] = this.witnesses[i];
        write++;
      }
    }
    this.constraints.length = write;
    this.witnesses.length = write;
    this.constraints.push(cuts);
    this.witnesses.push(witness);
    this.lazyAddedCount++;
    return true;
  }
}

function witnessToDualObject(
  w: WitnessPath,
  cg: CompiledLabelGraph,
  dualWeightUnits: number
): OptimalityDualWitness {
  return {
    entryId: cg.nodeIds[w.entryIdx],
    targetId: cg.nodeIds[w.targetIdx],
    nodeIds: [...w.nodeIds],
    edgeIds: [...w.edgeIds],
    cutIds: w.cutIndices.map((idx) => cg.cutIds[idx]),
    dualWeight: unitsToDecimal(dualWeightUnits),
  };
}

function extractFixedCutIds(
  state: Int8Array,
  cutIds: readonly string[],
  extraOutCutIdx = -1
): { fixedIn: string[]; fixedOut: string[] } {
  const fixedIn: string[] = [];
  const fixedOut: string[] = [];
  for (let i = 0; i < state.length; i++) {
    if (i === extraOutCutIdx) {
      fixedOut.push(cutIds[i]);
    } else if (state[i] === 1) {
      fixedIn.push(cutIds[i]);
    } else if (state[i] === -1) {
      fixedOut.push(cutIds[i]);
    }
  }
  return { fixedIn, fixedOut };
}

/**
 * Exact fixed-point unit propagation with proof-leaf recording.
 *
 * Whenever an uncovered constraint has exactly 1 free cut `c`, fixing `x_c = 1` is recorded as a
 * binary partition split: the `x_c = 0` sibling immediately emits an `'infeasible'` leaf witnessed
 * by that exact concrete path constraint so the leaf list remains a 100% exact partition of `{0,1}^m`.
 */
function propagateUnitsWithProof(
  state: Int8Array,
  costUnitsRef: { units: number },
  pool: ConstraintPool,
  cg: CompiledLabelGraph,
  bestUBUnits: number,
  emitProofLeaf?: (
    fixedIn: string[],
    fixedOut: string[],
    status: BranchProofLeaf['status'],
    dualLowerBoundUnits: number,
    dualWitnesses: OptimalityDualWitness[]
  ) => void
): { status: 'ok' | 'fathomed-by-bound' | 'infeasible'; blockingWitness?: OptimalityDualWitness } {
  const constraints = pool.constraints;
  const cutWeightUnits = cg.cutWeightUnits;

  let changed = true;
  while (changed) {
    changed = false;
    for (let j = 0; j < constraints.length; j++) {
      const k = constraints[j];
      let covered = false;
      let freeCount = 0;
      let lastFree = -1;

      for (let i = 0; i < k.length; i++) {
        const c = k[i];
        const st = state[c];
        if (st === 1) {
          covered = true;
          break;
        }
        if (st === 0) {
          freeCount++;
          lastFree = c;
          if (freeCount > 1) break;
        }
      }

      if (covered) continue;
      if (freeCount === 0) {
        return {
          status: 'infeasible',
          blockingWitness: witnessToDualObject(pool.witnesses[j], cg, 0),
        };
      }
      if (freeCount === 1) {
        if (emitProofLeaf) {
          // Record the x_{lastFree} = 0 sibling branch as infeasible with concrete path witness!
          const sibling = extractFixedCutIds(state, cg.cutIds, lastFree);
          emitProofLeaf(sibling.fixedIn, sibling.fixedOut, 'infeasible', 0, [
            witnessToDualObject(pool.witnesses[j], cg, 0),
          ]);
        }
        state[lastFree] = 1;
        costUnitsRef.units += cutWeightUnits[lastFree];
        if (costUnitsRef.units >= bestUBUnits) {
          return { status: 'fathomed-by-bound' };
        }
        changed = true;
      }
    }
  }
  return { status: 'ok' };
}

/**
 * Exact Integer Fixed-Point Dual Hitting-Set Lower Bound (LP Weak Duality).
 *
 * Computes two complementary feasible dual packings `y >= 0` in exact integer fixed-point units
 * satisfying `sum_{j : c in A_j} y_j <= cutWeightUnits[c]` for every free cut `c`, and returns
 * the winning explicit dual vector `(constraintIdx, dualWeightUnits)` so the independent verifier
 * can check `sum(dualWeight) >= lowerBound` directly without trusting solver internals.
 */
function dualHittingSetLowerBound(
  state: Int8Array,
  pool: ConstraintPool,
  cg: CompiledLabelGraph,
  scratch: {
    slack: Float64Array;
    used: Float64Array;
    deg: Int32Array;
  },
  checkInterrupt?: CheckInterruptFn
): {
  feasible: boolean;
  lowerBoundUnits: number;
  activeDuals: Array<{ constraintIdx: number; dualWeightUnits: number }>;
  blockingWitness?: OptimalityDualWitness;
  uncoveredIndices: number[];
  uncoveredFreeSizes: number[];
  interrupted?: InterruptReason;
} {
  const constraints = pool.constraints;
  const cutWeightUnits = cg.cutWeightUnits;
  const numCuts = cutWeightUnits.length;
  const uncoveredIndices: number[] = [];
  const uncoveredFreeSizes: number[] = [];
  const uncoveredMinWeight: number[] = [];

  const interruptedResult = (intr: InterruptReason) => ({
    feasible: true,
    lowerBoundUnits: 0,
    activeDuals: [],
    uncoveredIndices,
    uncoveredFreeSizes,
    interrupted: intr,
  });

  if (checkInterrupt) {
    const intr = checkInterrupt();
    if (intr !== null) return interruptedResult(intr);
  }

  for (let j = 0; j < constraints.length; j++) {
    if ((j & 255) === 0 && checkInterrupt) {
      const intr = checkInterrupt();
      if (intr !== null) return interruptedResult(intr);
    }
    const k = constraints[j];
    let covered = false;
    let freeCount = 0;
    let minW = Number.POSITIVE_INFINITY;

    for (let i = 0; i < k.length; i++) {
      const c = k[i];
      const st = state[c];
      if (st === 1) {
        covered = true;
        break;
      }
      if (st === 0) {
        freeCount++;
        const w = cutWeightUnits[c];
        if (w < minW) minW = w;
      }
    }

    if (covered) continue;
    if (freeCount === 0) {
      return {
        feasible: false,
        lowerBoundUnits: Number.POSITIVE_INFINITY,
        activeDuals: [],
        blockingWitness: witnessToDualObject(pool.witnesses[j], cg, 0),
        uncoveredIndices,
        uncoveredFreeSizes,
      };
    }
    uncoveredIndices.push(j);
    uncoveredFreeSizes.push(freeCount);
    uncoveredMinWeight.push(minW);
  }

  const uCount = uncoveredIndices.length;
  if (uCount === 0) {
    return {
      feasible: true,
      lowerBoundUnits: 0,
      activeDuals: [],
      uncoveredIndices,
      uncoveredFreeSizes,
    };
  }

  const order = new Int32Array(uCount);
  for (let i = 0; i < uCount; i++) order[i] = i;
  order.sort((a, b) => {
    const da = uncoveredFreeSizes[a] - uncoveredFreeSizes[b];
    if (da !== 0) return da;
    return uncoveredMinWeight[a] - uncoveredMinWeight[b];
  });

  const { slack, used, deg } = scratch;

  // --- Packing 1: Exact Integer Cardinality-First Greedy Dual Packing ---
  const y1 = new Float64Array(uCount);
  for (let c = 0; c < numCuts; c++) {
    slack[c] = state[c] === 0 ? cutWeightUnits[c] : 0;
    used[c] = 0;
  }

  let dual1 = 0;
  for (let oi = 0; oi < uCount; oi++) {
    if ((oi & 255) === 0 && checkInterrupt) {
      const intr = checkInterrupt();
      if (intr !== null) return interruptedResult(intr);
    }
    const uPos = order[oi];
    const k = constraints[uncoveredIndices[uPos]];
    let minS = Number.POSITIVE_INFINITY;
    for (let i = 0; i < k.length; i++) {
      const c = k[i];
      if (state[c] === 0 && slack[c] < minS) {
        minS = slack[c];
      }
    }
    if (minS >= 1 && Number.isFinite(minS)) {
      const addUnits = Math.floor(minS);
      if (addUnits > 0) {
        y1[uPos] += addUnits;
        dual1 += addUnits;
        for (let i = 0; i < k.length; i++) {
          const c = k[i];
          if (state[c] === 0) {
            used[c] += addUnits;
            const rem = cutWeightUnits[c] - used[c];
            slack[c] = rem > 0 ? rem : 0;
          }
        }
      }
    }
  }

  // --- Packing 2: Exact Integer Balanced Dual Ascent (2 rounds) + Residual Greedy ---
  const y2 = new Float64Array(uCount);
  for (let c = 0; c < numCuts; c++) {
    slack[c] = state[c] === 0 ? cutWeightUnits[c] : 0;
    used[c] = 0;
  }

  let dual2 = 0;
  for (let round = 0; round < 2; round++) {
    if (checkInterrupt) {
      const intr = checkInterrupt();
      if (intr !== null) return interruptedResult(intr);
    }
    deg.fill(0);
    let anyActive = false;
    for (let oi = 0; oi < uCount; oi++) {
      if ((oi & 255) === 0 && checkInterrupt) {
        const intr = checkInterrupt();
        if (intr !== null) return interruptedResult(intr);
      }
      const k = constraints[uncoveredIndices[order[oi]]];
      let minS = Number.POSITIVE_INFINITY;
      for (let i = 0; i < k.length; i++) {
        const c = k[i];
        if (state[c] === 0 && slack[c] < minS) minS = slack[c];
      }
      if (minS >= 1) {
        anyActive = true;
        for (let i = 0; i < k.length; i++) {
          const c = k[i];
          if (state[c] === 0) deg[c]++;
        }
      }
    }
    if (!anyActive) break;

    for (let oi = 0; oi < uCount; oi++) {
      if ((oi & 255) === 0 && checkInterrupt) {
        const intr = checkInterrupt();
        if (intr !== null) return interruptedResult(intr);
      }
      const uPos = order[oi];
      const k = constraints[uncoveredIndices[uPos]];
      let dy = Number.POSITIVE_INFINITY;
      for (let i = 0; i < k.length; i++) {
        const c = k[i];
        if (state[c] === 0) {
          const d = deg[c];
          if (d <= 0) {
            dy = 0;
            break;
          }
          const share = Math.floor(slack[c] / d);
          if (share < dy) dy = share;
        }
      }
      if (dy >= 1 && Number.isFinite(dy)) {
        y2[uPos] += dy;
        dual2 += dy;
        for (let i = 0; i < k.length; i++) {
          const c = k[i];
          if (state[c] === 0) {
            used[c] += dy;
          }
        }
      }
    }
    for (let c = 0; c < numCuts; c++) {
      if (state[c] === 0) {
        const rem = cutWeightUnits[c] - used[c];
        slack[c] = rem > 0 ? rem : 0;
      }
    }
  }

  // Residual greedy sweep over leftover integer slack in Packing 2
  for (let oi = 0; oi < uCount; oi++) {
    if ((oi & 255) === 0 && checkInterrupt) {
      const intr = checkInterrupt();
      if (intr !== null) return interruptedResult(intr);
    }
    const uPos = order[oi];
    const k = constraints[uncoveredIndices[uPos]];
    let minS = Number.POSITIVE_INFINITY;
    for (let i = 0; i < k.length; i++) {
      const c = k[i];
      if (state[c] === 0 && slack[c] < minS) minS = slack[c];
    }
    if (minS >= 1 && Number.isFinite(minS)) {
      const addUnits = Math.floor(minS);
      if (addUnits > 0) {
        y2[uPos] += addUnits;
        dual2 += addUnits;
        for (let i = 0; i < k.length; i++) {
          const c = k[i];
          if (state[c] === 0) {
            used[c] += addUnits;
            const rem = cutWeightUnits[c] - used[c];
            slack[c] = rem > 0 ? rem : 0;
          }
        }
      }
    }
  }

  const usePacking1 = dual1 >= dual2;
  const bestY = usePacking1 ? y1 : y2;
  const bestDualUnits = usePacking1 ? dual1 : dual2;

  const activeDuals: Array<{ constraintIdx: number; dualWeightUnits: number }> = [];
  for (let uPos = 0; uPos < uCount; uPos++) {
    const val = bestY[uPos];
    if (val > 0) {
      activeDuals.push({ constraintIdx: uncoveredIndices[uPos], dualWeightUnits: val });
    }
  }

  return {
    feasible: true,
    lowerBoundUnits: bestDualUnits,
    activeDuals,
    uncoveredIndices,
    uncoveredFreeSizes,
  };
}

function materializeDualWitnesses(
  activeDuals: ReadonlyArray<{ constraintIdx: number; dualWeightUnits: number }>,
  pool: ConstraintPool,
  cg: CompiledLabelGraph
): OptimalityDualWitness[] {
  const out: OptimalityDualWitness[] = [];
  for (let i = 0; i < activeDuals.length; i++) {
    const d = activeDuals[i];
    if (d.dualWeightUnits <= 0) continue;
    out.push(witnessToDualObject(pool.witnesses[d.constraintIdx], cg, d.dualWeightUnits));
  }
  return out;
}

class BnBMinHeap {
  readonly items: BnBNode[] = [];

  get size(): number {
    return this.items.length;
  }

  private static better(a: BnBNode, b: BnBNode): boolean {
    if (a.lowerBoundUnits !== b.lowerBoundUnits) return a.lowerBoundUnits < b.lowerBoundUnits;
    if (a.depth !== b.depth) return a.depth > b.depth;
    return a.currentCostUnits < b.currentCostUnits;
  }

  push(node: BnBNode): void {
    const items = this.items;
    items.push(node);
    let idx = items.length - 1;
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      if (BnBMinHeap.better(items[idx], items[parent])) {
        const tmp = items[idx];
        items[idx] = items[parent];
        items[parent] = tmp;
        idx = parent;
      } else {
        break;
      }
    }
  }

  pop(): BnBNode | undefined {
    const items = this.items;
    if (items.length === 0) return undefined;
    const top = items[0];
    const last = items.pop()!;
    if (items.length > 0) {
      items[0] = last;
      let idx = 0;
      const len = items.length;
      while (true) {
        const left = (idx << 1) + 1;
        const right = left + 1;
        let best = idx;
        if (left < len && BnBMinHeap.better(items[left], items[best])) best = left;
        if (right < len && BnBMinHeap.better(items[right], items[best])) best = right;
        if (best !== idx) {
          const tmp = items[idx];
          items[idx] = items[best];
          items[best] = tmp;
          idx = best;
        } else {
          break;
        }
      }
    }
    return top;
  }
}

function sumCutWeightUnits(cutIndices: readonly number[], cutWeightUnits: Float64Array): number {
  let total = 0;
  for (let i = 0; i < cutIndices.length; i++) {
    total += cutWeightUnits[cutIndices[i]];
  }
  return total;
}

function extractSelectedIndices(state: Int8Array): number[] {
  const out: number[] = [];
  for (let i = 0; i < state.length; i++) {
    if (state[i] === 1) out.push(i);
  }
  return out;
}

function stateToCutMask(state: Int8Array, outMask: Uint8Array): Uint8Array {
  for (let i = 0; i < state.length; i++) {
    outMask[i] = state[i] === 1 ? 1 : 0;
  }
  return outMask;
}

function repairAndPruneCandidate(
  initialMask: Uint8Array,
  cg: CompiledLabelGraph,
  oracle: SeparationOracle,
  pool: ConstraintPool,
  preservePrePruneFeasibleCost: boolean,
  checkInterrupt: CheckInterruptFn
): {
  cutIndices: number[];
  costUnits: number;
  prePruneFeasibleCostUnits: number;
  completed: boolean;
  interruptedReason: InterruptReason;
} {
  const numCuts = cg.cutIds.length;
  const mask = new Uint8Array(initialMask);

  while (true) {
    const intr = checkInterrupt();
    if (intr !== null) {
      return {
        cutIndices: [],
        costUnits: 0,
        prePruneFeasibleCostUnits: 0,
        completed: false,
        interruptedReason: intr,
      };
    }
    const witness = oracle.findSurvivingWitnessPath(mask, checkInterrupt);
    const intrAfter = checkInterrupt();
    if (intrAfter !== null) {
      return {
        cutIndices: [],
        costUnits: 0,
        prePruneFeasibleCostUnits: 0,
        completed: false,
        interruptedReason: intrAfter,
      };
    }
    if (!witness) break;
    pool.add(witness);

    let bestCut = witness.cutIndices[0];
    let bestScore = -1;
    for (let i = 0; i < witness.cutIndices.length; i++) {
      const c = witness.cutIndices[i];
      let hits = 0;
      for (let j = 0; j < pool.constraints.length; j++) {
        const k = pool.constraints[j];
        let alreadyHit = false;
        let hasC = false;
        for (let m = 0; m < k.length; m++) {
          if (mask[k[m]] === 1) {
            alreadyHit = true;
            break;
          }
          if (k[m] === c) hasC = true;
        }
        if (!alreadyHit && hasC) hits++;
      }
      const score = Math.max(1, hits) / cg.cutWeightUnits[c];
      if (score > bestScore + 1e-12 || (Math.abs(score - bestScore) <= 1e-12 && c < bestCut)) {
        bestScore = score;
        bestCut = c;
      }
    }
    mask[bestCut] = 1;
  }

  let prePruneFeasibleCostUnits = 0;
  const selectedList: number[] = [];
  for (let c = 0; c < numCuts; c++) {
    if (mask[c] === 1) {
      selectedList.push(c);
      prePruneFeasibleCostUnits += cg.cutWeightUnits[c];
    }
  }

  // Redundancy pruning: try dropping most expensive cuts first (if interrupted here, incumbent is ALREADY feasible!)
  selectedList.sort((a, b) => cg.cutWeightUnits[b] - cg.cutWeightUnits[a] || a - b);
  let interruptedDuringPrune: InterruptReason = null;
  for (let i = 0; i < selectedList.length; i++) {
    const intr = checkInterrupt();
    if (intr !== null) {
      interruptedDuringPrune = intr;
      break;
    }
    const c = selectedList[i];
    mask[c] = 0;

    let violatesPool = false;
    for (let j = 0; j < pool.constraints.length; j++) {
      const k = pool.constraints[j];
      let hit = false;
      for (let m = 0; m < k.length; m++) {
        if (mask[k[m]] === 1) {
          hit = true;
          break;
        }
      }
      if (!hit) {
        violatesPool = true;
        break;
      }
    }

    if (violatesPool) {
      mask[c] = 1;
      continue;
    }

    const witness = oracle.findSurvivingWitnessPath(mask, checkInterrupt);
    const intrAfter = checkInterrupt();
    if (intrAfter !== null) {
      mask[c] = 1; // Keep c to preserve guaranteed feasibility!
      interruptedDuringPrune = intrAfter;
      break;
    }
    if (witness) {
      pool.add(witness);
      mask[c] = 1;
    }
  }

  const finalIndices: number[] = [];
  let finalCostUnits = 0;
  for (let c = 0; c < numCuts; c++) {
    if (mask[c] === 1) {
      finalIndices.push(c);
      finalCostUnits += cg.cutWeightUnits[c];
    }
  }

  return {
    cutIndices: finalIndices,
    costUnits: finalCostUnits,
    prePruneFeasibleCostUnits: preservePrePruneFeasibleCost
      ? prePruneFeasibleCostUnits
      : finalCostUnits,
    completed: true,
    interruptedReason: interruptedDuringPrune,
  };
}

function buildGreedyIncumbent(
  cg: CompiledLabelGraph,
  oracle: SeparationOracle,
  pool: ConstraintPool,
  checkInterrupt: CheckInterruptFn
): {
  cutIndices: number[];
  costUnits: number;
  completed: boolean;
  interruptedReason: InterruptReason;
} {
  const numCuts = cg.cutIds.length;
  const mask = new Uint8Array(numCuts);
  const hits = new Int32Array(numCuts);

  while (true) {
    const intr = checkInterrupt();
    if (intr !== null) {
      return { cutIndices: [], costUnits: 0, completed: false, interruptedReason: intr };
    }
    hits.fill(0);
    let uncoveredCount = 0;
    for (let j = 0; j < pool.constraints.length; j++) {
      const k = pool.constraints[j];
      let covered = false;
      for (let i = 0; i < k.length; i++) {
        if (mask[k[i]] === 1) {
          covered = true;
          break;
        }
      }
      if (!covered) {
        uncoveredCount++;
        for (let i = 0; i < k.length; i++) {
          hits[k[i]]++;
        }
      }
    }
    if (uncoveredCount === 0) break;

    let bestCut = -1;
    let bestRatio = -1;
    for (let c = 0; c < numCuts; c++) {
      if (mask[c] === 1 || hits[c] === 0) continue;
      const ratio = hits[c] / cg.cutWeightUnits[c];
      if (ratio > bestRatio + 1e-12 || (Math.abs(ratio - bestRatio) <= 1e-12 && c < bestCut)) {
        bestRatio = ratio;
        bestCut = c;
      }
    }
    if (bestCut === -1) break;
    mask[bestCut] = 1;
  }

  const repaired = repairAndPruneCandidate(mask, cg, oracle, pool, false, checkInterrupt);
  return {
    cutIndices: repaired.cutIndices,
    costUnits: repaired.costUnits,
    completed: repaired.completed,
    interruptedReason: repaired.interruptedReason,
  };
}

/**
 * Certifying Branch-and-Cut Global Minimum Label-Cut Optimizer with Proof-Carrying Dual & Branch Trees.
 *
 * - Exact fixed-point integer arithmetic (`COST_UNIT_SCALE = 1_000_000`) with explicit domain validation.
 * - Scope-bound canonical SHA-256 graph & weights digests (`shear-cert-v2`).
 * - Independently verifiable LP dual path witnesses (`dualWitnesses`) + complete binary partition
 *   proof tree (`branchProofNodes`) whenever root LP dual leaves a positive gap.
 * - End-to-end monotonic deadline & `AbortSignal` enforcement across every preprocessing & B&B phase.
 */
export function solveCertifyingOptimalCut(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'> &
    Partial<
      Pick<
        CompiledGraph,
        'name' | 'stats' | 'warnings' | 'blockedEdges' | 'parseCoverage'
      >
    >,
  options?: CertifyingOptimizerOptions
): CertifyingOptimizerResult {
  const startMs = nowMs();
  const maxBranchNodes = Math.max(0, options?.maxBranchNodes ?? DEFAULT_MAX_BRANCH_NODES);
  const rawTimeout = options?.timeBudgetMs ?? options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timeoutMs = Number.isFinite(rawTimeout) ? rawTimeout : DEFAULT_TIMEOUT_MS;
  const deadlineMs = startMs + Math.max(0, timeoutMs);
  const signal = options?.signal;
  const objective: 'min-cost' | 'unweighted' = options?.objective ?? 'min-cost';
  const projectionMode: EvidenceProjectionMode = options?.projectionMode ?? 'active';
  const includeSeparationCertificate = options?.includeSeparationCertificate ?? true;

  // Define cancellation / budget checkpoint BEFORE any O(|V|+|E|) preprocessing!
  const checkInterrupt: CheckInterruptFn = () => {
    if (signal?.aborted) return 'aborted';
    if (timeoutMs <= 0 || nowMs() >= deadlineMs) return 'timeout';
    return null;
  };

  let graphDigest: string | undefined;
  let projectionGraphDigest: string | undefined;
  let bindingMetadata: CertificateBindingMetadata | undefined;
  let resolvedWeights: ResolvedWeights | undefined;
  let weightsDigest: string | undefined;

  const makeEarlyExitResult = (
    terminatedReason: NonNullable<RemediationOptimalityCertificate['terminatedReason']>,
    opts?: {
      selectedCutIds?: string[];
      verifiedCostUnits?: number;
      lowerBoundUnits?: number;
      incumbentCostUnits?: number;
      incumbentCompleted?: boolean;
      unboundedCertified?: boolean;
      residualReachablePairs?: number;
      minimumAchievableResidual?: number;
      dualWitnesses?: OptimalityDualWitness[];
      lazyConstraintsAdded?: number;
      branchNodesExplored?: number;
      lazyWitnessConstraints?: string[][];
      irremediablePairs?: Array<{ entryId: string; targetId: string }>;
      invalidGraphErrors?: string[];
      undeclaredEndpointEdges?: UndeclaredEndpointEdge[];
      domainErrors?: string[];
    }
  ): CertifyingOptimizerResult => {
    const incumbentCompleted = Boolean(opts?.incumbentCompleted);
    const unboundedCertified = Boolean(opts?.unboundedCertified);
    const selectedCutIds = incumbentCompleted ? (opts?.selectedCutIds ?? []) : [];
    const verifiedCost = incumbentCompleted
      ? unitsToDecimal(opts?.verifiedCostUnits ?? 0)
      : Number.POSITIVE_INFINITY;
    const lbUnits = Math.max(0, opts?.lowerBoundUnits ?? 0);
    const clampedLB = incumbentCompleted
      ? Math.min(verifiedCost, unitsToDecimal(lbUnits))
      : unitsToDecimal(lbUnits);
    const gap = incumbentCompleted
      ? Number(Math.max(0, verifiedCost - clampedLB).toFixed(6))
      : Number.POSITIVE_INFINITY;
    const gapPct = !incumbentCompleted
      ? 100
      : verifiedCost <= 0
        ? 0
        : Number(((gap / verifiedCost) * 100).toFixed(4));
    const incumbentCost = incumbentCompleted
      ? unitsToDecimal(Math.max(opts?.verifiedCostUnits ?? 0, opts?.incumbentCostUnits ?? 0))
      : Number.POSITIVE_INFINITY;
    const availabilityStatus: AvailabilityStatus =
      incumbentCompleted && options?.availabilityStatusResolver
        ? options.availabilityStatusResolver(selectedCutIds)
        : 'UNVERIFIED';
    const residual = opts?.residualReachablePairs ?? 0;
    const zeroResidualAchieved = incumbentCompleted && unboundedCertified && residual === 0;
    const excludedCutIds =
      resolvedWeights?.excludedCutIds ??
      (options?.excludedCutIds ? [...new Set(options.excludedCutIds)].sort(codepointCmp) : []);
    const ineligibleCutIds = resolvedWeights?.ineligibleCutIds ?? [];

    return {
      selectedCutIds,
      certificate: {
        certificateVersion: CERTIFICATE_VERSION,
        ...(graphDigest ? { graphDigest } : {}),
        ...(weightsDigest ? { weightsDigest } : {}),
        excludedCutIds,
        ineligibleCutIds,
        objective: resolvedWeights?.objective ?? objective,
        costUnitScale: COST_UNIT_SCALE,
        projectionMode,
        ...(projectionGraphDigest ? { projectionGraphDigest } : {}),
        ...(bindingMetadata ? { bindingMetadata } : {}),
        verifiedCost,
        lowerBound: clampedLB,
        optimalityGap: gap,
        optimalityGapPct: gapPct,
        provenOptimal: false,
        zeroResidualAchieved,
        minimumAchievableResidual: opts?.minimumAchievableResidual ?? 0,
        remediationComplete: false,
        terminatedReason,
        incumbentCompleted,
        dualWitnesses: opts?.dualWitnesses ?? [],
        residualReachablePairs: residual,
        unboundedReachabilityCertified: unboundedCertified,
        lazyConstraintsAdded: opts?.lazyConstraintsAdded ?? 0,
        branchNodesExplored: opts?.branchNodesExplored ?? 0,
        incumbentCost,
        costSavedVsGreedy: incumbentCompleted
          ? Number(Math.max(0, incumbentCost - verifiedCost).toFixed(6))
          : 0,
        availabilityStatus,
        selectedCutIds,
        elapsedMs: Number(Math.max(0, nowMs() - startMs).toFixed(3)),
      },
      lazyWitnessConstraints: opts?.lazyWitnessConstraints ?? [],
      irremediablePairs: opts?.irremediablePairs ?? [],
      invalidGraphErrors: opts?.invalidGraphErrors ?? [],
      undeclaredEndpointEdges: opts?.undeclaredEndpointEdges ?? [],
      ...(opts?.domainErrors && opts.domainErrors.length > 0
        ? { domainErrors: opts.domainErrors }
        : {}),
    };
  };

  // Immediate O(1) deadline / cancellation exit BEFORE touching graph nodes/edges (< 1 ms even on 28k+ edges!)
  const immediateInterrupt = checkInterrupt();
  if (immediateInterrupt !== null) {
    return makeEarlyExitResult(immediateInterrupt, {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }

  let hasInlineBlocked = false;
  for (let i = 0; i < graph.edges.length; i++) {
    if ((i & 255) === 0) {
      const intr = checkInterrupt();
      if (intr !== null) {
        return makeEarlyExitResult(intr, { incumbentCompleted: false, unboundedCertified: false });
      }
    }
    if (graph.edges[i].evidenceState === 'BLOCKED') {
      hasInlineBlocked = true;
      break;
    }
  }

  const solveGraph: Pick<CompiledGraph, 'nodes' | 'edges'> =
    projectionMode === 'lower' || projectionMode === 'upper' || hasInlineBlocked
      ? projectGraphByEvidence(graph, projectionMode).projectedGraph
      : graph;

  const intrAfterProj = checkInterrupt();
  if (intrAfterProj !== null) {
    return makeEarlyExitResult(intrAfterProj, {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }

  const computedGraphDigest = computeCanonicalGraphDigestChecked(solveGraph, checkInterrupt);
  if (computedGraphDigest === null) {
    return makeEarlyExitResult(checkInterrupt() ?? 'timeout', {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }
  graphDigest = computedGraphDigest;

  const intrBeforeKernelDigest = checkInterrupt();
  if (intrBeforeKernelDigest !== null) {
    return makeEarlyExitResult(intrBeforeKernelDigest, {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }
  projectionGraphDigest = computeKernelGraphDigest(graph.nodes, graph.edges, projectionMode);

  const intrBeforeMeta = checkInterrupt();
  if (intrBeforeMeta !== null) {
    return makeEarlyExitResult(intrBeforeMeta, {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }
  bindingMetadata = buildCertificateBindingMetadata(graph, options?.bindingMetadata);

  const computedWeights = resolveFixedPointWeightsChecked(
    solveGraph.edges,
    {
      cutWeights: options?.cutWeights,
      excludedCutIds: options?.excludedCutIds,
      objective,
    },
    checkInterrupt
  );
  if (!computedWeights) {
    return makeEarlyExitResult(checkInterrupt() ?? 'timeout', {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }
  resolvedWeights = computedWeights;

  const intrBeforeWeightsDigest = checkInterrupt();
  if (intrBeforeWeightsDigest !== null) {
    return makeEarlyExitResult(intrBeforeWeightsDigest, {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }
  weightsDigest = computeWeightsDigest({
    eligibleWeightUnits: resolvedWeights.eligibleWeightUnits,
    ineligibleCutIds: resolvedWeights.ineligibleCutIds,
    excludedCutIds: resolvedWeights.excludedCutIds,
    objective: resolvedWeights.objective,
    costUnitScale: COST_UNIT_SCALE,
    certificateVersion: CERTIFICATE_VERSION,
  });

  // Validate numeric domain before doing any search
  if (resolvedWeights.invalidDomainErrors.length > 0) {
    const integrity = validateGraphIntegrity(solveGraph.nodes, solveGraph.edges);
    if (options?.strictValidation && !integrity.valid) {
      throw new Error(`Graph integrity validation failed: ${integrity.errors[0]}`);
    }
    return makeEarlyExitResult('invalid-domain', {
      incumbentCompleted: false,
      unboundedCertified: false,
      invalidGraphErrors: integrity.errors,
      undeclaredEndpointEdges: integrity.undeclaredEndpointEdges,
      domainErrors: resolvedWeights.invalidDomainErrors,
    });
  }

  // Deadline / cancellation check BEFORE graph compilation
  const preInterrupt = checkInterrupt();
  if (preInterrupt !== null) {
    return makeEarlyExitResult(preInterrupt, {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }

  const cg = compileLabelGraph(solveGraph, resolvedWeights, checkInterrupt);
  if (!cg) {
    return makeEarlyExitResult(checkInterrupt() ?? 'timeout', {
      incumbentCompleted: false,
      unboundedCertified: false,
    });
  }
  if (options?.strictValidation && cg.invalidGraphErrors.length > 0) {
    throw new Error(`Graph integrity validation failed: ${cg.invalidGraphErrors[0]}`);
  }

  const irremRes = computeIrremediablePairs(cg, checkInterrupt);
  if (!irremRes) {
    return makeEarlyExitResult(checkInterrupt() ?? 'timeout', {
      incumbentCompleted: false,
      unboundedCertified: false,
      invalidGraphErrors: cg.invalidGraphErrors,
      undeclaredEndpointEdges: cg.undeclaredEndpointEdges,
    });
  }
  const { irremEntryMaskByTargetPos, irremediablePairs } = irremRes;
  const oracle = new SeparationOracle(cg, irremEntryMaskByTargetPos, irremediablePairs.length);
  const numCuts = cg.cutIds.length;
  const emptyMask = new Uint8Array(numCuts);

  const buildCompletedResult = (
    selectedIndices: number[],
    verifiedCostUnits: number,
    lowerBoundUnits: number,
    provenOptimal: boolean,
    terminatedReason: NonNullable<RemediationOptimalityCertificate['terminatedReason']>,
    lazyConstraintsAdded: number,
    branchNodesExplored: number,
    incumbentCostUnits: number,
    lazyWitnessConstraints: string[][],
    residualReachablePairs: number,
    dualWitnesses: OptimalityDualWitness[],
    branchProofNodes?: BranchProofLeaf[]
  ): CertifyingOptimizerResult => {
    const selectedCutIds = selectedIndices.map((idx) => cg.cutIds[idx]);
    const verifiedCost = unitsToDecimal(verifiedCostUnits);
    const clampedLB = provenOptimal
      ? verifiedCost
      : Math.min(verifiedCost, unitsToDecimal(Math.max(0, lowerBoundUnits)));
    const gap = provenOptimal ? 0 : Number(Math.max(0, verifiedCost - clampedLB).toFixed(6));
    const gapPct =
      provenOptimal || verifiedCost <= 0
        ? 0
        : Number(((gap / verifiedCost) * 100).toFixed(4));
    const cleanIncumbent = unitsToDecimal(Math.max(verifiedCostUnits, incumbentCostUnits));
    const costSavedVsGreedy = Number(Math.max(0, cleanIncumbent - verifiedCost).toFixed(6));
    const availabilityStatus: AvailabilityStatus = options?.availabilityStatusResolver
      ? options.availabilityStatusResolver(selectedCutIds)
      : 'UNVERIFIED';
    const zeroResidualAchieved = residualReachablePairs === 0;
    const minimumAchievableResidual = irremediablePairs.length;
    const remediationComplete = zeroResidualAchieved && provenOptimal;
    const skipSeparationOnInterrupt =
      terminatedReason === 'timeout' ||
      terminatedReason === 'aborted' ||
      checkInterrupt() !== null;
    const separationCertificate =
      includeSeparationCertificate && !skipSeparationOnInterrupt
        ? buildSeparationPartitionCertificate(solveGraph, selectedCutIds, projectionMode, {
            excludedCutIds: resolvedWeights!.excludedCutIds,
            ineligibleCutIds: resolvedWeights!.ineligibleCutIds,
          })
        : undefined;

    return {
      selectedCutIds,
      certificate: {
        certificateVersion: CERTIFICATE_VERSION,
        graphDigest,
        weightsDigest,
        excludedCutIds: resolvedWeights!.excludedCutIds,
        ineligibleCutIds: resolvedWeights!.ineligibleCutIds,
        objective: resolvedWeights!.objective,
        costUnitScale: COST_UNIT_SCALE,
        projectionMode,
        projectionGraphDigest,
        ...(separationCertificate ? { separationCertificate } : {}),
        bindingMetadata,
        verifiedCost,
        lowerBound: clampedLB,
        optimalityGap: gap,
        optimalityGapPct: gapPct,
        provenOptimal,
        zeroResidualAchieved,
        minimumAchievableResidual,
        remediationComplete,
        terminatedReason,
        incumbentCompleted: true,
        dualWitnesses,
        ...(branchProofNodes && branchProofNodes.length > 0 ? { branchProofNodes } : {}),
        residualReachablePairs,
        unboundedReachabilityCertified: true,
        lazyConstraintsAdded,
        branchNodesExplored,
        incumbentCost: cleanIncumbent,
        costSavedVsGreedy,
        availabilityStatus,
        selectedCutIds,
        elapsedMs: Number(Math.max(0, nowMs() - startMs).toFixed(3)),
      },
      lazyWitnessConstraints,
      irremediablePairs,
      invalidGraphErrors: cg.invalidGraphErrors,
      undeclaredEndpointEdges: cg.undeclaredEndpointEdges,
    };
  };

  // Step 1: Fast check — if zero remediable paths exist initially, empty cut set is trivially optimal!
  const firstWitness = oracle.findSurvivingWitnessPath(emptyMask, checkInterrupt);
  const intr1 = checkInterrupt();
  if (intr1 !== null) {
    return makeEarlyExitResult(intr1, {
      incumbentCompleted: false,
      unboundedCertified: false,
      minimumAchievableResidual: irremediablePairs.length,
      irremediablePairs,
      invalidGraphErrors: cg.invalidGraphErrors,
      undeclaredEndpointEdges: cg.undeclaredEndpointEdges,
    });
  }
  if (!firstWitness) {
    return buildCompletedResult(
      [],
      0,
      0,
      true,
      'optimal',
      0,
      0,
      0,
      [],
      irremediablePairs.length,
      []
    );
  }

  // Small instances already seed cheaply. Irremediable pairs cannot witness a
  // lower bound for the remediable subproblem, and self-pairs are out of scope.
  if (numCuts >= 8 && !irremediablePairs.length && !cg.hasSelfEntryTarget) {
    const packing = tryPackedPathCertificate(cg, firstWitness, oracle, checkInterrupt);
    if (packing) {
      let baselineCost: number | undefined = packing.costUnits;
      if (options?.initialIncumbentCutIds !== undefined) {
        const warmMask = new Uint8Array(numCuts);
        baselineCost = 0;
        for (const id of options.initialIncumbentCutIds) {
          const index = cg.cutIdxById.get(id);
          if (index !== undefined && !warmMask[index]) {
            warmMask[index] = 1;
            baselineCost += cg.cutWeightUnits[index];
          }
        }
        // Preserve the existing repair and baseline accounting for an incomplete warm start.
        if (oracle.findSurvivingWitnessPath(warmMask, checkInterrupt)) baselineCost = undefined;
      }
      if (baselineCost !== undefined && checkInterrupt() === null) {
        // A new row omits at least one tight label from every prior row.
        // Only the few extra rows can subsume previous rows; keep the public
        // constraint family minimal without a quadratic scan of disjoint rows.
        const extra = packing.witnesses.slice(packing.disjointCount);
        const constraints = packing.witnesses
          .filter(w => !extra.some(other => other !== w && isSortedSubset(other.cutIds, w.cutIds)))
          .map(w => [...w.cutIds]).sort(compareCutLists);
        return buildCompletedResult(
          packing.selected, packing.costUnits, packing.costUnits, true, 'optimal',
          packing.witnesses.length, 0, baselineCost, constraints, 0, packing.witnesses
        );
      }
    }
  }

  // Step 2: Initial Constraint Seeding via Disjoint Witness Packing + Warm Incumbent
  const pool = new ConstraintPool();
  pool.add(firstWitness);

  const packBlocked = new Uint8Array(numCuts);
  for (let i = 0; i < firstWitness.cutIndices.length; i++) {
    packBlocked[firstWitness.cutIndices[i]] = 1;
  }
  for (let iter = 0; iter < numCuts; iter++) {
    if (checkInterrupt() !== null) break;
    const w = oracle.findSurvivingWitnessPath(packBlocked, checkInterrupt);
    if (!w) break;
    pool.add(w);
    for (let i = 0; i < w.cutIndices.length; i++) {
      packBlocked[w.cutIndices[i]] = 1;
    }
  }

  const dualScratch = {
    slack: new Float64Array(numCuts),
    used: new Float64Array(numCuts),
    deg: new Int32Array(numCuts),
  };

  const intrAfterPack = checkInterrupt();
  if (intrAfterPack !== null) {
    // Do NOT run dualHittingSetLowerBound after timeout/abort!
    return makeEarlyExitResult(intrAfterPack, {
      incumbentCompleted: false,
      unboundedCertified: false,
      lowerBoundUnits: 0,
      dualWitnesses: [],
      lazyConstraintsAdded: pool.lazyAddedCount,
      minimumAchievableResidual: irremediablePairs.length,
      irremediablePairs,
      invalidGraphErrors: cg.invalidGraphErrors,
      undeclaredEndpointEdges: cg.undeclaredEndpointEdges,
    });
  }

  // Build greedy baseline incumbent
  const greedy = buildGreedyIncumbent(cg, oracle, pool, checkInterrupt);
  if (!greedy.completed) {
    // Do NOT run dualHittingSetLowerBound after timeout/abort!
    return makeEarlyExitResult(greedy.interruptedReason ?? 'timeout', {
      incumbentCompleted: false,
      unboundedCertified: false,
      lowerBoundUnits: 0,
      dualWitnesses: [],
      lazyConstraintsAdded: pool.lazyAddedCount,
      minimumAchievableResidual: irremediablePairs.length,
      irremediablePairs,
      invalidGraphErrors: cg.invalidGraphErrors,
      undeclaredEndpointEdges: cg.undeclaredEndpointEdges,
    });
  }

  let incumbentCostUnits = greedy.costUnits;
  let bestSolution = greedy.cutIndices;
  let bestUBUnits = greedy.costUnits;

  // Validate, repair, and prune caller-supplied warm start if provided (and time remains)
  if (options?.initialIncumbentCutIds !== undefined && checkInterrupt() === null) {
    const initMask = new Uint8Array(numCuts);
    for (let i = 0; i < options.initialIncumbentCutIds.length; i++) {
      const cIdx = cg.cutIdxById.get(options.initialIncumbentCutIds[i]);
      if (cIdx !== undefined) initMask[cIdx] = 1;
    }
    const warm = repairAndPruneCandidate(initMask, cg, oracle, pool, true, checkInterrupt);
    if (warm.completed) {
      incumbentCostUnits = warm.prePruneFeasibleCostUnits;
      if (warm.costUnits < bestUBUnits) {
        bestUBUnits = warm.costUnits;
        bestSolution = warm.cutIndices;
      }
    }
  }

  const formatLazyConstraints = (): string[][] =>
    pool.constraints
      .map((k) => k.map((idx) => cg.cutIds[idx]))
      .sort(compareCutLists);

  // Step 3: Evaluate clean Root LP Dual BEFORE branching (respecting timeout/abort)
  const zeroState = new Int8Array(numCuts);
  const intrBeforeRootDual = checkInterrupt();
  if (intrBeforeRootDual !== null) {
    const exactFinalCostUnits = sumCutWeightUnits(bestSolution, cg.cutWeightUnits);
    return buildCompletedResult(
      bestSolution,
      exactFinalCostUnits,
      0,
      false,
      intrBeforeRootDual,
      pool.lazyAddedCount,
      0,
      incumbentCostUnits,
      formatLazyConstraints(),
      irremediablePairs.length,
      [],
      undefined
    );
  }
  const rootDual = dualHittingSetLowerBound(zeroState, pool, cg, dualScratch, checkInterrupt);
  if (rootDual.interrupted) {
    const exactFinalCostUnits = sumCutWeightUnits(bestSolution, cg.cutWeightUnits);
    return buildCompletedResult(
      bestSolution,
      exactFinalCostUnits,
      0,
      false,
      rootDual.interrupted,
      pool.lazyAddedCount,
      0,
      incumbentCostUnits,
      formatLazyConstraints(),
      irremediablePairs.length,
      [],
      undefined
    );
  }
  const rootDualUnits = rootDual.feasible ? rootDual.lowerBoundUnits : 0;
  const rootDualWitnesses = rootDual.feasible
    ? materializeDualWitnesses(rootDual.activeDuals, pool, cg)
    : [];

  let branchNodesExplored = 0;
  let provenOptimal = false;
  let globalLBUnits = rootDualUnits;
  let terminatedReason: NonNullable<RemediationOptimalityCertificate['terminatedReason']> = 'optimal';
  let branchProofNodes: BranchProofLeaf[] | undefined;

  if (rootDualUnits >= bestUBUnits) {
    // Root LP dual ALONE certifies global optimality with zero branching!
    provenOptimal = true;
    globalLBUnits = bestUBUnits;
    terminatedReason = 'optimal';
  } else {
    // Root LP dual left a positive gap -> run Proof-Carrying Branch-and-Cut!
    const freqScratch = new Int32Array(numCuts);
    const evalMaskScratch = new Uint8Array(numCuts);
    const openHeap = new BnBMinHeap();
    const proofLeaves: BranchProofLeaf[] = [];

    const emitLeaf = (
      fixedIn: string[],
      fixedOut: string[],
      status: BranchProofLeaf['status'],
      dualLowerBoundUnits: number,
      dualWitnesses: OptimalityDualWitness[]
    ): void => {
      proofLeaves.push({
        fixedIn,
        fixedOut,
        status,
        dualLowerBound: unitsToDecimal(dualLowerBoundUnits),
        ...(dualWitnesses.length > 0 ? { dualWitnesses } : {}),
      });
    };

    const emitStateLeaf = (
      st: Int8Array,
      status: BranchProofLeaf['status'],
      dualLowerBoundUnits: number,
      dualWitnesses: OptimalityDualWitness[]
    ): void => {
      const { fixedIn, fixedOut } = extractFixedCutIds(st, cg.cutIds);
      emitLeaf(fixedIn, fixedOut, status, dualLowerBoundUnits, dualWitnesses);
    };

    openHeap.push({
      state: new Int8Array(numCuts),
      currentCostUnits: 0,
      lowerBoundUnits: rootDualUnits,
      dualLowerBoundUnits: rootDualUnits,
      dualWitnesses: rootDualWitnesses,
      depth: 0,
    });

    let hitBudget = false;
    while (openHeap.size > 0) {
      const intr = checkInterrupt();
      if (intr !== null) {
        hitBudget = true;
        terminatedReason = intr;
        break;
      }
      if (branchNodesExplored >= maxBranchNodes) {
        hitBudget = true;
        terminatedReason = 'node-limit';
        break;
      }

      const node = openHeap.pop()!;
      if (node.currentCostUnits >= bestUBUnits) {
        emitStateLeaf(node.state, 'fathomed-by-bound', 0, []);
        continue;
      }
      if (node.lowerBoundUnits >= bestUBUnits) {
        emitStateLeaf(node.state, 'fathomed-by-bound', node.dualLowerBoundUnits, node.dualWitnesses);
        continue;
      }

      branchNodesExplored++;
      const state = node.state;
      const costRef = { units: node.currentCostUnits };
      let readyToBranch = false;
      let uncoveredIndices: number[] = [];
      let uncoveredFreeSizes: number[] = [];

      while (true) {
        const innerIntr = checkInterrupt();
        if (innerIntr !== null) {
          openHeap.push({
            state,
            currentCostUnits: costRef.units,
            lowerBoundUnits: costRef.units,
            dualLowerBoundUnits: 0,
            dualWitnesses: [],
            depth: node.depth,
          });
          hitBudget = true;
          terminatedReason = innerIntr;
          break;
        }

        const prop = propagateUnitsWithProof(state, costRef, pool, cg, bestUBUnits, emitLeaf);
        if (prop.status === 'infeasible') {
          emitStateLeaf(
            state,
            'infeasible',
            0,
            prop.blockingWitness ? [prop.blockingWitness] : []
          );
          break;
        }
        if (prop.status === 'fathomed-by-bound' || costRef.units >= bestUBUnits) {
          emitStateLeaf(state, 'fathomed-by-bound', 0, []);
          break;
        }

        const dual = dualHittingSetLowerBound(state, pool, cg, dualScratch, checkInterrupt);
        if (dual.interrupted) {
          openHeap.push({
            state,
            currentCostUnits: costRef.units,
            lowerBoundUnits: costRef.units,
            dualLowerBoundUnits: 0,
            dualWitnesses: [],
            depth: node.depth,
          });
          hitBudget = true;
          terminatedReason = dual.interrupted;
          break;
        }
        if (!dual.feasible) {
          emitStateLeaf(
            state,
            'infeasible',
            0,
            dual.blockingWitness ? [dual.blockingWitness] : []
          );
          break;
        }

        const totalLBUnits = costRef.units + dual.lowerBoundUnits;
        if (totalLBUnits >= bestUBUnits) {
          emitStateLeaf(
            state,
            'fathomed-by-bound',
            dual.lowerBoundUnits,
            materializeDualWitnesses(dual.activeDuals, pool, cg)
          );
          break;
        }

        if (dual.uncoveredIndices.length === 0) {
          const witness = oracle.findSurvivingWitnessPath(
            stateToCutMask(state, evalMaskScratch),
            checkInterrupt
          );
          const sepIntr = checkInterrupt();
          if (sepIntr !== null) {
            openHeap.push({
              state,
              currentCostUnits: costRef.units,
              lowerBoundUnits: totalLBUnits,
              dualLowerBoundUnits: dual.lowerBoundUnits,
              dualWitnesses: materializeDualWitnesses(dual.activeDuals, pool, cg),
              depth: node.depth,
            });
            hitBudget = true;
            terminatedReason = sepIntr;
            break;
          }
          if (!witness) {
            bestUBUnits = costRef.units;
            bestSolution = extractSelectedIndices(state);
            emitStateLeaf(state, 'incumbent', 0, []);
            break;
          }
          pool.add(witness);
          continue;
        }

        uncoveredIndices = dual.uncoveredIndices;
        uncoveredFreeSizes = dual.uncoveredFreeSizes;
        readyToBranch = true;
        break;
      }

      if (hitBudget) break;
      if (!readyToBranch) continue;

      // Branching Rule: pick tightest uncovered constraint K*, then highest-leverage cut c* in K*
      let bestConIdx = uncoveredIndices[0];
      let bestConSize = uncoveredFreeSizes[0];
      let bestConMinW = -1;

      for (let ui = 0; ui < uncoveredIndices.length; ui++) {
        const sz = uncoveredFreeSizes[ui];
        if (sz > bestConSize) continue;
        const k = pool.constraints[uncoveredIndices[ui]];
        let minW = Number.POSITIVE_INFINITY;
        for (let i = 0; i < k.length; i++) {
          const c = k[i];
          if (state[c] === 0 && cg.cutWeightUnits[c] < minW) {
            minW = cg.cutWeightUnits[c];
          }
        }
        if (sz < bestConSize || minW > bestConMinW) {
          bestConSize = sz;
          bestConMinW = minW;
          bestConIdx = uncoveredIndices[ui];
        }
      }

      freqScratch.fill(0);
      for (let ui = 0; ui < uncoveredIndices.length; ui++) {
        const k = pool.constraints[uncoveredIndices[ui]];
        for (let i = 0; i < k.length; i++) {
          const c = k[i];
          if (state[c] === 0) freqScratch[c]++;
        }
      }

      const pivotConstraint = pool.constraints[bestConIdx];
      let branchCut = -1;
      let branchScore = -1;
      for (let i = 0; i < pivotConstraint.length; i++) {
        const c = pivotConstraint[i];
        if (state[c] !== 0) continue;
        const score = freqScratch[c] / cg.cutWeightUnits[c];
        if (
          score > branchScore + 1e-12 ||
          (Math.abs(score - branchScore) <= 1e-12 &&
            (branchCut === -1 ||
              freqScratch[c] > freqScratch[branchCut] ||
              (freqScratch[c] === freqScratch[branchCut] && c < branchCut)))
        ) {
          branchScore = score;
          branchCut = c;
        }
      }

      if (branchCut === -1) {
        emitStateLeaf(state, 'infeasible', 0, []);
        continue;
      }

      const nextDepth = node.depth + 1;

      // Child 1: Include branchCut (x_{c*} = 1)
      const inState = new Int8Array(state);
      inState[branchCut] = 1;
      const inCostRef = { units: costRef.units + cg.cutWeightUnits[branchCut] };
      if (inCostRef.units >= bestUBUnits) {
        emitStateLeaf(inState, 'fathomed-by-bound', 0, []);
      } else {
        const inProp = propagateUnitsWithProof(inState, inCostRef, pool, cg, bestUBUnits, emitLeaf);
        if (inProp.status === 'infeasible') {
          emitStateLeaf(
            inState,
            'infeasible',
            0,
            inProp.blockingWitness ? [inProp.blockingWitness] : []
          );
        } else if (inProp.status === 'fathomed-by-bound' || inCostRef.units >= bestUBUnits) {
          emitStateLeaf(inState, 'fathomed-by-bound', 0, []);
        } else {
          const inDual = dualHittingSetLowerBound(inState, pool, cg, dualScratch, checkInterrupt);
          if (inDual.interrupted) {
            openHeap.push({
              state: inState,
              currentCostUnits: inCostRef.units,
              lowerBoundUnits: inCostRef.units,
              dualLowerBoundUnits: 0,
              dualWitnesses: [],
              depth: nextDepth,
            });
            hitBudget = true;
            terminatedReason = inDual.interrupted;
          } else if (!inDual.feasible) {
            emitStateLeaf(
              inState,
              'infeasible',
              0,
              inDual.blockingWitness ? [inDual.blockingWitness] : []
            );
          } else {
            const inLBUnits = inCostRef.units + inDual.lowerBoundUnits;
            const inDualWit = materializeDualWitnesses(inDual.activeDuals, pool, cg);
            if (inLBUnits >= bestUBUnits) {
              emitStateLeaf(inState, 'fathomed-by-bound', inDual.lowerBoundUnits, inDualWit);
            } else {
              openHeap.push({
                state: inState,
                currentCostUnits: inCostRef.units,
                lowerBoundUnits: inLBUnits,
                dualLowerBoundUnits: inDual.lowerBoundUnits,
                dualWitnesses: inDualWit,
                depth: nextDepth,
              });
            }
          }
        }
      }

      // Child 2: Exclude branchCut (x_{c*} = 0)
      const outState = new Int8Array(state);
      outState[branchCut] = -1;
      const outCostRef = { units: costRef.units };
      if (hitBudget) {
        openHeap.push({
          state: outState,
          currentCostUnits: outCostRef.units,
          lowerBoundUnits: outCostRef.units,
          dualLowerBoundUnits: 0,
          dualWitnesses: [],
          depth: nextDepth,
        });
        break;
      }
      const outProp = propagateUnitsWithProof(outState, outCostRef, pool, cg, bestUBUnits, emitLeaf);
      if (outProp.status === 'infeasible') {
        emitStateLeaf(
          outState,
          'infeasible',
          0,
          outProp.blockingWitness ? [outProp.blockingWitness] : []
        );
      } else if (outProp.status === 'fathomed-by-bound' || outCostRef.units >= bestUBUnits) {
        emitStateLeaf(outState, 'fathomed-by-bound', 0, []);
      } else {
        const outDual = dualHittingSetLowerBound(outState, pool, cg, dualScratch, checkInterrupt);
        if (outDual.interrupted) {
          openHeap.push({
            state: outState,
            currentCostUnits: outCostRef.units,
            lowerBoundUnits: outCostRef.units,
            dualLowerBoundUnits: 0,
            dualWitnesses: [],
            depth: nextDepth,
          });
          hitBudget = true;
          terminatedReason = outDual.interrupted;
          break;
        }
        if (!outDual.feasible) {
          emitStateLeaf(
            outState,
            'infeasible',
            0,
            outDual.blockingWitness ? [outDual.blockingWitness] : []
          );
        } else {
          const outLBUnits = outCostRef.units + outDual.lowerBoundUnits;
          const outDualWit = materializeDualWitnesses(outDual.activeDuals, pool, cg);
          if (outLBUnits >= bestUBUnits) {
            emitStateLeaf(outState, 'fathomed-by-bound', outDual.lowerBoundUnits, outDualWit);
          } else {
            openHeap.push({
              state: outState,
              currentCostUnits: outCostRef.units,
              lowerBoundUnits: outLBUnits,
              dualLowerBoundUnits: outDual.lowerBoundUnits,
              dualWitnesses: outDualWit,
              depth: nextDepth,
            });
          }
        }
      }
    }

    // Recompute an upgraded root dual ONLY if we did NOT exit due to timeout/abort!
    const timedOutOrAborted =
      (hitBudget && (terminatedReason === 'timeout' || terminatedReason === 'aborted')) ||
      checkInterrupt() !== null;
    const upgradedRootDual = timedOutOrAborted
      ? null
      : dualHittingSetLowerBound(zeroState, pool, cg, dualScratch, checkInterrupt);
    const useUpgraded = Boolean(
      upgradedRootDual &&
        !upgradedRootDual.interrupted &&
        upgradedRootDual.feasible &&
        upgradedRootDual.lowerBoundUnits > rootDualUnits
    );
    const finalRootDualUnits = useUpgraded ? upgradedRootDual!.lowerBoundUnits : rootDualUnits;
    const finalRootDualWitnesses = useUpgraded
      ? materializeDualWitnesses(upgradedRootDual!.activeDuals, pool, cg)
      : rootDualWitnesses;

    if (!hitBudget || openHeap.size === 0) {
      provenOptimal = true;
      globalLBUnits = bestUBUnits;
      terminatedReason = 'optimal';
      // If upgraded root dual alone now meets bestUB, prefer compact root proof; else emit complete branch proof!
      if (finalRootDualUnits < bestUBUnits) {
        branchProofNodes = proofLeaves;
      }
    } else {
      // Check if every remaining open node in openHeap is ALREADY fathomed against bestUBUnits!
      let allOpenFathomed = true;
      for (let i = 0; i < openHeap.items.length; i++) {
        if (openHeap.items[i].lowerBoundUnits < bestUBUnits) {
          allOpenFathomed = false;
          break;
        }
      }
      if (allOpenFathomed) {
        for (let i = 0; i < openHeap.items.length; i++) {
          const remNode = openHeap.items[i];
          emitStateLeaf(
            remNode.state,
            'fathomed-by-bound',
            remNode.currentCostUnits >= bestUBUnits ? 0 : remNode.dualLowerBoundUnits,
            remNode.currentCostUnits >= bestUBUnits ? [] : remNode.dualWitnesses
          );
        }
        provenOptimal = true;
        globalLBUnits = bestUBUnits;
        terminatedReason = 'optimal';
        if (finalRootDualUnits < bestUBUnits) {
          branchProofNodes = proofLeaves;
        }
      } else {
        // Incomplete search: report conservative root-witnessed lower bound so dualProofValid holds!
        provenOptimal = false;
        globalLBUnits = Math.min(bestUBUnits, finalRootDualUnits);
        branchProofNodes = undefined;
      }
    }

    const finalMask = new Uint8Array(numCuts);
    for (let i = 0; i < bestSolution.length; i++) finalMask[bestSolution[i]] = 1;
    const countedResidual = timedOutOrAborted
      ? null
      : countReachablePairsExact(cg, finalMask, checkInterrupt);
    const exactResidualPairs = countedResidual ?? irremediablePairs.length;
    const exactFinalCostUnits = sumCutWeightUnits(bestSolution, cg.cutWeightUnits);

    return buildCompletedResult(
      bestSolution,
      exactFinalCostUnits,
      globalLBUnits,
      provenOptimal,
      terminatedReason,
      pool.lazyAddedCount,
      branchNodesExplored,
      incumbentCostUnits,
      formatLazyConstraints(),
      exactResidualPairs,
      finalRootDualWitnesses,
      branchProofNodes
    );
  }

  // Root-certified fast path
  const finalMask = new Uint8Array(numCuts);
  for (let i = 0; i < bestSolution.length; i++) finalMask[bestSolution[i]] = 1;
  const exactResidualPairs =
    countReachablePairsExact(cg, finalMask, checkInterrupt) ?? irremediablePairs.length;
  const exactFinalCostUnits = sumCutWeightUnits(bestSolution, cg.cutWeightUnits);

  return buildCompletedResult(
    bestSolution,
    exactFinalCostUnits,
    globalLBUnits,
    provenOptimal,
    terminatedReason,
    pool.lazyAddedCount,
    branchNodesExplored,
    incumbentCostUnits,
    formatLazyConstraints(),
    exactResidualPairs,
    rootDualWitnesses,
    undefined
  );
}

// ============================================================================
// Independent Certificate Verifier (Feasibility + Scope Binding + Dual/Branch Proofs)
// ============================================================================

/**
 * Verifies in polynomial time that a collection of `(fixedIn, fixedOut)` branch-and-bound
 * leaves completely covers the full root binary search space `{0, 1}^m`.
 */
function verifyPartitionCoversHypercube(
  leaves: Array<{ fixedIn: Set<string>; fixedOut: Set<string> }>
): boolean {
  if (leaves.length === 0) return false;

  // Base case: any unconstrained leaf covers the entire current subspace
  for (let i = 0; i < leaves.length; i++) {
    if (leaves[i].fixedIn.size === 0 && leaves[i].fixedOut.size === 0) {
      return true;
    }
  }

  // Find a branching variable present (in fixedIn or fixedOut) across ALL leaves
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
  return verifyPartitionCoversHypercube(inBranch) && verifyPartitionCoversHypercube(outBranch);
}

/**
 * Independently verifies a `RemediationOptimalityCertificate` from scratch without trusting
 * any internal solver state:
 *
 * 1. **Feasibility (`feasibilityValid`):** verifies graph integrity, numeric weight domain,
 *    no excluded/ineligible/duplicate cuts selected, fixed-point cost equality, exact unbounded
 *    residual reachability equality AND minimum achievable residual equality.
 * 2. **Scope Binding (`scopeValid`):** recomputes canonical `graphDigest`, `weightsDigest`,
 *    normalized `excludedCutIds`, `objective`, `costUnitScale`, and `certificateVersion` (`shear-cert-v2`),
 *    rejecting any scope mismatch or cross-problem certificate replay.
 * 3. **Independent Lower-Bound / Optimality Proof (`dualProofValid`, `optimalityValid`):**
 *    - Root-certified (`branchProofNodes` empty): validates every path witness in `dualWitnesses`
 *      against live graph edges, verifies no permanent-only shortcut bypass exists for `(entryId, targetId)`,
 *      verifies `dualWeight >= 0` and per-cut capacity `sum_{w: c in w.cutIds} w.dualWeight <= w_c + tol`,
 *      and verifies `sum(dualWeight) >= certificate.lowerBound - tol`.
 *    - Branch-certified (`branchProofNodes` non-empty): verifies full hypercube partition completeness
 *      over `(fixedIn, fixedOut)` leaves AND independently checks every leaf's infeasibility witness,
 *      incumbent cost, or dual bound (`fixedInCost + leafDualSum >= recomputedCost - tol`).
 */
export function verifyRemediationCertificate(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'> &
    Partial<Pick<CompiledGraph, 'blockedEdges' | 'parseCoverage'>>,
  certificate: RemediationOptimalityCertificate,
  options?: VerifyCertificateOptions
): CertificateVerificationResult {
  const errors: string[] = [];
  const feasibilityErrors: string[] = [];
  const scopeErrors: string[] = [];
  const dualErrors: string[] = [];

  const objective: 'min-cost' | 'unweighted' = options?.objective ?? 'min-cost';
  const requireOptimality = options?.requireOptimality ?? Boolean(certificate.provenOptimal);
  const projectionMode: EvidenceProjectionMode = options?.projectionMode ?? 'active';

  if (
    options?.projectionMode !== undefined &&
    certificate.projectionMode !== undefined &&
    certificate.projectionMode !== options.projectionMode
  ) {
    scopeErrors.push(
      `Projection mode mismatch: certificate="${certificate.projectionMode}", expected="${options.projectionMode}"`
    );
  }

  const hasInlineBlocked = graph.edges.some((e) => e.evidenceState === 'BLOCKED');
  const targetGraph: Pick<CompiledGraph, 'nodes' | 'edges'> =
    projectionMode === 'lower' || projectionMode === 'upper' || hasInlineBlocked
      ? projectGraphByEvidence(graph, projectionMode).projectedGraph
      : graph;

  // --- 1. Graph Integrity & Weight Domain Validation ---
  const integrity = validateGraphIntegrity(targetGraph.nodes, targetGraph.edges);
  if (!integrity.valid) {
    for (const err of integrity.errors) {
      feasibilityErrors.push(err);
    }
  }

  const resolvedWeights = resolveFixedPointWeights(targetGraph.edges, {
    cutWeights: options?.cutWeights,
    excludedCutIds: options?.excludedCutIds,
    objective,
  });
  if (resolvedWeights.invalidDomainErrors.length > 0) {
    for (const err of resolvedWeights.invalidDomainErrors) {
      feasibilityErrors.push(err);
    }
  }

  const excludedSet = new Set(resolvedWeights.excludedCutIds);
  const ineligibleSet = new Set(resolvedWeights.ineligibleCutIds);

  // --- 2. Scope Binding Verification ---
  const expectedGraphDigest = computeCanonicalGraphDigest(targetGraph);
  const expectedProjectionGraphDigest = computeKernelGraphDigest(
    graph.nodes,
    graph.edges,
    projectionMode
  );
  const expectedWeightsDigest = computeWeightsDigest({
    eligibleWeightUnits: resolvedWeights.eligibleWeightUnits,
    ineligibleCutIds: resolvedWeights.ineligibleCutIds,
    excludedCutIds: resolvedWeights.excludedCutIds,
    objective: resolvedWeights.objective,
    costUnitScale: COST_UNIT_SCALE,
    certificateVersion: CERTIFICATE_VERSION,
  });

  if (certificate.certificateVersion !== CERTIFICATE_VERSION) {
    scopeErrors.push(
      `Certificate version mismatch: expected "${CERTIFICATE_VERSION}", got "${String(certificate.certificateVersion)}"`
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
  if (certificate.costUnitScale !== undefined && certificate.costUnitScale !== COST_UNIT_SCALE) {
    scopeErrors.push(
      `costUnitScale mismatch: certificate=${certificate.costUnitScale}, expected=${COST_UNIT_SCALE}`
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

  // --- 3. Selected Cuts & Fixed-Point Cost Verification ---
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

  // --- 4. Independent Exact Unbounded Reachability & Minimum Achievable Residual ---
  const actualReach = computeExactUnboundedReachability(
    targetGraph.nodes,
    targetGraph.edges,
    selectedSet,
    {
      mode: 'count-only',
    }
  );
  const actualResidualReachablePairs = actualReach.reachablePairs;

  // Minimum achievable residual = reachability when ALL eligible cuts are removed (permanent/excluded/ineligible only)
  const allEligibleSet = new Set<string>(resolvedWeights.eligibleWeightUnits.keys());
  const minResidualReach = computeExactUnboundedReachability(
    targetGraph.nodes,
    targetGraph.edges,
    allEligibleSet,
    { mode: 'all-witnesses' }
  );
  const minimumAchievableResidual = minResidualReach.reachablePairs;
  const irremediablePairSet = new Set<string>(
    minResidualReach.witnesses.map((w) => `${w.entryId}=>${w.targetId}`)
  );

  if (actualResidualReachablePairs !== certificate.residualReachablePairs) {
    feasibilityErrors.push(
      `Residual reachable pairs mismatch: certificate=${certificate.residualReachablePairs}, actual=${actualResidualReachablePairs}`
    );
  }
  if (actualResidualReachablePairs !== minimumAchievableResidual) {
    feasibilityErrors.push(
      `Infeasible remediation: residualReachablePairs=${actualResidualReachablePairs} exceeds minimumAchievableResidual=${minimumAchievableResidual}`
    );
  }
  if (
    certificate.zeroResidualAchieved !== undefined &&
    certificate.zeroResidualAchieved !== (actualResidualReachablePairs === 0)
  ) {
    feasibilityErrors.push(
      `zeroResidualAchieved mismatch: certificate=${certificate.zeroResidualAchieved}, actual=${actualResidualReachablePairs === 0}`
    );
  }
  if (
    certificate.minimumAchievableResidual !== undefined &&
    certificate.minimumAchievableResidual !== minimumAchievableResidual
  ) {
    feasibilityErrors.push(
      `minimumAchievableResidual mismatch: certificate=${certificate.minimumAchievableResidual}, actual=${minimumAchievableResidual}`
    );
  }
  if (
    certificate.remediationComplete !== undefined &&
    certificate.remediationComplete !==
      (actualResidualReachablePairs === 0 &&
        Boolean(certificate.provenOptimal) &&
        Boolean(certificate.unboundedReachabilityCertified))
  ) {
    feasibilityErrors.push(
      `remediationComplete flag inconsistent with residualReachablePairs/provenOptimal/unboundedReachabilityCertified`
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

  // --- 5. Independent Dual Witness & Branch-and-Bound Proof Verification ---
  const nodeById = new Map(targetGraph.nodes.map((n) => [n.id, n]));
  const edgeById = new Map(targetGraph.edges.map((e) => [e.id, e]));

  const validateSinglePathWitness = (
    w: OptimalityDualWitness,
    contextLabel: string
  ): { ok: boolean; actualCutSet: Set<string> } => {
    const actualCutSet = new Set<string>();
    if (!Number.isFinite(w.dualWeight) || w.dualWeight < -COST_TOL) {
      dualErrors.push(`${contextLabel}: negative or non-finite dualWeight=${w.dualWeight}`);
      return { ok: false, actualCutSet };
    }
    if (!Array.isArray(w.nodeIds) || !Array.isArray(w.edgeIds) || w.nodeIds.length < 2) {
      dualErrors.push(`${contextLabel}: malformed witness nodeIds/edgeIds`);
      return { ok: false, actualCutSet };
    }
    if (w.edgeIds.length !== w.nodeIds.length - 1) {
      dualErrors.push(
        `${contextLabel}: edgeIds.length (${w.edgeIds.length}) !== nodeIds.length - 1 (${w.nodeIds.length - 1})`
      );
      return { ok: false, actualCutSet };
    }
    if (w.nodeIds[0] !== w.entryId || w.nodeIds[w.nodeIds.length - 1] !== w.targetId) {
      dualErrors.push(`${contextLabel}: witness endpoints do not match entryId/targetId`);
      return { ok: false, actualCutSet };
    }
    if (w.entryId === w.targetId) {
      dualErrors.push(`${contextLabel}: trivial self-loop entryId === targetId ("${w.entryId}")`);
      return { ok: false, actualCutSet };
    }
    const entryNode = nodeById.get(w.entryId);
    const targetNode = nodeById.get(w.targetId);
    if (!entryNode || !entryNode.isEntryPoint) {
      dualErrors.push(`${contextLabel}: entryId "${w.entryId}" is not a declared entry point`);
      return { ok: false, actualCutSet };
    }
    if (!targetNode || !targetNode.tierZero) {
      dualErrors.push(`${contextLabel}: targetId "${w.targetId}" is not a declared TierZero target`);
      return { ok: false, actualCutSet };
    }
    if (irremediablePairSet.has(`${w.entryId}=>${w.targetId}`)) {
      dualErrors.push(
        `${contextLabel}: pair (${w.entryId} => ${w.targetId}) has a permanent-only shortcut bypass and cannot serve as a dual witness`
      );
      return { ok: false, actualCutSet };
    }

    for (let i = 0; i < w.edgeIds.length; i++) {
      const edge = edgeById.get(w.edgeIds[i]);
      if (!edge) {
        dualErrors.push(`${contextLabel}: edge "${w.edgeIds[i]}" does not exist in graph`);
        return { ok: false, actualCutSet };
      }
      if (edge.from !== w.nodeIds[i] || edge.to !== w.nodeIds[i + 1]) {
        dualErrors.push(
          `${contextLabel}: edge "${edge.id}" (${edge.from} -> ${edge.to}) breaks continuity at step ${i} (${w.nodeIds[i]} -> ${w.nodeIds[i + 1]})`
        );
        return { ok: false, actualCutSet };
      }
      if (
        edge.remediable !== false &&
        edge.cutId &&
        resolvedWeights.eligibleWeightUnits.has(edge.cutId)
      ) {
        actualCutSet.add(edge.cutId);
      }
    }

    if (actualCutSet.size === 0) {
      dualErrors.push(`${contextLabel}: witness path contains zero eligible remediable cuts`);
      return { ok: false, actualCutSet };
    }

    const declaredCuts = [...new Set(w.cutIds ?? [])].sort(codepointCmp);
    const actualCuts = [...actualCutSet].sort(codepointCmp);
    if (
      declaredCuts.length !== actualCuts.length ||
      declaredCuts.some((c, i) => c !== actualCuts[i])
    ) {
      dualErrors.push(
        `${contextLabel}: witness cutIds=[${declaredCuts.join(',')}] does not match path eligible cuts=[${actualCuts.join(',')}]`
      );
      return { ok: false, actualCutSet };
    }

    return { ok: true, actualCutSet };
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
      const vRes = validateSinglePathWitness(w, `${contextLabel}[${i}]`);
      if (!vRes.ok) {
        ok = false;
        continue;
      }
      let freeCount = 0;
      for (const cid of vRes.actualCutSet) {
        if (fixedInSet.has(cid)) {
          dualErrors.push(
            `${contextLabel}[${i}]: dual witness is already covered by fixedIn cut "${cid}"`
          );
          ok = false;
        } else if (!fixedOutSet.has(cid)) {
          freeCount++;
          usedByCut.set(cid, (usedByCut.get(cid) ?? 0) + w.dualWeight);
        }
      }
      if (freeCount === 0 && w.dualWeight > COST_TOL) {
        dualErrors.push(
          `${contextLabel}[${i}]: positive dualWeight=${w.dualWeight} assigned to witness with 0 free cuts`
        );
        ok = false;
      }
      dualSum += w.dualWeight;
    }

    for (const [cid, usedVal] of usedByCut.entries()) {
      const capUnits = resolvedWeights.eligibleWeightUnits.get(cid);
      const cap = capUnits !== undefined ? capUnits / COST_UNIT_SCALE : 0;
      if (usedVal > cap + DUAL_TOL) {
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

      for (const cid of leaf.fixedIn) {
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
      for (const cid of leaf.fixedOut) {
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
      const fixedInCost = fixedInUnits / COST_UNIT_SCALE;

      if (leaf.status === 'infeasible') {
        const wList = leaf.dualWitnesses ?? [];
        let foundBlocking = false;
        for (let wi = 0; wi < wList.length; wi++) {
          const vRes = validateSinglePathWitness(wList[wi], `${label}.infeasible[${wi}]`);
          if (!vRes.ok) continue;
          let allOut = true;
          for (const cid of vRes.actualCutSet) {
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
        if (fixedInCost < recomputedCost - DUAL_TOL) {
          dualErrors.push(
            `${label}: status='incumbent' has fixedInCost=${fixedInCost} < recomputedCost=${recomputedCost}`
          );
        }
      } else if (leaf.status === 'fathomed-by-bound') {
        const wList = leaf.dualWitnesses ?? [];
        const packRes = validateDualPacking(wList, fixedInSet, fixedOutSet, `${label}.dual`);
        if (packRes.dualSum < leaf.dualLowerBound - DUAL_TOL) {
          dualErrors.push(
            `${label}: leaf dualWitnesses sum (${packRes.dualSum}) < dualLowerBound (${leaf.dualLowerBound})`
          );
        }
        if (fixedInCost + packRes.dualSum < recomputedCost - DUAL_TOL) {
          dualErrors.push(
            `${label}: fixedInCost (${fixedInCost}) + dualSum (${packRes.dualSum}) = ${fixedInCost + packRes.dualSum} < recomputedCost (${recomputedCost})`
          );
        }
      } else {
        dualErrors.push(`${label}: unknown branch proof status "${String(leaf.status)}"`);
      }
    }

    if (!verifyPartitionCoversHypercube(partitionLeaves)) {
      dualErrors.push(
        `branchProofNodes (${leaves.length} leaves) does not form a complete partition of the root search space`
      );
    }
  } else {
    // Root-certified proof: verify dualWitnesses sum >= certificate.lowerBound (and >= verifiedCost if optimal)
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
      if (packRes.dualSum < targetBound - DUAL_TOL) {
        dualErrors.push(
          `Root dualWitnesses sum (${packRes.dualSum}) < required lower bound (${targetBound})`
        );
      }
    }
  }

  const feasibilityValid = feasibilityErrors.length === 0;
  const scopeValid = scopeErrors.length === 0;
  const dualProofValid = dualErrors.length === 0;
  const optimalityValid =
    Boolean(certificate.provenOptimal) &&
    scopeValid &&
    dualProofValid &&
    certificate.optimalityGap <= 1e-5;

  errors.push(...feasibilityErrors, ...scopeErrors, ...dualErrors);
  if (requireOptimality && !optimalityValid) {
    errors.push(
      `Optimality requirement not met (provenOptimal=${Boolean(certificate.provenOptimal)}, scopeValid=${scopeValid}, dualProofValid=${dualProofValid})`
    );
  }

  const valid = requireOptimality
    ? feasibilityValid && scopeValid && dualProofValid && optimalityValid
    : feasibilityValid && scopeValid && dualProofValid;

  return {
    valid,
    feasibilityValid,
    optimalityValid,
    scopeValid,
    dualProofValid,
    actualResidualReachablePairs,
    recomputedCost,
    verifiedCost: recomputedCost,
    errors,
  };
}

/**
 * Exact 2^m brute-force enumerator over all subsets of selectable remediable cuts (for m <= 20).
 * Uses identical graph integrity validation and fixed-point weight resolution as `solveCertifyingOptimalCut`.
 */
export function exhaustiveBruteForceOptimalCut(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'>,
  cutWeights?: Record<string, number>,
  options?: { excludedCutIds?: Iterable<string>; objective?: 'min-cost' | 'unweighted' }
): { optimalCost: number; optimalCutIds: string[]; subsetsEvaluated: number } {
  const resolvedWeights = resolveFixedPointWeights(graph.edges, {
    cutWeights,
    excludedCutIds: options?.excludedCutIds,
    objective: options?.objective,
  });
  if (resolvedWeights.invalidDomainErrors.length > 0) {
    throw new Error(`Invalid weight domain: ${resolvedWeights.invalidDomainErrors[0]}`);
  }
  const cg = compileLabelGraph(graph, resolvedWeights)!;
  const m = cg.cutIds.length;
  if (m > MAX_BRUTE_FORCE_CUTS) {
    throw new Error(
      `exhaustiveBruteForceOptimalCut supports at most ${MAX_BRUTE_FORCE_CUTS} selectable cuts (received ${m})`
    );
  }

  const { irremEntryMaskByTargetPos } = computeIrremediablePairs(cg)!;
  const { nodeCount, isEntry, targetIndices, revHead, revFrom, revCutIdx } = cg;
  const visited = new Int32Array(nodeCount);
  const queue = new Int32Array(nodeCount + 1);
  let stamp = 0;

  const isFeasibleMask = (mask: number): boolean => {
    for (let ti = 0; ti < targetIndices.length; ti++) {
      const t = targetIndices[ti];
      const irremMask = irremEntryMaskByTargetPos[ti];
      stamp++;
      visited[t] = stamp;
      let qh = 0;
      let qt = 0;
      queue[qt++] = t;

      while (qh < qt) {
        const v = queue[qh++];
        const start = revHead[v];
        const end = revHead[v + 1];
        for (let ei = start; ei < end; ei++) {
          const c = revCutIdx[ei];
          if (c >= 0 && ((mask >>> c) & 1) === 1) continue;
          const u = revFrom[ei];
          if (visited[u] === stamp) continue;
          visited[u] = stamp;
          if (isEntry[u] === 1 && u !== t && irremMask[u] === 0) {
            return false;
          }
          queue[qt++] = u;
        }
      }
    }
    return true;
  };

  const totalSubsets = 1 << m;
  let bestCostUnits = Number.POSITIVE_INFINITY;
  let bestMask = totalSubsets - 1;
  let bestPopcount = m + 1;

  for (let mask = 0; mask < totalSubsets; mask++) {
    let costUnits = 0;
    let pop = 0;
    for (let c = 0; c < m; c++) {
      if (((mask >>> c) & 1) === 1) {
        costUnits += cg.cutWeightUnits[c];
        pop++;
      }
    }
    if (costUnits > bestCostUnits) continue;
    if (costUnits === bestCostUnits && pop >= bestPopcount) continue;

    if (isFeasibleMask(mask)) {
      bestCostUnits = costUnits;
      bestMask = mask;
      bestPopcount = pop;
    }
  }

  const optimalCutIds: string[] = [];
  for (let c = 0; c < m; c++) {
    if (((bestMask >>> c) & 1) === 1) {
      optimalCutIds.push(cg.cutIds[c]);
    }
  }

  return {
    optimalCost: unitsToDecimal(bestCostUnits),
    optimalCutIds,
    subsetsEvaluated: totalSubsets,
  };
}
