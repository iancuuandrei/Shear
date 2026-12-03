import type {
  AssetLabel,
  ClusterRegistryEntry,
  CompiledGraph,
  FoldedRegionEdge,
  GraphEdge,
  GraphNode,
  HierarchicalFederationReport,
  PortalSummaryEdge,
  RegionSuperShard,
  RelateDriver,
  ShardPortalSummary,
} from '../model/types.js';
import { TECHNIQUES } from '../model/techniques.js';
import { CYPHER_QUERIES } from '../cypher/queries.js';
import { buildFederatedSuperGraph } from './superGraph.js';
import { isEdgeRemediable, type MinCutBoundKind } from './portalExtractor.js';

const FED_META_PREFIX = '__fed__:';
const HFED_META_PREFIX = '__hfed__:';
const VALID_MIN_CUT_BOUNDS = new Set<MinCutBoundKind>([
  'exact',
  'upper-bound',
  'infeasible',
  'incomplete',
]);

function parseMinCutBound(raw: unknown): MinCutBoundKind | undefined {
  return typeof raw === 'string' && VALID_MIN_CUT_BOUNDS.has(raw as MinCutBoundKind)
    ? (raw as MinCutBoundKind)
    : undefined;
}
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

const B64_DECODE_TABLE = (() => {
  const table = new Int16Array(128);
  table.fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) {
    table[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

// ============================================================================
// Pure-TS ClusterBitmask Utilities (Zero node:buffer / Zero browser globals!)
// ============================================================================

/** Dense bitset over cluster indices [0 .. totalClusters - 1] (128 bytes for 1,000 clusters). */
export type ClusterBitmask = Uint32Array;

export function createBitmask(totalClusters: number): ClusterBitmask {
  const words = Math.max(1, Math.ceil(Math.max(0, totalClusters) / 32));
  return new Uint32Array(words);
}

export function setClusterBit(mask: ClusterBitmask, clusterBitIndex: number): void {
  if (clusterBitIndex < 0) return;
  const word = clusterBitIndex >>> 5;
  if (word >= mask.length) return;
  mask[word] = (mask[word] | (1 << (clusterBitIndex & 31))) >>> 0;
}

export function clearClusterBit(mask: ClusterBitmask, clusterBitIndex: number): void {
  if (clusterBitIndex < 0) return;
  const word = clusterBitIndex >>> 5;
  if (word >= mask.length) return;
  mask[word] = (mask[word] & ~(1 << (clusterBitIndex & 31))) >>> 0;
}

export function hasClusterBit(mask: ClusterBitmask, clusterBitIndex: number): boolean {
  if (clusterBitIndex < 0) return false;
  const word = clusterBitIndex >>> 5;
  if (word >= mask.length) return false;
  return ((mask[word] >>> (clusterBitIndex & 31)) & 1) === 1;
}

export function orBitmasks(a: ClusterBitmask, b: ClusterBitmask): ClusterBitmask {
  const len = Math.max(a.length, b.length);
  const out = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = ((i < a.length ? a[i] : 0) | (i < b.length ? b[i] : 0)) >>> 0;
  }
  return out;
}

export function orBitmasksInPlace(target: ClusterBitmask, src: ClusterBitmask): void {
  const len = Math.min(target.length, src.length);
  for (let i = 0; i < len; i++) {
    target[i] = (target[i] | src[i]) >>> 0;
  }
}

export function andNotBitmasks(a: ClusterBitmask, b: ClusterBitmask): ClusterBitmask {
  const out = new Uint32Array(a.length);
  for (let i = 0; i < a.length; i++) {
    const bv = i < b.length ? b[i] : 0;
    out[i] = (a[i] & ~bv) >>> 0;
  }
  return out;
}

/** SWAR 32-bit parallel Hamming weight (~20 ns for 1,000-cluster 32-word bitmask). */
export function popcountBitmask(mask: ClusterBitmask): number {
  let total = 0;
  for (let i = 0; i < mask.length; i++) {
    let x = mask[i] >>> 0;
    if (x === 0) continue;
    x = x - ((x >>> 1) & 0x55555555);
    x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
    total += (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
  }
  return total;
}

export function bitmaskToClusterIndices(mask: ClusterBitmask): number[] {
  const out: number[] = [];
  for (let w = 0; w < mask.length; w++) {
    let word = mask[w] >>> 0;
    if (word === 0) continue;
    const base = w << 5;
    for (let b = 0; b < 32 && word !== 0; b++) {
      if ((word & 1) !== 0) {
        out.push(base + b);
      }
      word >>>= 1;
    }
  }
  return out;
}

/**
 * Pure-TS RFC 4648 base64 encoder over explicit little-endian bytes of a `ClusterBitmask`.
 * Strips trailing zero words only if `trimTrailingZeroWords` is true (default: false to preserve exact width).
 */
export function encodeBitmaskB64(mask: ClusterBitmask): string {
  const byteLen = mask.length * 4;
  if (byteLen === 0) return '';
  const bytes = new Uint8Array(byteLen);
  for (let i = 0; i < mask.length; i++) {
    const w = mask[i] >>> 0;
    const off = i * 4;
    bytes[off] = w & 0xff;
    bytes[off + 1] = (w >>> 8) & 0xff;
    bytes[off + 2] = (w >>> 16) & 0xff;
    bytes[off + 3] = (w >>> 24) & 0xff;
  }
  const chunks: string[] = [];
  for (let i = 0; i < byteLen; i += 3) {
    const b0 = bytes[i];
    const hasB1 = i + 1 < byteLen;
    const hasB2 = i + 2 < byteLen;
    const b1 = hasB1 ? bytes[i + 1] : 0;
    const b2 = hasB2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    chunks.push(
      B64_ALPHABET[(triple >>> 18) & 0x3f] +
        B64_ALPHABET[(triple >>> 12) & 0x3f] +
        (hasB1 ? B64_ALPHABET[(triple >>> 6) & 0x3f] : '=') +
        (hasB2 ? B64_ALPHABET[triple & 0x3f] : '=')
    );
  }
  return chunks.join('');
}

/**
 * Pure-TS RFC 4648 base64 decoder reconstructing an endianness-independent `ClusterBitmask`.
 */
export function decodeBitmaskB64(b64: string, minWords = 1): ClusterBitmask {
  const clean = b64.trim();
  if (!clean) return new Uint32Array(Math.max(1, minWords));

  let validLen = clean.length;
  while (validLen > 0 && clean.charCodeAt(validLen - 1) === 61 /* '=' */) {
    validLen--;
  }
  const byteLen = (validLen * 3) >>> 2;
  const bytes = new Uint8Array(byteLen);
  let outIdx = 0;
  let acc = 0;
  let bits = 0;

  for (let i = 0; i < validLen; i++) {
    const code = clean.charCodeAt(i);
    if (code >= 128) continue;
    const val = B64_DECODE_TABLE[code];
    if (val < 0) continue;
    acc = (acc << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (outIdx < byteLen) {
        bytes[outIdx++] = (acc >>> bits) & 0xff;
      }
    }
  }

  const decodedWords = Math.ceil(byteLen / 4);
  const words = Math.max(1, minWords, decodedWords);
  const mask = new Uint32Array(words);
  for (let i = 0; i < decodedWords; i++) {
    const off = i * 4;
    const b0 = off < byteLen ? bytes[off] : 0;
    const b1 = off + 1 < byteLen ? bytes[off + 1] : 0;
    const b2 = off + 2 < byteLen ? bytes[off + 2] : 0;
    const b3 = off + 3 < byteLen ? bytes[off + 3] : 0;
    mask[i] = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
  }
  return mask;
}

// ============================================================================
// Shared Structural Helpers & WeakMap Indexes
// ============================================================================

interface Level1EdgeMeta {
  edgeId: string;
  shardId: string;
  kind: PortalSummaryEdge['kind'];
  fromId: string;
  toId: string;
  localFromId: string;
  localToId: string;
  hopWeight: number;
  pathCutIds: string[];
  exactSingleCutIds: string[];
  minCutCost: number;
  minCutBound?: MinCutBoundKind;
  isGlobal: boolean;
}

export interface HierarchicalEdgeMeta {
  edgeId: string;
  regionId: string;
  kind: 'REGION_PORTAL_OUT' | 'REGION_PORTAL_IN' | 'REGION_PORTAL_BRIDGE' | 'GLOBAL_TRUST';
  fromId: string;
  toId: string;
  minEffectiveHops: number;
  clusterMask: ClusterBitmask;
  clusterMaskB64: string;
  affectedClusterCount: number;
  pathCutIds: string[];
  exactSingleCutIds: string[];
  minCutCost: number;
  minCutBound?: MinCutBoundKind;
  isGlobal: boolean;
  perClusterMinHops?: Record<string, number>;
}

interface RegionFoldInternals {
  regionGraph: CompiledGraph;
  globalPortalSet: Set<string>;
  perClusterMinHopsByEdgeId: Map<string, Record<string, number>>;
  clusterBitByShardId: Map<string, number>;
  totalClusters: number;
}

export interface HierarchicalSuperGraphIndex {
  isHierarchical: boolean;
  regionCount: number;
  clusterCount: number;
  bitmaskWords: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  totalFoldingMs: number;
  edgeMeta: Map<string, HierarchicalEdgeMeta>;
  edgesByCutId: Map<string, HierarchicalEdgeMeta[]>;
  adj: Map<string, HierarchicalEdgeMeta[]>;
  revAdj: Map<string, HierarchicalEdgeMeta[]>;
  entries: GraphNode[];
  entryById: Map<string, GraphNode>;
  tierZeros: GraphNode[];
  regionalTierZeros: GraphNode[];
  orgTierZeros: GraphNode[];
  portalIds: Set<string>;
  regionShardsById: Map<string, RegionSuperShard>;
  regionGraphsById: Map<string, CompiledGraph>;
  clusterRegistry: ClusterRegistryEntry[];
  clusterByBitIndex: Map<number, ClusterRegistryEntry>;
  clusterBitByShardId: Map<string, number>;
}

const REGION_INTERNALS = new WeakMap<RegionSuperShard, RegionFoldInternals>();
const HIER_INDEX_CACHE = new WeakMap<CompiledGraph, HierarchicalSuperGraphIndex>();

export function getRegionCompiledGraph(regionShard: RegionSuperShard): CompiledGraph | undefined {
  return REGION_INTERNALS.get(regionShard)?.regionGraph;
}

export function isGlobalOrgTargetId(id: string): boolean {
  return id.startsWith('tz:org:') || id.startsWith('tz:data:') || id === 'tz:cloud-data';
}

export function isRegionalTierZeroId(id: string): boolean {
  return id.startsWith('tz:region:');
}

function isGlobalEntryId(id: string): boolean {
  return (
    id === 'entry:internet' ||
    id === 'entry:github-fork-pr' ||
    id.startsWith('entry:github-') ||
    id.startsWith('entry:third-party-action:')
  );
}

function inferHierarchicalNodeSpec(id: string): {
  label: AssetLabel;
  kind: string;
  isPortal: boolean;
  tierZero: boolean;
  isEntryPoint: boolean;
} {
  if (id.startsWith('tz:')) {
    return { label: 'CrownJewel', kind: 'TierZeroTarget', isPortal: false, tierZero: true, isEntryPoint: false };
  }
  if (id === 'entry:internet' || id.startsWith('entry:')) {
    return { label: 'EntryPoint', kind: 'EntryPoint', isPortal: false, tierZero: false, isEntryPoint: true };
  }
  if (id.startsWith('cloud:')) {
    return { label: 'CloudRole', kind: 'CloudIAMRole', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  if (id.startsWith('reg:')) {
    return { label: 'RegistryImage', kind: 'RegistryImage', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  if (id.startsWith('gitrepo:')) {
    return { label: 'CodeRepo', kind: 'CodeRepo', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  if (id.startsWith('data:')) {
    return { label: 'DataAsset', kind: 'DataAsset', isPortal: true, tierZero: false, isEntryPoint: false };
  }
  return { label: 'ClusterPortal', kind: 'ClusterPortal', isPortal: true, tierZero: false, isEntryPoint: false };
}

function parseLevel1EdgeMeta(edge: GraphEdge): Level1EdgeMeta {
  if (edge.remediationSummary.startsWith(FED_META_PREFIX)) {
    try {
      const p = JSON.parse(edge.remediationSummary.slice(FED_META_PREFIX.length)) as {
        s?: string;
        k?: PortalSummaryEdge['kind'];
        lf?: string;
        lt?: string;
        h?: number;
        p?: string[];
        e?: string[];
        c?: number;
        b?: string;
        g?: number;
      };
      const bound = parseMinCutBound(p.b);
      return {
        edgeId: edge.id,
        shardId: p.s ?? (edge.resourceRef.replace(/^shard:/, '') || 'global'),
        kind: p.k ?? (edge.kind as PortalSummaryEdge['kind']),
        fromId: edge.from,
        toId: edge.to,
        localFromId: p.lf ?? edge.from,
        localToId: p.lt ?? edge.to,
        hopWeight: Math.max(1, Number(p.h ?? edge.weight ?? 1)),
        pathCutIds: Array.isArray(p.p)
          ? p.p
          : isEdgeRemediable(edge) && edge.cutId
            ? [edge.cutId]
            : [],
        exactSingleCutIds: Array.isArray(p.e) ? p.e : [],
        minCutCost:
          typeof p.c === 'number' && p.c >= 0
            ? p.c
            : typeof edge.remediationCost === 'number' && Number.isFinite(edge.remediationCost)
              ? edge.remediationCost
              : Number.POSITIVE_INFINITY,
        ...(bound ? { minCutBound: bound } : {}),
        isGlobal: p.g === 1 || edge.kind === 'GLOBAL_TRUST',
      };
    } catch {
      // fall through
    }
  }
  const isGlobal = edge.kind === 'GLOBAL_TRUST';
  const remediable = isEdgeRemediable(edge);
  return {
    edgeId: edge.id,
    shardId: isGlobal ? 'global' : edge.resourceRef.replace(/^shard:/, '') || 'global',
    kind: (['PORTAL_OUT', 'PORTAL_IN', 'PORTAL_BRIDGE', 'GLOBAL_TRUST'].includes(edge.kind)
      ? edge.kind
      : 'GLOBAL_TRUST') as PortalSummaryEdge['kind'],
    fromId: edge.from,
    toId: edge.to,
    localFromId: edge.from,
    localToId: edge.to,
    hopWeight: Math.max(1, Math.round(edge.weight || 1)),
    pathCutIds: remediable && edge.cutId ? [edge.cutId] : [],
    exactSingleCutIds: isGlobal && remediable && edge.cutId ? [edge.cutId] : [],
    minCutCost: !remediable
      ? Number.POSITIVE_INFINITY
      : typeof edge.remediationCost === 'number' && Number.isFinite(edge.remediationCost)
        ? edge.remediationCost
        : 4.0,
    minCutBound: remediable ? 'exact' : 'infeasible',
    isGlobal,
  };
}

function serializeHierarchicalMeta(meta: HierarchicalEdgeMeta): string {
  return (
    HFED_META_PREFIX +
    JSON.stringify({
      r: meta.regionId,
      k: meta.kind,
      h: meta.minEffectiveHops,
      m: meta.clusterMaskB64,
      n: meta.affectedClusterCount,
      p: meta.pathCutIds,
      e: meta.exactSingleCutIds,
      c: Number.isFinite(meta.minCutCost) ? meta.minCutCost : -1,
      ...(meta.minCutBound ? { b: meta.minCutBound } : {}),
      g: meta.isGlobal ? 1 : 0,
    })
  );
}

function parseHierarchicalMeta(edge: GraphEdge, bitmaskWords: number): HierarchicalEdgeMeta {
  if (edge.remediationSummary.startsWith(HFED_META_PREFIX)) {
    try {
      const p = JSON.parse(edge.remediationSummary.slice(HFED_META_PREFIX.length)) as {
        r?: string;
        k?: HierarchicalEdgeMeta['kind'];
        h?: number;
        m?: string;
        n?: number;
        p?: string[];
        e?: string[];
        c?: number;
        b?: string;
        g?: number;
      };
      const maskB64 = typeof p.m === 'string' ? p.m : edge.clusterMaskB64 ?? '';
      const mask = decodeBitmaskB64(maskB64, bitmaskWords);
      const bound = parseMinCutBound(p.b);
      return {
        edgeId: edge.id,
        regionId: p.r ?? (edge.resourceRef.replace(/^region:/, '') || 'global'),
        kind: p.k ?? (edge.kind as HierarchicalEdgeMeta['kind']),
        fromId: edge.from,
        toId: edge.to,
        minEffectiveHops: Math.max(1, Number(p.h ?? edge.weight ?? 1)),
        clusterMask: mask,
        clusterMaskB64: maskB64,
        affectedClusterCount: typeof p.n === 'number' ? p.n : popcountBitmask(mask),
        pathCutIds: Array.isArray(p.p)
          ? p.p
          : isEdgeRemediable(edge) && edge.cutId
            ? [edge.cutId]
            : [],
        exactSingleCutIds: Array.isArray(p.e) ? p.e : [],
        minCutCost:
          typeof p.c === 'number' && p.c >= 0
            ? p.c
            : typeof edge.remediationCost === 'number' && Number.isFinite(edge.remediationCost)
              ? edge.remediationCost
              : Number.POSITIVE_INFINITY,
        ...(bound ? { minCutBound: bound } : {}),
        isGlobal: p.g === 1 || edge.kind === 'GLOBAL_TRUST',
      };
    } catch {
      // fall through
    }
  }
  // Fallback for Flat 1-Level Super-Graphs or plain GraphEdges!
  const l1 = parseLevel1EdgeMeta(edge);
  const maskB64 = edge.clusterMaskB64 ?? '';
  const mask = decodeBitmaskB64(maskB64, bitmaskWords);
  return {
    edgeId: edge.id,
    regionId: l1.isGlobal ? 'global' : l1.shardId,
    kind: (edge.kind === 'REGION_PORTAL_OUT' ||
    edge.kind === 'REGION_PORTAL_IN' ||
    edge.kind === 'REGION_PORTAL_BRIDGE' ||
    edge.kind === 'GLOBAL_TRUST'
      ? edge.kind
      : edge.kind === 'PORTAL_OUT'
        ? 'REGION_PORTAL_OUT'
        : edge.kind === 'PORTAL_IN'
          ? 'REGION_PORTAL_IN'
          : 'REGION_PORTAL_BRIDGE') as HierarchicalEdgeMeta['kind'],
    fromId: edge.from,
    toId: edge.to,
    minEffectiveHops: l1.hopWeight,
    clusterMask: mask,
    clusterMaskB64: maskB64,
    affectedClusterCount: popcountBitmask(mask),
    pathCutIds: l1.pathCutIds,
    exactSingleCutIds: l1.exactSingleCutIds,
    minCutCost: l1.minCutCost,
    ...(l1.minCutBound ? { minCutBound: l1.minCutBound } : {}),
    isGlobal: l1.isGlobal,
  };
}

// ============================================================================
// Compact Min-Heap for Exact Tropical-Semiring (min, +) Dijkstra
// ============================================================================

interface FoldHeapItem {
  labelId: number;
  stateKey: string;
  nodeId: string;
  crossed: 0 | 1;
  effHops: number;
  superHops: number;
}

class FoldMinHeap {
  private data: FoldHeapItem[] = [];

  get size(): number {
    return this.data.length;
  }

  private less(a: FoldHeapItem, b: FoldHeapItem): boolean {
    if (a.effHops !== b.effHops) return a.effHops < b.effHops;
    if (a.superHops !== b.superHops) return a.superHops < b.superHops;
    if (a.stateKey !== b.stateKey) return a.stateKey < b.stateKey;
    return a.labelId < b.labelId;
  }

  push(item: FoldHeapItem): void {
    this.data.push(item);
    let i = this.data.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (!this.less(this.data[i], this.data[parent])) break;
      const tmp = this.data[parent];
      this.data[parent] = this.data[i];
      this.data[i] = tmp;
      i = parent;
    }
  }

  pop(): FoldHeapItem | undefined {
    if (this.data.length === 0) return undefined;
    const top = this.data[0];
    const last = this.data.pop()!;
    if (this.data.length > 0) {
      this.data[0] = last;
      let i = 0;
      const n = this.data.length;
      while (true) {
        const l = (i << 1) + 1;
        const r = l + 1;
        let smallest = i;
        if (l < n && this.less(this.data[l], this.data[smallest])) smallest = l;
        if (r < n && this.less(this.data[r], this.data[smallest])) smallest = r;
        if (smallest === i) break;
        const tmp = this.data[i];
        this.data[i] = this.data[smallest];
        this.data[smallest] = tmp;
        i = smallest;
      }
    }
    return top;
  }
}

// ============================================================================
// Auto-Detection of Cross-Region Global Portals
// ============================================================================

/**
 * Identifies every canonical boundary portal that appears in `>= 2` regions OR participates in
 * `crossRegionGlobalEdges`. Portals appearing in only 1 region remain strictly region-internal
 * and are completely folded away during Level-1 -> Level-2 compression!
 */
export function detectGlobalPortalIds(
  shardsByRegion: Map<string, ShardPortalSummary[]> | Array<{ regionId: string; shards: ShardPortalSummary[] }>,
  crossRegionGlobalEdges: GraphEdge[] = []
): Set<string> {
  const portalRegionCounts = new Map<string, Set<string>>();
  const entries = shardsByRegion instanceof Map
    ? [...shardsByRegion.entries()].map(([regionId, shards]) => ({ regionId, shards }))
    : shardsByRegion;

  for (const { regionId, shards } of entries) {
    for (const shard of shards) {
      for (const p of shard.portals) {
        let s = portalRegionCounts.get(p.id);
        if (!s) {
          s = new Set();
          portalRegionCounts.set(p.id, s);
        }
        s.add(regionId);
      }
      for (const se of shard.summaryEdges) {
        for (const id of [se.fromId, se.toId]) {
          if (id.startsWith('entry:') || id.startsWith('tz:')) continue;
          let s = portalRegionCounts.get(id);
          if (!s) {
            s = new Set();
            portalRegionCounts.set(id, s);
          }
          s.add(regionId);
        }
      }
    }
  }

  const globals = new Set<string>();
  for (const [pid, regions] of portalRegionCounts.entries()) {
    if (regions.size >= 2) globals.add(pid);
  }
  for (const ge of crossRegionGlobalEdges) {
    for (const id of [ge.from, ge.to]) {
      if (!id.startsWith('entry:') && !id.startsWith('tz:')) {
        globals.add(id);
      }
    }
  }
  return globals;
}

// ============================================================================
// Level-1 Region Folding: Exact Tropical-Semiring (min, +) Dijkstra
// ============================================================================

export interface FoldRegionOptions {
  /** Maximum Level-1 super-hops inside a region during folding (default: 10). */
  maxRegionHops?: number;
  /** Maximum pathCutIds retained per folded edge for compact `.rl` footprint (default: 64). */
  maxPathCutsPerEdge?: number;
  /** Include purely intra-shard `entry -> tz` shortcuts (default: false; cross-cluster/cross-region only). */
  includeIntraShardDirect?: boolean;
}

interface ForwardRegionParentStore {
  bestLabelByState: Map<string, number>;
  byLabelId: Map<number, { prevLabelId: number; edge: Level1EdgeMeta }>;
}

interface ForwardRegionSearchResult {
  dist: Map<string, { eff: number; sup: number }>;
  parent: ForwardRegionParentStore;
}

/**
 * Runs exact bi-objective Pareto-frontier forward weighted Dijkstra inside a Level-1 Region Super-Graph
 * from `startIds`, stopping at any intermediate `globalPortalSet` vertex (so walks decompose uniquely at
 * global boundary portals without creating hidden portal-bypassing shortcuts!).
 *
 * Maintains a Pareto frontier of nondominated `(effHops, superHops)` labels per `(vertex, crossed)` state
 * (pruning `(w, h)` ONLY when an existing label `(w0, h0)` satisfies `w0 <= w && h0 <= h`) to guarantee
 * strict hop-budget monotonicity across `maxHops`.
 */
function runForwardRegionDijkstra(
  startIds: string[],
  adj: Map<string, Level1EdgeMeta[]>,
  globalPortalSet: Set<string>,
  options: {
    maxHops: number;
    disabledEdgeIds?: Set<string>;
    trackCrossShard?: boolean;
    entryShardById?: Map<string, string>;
  }
): ForwardRegionSearchResult {
  const startSet = new Set(startIds);
  const dist = new Map<string, { eff: number; sup: number }>();
  const minSettledSup = new Map<string, number>();
  const frontier = new Map<string, Array<{ eff: number; sup: number }>>();
  const bestLabelByState = new Map<string, number>();
  const byLabelId = new Map<number, { prevLabelId: number; edge: Level1EdgeMeta }>();
  const heap = new FoldMinHeap();
  const trackCross = options.trackCrossShard === true;
  let nextLabelId = 1;

  for (const sid of startIds) {
    const crossed: 0 | 1 = trackCross ? 0 : 1;
    const key = `${sid}\x00${crossed}`;
    const lid = nextLabelId++;
    frontier.set(key, [{ eff: 0, sup: 0 }]);
    heap.push({ labelId: lid, stateKey: key, nodeId: sid, crossed, effHops: 0, superHops: 0 });
  }

  while (heap.size > 0) {
    const cur = heap.pop()!;
    const settledSup = minSettledSup.get(cur.stateKey);
    if (settledSup !== undefined && cur.superHops >= settledSup) {
      continue;
    }
    minSettledSup.set(cur.stateKey, cur.superHops);
    if (!dist.has(cur.stateKey)) {
      dist.set(cur.stateKey, { eff: cur.effHops, sup: cur.superHops });
      bestLabelByState.set(cur.stateKey, cur.labelId);
    }
    if (cur.superHops >= options.maxHops) continue;

    // Boundary decomposition law: never expand THROUGH a global boundary portal or TierZero sink!
    if (!startSet.has(cur.nodeId) && (globalPortalSet.has(cur.nodeId) || cur.nodeId.startsWith('tz:'))) {
      continue;
    }

    const outs = adj.get(cur.nodeId);
    if (!outs) continue;

    const curStartShard = trackCross ? options.entryShardById?.get(cur.nodeId) : undefined;

    for (const edge of outs) {
      if (options.disabledEdgeIds?.has(edge.edgeId)) continue;
      const nextNode = edge.toId;
      if (nextNode === cur.nodeId) continue;

      let nextCrossed: 0 | 1 = cur.crossed;
      if (trackCross && nextCrossed === 0) {
        if (edge.isGlobal) {
          nextCrossed = 1;
        } else if (curStartShard && edge.shardId !== 'global' && edge.shardId !== curStartShard) {
          nextCrossed = 1;
        } else if (cur.superHops >= 1) {
          const prevStep = byLabelId.get(cur.labelId);
          if (
            prevStep &&
            prevStep.edge.shardId !== 'global' &&
            edge.shardId !== 'global' &&
            prevStep.edge.shardId !== edge.shardId
          ) {
            nextCrossed = 1;
          }
        }
      }

      const nextEff = cur.effHops + edge.hopWeight;
      const nextSup = cur.superHops + 1;
      const nextKey = `${nextNode}\x00${nextCrossed}`;

      const nextSettledSup = minSettledSup.get(nextKey);
      if (nextSettledSup !== undefined && nextSup >= nextSettledSup) continue;

      let fl = frontier.get(nextKey);
      if (fl) {
        let dominated = false;
        for (let fi = 0; fi < fl.length; fi++) {
          const f = fl[fi];
          if (f.eff <= nextEff && f.sup <= nextSup) {
            dominated = true;
            break;
          }
        }
        if (dominated) continue;
        let writeIdx = 0;
        for (let fi = 0; fi < fl.length; fi++) {
          const f = fl[fi];
          if (!(nextEff <= f.eff && nextSup <= f.sup)) {
            fl[writeIdx++] = f;
          }
        }
        fl.length = writeIdx;
        fl.push({ eff: nextEff, sup: nextSup });
      } else {
        fl = [{ eff: nextEff, sup: nextSup }];
        frontier.set(nextKey, fl);
      }

      const lid = nextLabelId++;
      byLabelId.set(lid, { prevLabelId: cur.labelId, edge });
      heap.push({
        labelId: lid,
        stateKey: nextKey,
        nodeId: nextNode,
        crossed: nextCrossed,
        effHops: nextEff,
        superHops: nextSup,
      });
    }
  }

  return { dist, parent: { bestLabelByState, byLabelId } };
}

function reconstructRegionEdges(
  goalKey: string,
  parent: ForwardRegionParentStore,
  maxHops: number
): Level1EdgeMeta[] {
  const edges: Level1EdgeMeta[] = [];
  let curLabelId = parent.bestLabelByState.get(goalKey) ?? 0;
  let guard = 0;
  while (curLabelId > 0 && guard <= maxHops + 2) {
    const step = parent.byLabelId.get(curLabelId);
    if (!step) break;
    edges.push(step.edge);
    curLabelId = step.prevLabelId;
    guard++;
  }
  edges.reverse();
  return edges;
}

/**
 * Exact bounded reachability check inside a Level-1 Region Super-Graph when ONLY provably-broken
 * Level-1 edges for `cutIds` are disabled (obeying Recursive Resolution C10b!).
 */
function computeRegionReachableNodesUnderCuts(
  startIds: string[],
  adj: Map<string, Level1EdgeMeta[]>,
  globalPortalSet: Set<string>,
  cutSet: Set<string>,
  maxHops: number
): Set<string> {
  const startSet = new Set(startIds);
  const visited = new Map<string, number>();
  const queue: string[] = [];
  for (const s of startIds) {
    visited.set(s, 0);
    queue.push(s);
  }

  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    const d = visited.get(u)!;
    if (d >= maxHops) continue;
    if (!startSet.has(u) && (globalPortalSet.has(u) || u.startsWith('tz:'))) continue;

    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      // Recursive Resolution C10b: a Level-1 edge is provably broken ONLY if global cut matches
      // OR one of cutSet is in its shard-verified exactSingleCutIds!
      const broken = e.isGlobal
        ? e.pathCutIds.some((c) => cutSet.has(c))
        : e.exactSingleCutIds.some((c) => cutSet.has(c));
      if (broken) continue;

      if (!visited.has(e.toId)) {
        visited.set(e.toId, d + 1);
        queue.push(e.toId);
      }
    }
  }
  return new Set(visited.keys());
}

/**
 * Folds an entire Region / Business Unit of cluster `ShardPortalSummary` snapshots into a tiny
 * Level-2 `RegionSuperShard` via exact tropical-semiring `(min, +)` Dijkstra:
 * - Emits `REGION_PORTAL_OUT` (`entry -> globalPortal`)
 * - Emits `REGION_PORTAL_BRIDGE` (`globalPortal_a -> globalPortal_b` stepping-stone transit)
 * - Emits `REGION_PORTAL_IN` (`globalPortal -> tz:region:<regionId>` with exact `ClusterBitmask`,
 *   plus direct `globalPortal -> tz:org:*` org crown jewel links)
 * - Preserves exact minimum effective hops AND recursive Resolution C10b (`exactSingleCutIds`).
 */
export function foldRegionSuperShard(
  regionId: string,
  regionShards: ShardPortalSummary[],
  regionLocalGlobalEdges: GraphEdge[] = [],
  globalPortalIds?: Set<string> | Iterable<string>,
  clusterRegistry?: ClusterRegistryEntry[],
  options?: FoldRegionOptions
): RegionSuperShard {
  const t0 = performance.now();
  const maxRegionHops = options?.maxRegionHops ?? 10;
  const maxPathCutsPerEdge = options?.maxPathCutsPerEdge ?? 64;
  const includeIntraShardDirect = options?.includeIntraShardDirect === true;

  // 1. Build Level-1 Region Super-Graph (reuses battle-tested Module 4 builder!)
  const regionGraph = buildFederatedSuperGraph(regionShards, regionLocalGlobalEdges);

  // 2. Resolve cluster bit indices and total bitmask width
  const clusterBitByShardId = new Map<string, number>();
  let totalClusters = regionShards.length;
  if (clusterRegistry && clusterRegistry.length > 0) {
    for (const entry of clusterRegistry) {
      clusterBitByShardId.set(entry.shardId, entry.clusterBitIndex);
      if (entry.clusterBitIndex + 1 > totalClusters) {
        totalClusters = entry.clusterBitIndex + 1;
      }
    }
  }
  for (let i = 0; i < regionShards.length; i++) {
    const sid = regionShards[i].shardId;
    if (!clusterBitByShardId.has(sid)) {
      clusterBitByShardId.set(sid, i);
    }
  }

  // 3. Parse Level-1 adjacency & cut cost map
  const adj = new Map<string, Level1EdgeMeta[]>();
  const cutMinCost = new Map<string, number>();
  for (const e of regionGraph.edges) {
    const meta = parseLevel1EdgeMeta(e);
    let list = adj.get(meta.fromId);
    if (!list) {
      list = [];
      adj.set(meta.fromId, list);
    }
    list.push(meta);

    if (Number.isFinite(meta.minCutCost)) {
      for (const cid of meta.exactSingleCutIds.length > 0 ? meta.exactSingleCutIds : meta.pathCutIds) {
        const prev = cutMinCost.get(cid);
        if (prev === undefined || meta.minCutCost < prev) {
          cutMinCost.set(cid, meta.minCutCost);
        }
      }
    }
  }

  // 4. Identify Global Portals, Global Entries, Local Entries, Local Cluster Sinks, and Org Sinks
  const globalPortalSet = new Set<string>();
  if (globalPortalIds) {
    for (const pid of globalPortalIds) {
      globalPortalSet.add(pid);
    }
  } else {
    for (const n of regionGraph.nodes) {
      if (n.isPortal || n.metadata?.isPortal === true) {
        globalPortalSet.add(n.id);
      }
    }
  }

  const globalEntryIds: string[] = [];
  const localEntryIds: string[] = [];
  const entryShardById = new Map<string, string>();
  const localTargetShardById = new Map<string, string>();
  const orgTargetIds = new Set<string>();
  const activeRegionGlobalPortals = new Set<string>();

  for (const n of regionGraph.nodes) {
    if (globalPortalSet.has(n.id)) {
      activeRegionGlobalPortals.add(n.id);
    }
    if (n.isEntryPoint) {
      if (isGlobalEntryId(n.id)) {
        globalEntryIds.push(n.id);
      } else {
        localEntryIds.push(n.id);
        const sid = typeof n.metadata?.shardId === 'string' ? n.metadata.shardId : '';
        if (sid) entryShardById.set(n.id, sid);
      }
    }
    if (n.tierZero) {
      if (isGlobalOrgTargetId(n.id)) {
        orgTargetIds.add(n.id);
      } else {
        const sid =
          typeof n.metadata?.shardId === 'string' && n.metadata.shardId !== 'global'
            ? n.metadata.shardId
            : /^tz:([^:]+):/.exec(n.id)?.[1] ?? '';
        if (sid) {
          localTargetShardById.set(n.id, sid);
        }
      }
    }
  }

  const regionalTierZeroId = `tz:region:${regionId}`;
  const emptyMaskB64 = encodeBitmaskB64(createBitmask(totalClusters));
  const foldedEdges: FoldedRegionEdge[] = [];
  const perClusterMinHopsByEdgeId = new Map<string, Record<string, number>>();

  const computeEdgeCutStats = (
    startIds: string[],
    targetIds: string[],
    witnessCutsByFreq: Map<string, number>,
    witnessEdges: Level1EdgeMeta[]
  ): {
    pathCutIds: string[];
    exactSingleCutIds: string[];
    minCutCost: number;
    minCutBound: MinCutBoundKind;
  } => {
    const rankedCuts = [...witnessCutsByFreq.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([cid]) => cid);
    const pathCutIds = rankedCuts.slice(0, maxPathCutsPerEdge);
    const exactSingleCutIds: string[] = [];

    // Check candidate cuts for recursive C10b exact-single-cut safety:
    // A cut c is exactSingleCut iff disabling ONLY c's shard-exact Level-1 edges severs ALL targetIds!
    const targetSet = new Set(targetIds);
    // Only cuts appearing in at least 1 witness edge can disconnect targetIds; for multi-target REGION_PORTAL_IN
    // a cut can only sever ALL targets if it appears on every reached target's path (or is verified directly)
    const testLimit = Math.min(rankedCuts.length, 32);
    for (let i = 0; i < testLimit; i++) {
      const cid = rankedCuts[i];
      if (targetIds.length > 1 && (witnessCutsByFreq.get(cid) ?? 0) < targetIds.length) {
        // Cannot break all targets simultaneously unless every target's shortest witness uses cid
        // (even then we still verify full reachability below!).
        continue;
      }
      const reachable = computeRegionReachableNodesUnderCuts(
        startIds,
        adj,
        globalPortalSet,
        new Set([cid]),
        maxRegionHops
      );
      let anySurvives = false;
      for (const tid of targetSet) {
        if (reachable.has(tid)) {
          anySurvives = true;
          break;
        }
      }
      if (!anySurvives) {
        exactSingleCutIds.push(cid);
      }
    }

    let minCutCost = Number.POSITIVE_INFINITY;
    for (const cid of exactSingleCutIds) {
      const c = cutMinCost.get(cid);
      if (c !== undefined && c < minCutCost) {
        minCutCost = c;
      }
    }
    if (!Number.isFinite(minCutCost)) {
      for (const we of witnessEdges) {
        if (Number.isFinite(we.minCutCost) && we.minCutCost < minCutCost) {
          minCutCost = we.minCutCost;
        }
      }
    }

    const anyWitnessIncomplete = witnessEdges.some((we) => we.minCutBound === 'incomplete');
    const allWitnessInfeasible =
      witnessEdges.length > 0 && witnessEdges.every((we) => we.minCutBound === 'infeasible');
    let minCutBound: MinCutBoundKind;
    if (Number.isFinite(minCutCost)) {
      if (
        exactSingleCutIds.length > 0 &&
        targetIds.length === 1 &&
        witnessEdges.length === 1 &&
        witnessEdges[0].minCutBound === 'exact'
      ) {
        minCutBound = 'exact';
      } else if (exactSingleCutIds.length > 0) {
        minCutBound = 'upper-bound';
      } else {
        minCutBound = anyWitnessIncomplete ? 'incomplete' : 'upper-bound';
      }
    } else {
      minCutBound = anyWitnessIncomplete && !allWitnessInfeasible ? 'incomplete' : 'infeasible';
    }

    return { pathCutIds, exactSingleCutIds, minCutCost, minCutBound };
  };

  // --------------------------------------------------------------------------
  // Family A: REGION_PORTAL_OUT (globalEntry -> globalPortal, plus localEntry -> globalPortal)
  // --------------------------------------------------------------------------
  for (const entryId of globalEntryIds) {
    const res = runForwardRegionDijkstra([entryId], adj, globalPortalSet, {
      maxHops: maxRegionHops,
      trackCrossShard: false,
    });

    for (const gpId of activeRegionGlobalPortals) {
      const goalKey = `${gpId}\x001`;
      const d = res.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const wEdges = reconstructRegionEdges(goalKey, res.parent, maxRegionHops);
      const cutFreq = new Map<string, number>();
      for (const we of wEdges) {
        for (const cid of we.pathCutIds) {
          cutFreq.set(cid, (cutFreq.get(cid) ?? 0) + 1);
        }
      }
      const stats = computeEdgeCutStats([entryId], [gpId], cutFreq, wEdges);
      foldedEdges.push({
        id: `reg:${regionId}:out:${entryId}=>${gpId}`,
        regionId,
        kind: 'REGION_PORTAL_OUT',
        fromId: entryId,
        toId: gpId,
        minEffectiveHops: d.eff,
        clusterMaskB64: emptyMaskB64,
        affectedClusterCount: 0,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }

    // Direct entry -> global org crown jewel inside this region (without transiting a global portal)
    for (const orgTzId of orgTargetIds) {
      const goalKey = `${orgTzId}\x001`;
      const d = res.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const wEdges = reconstructRegionEdges(goalKey, res.parent, maxRegionHops);
      const cutFreq = new Map<string, number>();
      for (const we of wEdges) {
        for (const cid of we.pathCutIds) {
          cutFreq.set(cid, (cutFreq.get(cid) ?? 0) + 1);
        }
      }
      const stats = computeEdgeCutStats([entryId], [orgTzId], cutFreq, wEdges);
      foldedEdges.push({
        id: `reg:${regionId}:out:${entryId}=>${orgTzId}`,
        regionId,
        kind: 'REGION_PORTAL_OUT',
        fromId: entryId,
        toId: orgTzId,
        minEffectiveHops: d.eff,
        clusterMaskB64: emptyMaskB64,
        affectedClusterCount: 0,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }

    // Optional: Intra-region cross-shard paths from global entry directly to local clusters (bypassing global portals)
    const crossRes = runForwardRegionDijkstra([entryId], adj, globalPortalSet, {
      maxHops: maxRegionHops,
      trackCrossShard: !includeIntraShardDirect,
      entryShardById,
    });
    const directMask = createBitmask(totalClusters);
    const directTargets: string[] = [];
    const directPerCluster: Record<string, number> = {};
    const directCutFreq = new Map<string, number>();
    const directWitnesses: Level1EdgeMeta[] = [];
    let directMinHops = Number.POSITIVE_INFINITY;

    for (const [tzId, shardId] of localTargetShardById.entries()) {
      const goalKey = `${tzId}\x001`;
      const d = crossRes.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const bitIdx = clusterBitByShardId.get(shardId);
      if (bitIdx !== undefined) setClusterBit(directMask, bitIdx);
      directTargets.push(tzId);
      if (d.eff < directMinHops) directMinHops = d.eff;
      if (directPerCluster[shardId] === undefined || d.eff < directPerCluster[shardId]) {
        directPerCluster[shardId] = d.eff;
      }
      const wEdges = reconstructRegionEdges(goalKey, crossRes.parent, maxRegionHops);
      const seenForTarget = new Set<string>();
      for (const we of wEdges) {
        directWitnesses.push(we);
        for (const cid of we.pathCutIds) {
          if (!seenForTarget.has(cid)) {
            seenForTarget.add(cid);
            directCutFreq.set(cid, (directCutFreq.get(cid) ?? 0) + 1);
          }
        }
      }
    }

    const directCount = popcountBitmask(directMask);
    if (directCount > 0 && Number.isFinite(directMinHops)) {
      const edgeId = `reg:${regionId}:in:${entryId}=>${regionalTierZeroId}`;
      const stats = computeEdgeCutStats([entryId], directTargets, directCutFreq, directWitnesses);
      perClusterMinHopsByEdgeId.set(edgeId, directPerCluster);
      foldedEdges.push({
        id: edgeId,
        regionId,
        kind: 'REGION_PORTAL_IN',
        fromId: entryId,
        toId: regionalTierZeroId,
        minEffectiveHops: directMinHops,
        clusterMaskB64: encodeBitmaskB64(directMask),
        affectedClusterCount: directCount,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }
  }

  // Fold cluster-local internal entries into `entry:region:<regionId>:internal` if they reach global portals
  if (localEntryIds.length > 0) {
    const internalEntryId = `entry:region:${regionId}:internal`;
    const localRes = runForwardRegionDijkstra(localEntryIds, adj, globalPortalSet, {
      maxHops: maxRegionHops,
      trackCrossShard: false,
    });
    for (const gpId of activeRegionGlobalPortals) {
      const goalKey = `${gpId}\x001`;
      const d = localRes.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const wEdges = reconstructRegionEdges(goalKey, localRes.parent, maxRegionHops);
      const cutFreq = new Map<string, number>();
      for (const we of wEdges) {
        for (const cid of we.pathCutIds) {
          cutFreq.set(cid, (cutFreq.get(cid) ?? 0) + 1);
        }
      }
      const stats = computeEdgeCutStats(localEntryIds, [gpId], cutFreq, wEdges);
      foldedEdges.push({
        id: `reg:${regionId}:out:${internalEntryId}=>${gpId}`,
        regionId,
        kind: 'REGION_PORTAL_OUT',
        fromId: internalEntryId,
        toId: gpId,
        minEffectiveHops: d.eff,
        clusterMaskB64: emptyMaskB64,
        affectedClusterCount: 0,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }
  }

  // --------------------------------------------------------------------------
  // Family B & C: REGION_PORTAL_BRIDGE (g_in -> g_out) & REGION_PORTAL_IN (g_in -> tz:region:<r> | tz:org:*)
  // --------------------------------------------------------------------------
  for (const gIn of activeRegionGlobalPortals) {
    const res = runForwardRegionDijkstra([gIn], adj, globalPortalSet, {
      maxHops: maxRegionHops,
      trackCrossShard: false,
    });

    // B. Stepping-stone REGION_PORTAL_BRIDGE to another distinct global portal
    for (const gOut of activeRegionGlobalPortals) {
      if (gOut === gIn) continue;
      const goalKey = `${gOut}\x001`;
      const d = res.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const wEdges = reconstructRegionEdges(goalKey, res.parent, maxRegionHops);
      const cutFreq = new Map<string, number>();
      for (const we of wEdges) {
        for (const cid of we.pathCutIds) {
          cutFreq.set(cid, (cutFreq.get(cid) ?? 0) + 1);
        }
      }
      const stats = computeEdgeCutStats([gIn], [gOut], cutFreq, wEdges);
      foldedEdges.push({
        id: `reg:${regionId}:bridge:${gIn}=>${gOut}`,
        regionId,
        kind: 'REGION_PORTAL_BRIDGE',
        fromId: gIn,
        toId: gOut,
        minEffectiveHops: d.eff,
        clusterMaskB64: emptyMaskB64,
        affectedClusterCount: 0,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }

    // C1. REGION_PORTAL_IN to global org crown jewels inside this region
    for (const orgTzId of orgTargetIds) {
      const goalKey = `${orgTzId}\x001`;
      const d = res.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const wEdges = reconstructRegionEdges(goalKey, res.parent, maxRegionHops);
      const cutFreq = new Map<string, number>();
      for (const we of wEdges) {
        for (const cid of we.pathCutIds) {
          cutFreq.set(cid, (cutFreq.get(cid) ?? 0) + 1);
        }
      }
      const stats = computeEdgeCutStats([gIn], [orgTzId], cutFreq, wEdges);
      foldedEdges.push({
        id: `reg:${regionId}:in:${gIn}=>${orgTzId}`,
        regionId,
        kind: 'REGION_PORTAL_IN',
        fromId: gIn,
        toId: orgTzId,
        minEffectiveHops: d.eff,
        clusterMaskB64: emptyMaskB64,
        affectedClusterCount: 0,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }

    // C2. Folded REGION_PORTAL_IN into canonical regional TierZero sink with exact ClusterBitmask!
    const mask = createBitmask(totalClusters);
    const reachedTargets: string[] = [];
    const perClusterMinHops: Record<string, number> = {};
    const cutFreq = new Map<string, number>();
    const witnesses: Level1EdgeMeta[] = [];
    let minHops = Number.POSITIVE_INFINITY;

    for (const [tzId, shardId] of localTargetShardById.entries()) {
      const goalKey = `${tzId}\x001`;
      const d = res.dist.get(goalKey);
      if (!d || d.eff <= 0) continue;
      const bitIdx = clusterBitByShardId.get(shardId);
      if (bitIdx !== undefined) setClusterBit(mask, bitIdx);
      reachedTargets.push(tzId);
      if (d.eff < minHops) minHops = d.eff;
      if (perClusterMinHops[shardId] === undefined || d.eff < perClusterMinHops[shardId]) {
        perClusterMinHops[shardId] = d.eff;
      }
      const wEdges = reconstructRegionEdges(goalKey, res.parent, maxRegionHops);
      const seenForTarget = new Set<string>();
      for (const we of wEdges) {
        witnesses.push(we);
        for (const cid of we.pathCutIds) {
          if (!seenForTarget.has(cid)) {
            seenForTarget.add(cid);
            cutFreq.set(cid, (cutFreq.get(cid) ?? 0) + 1);
          }
        }
      }
    }

    const affectedClusterCount = popcountBitmask(mask);
    if (affectedClusterCount > 0 && Number.isFinite(minHops)) {
      const edgeId = `reg:${regionId}:in:${gIn}=>${regionalTierZeroId}`;
      const stats = computeEdgeCutStats([gIn], reachedTargets, cutFreq, witnesses);
      perClusterMinHopsByEdgeId.set(edgeId, perClusterMinHops);
      foldedEdges.push({
        id: edgeId,
        regionId,
        kind: 'REGION_PORTAL_IN',
        fromId: gIn,
        toId: regionalTierZeroId,
        minEffectiveHops: minHops,
        clusterMaskB64: encodeBitmaskB64(mask),
        affectedClusterCount,
        pathCutIds: stats.pathCutIds,
        exactSingleCutIds: stats.exactSingleCutIds,
        minCutCost: stats.minCutCost,
        minCutBound: stats.minCutBound,
      });
    }
  }

  let totalEffectiveAssets = 0;
  let totalEffectiveEdges = 0;
  for (const s of regionShards) {
    totalEffectiveAssets += s.effectiveNodes;
    totalEffectiveEdges += s.effectiveEdges;
  }

  const foldedMs = Number((performance.now() - t0).toFixed(3));
  const result: RegionSuperShard = {
    regionId,
    clusterCount: regionShards.length,
    totalEffectiveAssets,
    totalEffectiveEdges,
    globalPortalIds: [...activeRegionGlobalPortals].sort(),
    regionalTierZeroId,
    foldedEdges,
    foldedMs,
  };

  REGION_INTERNALS.set(result, {
    regionGraph,
    globalPortalSet,
    perClusterMinHopsByEdgeId,
    clusterBitByShardId,
    totalClusters,
  });

  return result;
}

// ============================================================================
// Level-2 Global Org Super-Graph Assembly
// ============================================================================

export interface BuildHierarchicalOptions {
  /** Custom name for the assembled Global Org Super-Graph. */
  name?: string;
}

/**
 * Merges `R` folded `RegionSuperShard`s + cross-region `GLOBAL_TRUST` edges + global Org Crown
 * Jewels (`tz:org:*`, `tz:data:*`) into a single ultra-compact Level-2 `CompiledGraph`
 * (e.g., `~108` nodes / `~145` edges for 1,000 clusters = 10,000,000 effective assets, `<150 KB` `.rl`).
 */
export function buildHierarchicalSuperGraph(
  regionSuperShards: RegionSuperShard[],
  crossRegionGlobalEdges: GraphEdge[] = [],
  orgCrownJewels: Array<string | GraphNode> = [],
  clusterRegistry: ClusterRegistryEntry[] = [],
  options?: BuildHierarchicalOptions
): CompiledGraph {
  const t0 = performance.now();
  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();
  const edgeMeta = new Map<string, HierarchicalEdgeMeta>();
  const portalIds = new Set<string>();
  const regionShardsById = new Map<string, RegionSuperShard>();
  const regionGraphsById = new Map<string, CompiledGraph>();

  let totalEffectiveAssets = 0;
  let totalEffectiveEdges = 0;
  let totalFoldingMs = 0;
  let totalClusters = clusterRegistry.length;

  const clusterByBitIndex = new Map<number, ClusterRegistryEntry>();
  const clusterBitByShardId = new Map<string, number>();
  for (const c of clusterRegistry) {
    clusterByBitIndex.set(c.clusterBitIndex, c);
    clusterBitByShardId.set(c.shardId, c.clusterBitIndex);
    if (c.clusterBitIndex + 1 > totalClusters) totalClusters = c.clusterBitIndex + 1;
  }

  let summedRegionClusters = 0;
  for (const rs of regionSuperShards) {
    summedRegionClusters += rs.clusterCount;
    totalEffectiveAssets += rs.totalEffectiveAssets;
    totalEffectiveEdges += rs.totalEffectiveEdges;
    totalFoldingMs += rs.foldedMs;
    regionShardsById.set(rs.regionId, rs);
    const internals = REGION_INTERNALS.get(rs);
    if (internals) {
      regionGraphsById.set(rs.regionId, internals.regionGraph);
      if (internals.totalClusters > totalClusters) {
        totalClusters = internals.totalClusters;
      }
    }
  }
  const clusterCount = Math.max(totalClusters, summedRegionClusters);
  const bitmaskWords = Math.max(1, Math.ceil(Math.max(1, clusterCount) / 32));
  const emptyMaskB64 = encodeBitmaskB64(new Uint32Array(bitmaskWords));

  const ensureNode = (node: GraphNode): GraphNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      existing.tierZero = existing.tierZero || node.tierZero;
      existing.isEntryPoint = existing.isEntryPoint || node.isEntryPoint;
      existing.internetExposed = existing.internetExposed || node.internetExposed;
      existing.isPortal = existing.isPortal || node.isPortal ? true : undefined;
      existing.riskScore = Math.max(existing.riskScore, node.riskScore);
      existing.metadata = { ...existing.metadata, ...node.metadata };
      return existing;
    }
    nodeMap.set(node.id, node);
    return node;
  };

  const ensureEndpoint = (id: string, regionId?: string): void => {
    if (nodeMap.has(id)) return;
    const inf = inferHierarchicalNodeSpec(id);
    if (inf.isPortal) portalIds.add(id);
    const isRegTz = isRegionalTierZeroId(id);
    const isOrgTz = isGlobalOrgTargetId(id);
    ensureNode({
      id,
      label: inf.label,
      kind: isRegTz ? 'RegionalTierZero' : isOrgTz ? 'OrgCrownJewel' : inf.kind,
      name: id.replace(/^(?:tz:region:|tz:org:|tz:data:|tz:|cloud:|reg:|gitrepo:|data:|portal:|entry:)/, ''),
      namespace: regionId ?? (isOrgTz || isGlobalEntryId(id) ? 'global' : 'federation'),
      tierZero: inf.tierZero,
      isEntryPoint: inf.isEntryPoint,
      internetExposed: id === 'entry:internet',
      isPortal: inf.isPortal ? true : undefined,
      riskScore: inf.tierZero ? 100 : inf.isPortal ? 75 : 55,
      summary: isRegTz
        ? `Folded regional Tier-Zero sink for ${regionId ?? id}`
        : isOrgTz
          ? `Global Org Crown Jewel ${id}`
          : `Federated global asset ${id}`,
      sourceFile: regionId ? `region:${regionId}` : 'global-federation',
      sourceLine: 0,
      metadata: {
        isPortal: inf.isPortal,
        ...(isRegTz ? { isRegionalSink: true, regionId: regionId ?? id.replace(/^tz:region:/, '') } : {}),
        ...(isOrgTz ? { isGlobalOrgSink: true } : {}),
      },
    });
  };

  // 1. Register explicit Global Org Crown Jewels
  for (const cj of orgCrownJewels) {
    if (typeof cj === 'string') {
      ensureEndpoint(cj, 'global');
      const n = nodeMap.get(cj)!;
      n.tierZero = true;
      n.metadata = { ...n.metadata, isGlobalOrgSink: true };
    } else {
      ensureNode({
        ...cj,
        tierZero: true,
        metadata: { ...cj.metadata, isGlobalOrgSink: true },
      });
    }
  }

  // 2. Register Region Super-Shards & Folded Level-2 Edges
  for (const rs of regionSuperShards) {
    const internals = REGION_INTERNALS.get(rs);
    ensureNode({
      id: rs.regionalTierZeroId,
      label: 'CrownJewel',
      kind: 'RegionalTierZero',
      name: `${rs.regionId} (${rs.clusterCount} clusters)`,
      namespace: rs.regionId,
      tierZero: true,
      isEntryPoint: false,
      internetExposed: false,
      riskScore: 100,
      summary: `Folded regional Tier-Zero sink covering ${rs.clusterCount} clusters (${rs.totalEffectiveAssets.toLocaleString()} effective assets)`,
      sourceFile: `region:${rs.regionId}`,
      sourceLine: 0,
      metadata: {
        isRegionalSink: true,
        regionId: rs.regionId,
        clusterCount: rs.clusterCount,
        effectiveNodes: rs.totalEffectiveAssets,
        effectiveEdges: rs.totalEffectiveEdges,
        foldedMs: rs.foldedMs,
      },
    });

    for (const gpId of rs.globalPortalIds) {
      portalIds.add(gpId);
      ensureEndpoint(gpId, 'federation');
    }

    for (const fe of rs.foldedEdges) {
      if (fe.fromId === fe.toId) continue;
      ensureEndpoint(fe.fromId, fe.fromId.startsWith('entry:region:') ? rs.regionId : undefined);
      ensureEndpoint(fe.toId, isRegionalTierZeroId(fe.toId) ? rs.regionId : undefined);

      const mask = decodeBitmaskB64(fe.clusterMaskB64, bitmaskWords);
      const affectedCount = popcountBitmask(mask);
      const normalizedB64 = affectedCount > 0 ? encodeBitmaskB64(mask) : emptyMaskB64;
      const edgeId = edgeMap.has(fe.id) ? `${fe.id}#${edgeMap.size + 1}` : fe.id;

      const meta: HierarchicalEdgeMeta = {
        edgeId,
        regionId: rs.regionId,
        kind: fe.kind,
        fromId: fe.fromId,
        toId: fe.toId,
        minEffectiveHops: Math.max(1, Math.round(fe.minEffectiveHops)),
        clusterMask: mask,
        clusterMaskB64: normalizedB64,
        affectedClusterCount: affectedCount,
        pathCutIds: [...fe.pathCutIds],
        exactSingleCutIds: [...fe.exactSingleCutIds],
        minCutCost: fe.minCutCost,
        ...(fe.minCutBound ? { minCutBound: fe.minCutBound } : {}),
        isGlobal: false,
        perClusterMinHops: internals?.perClusterMinHopsByEdgeId.get(fe.id),
      };
      edgeMeta.set(edgeId, meta);

      const tech = TECHNIQUES[fe.kind];
      // Important for Relate MVCC proof: only share a cutId directly on the Relate edge when
      // it is a proven exact single cut; otherwise use edgeId so cutting a partial cut doesn't
      // falsely delete a multi-path/partial folded edge in Relate!
      const relateCutId =
        fe.exactSingleCutIds.length === 1
          ? fe.exactSingleCutIds[0]
          : fe.exactSingleCutIds.length > 1
            ? fe.exactSingleCutIds[0]
            : edgeId;

      edgeMap.set(edgeId, {
        id: edgeId,
        from: fe.fromId,
        to: fe.toId,
        kind: fe.kind,
        layer: 'federation',
        technique: tech.technique,
        mitreId: tech.mitreId,
        severity: tech.severity,
        weight: meta.minEffectiveHops,
        remediable: fe.pathCutIds.length > 0 && Number.isFinite(fe.minCutCost) && fe.minCutBound !== 'infeasible',
        cutId: relateCutId,
        remediationKind: 'narrow-role-rule',
        remediationTitle: `Break region ${rs.regionId} ${fe.kind} (${fe.fromId} -> ${fe.toId})`,
        remediationSummary: serializeHierarchicalMeta(meta),
        remediationPatch: `# Remediate cutId "${fe.exactSingleCutIds[0] ?? fe.pathCutIds[0] ?? edgeId}" in region ${rs.regionId}`,
        reason: `Region ${rs.regionId} folded ${meta.minEffectiveHops}-hop ${fe.kind}${affectedCount > 0 ? ` (${affectedCount} clusters)` : ''}`,
        sourceFile: `region:${rs.regionId}`,
        sourceLine: 0,
        resourceRef: `region:${rs.regionId}`,
        remediationCost: Number.isFinite(fe.minCutCost) ? fe.minCutCost : undefined,
        clusterMaskB64: normalizedB64,
      });
    }
  }

  // 3. Attach Cross-Region GLOBAL_TRUST Edges
  let gSeq = 0;
  for (const ge of crossRegionGlobalEdges) {
    if (ge.from === ge.to) continue;
    ensureEndpoint(ge.from, 'global');
    ensureEndpoint(ge.to, 'global');

    const edgeId = ge.id && !edgeMap.has(ge.id) ? ge.id : `hfed:global:${++gSeq}`;
    const tech = TECHNIQUES.GLOBAL_TRUST;
    const hopWeight = Math.max(1, Math.round(ge.weight || 1));
    const cutId = ge.cutId || `global-trust:${ge.from}=>${ge.to}`;
    const remediable = isEdgeRemediable(ge);
    const minCutCost = !remediable
      ? Number.POSITIVE_INFINITY
      : typeof ge.remediationCost === 'number' && Number.isFinite(ge.remediationCost) && ge.remediationCost > 0
        ? ge.remediationCost
        : 2.5;
    const mask = ge.clusterMaskB64 ? decodeBitmaskB64(ge.clusterMaskB64, bitmaskWords) : new Uint32Array(bitmaskWords);
    const affectedCount = popcountBitmask(mask);
    const maskB64 = affectedCount > 0 ? encodeBitmaskB64(mask) : emptyMaskB64;

    const meta: HierarchicalEdgeMeta = {
      edgeId,
      regionId: 'global',
      kind: 'GLOBAL_TRUST',
      fromId: ge.from,
      toId: ge.to,
      minEffectiveHops: hopWeight,
      clusterMask: mask,
      clusterMaskB64: maskB64,
      affectedClusterCount: affectedCount,
      pathCutIds: remediable ? [cutId] : [],
      exactSingleCutIds: remediable ? [cutId] : [],
      minCutCost,
      minCutBound: remediable ? 'exact' : 'infeasible',
      isGlobal: true,
    };
    edgeMeta.set(edgeId, meta);

    edgeMap.set(edgeId, {
      ...ge,
      id: edgeId,
      kind: 'GLOBAL_TRUST',
      layer: 'federation',
      technique: ge.technique || tech.technique,
      mitreId: ge.mitreId || tech.mitreId,
      severity: ge.severity || tech.severity,
      weight: hopWeight,
      remediable,
      cutId,
      remediationKind:
        ge.remediationKind && ge.remediationKind !== 'none' ? ge.remediationKind : 'least-privilege-cloud-iam',
      remediationTitle: ge.remediationTitle || `Revoke global cross-region trust (${ge.from} -> ${ge.to})`,
      remediationSummary: serializeHierarchicalMeta(meta),
      remediationPatch: ge.remediationPatch || `# Restrict global trust policy for ${cutId}`,
      reason: ge.reason || `Cross-region global trust edge ${ge.from} -> ${ge.to}`,
      resourceRef: 'global',
      remediationCost: Number.isFinite(minCutCost) ? minCutCost : undefined,
      clusterMaskB64: maskB64,
    });
  }

  const nodes = [...nodeMap.values()];
  const edges = [...edgeMap.values()];
  const compileMs = Number((performance.now() - t0).toFixed(3));

  const compiled: CompiledGraph = {
    name: options?.name ?? `hierarchical-federation (${regionSuperShards.length} regions, ${clusterCount} clusters)`,
    nodes,
    edges,
    stats: {
      resourcesParsed: totalEffectiveAssets,
      namespaces: regionSuperShards.length,
      workloads: nodes.filter((n) => n.label === 'Workload').length,
      principals: nodes.filter((n) => n.label === 'Principal').length,
      roles: nodes.filter((n) => n.label === 'Role').length,
      secrets: nodes.filter((n) => n.label === 'Secret').length,
      cloudRoles: nodes.filter((n) => n.label === 'CloudRole').length,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      internetExposedCount: nodes.filter((n) => n.internetExposed).length,
      parseMs: Number(totalFoldingMs.toFixed(3)),
      compileMs,
    },
    warnings: [],
  };

  const index = buildHierarchicalIndexFromParts({
    isHierarchical: true,
    nodes,
    edgeMeta,
    regionCount: regionSuperShards.length,
    clusterCount,
    bitmaskWords,
    totalEffectiveAssets,
    totalEffectiveEdges,
    totalFoldingMs: Number(totalFoldingMs.toFixed(3)),
    portalIds,
    regionShardsById,
    regionGraphsById,
    clusterRegistry,
    clusterByBitIndex,
    clusterBitByShardId,
  });
  HIER_INDEX_CACHE.set(compiled, index);

  return compiled;
}

function buildHierarchicalIndexFromParts(parts: {
  isHierarchical: boolean;
  nodes: GraphNode[];
  edgeMeta: Map<string, HierarchicalEdgeMeta>;
  regionCount: number;
  clusterCount: number;
  bitmaskWords: number;
  totalEffectiveAssets: number;
  totalEffectiveEdges: number;
  totalFoldingMs: number;
  portalIds: Set<string>;
  regionShardsById: Map<string, RegionSuperShard>;
  regionGraphsById: Map<string, CompiledGraph>;
  clusterRegistry: ClusterRegistryEntry[];
  clusterByBitIndex: Map<number, ClusterRegistryEntry>;
  clusterBitByShardId: Map<string, number>;
}): HierarchicalSuperGraphIndex {
  const edgesByCutId = new Map<string, HierarchicalEdgeMeta[]>();
  const adj = new Map<string, HierarchicalEdgeMeta[]>();
  const revAdj = new Map<string, HierarchicalEdgeMeta[]>();

  for (const meta of parts.edgeMeta.values()) {
    let outList = adj.get(meta.fromId);
    if (!outList) {
      outList = [];
      adj.set(meta.fromId, outList);
    }
    outList.push(meta);

    let inList = revAdj.get(meta.toId);
    if (!inList) {
      inList = [];
      revAdj.set(meta.toId, inList);
    }
    inList.push(meta);

    for (const cid of meta.pathCutIds) {
      if (!cid) continue;
      let cl = edgesByCutId.get(cid);
      if (!cl) {
        cl = [];
        edgesByCutId.set(cid, cl);
      }
      cl.push(meta);
    }
  }

  const entries: GraphNode[] = [];
  const entryById = new Map<string, GraphNode>();
  const tierZeros: GraphNode[] = [];
  const regionalTierZeros: GraphNode[] = [];
  const orgTierZeros: GraphNode[] = [];

  for (const n of parts.nodes) {
    if (n.isEntryPoint) {
      entries.push(n);
      entryById.set(n.id, n);
    }
    if (n.tierZero) {
      tierZeros.push(n);
      if (isRegionalTierZeroId(n.id) || n.metadata?.isRegionalSink === true) {
        regionalTierZeros.push(n);
      } else if (isGlobalOrgTargetId(n.id) || n.metadata?.isGlobalOrgSink === true) {
        orgTierZeros.push(n);
      }
    }
  }

  return {
    ...parts,
    edgesByCutId,
    adj,
    revAdj,
    entries,
    entryById,
    tierZeros,
    regionalTierZeros,
    orgTierZeros,
  };
}

/**
 * Resolves (or lazily rebuilds) the fast in-memory index for a Level-2 Hierarchical Super-Graph
 * OR a Flat 1-Level Super-Graph (enabling `solveFederatedMinimalCut` to operate transparently on both!).
 */
export function resolveHierarchicalIndex(
  superGraph: CompiledGraph,
  clusterRegistry?: ClusterRegistryEntry[]
): HierarchicalSuperGraphIndex {
  const cached = HIER_INDEX_CACHE.get(superGraph);
  if (cached) {
    if (clusterRegistry && clusterRegistry.length > 0 && cached.clusterRegistry.length === 0) {
      const byBit = new Map<number, ClusterRegistryEntry>();
      const byShard = new Map<string, number>();
      let maxClusters = cached.clusterCount;
      for (const c of clusterRegistry) {
        byBit.set(c.clusterBitIndex, c);
        byShard.set(c.shardId, c.clusterBitIndex);
        if (c.clusterBitIndex + 1 > maxClusters) maxClusters = c.clusterBitIndex + 1;
      }
      cached.clusterRegistry = [...clusterRegistry];
      cached.clusterByBitIndex = byBit;
      cached.clusterBitByShardId = byShard;
      cached.clusterCount = maxClusters;
    }
    return cached;
  }

  const isHierarchical = superGraph.edges.some(
    (e) =>
      e.remediationSummary.startsWith(HFED_META_PREFIX) ||
      e.kind === 'REGION_PORTAL_OUT' ||
      e.kind === 'REGION_PORTAL_IN' ||
      e.kind === 'REGION_PORTAL_BRIDGE'
  );

  const clusterByBitIndex = new Map<number, ClusterRegistryEntry>();
  const clusterBitByShardId = new Map<string, number>();
  const regionSet = new Set<string>();
  const portalIds = new Set<string>();
  let totalClusters = clusterRegistry?.length ?? 0;

  if (clusterRegistry) {
    for (const c of clusterRegistry) {
      clusterByBitIndex.set(c.clusterBitIndex, c);
      clusterBitByShardId.set(c.shardId, c.clusterBitIndex);
      regionSet.add(c.regionId);
      if (c.clusterBitIndex + 1 > totalClusters) totalClusters = c.clusterBitIndex + 1;
    }
  }

  let totalEffectiveAssets = superGraph.stats.resourcesParsed || 0;
  let totalEffectiveEdges = 0;
  let totalFoldingMs = superGraph.stats.parseMs || 0;
  let regionalClusterSum = 0;

  for (const n of superGraph.nodes) {
    if (n.isPortal || n.metadata?.isPortal === true) portalIds.add(n.id);
    if (isRegionalTierZeroId(n.id) || n.metadata?.isRegionalSink === true) {
      const rid = typeof n.metadata?.regionId === 'string' ? n.metadata.regionId : n.id.replace(/^tz:region:/, '');
      regionSet.add(rid);
      if (typeof n.metadata?.clusterCount === 'number') {
        regionalClusterSum += Number(n.metadata.clusterCount);
      }
      if (typeof n.metadata?.effectiveEdges === 'number') {
        totalEffectiveEdges += Number(n.metadata.effectiveEdges);
      }
    } else if (!isHierarchical && n.tierZero && !isGlobalOrgTargetId(n.id)) {
      const sid =
        typeof n.metadata?.shardId === 'string' && n.metadata.shardId !== 'global'
          ? n.metadata.shardId
          : /^tz:([^:]+):/.exec(n.id)?.[1] ?? '';
      if (sid && !clusterBitByShardId.has(sid)) {
        const bitIdx = clusterBitByShardId.size;
        clusterBitByShardId.set(sid, bitIdx);
        clusterByBitIndex.set(bitIdx, {
          clusterBitIndex: bitIdx,
          shardId: sid,
          regionId: 'flat',
          effectiveNodes: Number(n.metadata?.shardEffectiveNodes ?? 0),
          effectiveEdges: Number(n.metadata?.shardEffectiveEdges ?? 0),
        });
      }
    }
  }

  const clusterCount = Math.max(totalClusters, regionalClusterSum, clusterBitByShardId.size, 1);
  const bitmaskWords = Math.max(1, Math.ceil(clusterCount / 32));
  const edgeMeta = new Map<string, HierarchicalEdgeMeta>();

  for (const e of superGraph.edges) {
    const meta = parseHierarchicalMeta(e, bitmaskWords);
    // In Flat 1-Level mode, synthesize the single-cluster bitmask on PORTAL_IN edges targeting local tz:<shardId>:*!
    if (!isHierarchical && !isGlobalOrgTargetId(e.to) && e.to.startsWith('tz:')) {
      const sid = /^tz:([^:]+):/.exec(e.to)?.[1] ?? meta.regionId;
      const bitIdx = clusterBitByShardId.get(sid);
      if (bitIdx !== undefined && meta.affectedClusterCount === 0) {
        const m = createBitmask(clusterCount);
        setClusterBit(m, bitIdx);
        meta.clusterMask = m;
        meta.clusterMaskB64 = encodeBitmaskB64(m);
        meta.affectedClusterCount = 1;
      }
    }
    edgeMeta.set(e.id, meta);
  }

  if (totalEffectiveAssets <= 0) totalEffectiveAssets = superGraph.nodes.length;
  if (totalEffectiveEdges <= 0) totalEffectiveEdges = superGraph.edges.length;

  const rebuilt = buildHierarchicalIndexFromParts({
    isHierarchical,
    nodes: superGraph.nodes,
    edgeMeta,
    regionCount: Math.max(1, regionSet.size || superGraph.stats.namespaces),
    clusterCount,
    bitmaskWords,
    totalEffectiveAssets,
    totalEffectiveEdges,
    totalFoldingMs,
    portalIds,
    regionShardsById: new Map(),
    regionGraphsById: new Map(),
    clusterRegistry: clusterRegistry ? [...clusterRegistry] : [...clusterByBitIndex.values()],
    clusterByBitIndex,
    clusterBitByShardId,
  });
  HIER_INDEX_CACHE.set(superGraph, rebuilt);
  return rebuilt;
}

// ============================================================================
// Recursive Resolution C10b: Lazy Level-1 Region / Level-0 Shard Evaluation
// ============================================================================

export interface EdgeCutEvaluation {
  broken: boolean;
  residualMask: ClusterBitmask;
  newMinEffectiveHops?: number;
  verifiedViaOracle: boolean;
}

interface ParsedRegionGraphCache {
  edges: Level1EdgeMeta[];
  localTargetShardById: Map<string, string>;
  localEntryIds: string[];
}

const REGION_GRAPH_PARSE_CACHE = new WeakMap<CompiledGraph, ParsedRegionGraphCache>();

function getParsedRegionGraphCache(regionGraph: CompiledGraph): ParsedRegionGraphCache {
  const cached = REGION_GRAPH_PARSE_CACHE.get(regionGraph);
  if (cached) return cached;

  const localTargetShardById = new Map<string, string>();
  const localEntryIds: string[] = [];
  for (const n of regionGraph.nodes) {
    if (n.isEntryPoint && !isGlobalEntryId(n.id)) {
      localEntryIds.push(n.id);
    }
    if (n.tierZero && !isGlobalOrgTargetId(n.id)) {
      const sid =
        typeof n.metadata?.shardId === 'string' && n.metadata.shardId !== 'global'
          ? n.metadata.shardId
          : /^tz:([^:]+):/.exec(n.id)?.[1] ?? '';
      if (sid) localTargetShardById.set(n.id, sid);
    }
  }
  const edges = regionGraph.edges.map((e) => parseLevel1EdgeMeta(e));
  const entry: ParsedRegionGraphCache = { edges, localTargetShardById, localEntryIds };
  REGION_GRAPH_PARSE_CACHE.set(regionGraph, entry);
  return entry;
}

/**
 * Re-evaluates a single folded Level-2 edge against an applied cut set when a cut touches
 * `meta.pathCutIds` without belonging to `meta.exactSingleCutIds` (Recursive Resolution C10b!).
 * - If a Level-1 `regionGraph` is available, computes exact surviving reachability & exact
 *   residual `ClusterBitmask` inside that Region!
 * - Otherwise conservatively retains the folded edge & full `clusterMask` intact (zero false claims).
 */
export function evaluateRegionEdgeUnderCuts(
  regionGraph: CompiledGraph | undefined,
  meta: HierarchicalEdgeMeta,
  appliedCuts: Set<string>,
  clusterBitByShardId: Map<string, number>,
  totalClusters: number,
  globalPortalSet: Set<string>,
  maxRegionHops = 10
): EdgeCutEvaluation {
  if (meta.isGlobal) {
    const broken = meta.pathCutIds.some((c) => appliedCuts.has(c));
    return {
      broken,
      residualMask: broken ? createBitmask(totalClusters) : meta.clusterMask,
      verifiedViaOracle: true,
    };
  }

  if (meta.exactSingleCutIds.some((c) => appliedCuts.has(c))) {
    return {
      broken: true,
      residualMask: createBitmask(totalClusters),
      verifiedViaOracle: true,
    };
  }

  if (!meta.pathCutIds.some((c) => appliedCuts.has(c))) {
    return {
      broken: false,
      residualMask: meta.clusterMask,
      verifiedViaOracle: false,
    };
  }

  // Hit pathCutIds but NOT exactSingleCutIds -> lazily evaluate Level-1 Region Super-Graph!
  if (!regionGraph) {
    return {
      broken: false,
      residualMask: meta.clusterMask,
      verifiedViaOracle: false,
    };
  }

  const parsedRegion = getParsedRegionGraphCache(regionGraph);
  const adj = new Map<string, Level1EdgeMeta[]>();
  const disabled = new Set<string>();

  for (let i = 0; i < parsedRegion.edges.length; i++) {
    const l1 = parsedRegion.edges[i];
    const broken = l1.isGlobal
      ? l1.pathCutIds.some((c) => appliedCuts.has(c))
      : l1.exactSingleCutIds.some((c) => appliedCuts.has(c));
    if (broken) {
      disabled.add(l1.edgeId);
      continue;
    }
    let list = adj.get(l1.fromId);
    if (!list) {
      list = [];
      adj.set(l1.fromId, list);
    }
    list.push(l1);
  }

  const startIds = meta.fromId.startsWith('entry:region:') ? parsedRegion.localEntryIds : [meta.fromId];
  const res = runForwardRegionDijkstra(startIds, adj, globalPortalSet, {
    maxHops: maxRegionHops,
    disabledEdgeIds: disabled,
    trackCrossShard: false,
  });

  if (meta.kind === 'REGION_PORTAL_IN' && isRegionalTierZeroId(meta.toId)) {
    const residualMask = createBitmask(totalClusters);
    let bestHops = Number.POSITIVE_INFINITY;
    for (const [tzId, shardId] of parsedRegion.localTargetShardById.entries()) {
      const d = res.dist.get(`${tzId}\x001`);
      if (!d || d.eff <= 0) continue;
      const bitIdx = clusterBitByShardId.get(shardId);
      if (bitIdx !== undefined && hasClusterBit(meta.clusterMask, bitIdx)) {
        setClusterBit(residualMask, bitIdx);
        if (d.eff < bestHops) bestHops = d.eff;
      }
    }
    const remaining = popcountBitmask(residualMask);
    return {
      broken: remaining === 0,
      residualMask,
      newMinEffectiveHops: Number.isFinite(bestHops) ? bestHops : undefined,
      verifiedViaOracle: true,
    };
  }

  const d = res.dist.get(`${meta.toId}\x001`);
  if (!d || d.eff <= 0) {
    return {
      broken: true,
      residualMask: createBitmask(totalClusters),
      verifiedViaOracle: true,
    };
  }
  return {
    broken: false,
    residualMask: meta.clusterMask,
    newMinEffectiveHops: d.eff,
    verifiedViaOracle: true,
  };
}

// ============================================================================
// Level-2 Analysis: Relate Cypher 25 + Exact Weighted Dijkstra + Bitmask Union
// ============================================================================

export interface AnalyzeHierarchicalOptions {
  /** Maximum Level-2 super-hops allowed (default: 16). */
  maxSuperHops?: number;
  /** Optional applied cuts to simulate. */
  cutIds?: string[];
  /** Optional Level-1 Region CompiledGraphs for lazy C10b re-verification. */
  regionGraphs?: Map<string, CompiledGraph>;
}

/**
 * Analyzes a 2-Level Hierarchical Super-Graph in Relate 1.5.0:
 * 1. Executes live bound-pivot Cypher 25 `ANY SHORTEST` on `driver` (`<3 ms` Native, `<5 ms` WASM at 1,000 clusters!).
 * 2. Runs exact tropical-semiring `(min, +)` weighted Dijkstra over Level-2 edges for EVERY entry.
 * 3. Computes the 100.0% EXACT compromised cluster set across all N clusters via bitwise OR of
 *    `ClusterBitmask`s across all reachable `REGION_PORTAL_IN` edges (zero double-counting AND
 *    zero missed non-shortest exposure vectors!).
 */
export async function analyzeHierarchicalFederation(
  driver: RelateDriver,
  superGraph: CompiledGraph,
  clusterRegistry?: ClusterRegistryEntry[],
  options?: AnalyzeHierarchicalOptions
): Promise<HierarchicalFederationReport> {
  const maxSuperHops = options?.maxSuperHops ?? 16;
  const appliedCutSet = new Set(options?.cutIds ?? []);
  const index = resolveHierarchicalIndex(superGraph, clusterRegistry);

  // Merge available Region CompiledGraphs
  const regionGraphs = new Map<string, CompiledGraph>(index.regionGraphsById);
  if (options?.regionGraphs) {
    for (const [rid, g] of options.regionGraphs.entries()) {
      regionGraphs.set(rid, g);
    }
  }

  // Evaluate any initially applied cuts obeying Recursive Resolution C10b
  const disabledEdgeIds = new Set<string>();
  const maskOverrides = new Map<string, ClusterBitmask>();
  const hopOverrides = new Map<string, number>();

  if (appliedCutSet.size > 0) {
    for (const meta of index.edgeMeta.values()) {
      const ev = evaluateRegionEdgeUnderCuts(
        regionGraphs.get(meta.regionId),
        meta,
        appliedCutSet,
        index.clusterBitByShardId,
        index.clusterCount,
        index.portalIds
      );
      if (ev.broken) {
        disabledEdgeIds.add(meta.edgeId);
      } else {
        if (ev.residualMask !== meta.clusterMask) {
          maskOverrides.set(meta.edgeId, ev.residualMask);
        }
        if (ev.newMinEffectiveHops !== undefined) {
          hopOverrides.set(meta.edgeId, ev.newMinEffectiveHops);
        }
      }
    }
  }

  // Phase 1: Real Relate Cypher 25 Reachability Query
  const relateCutIds: string[] = [];
  const relateFromIds = new Set<string>();
  if (disabledEdgeIds.size > 0) {
    const aliveRelateCuts = new Set<string>();
    for (const e of superGraph.edges) {
      if (!disabledEdgeIds.has(e.id) && e.cutId) {
        aliveRelateCuts.add(e.cutId);
      }
    }
    for (const e of superGraph.edges) {
      if (disabledEdgeIds.has(e.id) && e.cutId && !aliveRelateCuts.has(e.cutId)) {
        relateCutIds.push(e.cutId);
        relateFromIds.add(e.from);
      }
    }
  }

  const relateRes = await driver.withSimulatedCuts(
    relateCutIds,
    (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
    relateFromIds.size > 0 ? { fromIds: [...relateFromIds] } : undefined
  );
  const relateQueryMs = Number(relateRes.elapsedMs.toFixed(3));

  // Phase 2: Exact Level-2 Forward Weighted Dijkstra from Every Entry + Exact ClusterBitmask Union
  const globalCompromisedMask = new Uint32Array(index.bitmaskWords);
  const compromisedOrgSinksSet = new Set<string>();
  const crossRegionPaths: HierarchicalFederationReport['crossRegionPaths'] = [];

  for (const entry of index.entries) {
    // Bi-objective Pareto-frontier forward Dijkstra over `(effHops, superHops)` guaranteeing
    // strict hop-budget monotonicity across `maxSuperHops`!
    const dist = new Map<string, { eff: number; sup: number }>();
    const minSettledSup = new Map<string, number>();
    const frontier = new Map<string, Array<{ eff: number; sup: number }>>();
    const bestLabelByNode = new Map<string, number>();
    const labelParent = new Map<number, { prevLabelId: number; prevNode: string; edge: HierarchicalEdgeMeta }>();
    const heap = new FoldMinHeap();
    let nextLabelId = 1;

    const startLid = nextLabelId++;
    frontier.set(entry.id, [{ eff: 0, sup: 0 }]);
    heap.push({ labelId: startLid, stateKey: entry.id, nodeId: entry.id, crossed: 1, effHops: 0, superHops: 0 });

    while (heap.size > 0) {
      const cur = heap.pop()!;
      const settledSup = minSettledSup.get(cur.nodeId);
      if (settledSup !== undefined && cur.superHops >= settledSup) {
        continue;
      }
      minSettledSup.set(cur.nodeId, cur.superHops);
      if (!dist.has(cur.nodeId)) {
        dist.set(cur.nodeId, { eff: cur.effHops, sup: cur.superHops });
        bestLabelByNode.set(cur.nodeId, cur.labelId);
      }
      if (cur.superHops >= maxSuperHops) continue;

      const outs = index.adj.get(cur.nodeId);
      if (!outs) continue;
      for (const meta of outs) {
        if (disabledEdgeIds.has(meta.edgeId)) continue;
        const w = hopOverrides.get(meta.edgeId) ?? meta.minEffectiveHops;
        const nextEff = cur.effHops + w;
        const nextSup = cur.superHops + 1;

        const nextSettledSup = minSettledSup.get(meta.toId);
        if (nextSettledSup !== undefined && nextSup >= nextSettledSup) continue;

        let fl = frontier.get(meta.toId);
        if (fl) {
          let dominated = false;
          for (let fi = 0; fi < fl.length; fi++) {
            const f = fl[fi];
            if (f.eff <= nextEff && f.sup <= nextSup) {
              dominated = true;
              break;
            }
          }
          if (dominated) continue;
          let writeIdx = 0;
          for (let fi = 0; fi < fl.length; fi++) {
            const f = fl[fi];
            if (!(nextEff <= f.eff && nextSup <= f.sup)) {
              fl[writeIdx++] = f;
            }
          }
          fl.length = writeIdx;
          fl.push({ eff: nextEff, sup: nextSup });
        } else {
          fl = [{ eff: nextEff, sup: nextSup }];
          frontier.set(meta.toId, fl);
        }

        const lid = nextLabelId++;
        labelParent.set(lid, { prevLabelId: cur.labelId, prevNode: cur.nodeId, edge: meta });
        heap.push({
          labelId: lid,
          stateKey: meta.toId,
          nodeId: meta.toId,
          crossed: 1,
          effHops: nextEff,
          superHops: nextSup,
        });
      }
    }

    // Exact union of ClusterBitmasks across ALL reachable incoming edges into each TierZero target
    // using `minSettledSup` so any nondominated path with `sup < maxSuperHops` contributes its bitmask!
    const targetUnionMask = new Map<string, ClusterBitmask>();
    for (const meta of index.edgeMeta.values()) {
      if (disabledEdgeIds.has(meta.edgeId)) continue;
      const fromMinSup = minSettledSup.get(meta.fromId);
      if (fromMinSup === undefined || fromMinSup >= maxSuperHops) continue;
      const effMask = maskOverrides.get(meta.edgeId) ?? meta.clusterMask;
      const cnt = popcountBitmask(effMask);
      if (cnt > 0) {
        orBitmasksInPlace(globalCompromisedMask, effMask);
        let tm = targetUnionMask.get(meta.toId);
        if (!tm) {
          tm = new Uint32Array(index.bitmaskWords);
          targetUnionMask.set(meta.toId, tm);
        }
        orBitmasksInPlace(tm, effMask);
      }
    }

    for (const tz of index.tierZeros) {
      const d = dist.get(tz.id);
      if (!d || d.eff <= 0) continue;

      if (isGlobalOrgTargetId(tz.id) || tz.metadata?.isGlobalOrgSink === true) {
        compromisedOrgSinksSet.add(tz.id);
      }

      // Reconstruct exact minimum effective-hop portal chain via immutable labelId parent links
      const portalChain: string[] = [tz.id];
      let curLid = bestLabelByNode.get(tz.id) ?? 0;
      let guard = 0;
      while (curLid > 0 && curLid !== startLid && guard <= maxSuperHops + 2) {
        const step = labelParent.get(curLid);
        if (!step) break;
        portalChain.push(step.prevNode);
        curLid = step.prevLabelId;
        guard++;
      }
      portalChain.reverse();

      const mask = targetUnionMask.get(tz.id) ?? new Uint32Array(index.bitmaskWords);
      const affectedClusterCount = popcountBitmask(mask);

      crossRegionPaths.push({
        entryId: entry.id,
        targetId: tz.id,
        superHops: d.sup,
        effectiveHops: d.eff,
        portalChain,
        affectedClusterCount,
        clusterMaskB64: encodeBitmaskB64(mask),
      });
    }
  }

  crossRegionPaths.sort((a, b) => {
    if (b.affectedClusterCount !== a.affectedClusterCount) {
      return b.affectedClusterCount - a.affectedClusterCount;
    }
    if (a.effectiveHops !== b.effectiveHops) return a.effectiveHops - b.effectiveHops;
    if (a.superHops !== b.superHops) return a.superHops - b.superHops;
    return `${a.entryId}=>${a.targetId}`.localeCompare(`${b.entryId}=>${b.targetId}`);
  });

  const globalSuperNodes = superGraph.nodes.length;
  const globalSuperEdges = superGraph.edges.length;
  const compressionRatio = Number(
    (index.totalEffectiveAssets / Math.max(1, globalSuperNodes)).toFixed(2)
  );

  return {
    clusterCount: index.clusterCount,
    regionCount: index.regionCount,
    totalEffectiveAssets: index.totalEffectiveAssets,
    totalEffectiveEdges: index.totalEffectiveEdges,
    globalSuperNodes,
    globalSuperEdges,
    compressionRatio,
    compromisedClusterCount: popcountBitmask(globalCompromisedMask),
    compromisedOrgSinks: [...compromisedOrgSinksSet].sort(),
    crossRegionPaths,
    relateQueryMs,
    foldingMs: index.totalFoldingMs,
  };
}

// ============================================================================
// 2-Hop On-Demand Drill-Down (Level 2 -> Level 1 Region -> Level 0 Cluster)
// ============================================================================

export interface FederatedDrillDownHop {
  fromId: string;
  toId: string;
  edgeId: string;
  kind: HierarchicalEdgeMeta['kind'];
  regionId: string;
  minEffectiveHops: number;
  pathCutIds: string[];
  exactSingleCutIds: string[];
  minCutCost: number;
}

export interface FederatedDrillDownCluster {
  clusterBitIndex: number;
  shardId: string;
  regionId: string;
  effectiveHopsToCluster?: number;
  witnessEdges?: Array<{
    edgeId: string;
    from: string;
    to: string;
    kind: string;
    cutId: string;
    sourceFile: string;
    sourceLine: number;
  }>;
}

export interface FederatedDrillDownResult {
  entryId: string;
  targetId: string;
  effectiveHops: number;
  superHops: number;
  portalChain: string[];
  hops: FederatedDrillDownHop[];
  affectedClusters: FederatedDrillDownCluster[];
  drillDownMs: number;
}

export interface DrillDownFederatedPathOptions {
  superGraph?: CompiledGraph;
  regionShards?: RegionSuperShard[] | Map<string, RegionSuperShard>;
  clusterRegistry?: ClusterRegistryEntry[];
  shardGraphs?: Map<string, CompiledGraph>;
}

/**
 * Expands a compact Level-2 global attack path back into exact Level-1 regional hops, exact
 * compromised cluster records (decoded from `clusterMaskB64`), per-cluster minimum effective hops,
 * and optional Level-0 YAML `sourceFile:sourceLine` witness edges (`<2 ms` on demand!).
 */
export function drillDownFederatedPath(
  path: HierarchicalFederationReport['crossRegionPaths'][number],
  options?: DrillDownFederatedPathOptions
): FederatedDrillDownResult {
  const t0 = performance.now();
  const index = options?.superGraph
    ? resolveHierarchicalIndex(options.superGraph, options.clusterRegistry)
    : undefined;

  const clusterByBit = new Map<number, ClusterRegistryEntry>();
  if (index) {
    for (const [bit, rec] of index.clusterByBitIndex.entries()) {
      clusterByBit.set(bit, rec);
    }
  }
  if (options?.clusterRegistry) {
    for (const rec of options.clusterRegistry) {
      clusterByBit.set(rec.clusterBitIndex, rec);
    }
  }

  const regionInternalsById = new Map<string, RegionFoldInternals>();
  if (index) {
    for (const [rid, rs] of index.regionShardsById.entries()) {
      const internals = REGION_INTERNALS.get(rs);
      if (internals) regionInternalsById.set(rid, internals);
    }
  }
  if (options?.regionShards) {
    const list =
      options.regionShards instanceof Map
        ? [...options.regionShards.values()]
        : options.regionShards;
    for (const rs of list) {
      const internals = REGION_INTERNALS.get(rs);
      if (internals) regionInternalsById.set(rs.regionId, internals);
    }
  }

  // Resolve Level-2 hops along portalChain
  const hops: FederatedDrillDownHop[] = [];
  let prefixEffectiveHops = 0;
  let lastHopMeta: HierarchicalEdgeMeta | undefined;

  if (index) {
    for (let i = 0; i < path.portalChain.length - 1; i++) {
      const u = path.portalChain[i];
      const v = path.portalChain[i + 1];
      const candidates = (index.adj.get(u) ?? []).filter((m) => m.toId === v);
      candidates.sort((a, b) => a.minEffectiveHops - b.minEffectiveHops || a.edgeId.localeCompare(b.edgeId));
      const best = candidates[0];
      if (!best) continue;
      if (i < path.portalChain.length - 2) {
        prefixEffectiveHops += best.minEffectiveHops;
      }
      lastHopMeta = best;
      hops.push({
        fromId: best.fromId,
        toId: best.toId,
        edgeId: best.edgeId,
        kind: best.kind,
        regionId: best.regionId,
        minEffectiveHops: best.minEffectiveHops,
        pathCutIds: best.pathCutIds,
        exactSingleCutIds: best.exactSingleCutIds,
        minCutCost: best.minCutCost,
      });
    }
  }

  // Decode exact compromised cluster indices from clusterMaskB64
  const mask = decodeBitmaskB64(path.clusterMaskB64, index?.bitmaskWords ?? 1);
  const bitIndices = bitmaskToClusterIndices(mask);
  const perClusterHops =
    lastHopMeta?.perClusterMinHops ??
    (lastHopMeta ? regionInternalsById.get(lastHopMeta.regionId)?.perClusterMinHopsByEdgeId.get(lastHopMeta.edgeId) : undefined);

  const affectedClusters: FederatedDrillDownCluster[] = bitIndices.map((bitIdx) => {
    const reg = clusterByBit.get(bitIdx);
    const shardId = reg?.shardId ?? `cluster-${bitIdx}`;
    const regionId = reg?.regionId ?? (lastHopMeta?.regionId ?? 'unknown');
    const localHops = perClusterHops?.[shardId];
    const effectiveHopsToCluster =
      localHops !== undefined ? prefixEffectiveHops + localHops : undefined;

    let witnessEdges: FederatedDrillDownCluster['witnessEdges'];
    const shardGraph = options?.shardGraphs?.get(shardId);
    if (shardGraph && lastHopMeta) {
      const localEdges = extractShardWitnessEdges(shardGraph, lastHopMeta.fromId);
      if (localEdges.length > 0) {
        witnessEdges = localEdges;
      }
    }

    return {
      clusterBitIndex: bitIdx,
      shardId,
      regionId,
      ...(effectiveHopsToCluster !== undefined ? { effectiveHopsToCluster } : {}),
      ...(witnessEdges ? { witnessEdges } : {}),
    };
  });

  return {
    entryId: path.entryId,
    targetId: path.targetId,
    effectiveHops: path.effectiveHops,
    superHops: path.superHops,
    portalChain: [...path.portalChain],
    hops,
    affectedClusters,
    drillDownMs: Number((performance.now() - t0).toFixed(3)),
  };
}

function extractShardWitnessEdges(
  shardGraph: CompiledGraph,
  startPortalId: string,
  maxHops = Number.POSITIVE_INFINITY
): NonNullable<FederatedDrillDownCluster['witnessEdges']> {
  const adj = new Map<string, GraphEdge[]>();
  const tierZeroIds = new Set<string>();
  for (const n of shardGraph.nodes) {
    if (n.tierZero) tierZeroIds.add(n.id);
  }
  for (const e of shardGraph.edges) {
    let list = adj.get(e.from);
    if (!list) {
      list = [];
      adj.set(e.from, list);
    }
    list.push(e);
  }

  const dist = new Map<string, number>([[startPortalId, 0]]);
  const prev = new Map<string, { from: string; edge: GraphEdge }>();
  const q: string[] = [startPortalId];
  let hitTz: string | null = null;

  for (let qi = 0; qi < q.length; qi++) {
    const u = q[qi];
    const d = dist.get(u)!;
    if (d >= maxHops) continue;
    const outs = adj.get(u);
    if (!outs) continue;
    for (const e of outs) {
      if (!dist.has(e.to)) {
        dist.set(e.to, d + 1);
        prev.set(e.to, { from: u, edge: e });
        if (tierZeroIds.has(e.to)) {
          hitTz = e.to;
          break;
        }
        q.push(e.to);
      }
    }
    if (hitTz) break;
  }

  if (!hitTz) return [];
  const edges: NonNullable<FederatedDrillDownCluster['witnessEdges']> = [];
  let cur = hitTz;
  let guard = 0;
  while (cur !== startPortalId && guard <= maxHops + 1) {
    const step = prev.get(cur);
    if (!step) break;
    edges.push({
      edgeId: step.edge.id,
      from: step.edge.from,
      to: step.edge.to,
      kind: step.edge.kind,
      cutId: step.edge.cutId,
      sourceFile: step.edge.sourceFile,
      sourceLine: step.edge.sourceLine,
    });
    cur = step.from;
    guard++;
  }
  edges.reverse();
  return edges;
}
