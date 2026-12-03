import type {
  CompiledGraph,
  TemporalExposureInterval,
  TemporalIntervalIndex,
  TemporalPairIntervalRecord,
} from '../model/types.js';

export const TEMPORAL_INDEX_SCHEMA_VERSION = 'temporal-idx-v3';
export const TEMPORAL_COMPILER_VERSION = 'shear-temporal-compiler-v3';

export interface TemporalCommitSpineEntry {
  seq: number;
  sha: string;
  nodeCount: number;
  edgeCount: number;
  /** Canonical SHA-256 snapshot topology digest (sorted nodes + directed edges + schema/compiler version). */
  topologyDigest?: string;
}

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

/** Pure-TS UTF-8 encoder + SHA-256 hex digest (100% browser-WASM pure, zero node:* / Buffer). */
function sha256HexPureTs(input: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let code = input.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = 0x10000 + (((code & 0x3ff) << 10) | (next & 0x3ff));
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
        i++;
      } else {
        bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      }
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }

  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while ((bytes.length % 64) !== 56) bytes.push(0);
  const hiBits = Math.floor(bitLen / 0x100000000);
  const loBits = bitLen >>> 0;
  bytes.push(
    (hiBits >>> 24) & 0xff, (hiBits >>> 16) & 0xff, (hiBits >>> 8) & 0xff, hiBits & 0xff,
    (loBits >>> 24) & 0xff, (loBits >>> 16) & 0xff, (loBits >>> 8) & 0xff, loBits & 0xff
  );

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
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

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Computes a deterministic, browser-WASM-pure SHA-256 topology digest for a compiled snapshot graph.
 * Hashes sorted nodes (`id|label|isEntryPoint|tierZero|internetExposed`) + sorted directed edges
 * (`from->to|kind|cutId|remediable|patchAvailable|evidenceState`) + schema & compiler version so
 * same-cardinality graph tampering is cryptographically detected.
 */
export function computeSnapshotTopologyDigest(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'>
): string {
  const nodeRows = graph.nodes
    .map(
      (n) =>
        `${n.id}|${n.label}|${n.isEntryPoint ? 1 : 0}|${n.tierZero ? 1 : 0}|${n.internetExposed ? 1 : 0}`
    )
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const edgeRows = graph.edges
    .map(
      (e) =>
        `${e.from}->${e.to}|${e.kind}|${e.cutId ?? ''}|${e.remediable !== false ? 1 : 0}|${e.patchAvailable === false ? 0 : 1}|${e.evidenceState ?? ''}`
    )
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const payload = [
    TEMPORAL_INDEX_SCHEMA_VERSION,
    TEMPORAL_COMPILER_VERSION,
    `N:${nodeRows.length}`,
    ...nodeRows,
    `E:${edgeRows.length}`,
    ...edgeRows,
  ].join('\n');
  return `sha256:${sha256HexPureTs(payload)}`;
}

/**
 * Computes the canonical `ledgerDigest` binding a `TemporalIntervalIndex` (`schemaVersion: 'temporal-idx-v3'`)
 * to the exact ordered `seq:sha:nodeCount:edgeCount:topologyDigest` commit spine of a temporal ledger.
 */
export function computeTemporalLedgerDigest(entries: readonly TemporalCommitSpineEntry[]): string {
  const ordered = [...entries].sort((a, b) => a.seq - b.seq);
  const payload = `${TEMPORAL_INDEX_SCHEMA_VERSION}|${ordered
    .map((e) => `${e.seq}:${e.sha}:${e.nodeCount}:${e.edgeCount}:${e.topologyDigest ?? ''}`)
    .join('\n')}`;
  return `sha256:${sha256HexPureTs(payload)}`;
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

/** Pure-TS UTF-8 byte counter (zero Node built-ins / zero browser globals). */
function utf8ByteLength(str: string): number {
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/** Pure-TS Base64 encoder over Uint8Array (100% browser-WASM pure). */
export function encodeBitsetBase64(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    chunks.push(
      B64_ALPHABET[(triple >>> 18) & 63],
      B64_ALPHABET[(triple >>> 12) & 63],
      has1 ? B64_ALPHABET[(triple >>> 6) & 63] : '=',
      has2 ? B64_ALPHABET[triple & 63] : '='
    );
  }
  return chunks.join('');
}

/**
 * Strict pure-TS Base64 decoder into Uint8Array (100% browser-WASM pure).
 * Returns `null` on invalid characters, invalid length, misplaced `=` padding, or non-canonical pad bits.
 */
export function decodeBitsetBase64(b64: string): Uint8Array | null {
  if (typeof b64 !== 'string') return null;
  if (b64.length === 0) return new Uint8Array(0);
  if ((b64.length & 3) !== 0) return null;

  let pad = 0;
  if (b64.endsWith('==')) pad = 2;
  else if (b64.endsWith('=')) pad = 1;

  // '=' padding may ONLY appear in the final 1 or 2 characters
  const firstPadIdx = b64.indexOf('=');
  if (firstPadIdx !== -1 && firstPadIdx < b64.length - pad) {
    return null;
  }

  const outLen = ((b64.length * 3) >>> 2) - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < b64.length; i += 4) {
    const isLast = i + 4 === b64.length;
    const c0 = b64.charCodeAt(i);
    const c1 = b64.charCodeAt(i + 1);
    const c2 = b64.charCodeAt(i + 2);
    const c3 = b64.charCodeAt(i + 3);

    const v0 = c0 < 128 ? B64_DECODE_TABLE[c0] : -1;
    const v1 = c1 < 128 ? B64_DECODE_TABLE[c1] : -1;
    const c2IsPad = isLast && pad === 2 && c2 === 61;
    const c3IsPad = isLast && pad >= 1 && c3 === 61;
    const v2 = c2IsPad ? 0 : c2 < 128 ? B64_DECODE_TABLE[c2] : -1;
    const v3 = c3IsPad ? 0 : c3 < 128 ? B64_DECODE_TABLE[c3] : -1;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;

    // Enforce canonical zero padding bits on the final '='-padded quantum
    if (c2IsPad && (v1 & 0x0f) !== 0) return null;
    if (!c2IsPad && c3IsPad && (v2 & 0x03) !== 0) return null;

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}

export function temporalPairKey(entryId: string, targetId: string): string {
  return `${entryId}=>${targetId}`;
}

export interface TemporalPairAttributionResult {
  found: boolean;
  guiltySeq: number | null;
  cleanParentSeq: number | null;
  predatesWindow: boolean;
  actualEpisodeStartSeq: number | null;
  exposureIntervals: TemporalExposureInterval[];
  flappingEpisodes: number;
  lookupUs: number;
}

export interface TemporalFilteredAttributionResult extends TemporalPairAttributionResult {
  matchedEntryId?: string;
  matchedTargetId?: string;
}

interface DecodedBitmapCacheEntry {
  raw: string;
  bytes: Uint8Array | null;
}

interface IndexLookupCache {
  pairCount: number;
  commitCount: number;
  pairByKey: Map<string, TemporalPairIntervalRecord>;
  seqToCommitIdx: Map<number, number>;
  decodedBitmaps: Map<string, DecodedBitmapCacheEntry>;
}

const INDEX_CACHE = new WeakMap<TemporalIntervalIndex, IndexLookupCache>();

function getLookupCache(index: TemporalIntervalIndex): IndexLookupCache {
  const existing = INDEX_CACHE.get(index);
  if (
    existing &&
    existing.pairCount === index.pairs.length &&
    existing.commitCount === index.commitSeqs.length
  ) {
    return existing;
  }
  const pairByKey = new Map<string, TemporalPairIntervalRecord>();
  for (let i = 0; i < index.pairs.length; i++) {
    const p = index.pairs[i];
    pairByKey.set(temporalPairKey(p.entryId, p.targetId), p);
  }
  const seqToCommitIdx = new Map<number, number>();
  for (let i = 0; i < index.commitSeqs.length; i++) {
    seqToCommitIdx.set(index.commitSeqs[i], i);
  }
  const cache: IndexLookupCache = {
    pairCount: index.pairs.length,
    commitCount: index.commitSeqs.length,
    pairByKey,
    seqToCommitIdx,
    decodedBitmaps: new Map<string, DecodedBitmapCacheEntry>(),
  };
  INDEX_CACHE.set(index, cache);
  return cache;
}

/** O(log k) binary search checking whether `seq` falls inside half-open intervals `[start, end)`. */
function isSeqInIntervals(intervals: readonly TemporalExposureInterval[], seq: number): boolean {
  let lo = 0;
  let hi = intervals.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [start, end] = intervals[mid];
    if (seq < start) {
      hi = mid - 1;
    } else if (end !== null && seq >= end) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/** O(log k) binary search returning the interval index containing `seq`, or `-1`. */
function findIntervalContainingSeq(intervals: readonly TemporalExposureInterval[], seq: number): number {
  let lo = 0;
  let hi = intervals.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [start, end] = intervals[mid];
    if (seq < start) {
      hi = mid - 1;
    } else if (end !== null && seq >= end) {
      lo = mid + 1;
    } else {
      return mid;
    }
  }
  return -1;
}

/** O(log k) binary search returning the earliest interval overlapping `[minSeq, maxSeq]`, or `-1`. */
function findEarliestIntervalOverlapping(
  intervals: readonly TemporalExposureInterval[],
  minSeq: number,
  maxSeq: number
): number {
  let lo = 0;
  let hi = intervals.length - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const end = intervals[mid][1];
    if (end === null || end > minSeq) {
      candidate = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  if (candidate >= 0 && intervals[candidate][0] <= maxSeq) {
    return candidate;
  }
  return -1;
}

/** Lower bound: smallest index `i` with `commitSeqs[i] >= target`, or `commitSeqs.length`. */
function lowerBound(commitSeqs: readonly number[], target: number): number {
  let lo = 0;
  let hi = commitSeqs.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (commitSeqs[mid] < target) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/** Upper bound inclusive: largest index `i` with `commitSeqs[i] <= target`, or `-1`. */
function floorIndex(commitSeqs: readonly number[], target: number): number {
  let lo = 0;
  let hi = commitSeqs.length - 1;
  let ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (commitSeqs[mid] <= target) {
      ans = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return ans;
}

function getDecodedBitmap(
  cache: IndexLookupCache,
  index: TemporalIntervalIndex,
  key: string
): Uint8Array | null {
  if (!index.compressedBitmaps || !Object.prototype.hasOwnProperty.call(index.compressedBitmaps, key)) {
    return null;
  }
  const raw = index.compressedBitmaps[key];
  if (typeof raw !== 'string') return null;
  const cached = cache.decodedBitmaps.get(key);
  if (cached && cached.raw === raw) {
    return cached.bytes;
  }
  const bytes = decodeBitsetBase64(raw);
  cache.decodedBitmaps.set(key, { raw, bytes });
  return bytes;
}

function testBit(bytes: Uint8Array, bitIndex: number): boolean {
  if (bitIndex < 0) return false;
  const byteIdx = bitIndex >>> 3;
  if (byteIdx >= bytes.length) return false;
  return ((bytes[byteIdx] >>> (bitIndex & 7)) & 1) === 1;
}

/**
 * Merges a collection of half-open `[start, end)` exposure intervals into canonical sorted,
 * non-overlapping, coalesced union intervals (where adjacent `[a, b)` + `[b, c)` collapse to `[a, c)`).
 */
export function mergeExposureIntervals(
  intervals: readonly TemporalExposureInterval[]
): TemporalExposureInterval[] {
  if (intervals.length === 0) return [];
  const sorted: TemporalExposureInterval[] = intervals
    .map(([s, e]): TemporalExposureInterval => [s, e])
    .sort((a, b) => a[0] - b[0]);

  const merged: TemporalExposureInterval[] = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const [curStart, curEnd] = sorted[i];
    const last = merged[merged.length - 1];
    const lastEnd = last[1];
    if (lastEnd === null || curStart <= lastEnd) {
      if (lastEnd === null || curEnd === null) {
        last[1] = null;
      } else if (curEnd > lastEnd) {
        last[1] = curEnd;
      }
    } else {
      merged.push([curStart, curEnd]);
    }
  }
  return merged;
}

export interface BuildTemporalIntervalIndexOptions {
  /** Optional commit SHA lookup keyed by seq to bind `ledgerDigest` to exact commit identities. */
  commitShaBySeq?: ReadonlyMap<number, string> | Record<number, string>;
  /** Optional pre-computed canonical `ledgerDigest` override. */
  ledgerDigest?: string;
}

/**
 * Materializes an exact **Indexed Temporal Reachability Interval Index** across a sequence of
 * compiled snapshot graphs:
 * - Runs **unbounded** reverse BFS per `:TierZero` target on every snapshot (completely independent of hop cap).
 * - Compresses contiguous exposed commit runs into exact half-open intervals `[startSeq, endSeq)`
 *   (with `endSeq === null` when still exposed at HEAD).
 * - Encodes a compact pure-TS base64 bitset per `(entryId, targetId)` pair for O(1) snapshot membership.
 * - Binds the index to a canonical `schemaVersion: 'temporal-idx-v2'` + `ledgerDigest`.
 * - Explicitly measures `buildElapsedMs` and `indexSizeBytes`.
 */
export function buildTemporalIntervalIndex(
  snapshots: Array<{ seq: number; graph: CompiledGraph }>,
  options?: BuildTemporalIntervalIndexOptions
): TemporalIntervalIndex {
  const t0 = performance.now();

  if (snapshots.length === 0) {
    const empty: TemporalIntervalIndex = {
      schemaVersion: TEMPORAL_INDEX_SCHEMA_VERSION,
      compilerVersion: TEMPORAL_COMPILER_VERSION,
      ledgerDigest: options?.ledgerDigest ?? computeTemporalLedgerDigest([]),
      snapshotTopologyDigests: {},
      minSeq: 0,
      maxSeq: 0,
      commitSeqs: [],
      pairs: [],
      compressedBitmaps: {},
      buildElapsedMs: Number((performance.now() - t0).toFixed(3)),
      indexSizeBytes: 0,
    };
    empty.indexSizeBytes = utf8ByteLength(serializeTemporalIntervalIndex(empty));
    return empty;
  }

  // Sort snapshots ascending by seq; if duplicate seq exists, keep the latest entry for that seq
  const bySeq = new Map<number, CompiledGraph>();
  for (let i = 0; i < snapshots.length; i++) {
    bySeq.set(snapshots[i].seq, snapshots[i].graph);
  }
  const commitSeqs = [...bySeq.keys()].sort((a, b) => a - b);
  const T = commitSeqs.length;

  const lookupSha = (seq: number): string => {
    const src = options?.commitShaBySeq;
    if (!src) return '';
    if (src instanceof Map) return src.get(seq) ?? '';
    return (src as Record<number, string>)[seq] ?? '';
  };
  const snapshotTopologyDigests: Record<number, string> = {};
  const spineEntries: TemporalCommitSpineEntry[] = commitSeqs.map((seq) => {
    const g = bySeq.get(seq)!;
    const topologyDigest = computeSnapshotTopologyDigest(g);
    snapshotTopologyDigests[seq] = topologyDigest;
    return {
      seq,
      sha: lookupSha(seq),
      nodeCount: g.nodes.length,
      edgeCount: g.edges.length,
      topologyDigest,
    };
  });
  const ledgerDigest = options?.ledgerDigest ?? computeTemporalLedgerDigest(spineEntries);

  const exposedIndicesByPair = new Map<
    string,
    { entryId: string; targetId: string; indices: number[] }
  >();

  for (let idx = 0; idx < T; idx++) {
    const seq = commitSeqs[idx];
    const graph = bySeq.get(seq)!;

    const tzIds: string[] = [];
    const entryIds = new Set<string>();
    for (let i = 0; i < graph.nodes.length; i++) {
      const n = graph.nodes[i];
      if (n.tierZero) tzIds.push(n.id);
      if (n.isEntryPoint) entryIds.add(n.id);
    }
    if (tzIds.length === 0 || entryIds.size === 0) continue;

    // Reverse adjacency list (target -> predecessor nodes)
    const revAdj = new Map<string, string[]>();
    for (let i = 0; i < graph.edges.length; i++) {
      const e = graph.edges[i];
      let preds = revAdj.get(e.to);
      if (!preds) {
        preds = [];
        revAdj.set(e.to, preds);
      }
      preds.push(e.from);
    }

    // Exact UNBOUNDED reverse BFS from each :TierZero crown jewel (zero hop limit!)
    for (let t = 0; t < tzIds.length; t++) {
      const tzId = tzIds[t];
      const visited = new Set<string>([tzId]);
      const queue: string[] = [tzId];
      let qHead = 0;

      while (qHead < queue.length) {
        const cur = queue[qHead++];
        const preds = revAdj.get(cur);
        if (!preds) continue;
        for (let p = 0; p < preds.length; p++) {
          const prev = preds[p];
          if (visited.has(prev)) continue;
          visited.add(prev);
          if (prev !== tzId && entryIds.has(prev)) {
            const key = temporalPairKey(prev, tzId);
            let bucket = exposedIndicesByPair.get(key);
            if (!bucket) {
              bucket = { entryId: prev, targetId: tzId, indices: [] };
              exposedIndicesByPair.set(key, bucket);
            }
            bucket.indices.push(idx);
          }
          queue.push(prev);
        }
      }
    }
  }

  const pairs: TemporalPairIntervalRecord[] = [];
  const compressedBitmaps: Record<string, string> = {};

  for (const [key, bucket] of exposedIndicesByPair.entries()) {
    const indices = bucket.indices;
    if (indices.length === 0) continue;

    // 1. Compress contiguous snapshot index runs into exact half-open intervals [startSeq, endSeq)
    const exposureIntervals: TemporalExposureInterval[] = [];
    let runStart = indices[0];
    let runPrev = indices[0];
    for (let i = 1; i < indices.length; i++) {
      const cur = indices[i];
      if (cur === runPrev + 1) {
        runPrev = cur;
      } else {
        exposureIntervals.push([commitSeqs[runStart], commitSeqs[runPrev + 1]]);
        runStart = cur;
        runPrev = cur;
      }
    }
    const lastEnd = runPrev === T - 1 ? null : commitSeqs[runPrev + 1];
    exposureIntervals.push([commitSeqs[runStart], lastEnd]);

    // 2. Encode compact pure-TS base64 bitset over commitSeqs (trimmed to highest set bit)
    const maxBitIdx = indices[indices.length - 1];
    const bitsetBytes = new Uint8Array((maxBitIdx >>> 3) + 1);
    for (let i = 0; i < indices.length; i++) {
      const bitIdx = indices[i];
      bitsetBytes[bitIdx >>> 3] |= 1 << (bitIdx & 7);
    }
    compressedBitmaps[key] = encodeBitsetBase64(bitsetBytes);

    pairs.push({
      entryId: bucket.entryId,
      targetId: bucket.targetId,
      exposureIntervals,
      firstIntroducedSeq: exposureIntervals[0][0],
      latestRegressionSeq: exposureIntervals[exposureIntervals.length - 1][0],
      flappingEpisodes: exposureIntervals.length,
      currentlyExposed: lastEnd === null,
    });
  }

  pairs.sort((a, b) => a.entryId.localeCompare(b.entryId) || a.targetId.localeCompare(b.targetId));

  const buildElapsedMs = Number((performance.now() - t0).toFixed(3));
  const index: TemporalIntervalIndex = {
    schemaVersion: TEMPORAL_INDEX_SCHEMA_VERSION,
    compilerVersion: TEMPORAL_COMPILER_VERSION,
    ledgerDigest,
    snapshotTopologyDigests,
    minSeq: commitSeqs[0],
    maxSeq: commitSeqs[T - 1],
    commitSeqs,
    pairs,
    compressedBitmaps,
    buildElapsedMs,
    indexSizeBytes: 0,
  };

  // Measure exact serialized UTF-8 byte footprint cleanly (iterating once for exact digit width)
  const draftBytes = utf8ByteLength(serializeTemporalIntervalIndex(index));
  index.indexSizeBytes = draftBytes;
  index.indexSizeBytes = utf8ByteLength(serializeTemporalIntervalIndex(index));

  return index;
}

/**
 * O(1) membership check backed strictly by the pure-TS compressed base64 bitmap.
 * Returns `false` if `seq` is not in `commitSeqs` or the pair is absent.
 */
export function isPairExposedAtSeqViaBitmap(
  index: TemporalIntervalIndex,
  entryId: string,
  targetId: string,
  seq: number
): boolean {
  const cache = getLookupCache(index);
  const commitIdx = cache.seqToCommitIdx.get(seq);
  if (commitIdx === undefined) return false;
  const key = temporalPairKey(entryId, targetId);
  const bytes = getDecodedBitmap(cache, index, key);
  if (!bytes) return false;
  return testBit(bytes, commitIdx);
}

export type TemporalExposureQueryStatus = 'exposed' | 'clean' | 'unknown_revision';

export interface TemporalPairExposureQueryResult {
  status: TemporalExposureQueryStatus;
  exposed: boolean;
  seq: number;
  entryId: string;
  targetId: string;
}

/**
 * Queries whether `(entryId, targetId)` is reachable at stored commit sequence `seq`, returning
 * explicit `'unknown_revision'` whenever `seq` is NOT present in `index.commitSeqs` (never
 * fabricating exposure from an interval fallback on an unindexed commit).
 */
export function queryPairExposureAtSeq(
  index: TemporalIntervalIndex,
  entryId: string,
  targetId: string,
  seq: number
): TemporalPairExposureQueryResult {
  if (index.commitSeqs.length === 0) {
    return { status: 'unknown_revision', exposed: false, seq, entryId, targetId };
  }
  const cache = getLookupCache(index);
  const commitIdx = cache.seqToCommitIdx.get(seq);
  if (commitIdx === undefined) {
    return { status: 'unknown_revision', exposed: false, seq, entryId, targetId };
  }

  const key = temporalPairKey(entryId, targetId);
  const record = cache.pairByKey.get(key);
  if (!record) {
    return { status: 'clean', exposed: false, seq, entryId, targetId };
  }

  const intervalExposed = isSeqInIntervals(record.exposureIntervals, seq);
  const hasBitmap =
    Boolean(index.compressedBitmaps) &&
    Object.prototype.hasOwnProperty.call(index.compressedBitmaps, key) &&
    typeof index.compressedBitmaps[key] === 'string';
  if (!hasBitmap) {
    throw new Error(
      `TemporalIntervalIndex consistency violation for ${key} at seq=${seq}: missing compressed bitmap`
    );
  }
  const bytes = getDecodedBitmap(cache, index, key);
  if (bytes === null) {
    throw new Error(
      `TemporalIntervalIndex consistency violation for ${key} at seq=${seq}: invalid base64 bitmap`
    );
  }
  const bitmapExposed = testBit(bytes, commitIdx);
  if (bitmapExposed !== intervalExposed) {
    throw new Error(
      `TemporalIntervalIndex consistency violation for ${key} at seq=${seq}: interval=${intervalExposed}, bitmap=${bitmapExposed}`
    );
  }

  return {
    status: intervalExposed ? 'exposed' : 'clean',
    exposed: intervalExposed,
    seq,
    entryId,
    targetId,
  };
}

/**
 * Checks whether `(entryId, targetId)` is reachable at stored commit sequence `seq` using
 * O(log k) binary search over materialized half-open `exposureIntervals` AND cross-verifies
 * consistency against the compressed exposure bitmap.
 * Returns `false` immediately if `seq` is NOT in `index.commitSeqs` (never guesses via interval fallback).
 */
export function isPairExposedAtSeq(
  index: TemporalIntervalIndex,
  entryId: string,
  targetId: string,
  seq: number
): boolean {
  return queryPairExposureAtSeq(index, entryId, targetId, seq).exposed;
}

/**
 * Validates structural integrity, canonical schema & ledger digest binding, sorted non-overlapping intervals
 * anchored to real `commitSeqs`, absence of orphan/corrupt/trailing-bit bitmaps, and bit-for-bit
 * bitmap-vs-interval agreement for a loaded `TemporalIntervalIndex`.
 */
export function validateTemporalIntervalIndex(
  index: TemporalIntervalIndex | null | undefined,
  expectedLedgerDigest?: string
): { valid: boolean; reason?: string } {
  if (!index) return { valid: false, reason: 'missing_index' };

  // ALWAYS enforce canonical schema version & non-empty ledgerDigest (even when expectedLedgerDigest is omitted!)
  if (index.schemaVersion !== TEMPORAL_INDEX_SCHEMA_VERSION) {
    return {
      valid: false,
      reason: `schema_version_mismatch: expected=${TEMPORAL_INDEX_SCHEMA_VERSION}, got=${String(index.schemaVersion ?? 'none')}`,
    };
  }
  if (typeof index.ledgerDigest !== 'string' || index.ledgerDigest.trim().length === 0) {
    return {
      valid: false,
      reason: 'missing_ledger_digest',
    };
  }
  if (expectedLedgerDigest !== undefined && index.ledgerDigest !== expectedLedgerDigest) {
    return {
      valid: false,
      reason: `ledger_digest_mismatch: expected=${expectedLedgerDigest}, got=${index.ledgerDigest}`,
    };
  }

  if (!Array.isArray(index.commitSeqs) || !Array.isArray(index.pairs)) {
    return { valid: false, reason: 'malformed_index_arrays' };
  }
  if (
    !index.compressedBitmaps ||
    typeof index.compressedBitmaps !== 'object' ||
    Array.isArray(index.compressedBitmaps)
  ) {
    return { valid: false, reason: 'missing_compressed_bitmaps_map' };
  }

  const seqs = index.commitSeqs;
  const commitSeqSet = new Set<number>();
  if (seqs.length > 0) {
    for (let i = 0; i < seqs.length; i++) {
      if (typeof seqs[i] !== 'number' || !Number.isFinite(seqs[i])) {
        return { valid: false, reason: `non_finite_commit_seq_at_${i}` };
      }
      if (i > 0 && !(seqs[i] > seqs[i - 1])) {
        return { valid: false, reason: `unsorted_or_duplicate_commit_seqs_at_${i}` };
      }
      commitSeqSet.add(seqs[i]);
    }
    if (index.minSeq !== seqs[0] || index.maxSeq !== seqs[seqs.length - 1]) {
      return { valid: false, reason: 'commit_seq_bounds_mismatch' };
    }
  } else {
    if (index.pairs.length > 0) {
      return { valid: false, reason: 'pairs_present_with_empty_commit_seqs' };
    }
    if (Object.keys(index.compressedBitmaps).length > 0) {
      return { valid: false, reason: 'orphan_compressed_bitmap:empty_commit_seqs' };
    }
  }

  if (index.snapshotTopologyDigests !== undefined) {
    if (
      !index.snapshotTopologyDigests ||
      typeof index.snapshotTopologyDigests !== 'object' ||
      Array.isArray(index.snapshotTopologyDigests)
    ) {
      return { valid: false, reason: 'malformed_snapshot_topology_digests' };
    }
    for (let i = 0; i < seqs.length; i++) {
      const d = index.snapshotTopologyDigests[seqs[i]];
      if (typeof d !== 'string' || d.trim().length === 0) {
        return { valid: false, reason: `missing_snapshot_topology_digest@seq=${seqs[i]}` };
      }
    }
    for (const rawKey of Object.keys(index.snapshotTopologyDigests)) {
      const kNum = Number(rawKey);
      if (!Number.isFinite(kNum) || !commitSeqSet.has(kNum)) {
        return { valid: false, reason: `orphan_snapshot_topology_digest:${rawKey}` };
      }
    }
  }

  const seenPairs = new Set<string>();
  for (let pi = 0; pi < index.pairs.length; pi++) {
    const p = index.pairs[pi];
    const key = temporalPairKey(p.entryId, p.targetId);
    if (seenPairs.has(key)) {
      return { valid: false, reason: `duplicate_pair_record:${key}` };
    }
    seenPairs.add(key);

    const ivs = p.exposureIntervals;
    if (!Array.isArray(ivs) || ivs.length === 0) {
      return { valid: false, reason: `empty_intervals:${key}` };
    }

    for (let j = 0; j < ivs.length; j++) {
      const [s, e] = ivs[j];
      if (!Number.isFinite(s) || (e !== null && !Number.isFinite(e))) {
        return { valid: false, reason: `non_finite_interval:${key}` };
      }
      if (!commitSeqSet.has(s)) {
        return { valid: false, reason: `interval_start_absent_from_commit_seqs:${key}@${s}` };
      }
      if (e !== null && !commitSeqSet.has(e)) {
        return { valid: false, reason: `interval_end_absent_from_commit_seqs:${key}@${e}` };
      }
      if (e !== null && !(s < e)) {
        return { valid: false, reason: `inverted_or_empty_interval:${key}` };
      }
      if (e === null && j !== ivs.length - 1) {
        return { valid: false, reason: `open_interval_not_last:${key}` };
      }
      if (j > 0) {
        const prevEnd = ivs[j - 1][1];
        if (prevEnd === null || !(prevEnd < s)) {
          return { valid: false, reason: `overlapping_or_uncoalesced_intervals:${key}` };
        }
      }
    }

    if (
      p.firstIntroducedSeq !== ivs[0][0] ||
      p.latestRegressionSeq !== ivs[ivs.length - 1][0] ||
      p.flappingEpisodes !== ivs.length ||
      p.currentlyExposed !== (ivs[ivs.length - 1][1] === null)
    ) {
      return { valid: false, reason: `pair_summary_metadata_mismatch:${key}` };
    }

    // REQUIRE every pair to have a valid, strictly decoded compressed bitmap entry (NEVER skip!)
    if (
      !Object.prototype.hasOwnProperty.call(index.compressedBitmaps, key) ||
      typeof index.compressedBitmaps[key] !== 'string'
    ) {
      return { valid: false, reason: `missing_compressed_bitmap:${key}` };
    }
    const bytes = decodeBitsetBase64(index.compressedBitmaps[key]);
    if (bytes === null) {
      return { valid: false, reason: `invalid_base64_bitmap:${key}` };
    }

    // Verify compressed bitmap matches intervals across EVERY indexed commit seq
    for (let ci = 0; ci < seqs.length; ci++) {
      const expected = isSeqInIntervals(ivs, seqs[ci]);
      const actual = testBit(bytes, ci);
      if (expected !== actual) {
        return {
          valid: false,
          reason: `bitmap_interval_disagreement:${key}@seq=${seqs[ci]}`,
        };
      }
    }

    // Reject trailing set bits beyond commitSeqs.length (bitIdx >= seqs.length)
    const totalBits = bytes.length * 8;
    for (let bitIdx = seqs.length; bitIdx < totalBits; bitIdx++) {
      if (testBit(bytes, bitIdx)) {
        return {
          valid: false,
          reason: `bitmap_trailing_set_bits:${key}@bit=${bitIdx}`,
        };
      }
    }
  }

  // Reject orphan/extra compressedBitmaps keys not present in index.pairs
  for (const bKey of Object.keys(index.compressedBitmaps)) {
    if (!seenPairs.has(bKey)) {
      return { valid: false, reason: `orphan_compressed_bitmap:${bKey}` };
    }
  }

  return { valid: true };
}

function resolveAttributionFromIntervals(
  commitSeqs: readonly number[],
  intervals: readonly TemporalExposureInterval[],
  opts?: { minSeq?: number; maxSeq?: number; preferFirstIntroduction?: boolean }
): {
  found: boolean;
  guiltySeq: number | null;
  cleanParentSeq: number | null;
  predatesWindow: boolean;
  actualEpisodeStartSeq: number | null;
} {
  if (commitSeqs.length === 0 || intervals.length === 0) {
    return {
      found: false,
      guiltySeq: null,
      cleanParentSeq: null,
      predatesWindow: false,
      actualEpisodeStartSeq: null,
    };
  }

  const reqMin = opts?.minSeq ?? commitSeqs[0];
  const reqMax = opts?.maxSeq ?? commitSeqs[commitSeqs.length - 1];
  const minIdx = lowerBound(commitSeqs, reqMin);
  const maxIdx = floorIndex(commitSeqs, reqMax);
  if (minIdx > maxIdx || minIdx >= commitSeqs.length || maxIdx < 0) {
    return {
      found: false,
      guiltySeq: null,
      cleanParentSeq: null,
      predatesWindow: false,
      actualEpisodeStartSeq: null,
    };
  }

  const effectiveMinSeq = commitSeqs[minIdx];
  const effectiveMaxSeq = commitSeqs[maxIdx];
  const preferFirst = opts?.preferFirstIntroduction === true;

  let intervalIdx = -1;
  if (preferFirst) {
    intervalIdx = findEarliestIntervalOverlapping(intervals, effectiveMinSeq, effectiveMaxSeq);
  } else {
    intervalIdx = findIntervalContainingSeq(intervals, effectiveMaxSeq);
  }

  if (intervalIdx < 0) {
    return {
      found: false,
      guiltySeq: null,
      cleanParentSeq: null,
      predatesWindow: false,
      actualEpisodeStartSeq: null,
    };
  }

  const [startSeq] = intervals[intervalIdx];
  // Left-censored window invariant: if the active exposure episode started strictly BEFORE
  // the requested window (`startSeq < effectiveMinSeq`), NEVER blame `effectiveMinSeq` as an
  // introduction — return explicit `predatesWindow: true` + `actualEpisodeStartSeq`!
  if (startSeq < effectiveMinSeq) {
    return {
      found: false,
      guiltySeq: null,
      cleanParentSeq: null,
      predatesWindow: true,
      actualEpisodeStartSeq: startSeq,
    };
  }

  const guiltySeq = startSeq;
  const guiltyCommitIdx = floorIndex(commitSeqs, guiltySeq);

  let cleanParentSeq: number | null = null;
  if (guiltyCommitIdx > 0) {
    const prevSeq = commitSeqs[guiltyCommitIdx - 1];
    if (!isSeqInIntervals(intervals, prevSeq)) {
      cleanParentSeq = prevSeq;
    }
  }

  return {
    found: true,
    guiltySeq,
    cleanParentSeq,
    predatesWindow: false,
    actualEpisodeStartSeq: startSeq,
  };
}

/**
 * Resolves exact non-monotonic-safe temporal attribution for a specific `(entryId, targetId)` pair
 * in O(log k) microseconds:
 * - `preferFirstIntroduction = false` (default): exact latest regression covering `maxSeq` (returns `found: false` if clean at `maxSeq`).
 * - `preferFirstIntroduction = true`: exact earliest introduction intersecting `[minSeq, maxSeq]` (never misses an earlier flapping episode!).
 * - Clipped left-censored window (`startSeq < minSeq`): returns `found: false, guiltySeq: null, predatesWindow: true, actualEpisodeStartSeq: startSeq`.
 */
export function lookupPairTemporalAttribution(
  index: TemporalIntervalIndex,
  entryId: string,
  targetId: string,
  opts?: { minSeq?: number; maxSeq?: number; preferFirstIntroduction?: boolean }
): TemporalPairAttributionResult {
  const t0 = performance.now();
  const cache = getLookupCache(index);
  const record = cache.pairByKey.get(temporalPairKey(entryId, targetId));

  if (!record || index.commitSeqs.length === 0) {
    return {
      found: false,
      guiltySeq: null,
      cleanParentSeq: null,
      predatesWindow: false,
      actualEpisodeStartSeq: null,
      exposureIntervals: [],
      flappingEpisodes: 0,
      lookupUs: Number(((performance.now() - t0) * 1000).toFixed(3)),
    };
  }

  const resolved = resolveAttributionFromIntervals(
    index.commitSeqs,
    record.exposureIntervals,
    opts
  );

  return {
    found: resolved.found,
    guiltySeq: resolved.guiltySeq,
    cleanParentSeq: resolved.cleanParentSeq,
    predatesWindow: resolved.predatesWindow,
    actualEpisodeStartSeq: resolved.actualEpisodeStartSeq,
    exposureIntervals: record.exposureIntervals.map(([s, e]): TemporalExposureInterval => [s, e]),
    flappingEpisodes: record.flappingEpisodes,
    lookupUs: Number(((performance.now() - t0) * 1000).toFixed(3)),
  };
}

/**
 * Resolves exact non-monotonic-safe temporal attribution across ALL pairs matching optional
 * `entryId` / `targetId` filters by coalescing their half-open exposure intervals into an exact
 * union timeline (used by `mode: 'exposure'` and partial-filter `mode: 'path'`).
 */
export function lookupFilteredTemporalAttribution(
  index: TemporalIntervalIndex,
  opts?: {
    entryId?: string;
    targetId?: string;
    minSeq?: number;
    maxSeq?: number;
    preferFirstIntroduction?: boolean;
  }
): TemporalFilteredAttributionResult {
  const t0 = performance.now();

  if (opts?.entryId && opts?.targetId) {
    const exact = lookupPairTemporalAttribution(index, opts.entryId, opts.targetId, opts);
    return {
      ...exact,
      matchedEntryId: opts.entryId,
      matchedTargetId: opts.targetId,
    };
  }

  const matchingPairs = index.pairs.filter(
    (p) =>
      (!opts?.entryId || p.entryId === opts.entryId) &&
      (!opts?.targetId || p.targetId === opts.targetId)
  );

  if (matchingPairs.length === 0 || index.commitSeqs.length === 0) {
    return {
      found: false,
      guiltySeq: null,
      cleanParentSeq: null,
      predatesWindow: false,
      actualEpisodeStartSeq: null,
      exposureIntervals: [],
      flappingEpisodes: 0,
      lookupUs: Number(((performance.now() - t0) * 1000).toFixed(3)),
    };
  }

  const allIntervals: TemporalExposureInterval[] = [];
  for (let i = 0; i < matchingPairs.length; i++) {
    const ivs = matchingPairs[i].exposureIntervals;
    for (let j = 0; j < ivs.length; j++) {
      allIntervals.push(ivs[j]);
    }
  }
  const unionIntervals = mergeExposureIntervals(allIntervals);
  const resolved = resolveAttributionFromIntervals(index.commitSeqs, unionIntervals, opts);

  let matchedEntryId: string | undefined = opts?.entryId;
  let matchedTargetId: string | undefined = opts?.targetId;

  if (resolved.found && resolved.guiltySeq !== null) {
    // Pick a deterministic witness pair that is actually exposed at `resolved.guiltySeq`
    const witnessPair = matchingPairs.find((p) =>
      isSeqInIntervals(p.exposureIntervals, resolved.guiltySeq!)
    );
    if (witnessPair) {
      matchedEntryId = witnessPair.entryId;
      matchedTargetId = witnessPair.targetId;
    }
  }

  return {
    found: resolved.found,
    guiltySeq: resolved.guiltySeq,
    cleanParentSeq: resolved.cleanParentSeq,
    predatesWindow: resolved.predatesWindow,
    actualEpisodeStartSeq: resolved.actualEpisodeStartSeq,
    exposureIntervals: unionIntervals,
    flappingEpisodes: unionIntervals.length,
    matchedEntryId,
    matchedTargetId,
    lookupUs: Number(((performance.now() - t0) * 1000).toFixed(3)),
  };
}

export interface TemporalExposureDiffResult {
  status: 'ok' | 'unknown_revision';
  unknownRevisions: number[];
  introduced: Array<{ entryId: string; targetId: string }>;
  resolved: Array<{ entryId: string; targetId: string }>;
  persisting: Array<{ entryId: string; targetId: string }>;
}

/**
 * Computes exact introduced, resolved, and persisting `(entryId, targetId)` exposures between
 * any two stored commit sequences `fromSeq` and `toSeq` directly from the materialized interval index.
 * Returns explicit `status: 'unknown_revision'` (with empty delta lists) whenever either revision
 * is absent from `index.commitSeqs` so missing revisions NEVER falsely report exposed pairs as resolved.
 */
export function diffTemporalExposureBetweenCommits(
  index: TemporalIntervalIndex,
  fromSeq: number,
  toSeq: number
): TemporalExposureDiffResult {
  const cache = getLookupCache(index);
  const unknownRevisions: number[] = [];
  if (!cache.seqToCommitIdx.has(fromSeq)) {
    unknownRevisions.push(fromSeq);
  }
  if (!cache.seqToCommitIdx.has(toSeq) && toSeq !== fromSeq) {
    unknownRevisions.push(toSeq);
  }
  if (unknownRevisions.length > 0) {
    return {
      status: 'unknown_revision',
      unknownRevisions,
      introduced: [],
      resolved: [],
      persisting: [],
    };
  }

  const introduced: Array<{ entryId: string; targetId: string }> = [];
  const resolved: Array<{ entryId: string; targetId: string }> = [];
  const persisting: Array<{ entryId: string; targetId: string }> = [];

  for (let i = 0; i < index.pairs.length; i++) {
    const p = index.pairs[i];
    const wasExposed = isPairExposedAtSeq(index, p.entryId, p.targetId, fromSeq);
    const nowExposed = isPairExposedAtSeq(index, p.entryId, p.targetId, toSeq);
    if (!wasExposed && nowExposed) {
      introduced.push({ entryId: p.entryId, targetId: p.targetId });
    } else if (wasExposed && !nowExposed) {
      resolved.push({ entryId: p.entryId, targetId: p.targetId });
    } else if (wasExposed && nowExposed) {
      persisting.push({ entryId: p.entryId, targetId: p.targetId });
    }
  }

  return {
    status: 'ok',
    unknownRevisions: [],
    introduced,
    resolved,
    persisting,
  };
}

export function serializeTemporalIntervalIndex(index: TemporalIntervalIndex): string {
  return JSON.stringify(index);
}

export function deserializeTemporalIntervalIndex(json: string): TemporalIntervalIndex | null {
  if (!json || typeof json !== 'string') return null;
  const trimmed = json.trim();
  if (!trimmed) return null;
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') return null;
    if (
      typeof parsed.minSeq !== 'number' ||
      typeof parsed.maxSeq !== 'number' ||
      !Array.isArray(parsed.commitSeqs) ||
      !Array.isArray(parsed.pairs) ||
      !parsed.compressedBitmaps ||
      typeof parsed.compressedBitmaps !== 'object' ||
      Array.isArray(parsed.compressedBitmaps)
    ) {
      return null;
    }

    const commitSeqs: number[] = [];
    for (const s of parsed.commitSeqs) {
      if (typeof s !== 'number' || !Number.isFinite(s)) return null;
      commitSeqs.push(s);
    }

    const pairs: TemporalPairIntervalRecord[] = [];
    for (const rawPair of parsed.pairs) {
      if (!rawPair || typeof rawPair !== 'object') return null;
      const p = rawPair as Record<string, unknown>;
      if (
        typeof p.entryId !== 'string' ||
        typeof p.targetId !== 'string' ||
        !Array.isArray(p.exposureIntervals)
      ) {
        return null;
      }
      const intervals: TemporalExposureInterval[] = [];
      for (const iv of p.exposureIntervals) {
        if (
          !Array.isArray(iv) ||
          iv.length !== 2 ||
          typeof iv[0] !== 'number' ||
          (iv[1] !== null && typeof iv[1] !== 'number')
        ) {
          return null;
        }
        intervals.push([iv[0], iv[1] as number | null]);
      }
      if (intervals.length === 0) return null;
      pairs.push({
        entryId: p.entryId,
        targetId: p.targetId,
        exposureIntervals: intervals,
        firstIntroducedSeq:
          typeof p.firstIntroducedSeq === 'number' ? p.firstIntroducedSeq : intervals[0][0],
        latestRegressionSeq:
          typeof p.latestRegressionSeq === 'number'
            ? p.latestRegressionSeq
            : intervals[intervals.length - 1][0],
        flappingEpisodes:
          typeof p.flappingEpisodes === 'number' ? p.flappingEpisodes : intervals.length,
        currentlyExposed:
          typeof p.currentlyExposed === 'boolean'
            ? p.currentlyExposed
            : intervals[intervals.length - 1][1] === null,
      });
    }

    const compressedBitmaps: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed.compressedBitmaps as Record<string, unknown>)) {
      if (typeof v !== 'string') return null;
      compressedBitmaps[k] = v;
    }

    let snapshotTopologyDigests: Record<number, string> | undefined;
    if (
      parsed.snapshotTopologyDigests &&
      typeof parsed.snapshotTopologyDigests === 'object' &&
      !Array.isArray(parsed.snapshotTopologyDigests)
    ) {
      snapshotTopologyDigests = {};
      for (const [k, v] of Object.entries(
        parsed.snapshotTopologyDigests as Record<string, unknown>
      )) {
        const seqNum = Number(k);
        if (!Number.isFinite(seqNum) || typeof v !== 'string') return null;
        snapshotTopologyDigests[seqNum] = v;
      }
    }

    return {
      ...(typeof parsed.schemaVersion === 'string' ? { schemaVersion: parsed.schemaVersion } : {}),
      ...(typeof parsed.compilerVersion === 'string'
        ? { compilerVersion: parsed.compilerVersion }
        : {}),
      ...(typeof parsed.ledgerDigest === 'string' ? { ledgerDigest: parsed.ledgerDigest } : {}),
      ...(snapshotTopologyDigests !== undefined ? { snapshotTopologyDigests } : {}),
      minSeq: parsed.minSeq,
      maxSeq: parsed.maxSeq,
      commitSeqs,
      pairs,
      compressedBitmaps,
      buildElapsedMs: typeof parsed.buildElapsedMs === 'number' ? parsed.buildElapsedMs : 0,
      indexSizeBytes:
        typeof parsed.indexSizeBytes === 'number' ? parsed.indexSizeBytes : utf8ByteLength(trimmed),
    };
  } catch {
    return null;
  }
}
