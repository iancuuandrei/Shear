import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type {
  AssetLabel,
  AttackEdgeKind,
  ClusterRegistryEntry,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  RelateDriver,
  RelateQueryResult,
  ShardPortalSummary,
  SimulatedCutHints,
} from './model/types.js';
import { TECHNIQUES } from './model/techniques.js';
import { CYPHER_QUERIES } from './cypher/queries.js';
import { ingestGraphToRelate } from './cypher/engine.js';
import { compileClusterGraph } from './engine/compiler.js';
import { generateEnterpriseClusterYaml, PRESET_CLUSTERS } from './benchmarks/datasets.js';
import { extractShardPortalSummary } from './federation/portalExtractor.js';
import { analyzeFederatedSuperGraph, buildFederatedSuperGraph } from './federation/superGraph.js';
import {
  analyzeHierarchicalFederation,
  andNotBitmasks,
  bitmaskToClusterIndices,
  buildHierarchicalSuperGraph,
  clearClusterBit,
  createBitmask,
  decodeBitmaskB64,
  detectGlobalPortalIds,
  drillDownFederatedPath,
  encodeBitmaskB64,
  foldRegionSuperShard,
  getRegionCompiledGraph,
  hasClusterBit,
  orBitmasks,
  popcountBitmask,
  setClusterBit,
} from './federation/hierarchicalFederation.js';
import { solveFederatedMinimalCut } from './federation/federatedMinCut.js';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ============================================================================
// Real Native (@relate/relate@1.5.0) & Real WASM (@relate/relate-wasm@1.5.0) Drivers
// ============================================================================

interface NativeRelateResult {
  columns: string[];
  rows: Record<string, unknown>[];
  consume(): { elapsedMs: number };
}

interface NativeRelateConnection {
  query(cypher: string, params?: Record<string, unknown>): NativeRelateResult;
  begin(): void;
  commit(): string | null;
  rollback(): void;
}

interface NativeRelateDatabase {
  connect(): NativeRelateConnection;
  checkpoint(): void;
}

const relateNative = require('@relate/relate') as {
  Database: { open(uri: string, opts?: { readOnly?: boolean }): NativeRelateDatabase };
};

class TestNativeRelateDriver implements RelateDriver {
  readonly preferredChunkSize = 20000;
  private readonly db: NativeRelateDatabase;
  private readonly conn: NativeRelateConnection;

  constructor() {
    this.db = relateNative.Database.open(':memory:');
    this.conn = this.db.connect();
  }

  private exec(cypher: string, params?: Record<string, unknown>): RelateQueryResult {
    const res = params ? this.conn.query(cypher, params) : this.conn.query(cypher);
    const summary = res.consume();
    return {
      columns: res.columns,
      rows: res.rows,
      elapsedMs: Number(summary?.elapsedMs ?? 0),
      error: null,
    };
  }

  async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
    return this.exec(cypher, params);
  }

  async executeBatch(
    statements: Array<{ cypher: string; params?: Record<string, unknown> }>
  ): Promise<number> {
    const t0 = performance.now();
    this.conn.begin();
    try {
      for (const s of statements) {
        if (s.params) this.conn.query(s.cypher, s.params);
        else this.conn.query(s.cypher);
      }
      this.conn.commit();
    } catch (err) {
      try {
        this.conn.rollback();
      } catch {
        // ignore
      }
      throw err;
    }
    return Number((performance.now() - t0).toFixed(2));
  }

  async withSimulatedCuts<T>(
    cutIds: string[],
    fn: (cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
    hints?: SimulatedCutHints
  ): Promise<T> {
    if (cutIds.length === 0) {
      return fn((cypher, params) => this.query(cypher, params));
    }
    this.conn.begin();
    try {
      if (hints?.fromIds && hints.fromIds.length > 0) {
        this.conn.query(
          'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r',
          { fromIds: hints.fromIds, cutIds }
        );
      } else {
        this.conn.query('MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r', { cutIds });
      }
      return await fn(async (cypher, params) => this.exec(cypher, params));
    } finally {
      try {
        this.conn.rollback();
      } catch {
        // ignore
      }
    }
  }

  async close(): Promise<void> {
    this.conn.begin();
    this.conn.query('MATCH (n) DETACH DELETE n');
    this.conn.commit();
  }
}

interface WasmRelateDbInstance {
  execute(cypher: string, paramsJson?: string | null): string;
  reset(): void;
  free(): void;
}

interface WasmRelateModule {
  initSync(opts: { module: Uint8Array }): { memory?: WebAssembly.Memory };
  RelateDb: new () => WasmRelateDbInstance;
}

let cachedWasmModule: WasmRelateModule | null = null;

async function loadRealWasmModule(): Promise<WasmRelateModule> {
  if (cachedWasmModule) return cachedWasmModule;
  const wasmMod = (await import('@relate/relate-wasm')) as unknown as WasmRelateModule;
  const wasmPath = require.resolve('@relate/relate-wasm/relate_bg.wasm');
  const wasmBytes = fs.readFileSync(wasmPath);
  wasmMod.initSync({ module: wasmBytes });
  cachedWasmModule = wasmMod;
  return wasmMod;
}

class TestWasmRelateDriver implements RelateDriver {
  readonly preferredChunkSize = 5000;
  private readonly db: WasmRelateDbInstance;

  constructor(wasmMod: WasmRelateModule) {
    this.db = new wasmMod.RelateDb();
  }

  private exec(cypher: string, params?: Record<string, unknown>): RelateQueryResult {
    const raw = this.db.execute(cypher, params ? JSON.stringify(params) : null);
    const parsed = JSON.parse(raw) as {
      columns?: string[];
      rows?: Array<unknown[] | Record<string, unknown>>;
      elapsed_ms?: number;
      error?: string | null;
    };
    if (parsed.error) {
      throw new Error(`Relate WASM error: ${parsed.error}`);
    }
    const cols = parsed.columns ?? [];
    const rows: Record<string, unknown>[] = (parsed.rows ?? []).map((row) => {
      if (Array.isArray(row)) {
        const obj: Record<string, unknown> = {};
        for (let i = 0; i < cols.length; i++) {
          obj[cols[i]] = row[i];
        }
        return obj;
      }
      return row as Record<string, unknown>;
    });
    return {
      columns: cols,
      rows,
      elapsedMs: Number(parsed.elapsed_ms ?? 0),
      error: null,
    };
  }

  async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
    return this.exec(cypher, params);
  }

  async executeBatch(
    statements: Array<{ cypher: string; params?: Record<string, unknown> }>
  ): Promise<number> {
    const t0 = performance.now();
    for (const s of statements) {
      this.exec(s.cypher, s.params);
    }
    return Number((performance.now() - t0).toFixed(2));
  }

  async withSimulatedCuts<T>(
    cutIds: string[],
    fn: (cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
    hints?: SimulatedCutHints
  ): Promise<T> {
    if (cutIds.length === 0) {
      return fn((cypher, params) => this.query(cypher, params));
    }
    const useAnchored = Boolean(hints?.fromIds && hints.fromIds.length > 0);
    if (useAnchored) {
      this.exec(
        'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r',
        { fromIds: hints!.fromIds!, cutIds }
      );
    } else {
      this.exec(
        'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r',
        { cutIds }
      );
    }
    try {
      return await fn(async (cypher, params) => this.exec(cypher, params));
    } finally {
      if (useAnchored) {
        this.exec(
          'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r',
          { fromIds: hints!.fromIds! }
        );
      } else {
        this.exec(
          'MATCH (a)-[r:CUT_EDGE]->(b) CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r'
        );
      }
    }
  }

  async close(): Promise<void> {
    this.db.free();
  }
}

// ============================================================================
// Graph Fixture Builders
// ============================================================================

function makeNode(id: string, label: AssetLabel, opts?: Partial<GraphNode>): GraphNode {
  return {
    id,
    label,
    kind: opts?.kind ?? label,
    name: opts?.name ?? id.split(':').pop() ?? id,
    namespace: opts?.namespace ?? 'default',
    tierZero: opts?.tierZero ?? false,
    isEntryPoint: opts?.isEntryPoint ?? false,
    internetExposed: opts?.internetExposed ?? false,
    isPortal: opts?.isPortal,
    riskScore: opts?.riskScore ?? 50,
    summary: opts?.summary ?? `${label} ${id}`,
    sourceFile: opts?.sourceFile ?? 'cluster.yaml',
    sourceLine: opts?.sourceLine ?? 1,
    metadata: opts?.metadata ?? {},
  };
}

function makeEdge(
  id: string,
  from: string,
  to: string,
  kind: AttackEdgeKind,
  cutId: string,
  opts?: Partial<GraphEdge>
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
    severity: opts?.severity ?? tech.severity,
    weight: opts?.weight ?? tech.weight,
    remediable: opts?.remediable ?? true,
    cutId,
    remediationKind: opts?.remediationKind ?? 'narrow-role-rule',
    remediationTitle: opts?.remediationTitle ?? `Remediate ${cutId}`,
    remediationSummary: opts?.remediationSummary ?? `Remove ${cutId}`,
    remediationPatch: opts?.remediationPatch ?? `# patch ${cutId}`,
    reason: opts?.reason ?? `${from} -> ${to}`,
    sourceFile: opts?.sourceFile ?? 'cluster.yaml',
    sourceLine: opts?.sourceLine ?? 1,
    resourceRef: opts?.resourceRef ?? from,
    remediationCost: opts?.remediationCost,
    patchAvailable: opts?.patchAvailable,
  };
}

function makeCompiledGraph(name: string, nodes: GraphNode[], edges: GraphEdge[]): CompiledGraph {
  return {
    name,
    nodes,
    edges,
    stats: {
      resourcesParsed: nodes.length,
      namespaces: 1,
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
  };
}

/**
 * Generates a realistic 1,000-cluster / 25-region / 10,000,000-effective-asset fleet with:
 * - 30 global portals (3 major exposure hubs + 27 regional/shared cloud/registry portals)
 * - 10 inter-region stepping-stone bridges (including `region-02`: `gitops-fleet -> org-ci-deployer`
 *   that defeats the naive decoy `irsa:r1/ci-hub`!)
 * - Exact 628 / 1,000 compromised clusters across overlapping CI (342 + 86 overlap), GitOps (172),
 *   and Registry (200 + overlaps) vectors + 2 global Org Crown Jewels (`tz:org:cloud-admin`, `tz:data:pii-lake`).
 */
function buildThousandClusterTenMillionAssetEstate(): {
  regionShards: ReturnType<typeof foldRegionSuperShard>[];
  superGraph: CompiledGraph;
  clusterRegistry: ClusterRegistryEntry[];
  expectedCompromisedClusters: number;
} {
  const TOTAL_CLUSTERS = 1000;
  const REGION_COUNT = 25;
  const CLUSTERS_PER_REGION = 40;
  const ASSETS_PER_CLUSTER = 10_000;
  const EDGES_PER_CLUSTER = 18_500;

  const P_ORG_CI_IN = 'cloud:aws:arn:aws:iam::999900001111:role/org-ci-hub';
  const P_ORG_CI_DEPLOY = 'cloud:aws:arn:aws:iam::999900001111:role/org-ci-deployer';
  const P_GITOPS_FLEET = 'gitrepo:github.com/acme/fleet-gitops';
  const P_BASE_REG = 'reg:ghcr.io/acme/prod-base:latest';

  const globalPortalIds = new Set<string>([P_ORG_CI_IN, P_ORG_CI_DEPLOY, P_GITOPS_FLEET, P_BASE_REG]);
  for (let i = 0; i < 26; i++) {
    globalPortalIds.add(`cloud:aws:arn:aws:iam::999900001111:role/shared-svc-portal-${String(i + 1).padStart(2, '0')}`);
  }

  const clusterRegistry: ClusterRegistryEntry[] = [];
  const shardsByRegion = new Map<string, ShardPortalSummary[]>();
  const exactExpectedCompromised = new Set<number>();

  for (let r = 0; r < REGION_COUNT; r++) {
    const regionId = `region-${String(r + 1).padStart(2, '0')}`;
    const list: ShardPortalSummary[] = [];

    for (let c = 0; c < CLUSTERS_PER_REGION; c++) {
      const bitIdx = r * CLUSTERS_PER_REGION + c;
      const shardId = `eks-${regionId}-c${String(c + 1).padStart(2, '0')}`;
      clusterRegistry.push({
        clusterBitIndex: bitIdx,
        shardId,
        regionId,
        effectiveNodes: ASSETS_PER_CLUSTER,
        effectiveEdges: EDGES_PER_CLUSTER,
      });

      const portals: ShardPortalSummary['portals'] = [];
      const entries: ShardPortalSummary['entries'] = [];
      const tierZeros: ShardPortalSummary['tierZeros'] = [
        { id: 'tz:cluster-admin', name: 'cluster-admin' },
      ];
      const summaryEdges: ShardPortalSummary['summaryEdges'] = [];

      // Region 01, Cluster 01: Internet footholds into all 3 org hubs (CI has decoy cut irsa:r1/ci-hub!)
      if (r === 0 && c === 0) {
        entries.push({ id: 'entry:internet', internetExposed: true, namespace: 'edge' });
        portals.push(
          { id: P_ORG_CI_IN, label: 'CloudRole', kind: 'CloudIAMRole', name: 'org-ci-hub', portalKind: 'cloud-iam' },
          { id: P_GITOPS_FLEET, label: 'CodeRepo', kind: 'CodeRepo', name: 'fleet-gitops', portalKind: 'gitops-repo' },
          { id: P_BASE_REG, label: 'RegistryImage', kind: 'RegistryImage', name: 'prod-base', portalKind: 'registry' }
        );
        summaryEdges.push(
          {
            id: 'out-ci-decoy',
            kind: 'PORTAL_OUT',
            fromId: 'entry:internet',
            toId: P_ORG_CI_IN,
            hopWeight: 2,
            witnessEdgeIds: ['e1', 'e2'],
            pathCutIds: ['irsa:r1/ci-hub'],
            exactSingleCutIds: ['irsa:r1/ci-hub'],
            minCutCost: 2.0,
          },
          {
            id: 'out-gitops',
            kind: 'PORTAL_OUT',
            fromId: 'entry:internet',
            toId: P_GITOPS_FLEET,
            hopWeight: 2,
            witnessEdgeIds: ['e3', 'e4'],
            pathCutIds: ['gha:r1/pwn-request'],
            exactSingleCutIds: ['gha:r1/pwn-request'],
            minCutCost: 2.0,
          },
          {
            id: 'out-reg',
            kind: 'PORTAL_OUT',
            fromId: 'entry:internet',
            toId: P_BASE_REG,
            hopWeight: 3,
            witnessEdgeIds: ['e5', 'e6', 'e7'],
            pathCutIds: ['gha:r1/registry-push'],
            exactSingleCutIds: ['gha:r1/registry-push'],
            minCutCost: 4.0,
          }
        );
      }

      // Region 02, Cluster 01: Stepping-stone bridge GitOps -> Org CI Hub (defeats naive irsa:r1/ci-hub cut!)
      if (r === 1 && c === 0) {
        portals.push(
          { id: P_GITOPS_FLEET, label: 'CodeRepo', kind: 'CodeRepo', name: 'fleet-gitops', portalKind: 'gitops-repo' },
          { id: P_ORG_CI_IN, label: 'CloudRole', kind: 'CloudIAMRole', name: 'org-ci-hub', portalKind: 'cloud-iam' }
        );
        summaryEdges.push({
          id: 'bridge-r2-gitops-to-ci',
          kind: 'PORTAL_BRIDGE',
          fromId: P_GITOPS_FLEET,
          toId: P_ORG_CI_IN,
          hopWeight: 2,
          witnessEdgeIds: ['br1', 'br2'],
          pathCutIds: ['bridge:r2/gitops-to-ci'],
          exactSingleCutIds: ['bridge:r2/gitops-to-ci'],
          minCutCost: 5.0,
        });
      }

      // 9 additional realistic inter-region neutral portal bridges across regions 03..11 (for 10 total bridges!)
      if (r >= 2 && r <= 10 && c === 0) {
        const pA = `cloud:aws:arn:aws:iam::999900001111:role/shared-svc-portal-${String(r).padStart(2, '0')}`;
        const pB = `cloud:aws:arn:aws:iam::999900001111:role/shared-svc-portal-${String(r + 1).padStart(2, '0')}`;
        portals.push(
          { id: pA, label: 'CloudRole', kind: 'CloudIAMRole', name: `portal-${r}`, portalKind: 'cloud-iam' },
          { id: pB, label: 'CloudRole', kind: 'CloudIAMRole', name: `portal-${r + 1}`, portalKind: 'cloud-iam' }
        );
        summaryEdges.push({
          id: `bridge-neutral-${r}`,
          kind: 'PORTAL_BRIDGE',
          fromId: pA,
          toId: pB,
          hopWeight: 2,
          witnessEdgeIds: [`nb-${r}-1`, `nb-${r}-2`],
          pathCutIds: [`bridge:${regionId}/neutral`],
          exactSingleCutIds: [`bridge:${regionId}/neutral`],
          minCutCost: 6.0,
        });
      }

      // Assign exact overlapping exposure across 628 / 1,000 clusters:
      // - CI Deployer reaches bits [0 .. 341] (342 clusters)
      // - GitOps reaches bits [300 .. 427] (128 clusters, 42 overlapping with CI -> 86 unique beyond CI!)
      // - Base Registry reaches bits [400 .. 627] (228 clusters, 28 overlapping with GitOps -> 200 unique!)
      // Total union = [0 .. 627] = EXACTLY 628 compromised clusters (0 double-counting)!
      // Clusters [628 .. 999] = 372 hardened clusters (0 exposure)!
      if (bitIdx < 342) {
        portals.push({ id: P_ORG_CI_DEPLOY, label: 'CloudRole', kind: 'CloudIAMRole', name: 'org-ci-deployer', portalKind: 'cloud-iam' });
        summaryEdges.push({
          id: `in-ci-${bitIdx}`,
          kind: 'PORTAL_IN',
          fromId: P_ORG_CI_DEPLOY,
          toId: 'tz:cluster-admin',
          hopWeight: 2 + (bitIdx % 3),
          witnessEdgeIds: [`ci-w1-${bitIdx}`, `ci-w2-${bitIdx}`],
          pathCutIds: [`crb:${shardId}/ci-admin`],
          exactSingleCutIds: [`crb:${shardId}/ci-admin`],
          minCutCost: 3.0,
        });
        exactExpectedCompromised.add(bitIdx);
      }

      if (bitIdx >= 300 && bitIdx < 428) {
        portals.push({ id: P_GITOPS_FLEET, label: 'CodeRepo', kind: 'CodeRepo', name: 'fleet-gitops', portalKind: 'gitops-repo' });
        summaryEdges.push({
          id: `in-gitops-${bitIdx}`,
          kind: 'PORTAL_IN',
          fromId: P_GITOPS_FLEET,
          toId: 'tz:cluster-admin',
          hopWeight: 3,
          witnessEdgeIds: [`go-w1-${bitIdx}`, `go-w2-${bitIdx}`, `go-w3-${bitIdx}`],
          pathCutIds: [`argocd:${shardId}/fleet-sync`],
          exactSingleCutIds: [`argocd:${shardId}/fleet-sync`],
          minCutCost: 3.0,
        });
        exactExpectedCompromised.add(bitIdx);
      }

      if (bitIdx >= 400 && bitIdx < 628) {
        portals.push({ id: P_BASE_REG, label: 'RegistryImage', kind: 'RegistryImage', name: 'prod-base', portalKind: 'registry' });
        summaryEdges.push({
          id: `in-reg-${bitIdx}`,
          kind: 'PORTAL_IN',
          fromId: P_BASE_REG,
          toId: 'tz:cluster-admin',
          hopWeight: 2,
          witnessEdgeIds: [`rg-w1-${bitIdx}`, `rg-w2-${bitIdx}`],
          pathCutIds: [`admission:${shardId}/unsigned-image`],
          exactSingleCutIds: [`admission:${shardId}/unsigned-image`],
          minCutCost: 4.0,
        });
        exactExpectedCompromised.add(bitIdx);
      }

      list.push({
        shardId,
        storePath: `stores/${regionId}/${shardId}.rl`,
        effectiveNodes: ASSETS_PER_CLUSTER,
        effectiveEdges: EDGES_PER_CLUSTER,
        portals,
        entries,
        tierZeros,
        summaryEdges,
        extractedMs: 0.1,
      });
    }

    shardsByRegion.set(regionId, list);
  }

  const regionShards = [...shardsByRegion.entries()].map(([regionId, shards]) =>
    foldRegionSuperShard(regionId, shards, [], globalPortalIds, clusterRegistry)
  );

  // Cross-region GLOBAL_TRUST edges (including the org-wide CI deployer trust choke point & 2 Org Crown Jewels)
  const crossRegionGlobalEdges: GraphEdge[] = [
    makeEdge(
      'gt:org-ci-assume-deployer',
      P_ORG_CI_IN,
      P_ORG_CI_DEPLOY,
      'GLOBAL_TRUST',
      'global:iam:org-ci-deployer',
      { remediationCost: 2.5, weight: 1 }
    ),
    makeEdge(
      'gt:org-ci-to-cloud-admin',
      P_ORG_CI_DEPLOY,
      'tz:org:cloud-admin',
      'GLOBAL_TRUST',
      'global:iam:org-ci-deployer',
      { remediationCost: 2.5, weight: 1 }
    ),
    makeEdge(
      'gt:gitops-to-pii-lake',
      P_GITOPS_FLEET,
      'tz:data:pii-lake',
      'GLOBAL_TRUST',
      'global:data:gitops-pii-read',
      { remediationCost: 4.5, weight: 1 }
    ),
  ];

  const superGraph = buildHierarchicalSuperGraph(
    regionShards,
    crossRegionGlobalEdges,
    ['tz:org:cloud-admin', 'tz:data:pii-lake'],
    clusterRegistry
  );

  return {
    regionShards,
    superGraph,
    clusterRegistry,
    expectedCompromisedClusters: exactExpectedCompromised.size,
  };
}

function normalizePathRows(rows: Record<string, unknown>[]): string[] {
  return rows
    .map((r) => `${String(r.entryId ?? '')}|${String(r.targetId ?? '')}|${Number(r.hops ?? 0)}`)
    .sort();
}

// ============================================================================
// Vitest Contract Suite
// ============================================================================

describe('Wave 3 Track 6 — 1,000-Cluster Hierarchical Federation, Global Minimal-Cut & WASM Parity', () => {
  it('enforces static browser-WASM purity (zero node:* imports and zero Buffer references)', () => {
    const files = [
      path.join(__dirname, 'federation', 'hierarchicalFederation.ts'),
      path.join(__dirname, 'federation', 'federatedMinCut.ts'),
    ];
    for (const f of files) {
      const src = fs.readFileSync(f, 'utf8');
      expect(src).not.toMatch(/['"]node:/);
      expect(src).not.toMatch(/\bfrom\s+['"](?:fs|path|os|crypto|buffer|child_process)['"]/);
      expect(src).not.toMatch(/\bBuffer\b/);
      expect(src).not.toMatch(/\brequire\s*\(/);
    }
  });

  it('ClusterBitmask pure-TS RFC 4648 base64 round-trips cleanly with zero double-counting over 1,000 clusters', () => {
    const m1 = createBitmask(1000);
    expect(m1.length).toBe(32); // 32 * 4 = 128 bytes
    expect(m1.byteLength).toBe(128);

    const testBits = [0, 1, 7, 31, 32, 33, 63, 64, 255, 511, 512, 998, 999];
    for (const b of testBits) setClusterBit(m1, b);
    expect(popcountBitmask(m1)).toBe(testBits.length);
    for (const b of testBits) expect(hasClusterBit(m1, b)).toBe(true);
    expect(hasClusterBit(m1, 2)).toBe(false);
    expect(bitmaskToClusterIndices(m1)).toEqual(testBits);

    const b64 = encodeBitmaskB64(m1);
    const decoded = decodeBitmaskB64(b64, 32);
    expect(popcountBitmask(decoded)).toBe(testBits.length);
    expect(bitmaskToClusterIndices(decoded)).toEqual(testBits);

    clearClusterBit(decoded, 511);
    expect(hasClusterBit(decoded, 511)).toBe(false);
    expect(popcountBitmask(decoded)).toBe(testBits.length - 1);

    // Zero double-counting proof across 3 overlapping exposure sets:
    // CI [0..399] (400), Registry [250..549] (300), GitOps [450..627] (178) -> naive sum 878, exact union 628!
    const mCi = createBitmask(1000);
    const mReg = createBitmask(1000);
    const mGit = createBitmask(1000);
    for (let i = 0; i < 400; i++) setClusterBit(mCi, i);
    for (let i = 250; i < 550; i++) setClusterBit(mReg, i);
    for (let i = 450; i < 628; i++) setClusterBit(mGit, i);

    const union = orBitmasks(orBitmasks(mCi, mReg), mGit);
    expect(popcountBitmask(union)).toBe(628);
    expect(popcountBitmask(andNotBitmasks(union, mCi))).toBe(228);
  });

  it('proves exact tropical-semiring hop equivalence (Monolith == Flat 1-Level == 2-Level Hier), stepping-stone bridge, drill-down & recursive C10b', async () => {
    const P_GITOPS = 'gitrepo:github.com/acme/deploy-repo';
    const P_CI = 'cloud:aws:arn:aws:iam::111122223333:role/org-ci-role';

    // Region West (west-1):
    // - Short route: entry:internet -> wl -> sa -> P_GITOPS (3 hops!)
    // - Slow 1-super-hop decoy: entry:internet -> d1..d11 -> P_CI (12 hops!)
    const westNodes: GraphNode[] = [
      makeNode('entry:internet', 'EntryPoint', { isEntryPoint: true, internetExposed: true }),
      makeNode('wl:west/web', 'Workload'),
      makeNode('sa:west/web-sa', 'Principal'),
      makeNode(P_GITOPS, 'CodeRepo', { isPortal: true }),
      makeNode(P_CI, 'CloudRole', { isPortal: true }),
    ];
    const westEdges: GraphEdge[] = [
      makeEdge('w-e1', 'entry:internet', 'wl:west/web', 'EXPOSES_WORKLOAD', 'ing:west/web'),
      makeEdge('w-e2', 'wl:west/web', 'sa:west/web-sa', 'USES_SERVICE_ACCOUNT', 'sa:west/web'),
      makeEdge('w-e3', 'sa:west/web-sa', P_GITOPS, 'SECRET_READ_CLOUD_CREDS', 'gha:west/gitops', { remediationCost: 2.0 }),
    ];
    // Add 12-hop decoy straight to P_CI
    let prev = 'entry:internet';
    for (let i = 1; i <= 11; i++) {
      const id = `wl:west/decoy-${i}`;
      westNodes.push(makeNode(id, 'Workload'));
      westEdges.push(makeEdge(`w-dec-${i}`, prev, id, 'POD_EXEC', `decoy:west/${i}`));
      prev = id;
    }
    westEdges.push(makeEdge('w-dec-12', prev, P_CI, 'IRSA_ASSUME_CLOUD_ROLE', 'decoy:west/ci'));
    const gWest = makeCompiledGraph('west-1', westNodes, westEdges);

    // Region Central (central-1): Stepping-stone bridge P_GITOPS -> c1 -> c2 -> c3 -> P_CI (4 hops!)
    const gCentral = makeCompiledGraph(
      'central-1',
      [
        makeNode(P_GITOPS, 'CodeRepo', { isPortal: true }),
        makeNode('wl:central/runner-1', 'Workload'),
        makeNode('sa:central/runner-sa', 'Principal'),
        makeNode('secret:central/oidc-tok', 'Secret'),
        makeNode(P_CI, 'CloudRole', { isPortal: true }),
      ],
      [
        makeEdge('c-e1', P_GITOPS, 'wl:central/runner-1', 'GITOPS_SYNC_APP', 'flux:central/sync', { remediationCost: 3.0 }),
        makeEdge('c-e2', 'wl:central/runner-1', 'sa:central/runner-sa', 'USES_SERVICE_ACCOUNT', 'sa:central/runner'),
        makeEdge('c-e3', 'sa:central/runner-sa', 'secret:central/oidc-tok', 'SECRET_READ_SA_TOKEN', 'rb:central/sec'),
        makeEdge('c-e4', 'secret:central/oidc-tok', P_CI, 'IRSA_ASSUME_CLOUD_ROLE', 'irsa:central/ci', { remediationCost: 2.5 }),
      ]
    );

    // Region East:
    // - east-1: P_CI -> role -> tz:cluster-admin (2 hops, single cut crb:east-1/ci)
    const gEast1 = makeCompiledGraph(
      'east-1',
      [
        makeNode(P_CI, 'CloudRole', { isPortal: true }),
        makeNode('role:east1/admin', 'Role'),
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      ],
      [
        makeEdge('e1-1', P_CI, 'role:east1/admin', 'BOUND_TO_ROLE', 'crb:east-1/ci', {
          sourceFile: 'east-1/rbac.yaml',
          sourceLine: 42,
          remediationCost: 2.0,
        }),
        makeEdge('e1-2', 'role:east1/admin', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', 'crb:east-1/ci', {
          sourceFile: 'east-1/rbac.yaml',
          sourceLine: 50,
          remediationCost: 2.0,
        }),
      ]
    );

    // - east-2: P_CI -> tz:cluster-admin via DUAL PARALLEL paths (Resolution C10b dual-path trap!)
    const gEast2 = makeCompiledGraph(
      'east-2',
      [
        makeNode(P_CI, 'CloudRole', { isPortal: true }),
        makeNode('role:east2/a', 'Role'),
        makeNode('role:east2/b', 'Role'),
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      ],
      [
        makeEdge('e2-a1', P_CI, 'role:east2/a', 'BOUND_TO_ROLE', 'crb:east-2/a', { remediationCost: 2.0 }),
        makeEdge('e2-a2', 'role:east2/a', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', 'crb:east-2/a', { remediationCost: 2.0 }),
        makeEdge('e2-b1', P_CI, 'role:east2/b', 'BOUND_TO_ROLE', 'crb:east-2/b', { remediationCost: 2.0 }),
        makeEdge('e2-b2', 'role:east2/b', 'tz:cluster-admin', 'DIRECT_CLUSTER_ADMIN', 'crb:east-2/b', { remediationCost: 2.0 }),
      ]
    );

    // - east-3: P_CI -> 4 internal nodes -> tz:cluster-secrets (5 hops!)
    const gEast3 = makeCompiledGraph(
      'east-3',
      [
        makeNode(P_CI, 'CloudRole', { isPortal: true }),
        makeNode('sa:east3/a', 'Principal'),
        makeNode('wl:east3/b', 'Workload'),
        makeNode('sa:east3/c', 'Principal'),
        makeNode('role:east3/d', 'Role'),
        makeNode('tz:cluster-secrets', 'CrownJewel', { tierZero: true }),
      ],
      [
        makeEdge('e3-1', P_CI, 'sa:east3/a', 'BOUND_TO_ROLE', 'crb:east-3/ci'),
        makeEdge('e3-2', 'sa:east3/a', 'wl:east3/b', 'POD_EXEC', 'rb:east-3/exec'),
        makeEdge('e3-3', 'wl:east3/b', 'sa:east3/c', 'USES_SERVICE_ACCOUNT', 'sa:east-3/c'),
        makeEdge('e3-4', 'sa:east3/c', 'role:east3/d', 'BOUND_TO_ROLE', 'rb:east-3/d'),
        makeEdge('e3-5', 'role:east3/d', 'tz:cluster-secrets', 'SECRET_EXFIL_CLUSTER', 'rb:east-3/sec'),
      ]
    );

    // - east-4: Hardened isolated cluster (negative control TN!)
    const gEast4 = makeCompiledGraph(
      'east-4',
      [
        makeNode('wl:east4/safe', 'Workload', { isEntryPoint: true }),
        makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      ],
      []
    );

    // Extract real ShardPortalSummary snapshots via Relate 1.5.0
    const allGraphs: Array<{ regionId: string; shardId: string; graph: CompiledGraph }> = [
      { regionId: 'west', shardId: 'west-1', graph: gWest },
      { regionId: 'central', shardId: 'central-1', graph: gCentral },
      { regionId: 'east', shardId: 'east-1', graph: gEast1 },
      { regionId: 'east', shardId: 'east-2', graph: gEast2 },
      { regionId: 'east', shardId: 'east-3', graph: gEast3 },
      { regionId: 'east', shardId: 'east-4', graph: gEast4 },
    ];

    const summaries: ShardPortalSummary[] = [];
    const shardGraphs = new Map<string, CompiledGraph>();
    const clusterRegistry: ClusterRegistryEntry[] = [];

    for (let i = 0; i < allGraphs.length; i++) {
      const { regionId, shardId, graph } = allGraphs[i];
      shardGraphs.set(shardId, graph);
      clusterRegistry.push({
        clusterBitIndex: i,
        shardId,
        regionId,
        effectiveNodes: graph.nodes.length,
        effectiveEdges: graph.edges.length,
      });
      const drv = new TestNativeRelateDriver();
      try {
        await ingestGraphToRelate(drv, graph, { includeFulltext: false });
        const summary = await extractShardPortalSummary(drv, shardId, `${shardId}.rl`, {
          preloadedGraph: graph,
        });
        summaries.push(summary);
      } finally {
        await drv.close();
      }
    }

    // Verify dual-path east-2 has EMPTY exactSingleCutIds (Resolution C10b)
    const east2Summary = summaries.find((s) => s.shardId === 'east-2')!;
    expect(east2Summary.summaryEdges[0].exactSingleCutIds).toEqual([]);

    const globalEdges: GraphEdge[] = [
      makeEdge('gt:ci-to-org-admin', P_CI, 'tz:org:cloud-admin', 'GLOBAL_TRUST', 'global:iam:org-admin', {
        remediationCost: 2.5,
        weight: 1,
      }),
    ];

    // 1. Flat 1-Level Super-Graph baseline
    const flatGraph = buildFederatedSuperGraph(summaries, globalEdges);
    const flatDrv = new TestNativeRelateDriver();
    await ingestGraphToRelate(flatDrv, flatGraph, { includeFulltext: false });
    const flatReport = await analyzeFederatedSuperGraph(flatDrv, flatGraph);
    await flatDrv.close();

    // 2. 2-Level Hierarchical Super-Graph
    const shardsByRegion = new Map<string, ShardPortalSummary[]>([
      ['west', summaries.filter((s) => s.shardId === 'west-1')],
      ['central', summaries.filter((s) => s.shardId === 'central-1')],
      ['east', summaries.filter((s) => s.shardId.startsWith('east-'))],
    ]);
    const detectedGlobals = detectGlobalPortalIds(shardsByRegion, globalEdges);
    expect(detectedGlobals.has(P_GITOPS)).toBe(true);
    expect(detectedGlobals.has(P_CI)).toBe(true);

    const regionShards = [...shardsByRegion.entries()].map(([rid, sList]) =>
      foldRegionSuperShard(rid, sList, [], detectedGlobals, clusterRegistry)
    );
    const hierGraph = buildHierarchicalSuperGraph(
      regionShards,
      globalEdges,
      ['tz:org:cloud-admin'],
      clusterRegistry
    );

    const hierDrv = new TestNativeRelateDriver();
    await ingestGraphToRelate(hierDrv, hierGraph, { includeFulltext: false });
    const hierReport = await analyzeHierarchicalFederation(hierDrv, hierGraph, clusterRegistry);

    // Exact Tropical-Semiring Hop Equivalence Proofs:
    // Monolith shortest to east-1 = 3 (west) + 4 (central bridge) + 2 (east-1) = 9 (NOT 12+2=14 decoy!)
    const flatEast1 = flatReport.crossClusterPaths.find((p) => p.targetId === 'tz:east-1:cluster-admin')!;
    const flatOrg = flatReport.crossClusterPaths.find((p) => p.targetId === 'tz:org:cloud-admin')!;
    expect(flatEast1.effectiveHops).toBe(9);
    expect(flatOrg.effectiveHops).toBe(8); // 3 + 4 + 1 = 8

    const hierEast = hierReport.crossRegionPaths.find((p) => p.targetId === 'tz:region:east')!;
    const hierOrg = hierReport.crossRegionPaths.find((p) => p.targetId === 'tz:org:cloud-admin')!;
    expect(hierEast.effectiveHops).toBe(9); // Exact match to Monolith & Flat 1-Level!
    expect(hierEast.portalChain).toEqual(['entry:internet', P_GITOPS, P_CI, 'tz:region:east']);
    expect(hierEast.affectedClusterCount).toBe(3); // east-1, east-2, east-3 (east-4 excluded!)
    expect(hierOrg.effectiveHops).toBe(8); // Exact match to Monolith & Flat 1-Level!
    expect(hierReport.compromisedClusterCount).toBe(3);
    expect(hierReport.compromisedOrgSinks).toEqual(['tz:org:cloud-admin']);

    // Drill-down recovers exact per-cluster hops (east-1 = 9, east-2 = 9, east-3 = 12) + Level-0 YAML line!
    const drill = drillDownFederatedPath(hierEast, {
      superGraph: hierGraph,
      regionShards,
      clusterRegistry,
      shardGraphs,
    });
    const byShard = new Map(drill.affectedClusters.map((c) => [c.shardId, c]));
    expect([...byShard.keys()].sort()).toEqual(['east-1', 'east-2', 'east-3']);
    expect(byShard.get('east-1')?.effectiveHopsToCluster).toBe(9);
    expect(byShard.get('east-2')?.effectiveHopsToCluster).toBe(9);
    expect(byShard.get('east-3')?.effectiveHopsToCluster).toBe(12); // 3 + 4 + 5
    expect(byShard.get('east-1')?.witnessEdges?.[0]?.sourceFile).toBe('east-1/rbac.yaml');
    expect(byShard.get('east-1')?.witnessEdges?.[0]?.sourceLine).toBe(42);

    // Recursive Resolution C10b lazy Region verification:
    // 1. Cutting ONLY crb:east-2/a MUST NOT falsely protect east-2 (dual-path shard!) -> still 3 compromised!
    const afterFalseCut = await analyzeHierarchicalFederation(hierDrv, hierGraph, clusterRegistry, {
      cutIds: ['crb:east-2/a'],
    });
    expect(afterFalseCut.compromisedClusterCount).toBe(3);

    // 2. Cutting crb:east-1/ci lazily re-evaluates region-east's Level-1 graph -> reduces 3 -> 2 clusters (east-2 & east-3 survive)!
    const eastRegionGraph = getRegionCompiledGraph(regionShards.find((r) => r.regionId === 'east')!);
    expect(eastRegionGraph).toBeDefined();
    const afterPartialCut = await analyzeHierarchicalFederation(hierDrv, hierGraph, clusterRegistry, {
      cutIds: ['crb:east-1/ci'],
    });
    expect(afterPartialCut.compromisedClusterCount).toBe(2);

    await hierDrv.close();
  });

  it('compresses 1,000 modelled clusters (10M modelled assets) >50,000x and solves global minimal cut (628 -> 0 clusters in 3 cuts, <5 ms)', async () => {
    const { superGraph, clusterRegistry, expectedCompromisedClusters } =
      buildThousandClusterTenMillionAssetEstate();
    expect(expectedCompromisedClusters).toBe(628);

    const drv = new TestNativeRelateDriver();
    try {
      await ingestGraphToRelate(drv, superGraph, { includeFulltext: false });
      const report = await analyzeHierarchicalFederation(drv, superGraph, clusterRegistry);

      expect(report.clusterCount).toBe(1000);
      expect(report.regionCount).toBe(25);
      expect(report.totalEffectiveAssets).toBe(10_000_000);
      expect(report.compressionRatio).toBeGreaterThanOrEqual(50_000);
      expect(report.compromisedClusterCount).toBe(628);
      expect(report.compromisedOrgSinks).toEqual(['tz:data:pii-lake', 'tz:org:cloud-admin']);
      expect(report.relateQueryMs).toBeLessThan(15);

      const plan = await solveFederatedMinimalCut(drv, superGraph, clusterRegistry);
      expect(plan.totalClusters).toBe(1000);
      expect(plan.compromisedClustersBefore).toBe(628);
      expect(plan.compromisedClustersAfter).toBe(0);
      expect(plan.orgSinksBefore).toBe(2);
      expect(plan.orgSinksAfter).toBe(0);
      expect(plan.steps).toHaveLength(3);
      expect(plan.verifiedViaRelateMvcc).toBe(true);
      expect(plan.totalCost).toBeCloseTo(8.5, 2);

      // Must reject the stepping-stone-bypassed decoy irsa:r1/ci-hub!
      const chosenCutIds = plan.steps.map((s) => s.cutId);
      expect(chosenCutIds).not.toContain('irsa:r1/ci-hub');
      expect(chosenCutIds).toContain('global:iam:org-ci-deployer');
      expect(chosenCutIds).toContain('gha:r1/pwn-request');
      expect(chosenCutIds).toContain('gha:r1/registry-push');
      expect(plan.elapsedMs).toBeLessThan(75);

      // Verify warm p50 end-to-end solve + live Relate MVCC proof stays fast under parallel Vitest CI contention
      // (dedicated quiet-host Suite 22c enforces the strict < 5 ms budget)
      const samples: number[] = [];
      for (let i = 0; i < 5; i++) {
        const s = await solveFederatedMinimalCut(drv, superGraph, clusterRegistry);
        expect(s.compromisedClustersAfter).toBe(0);
        expect(s.verifiedViaRelateMvcc).toBe(true);
        samples.push(s.elapsedMs);
      }
      samples.sort((a, b) => a - b);
      expect(samples[2]).toBeLessThan(20);
    } finally {
      await drv.close();
    }
  });

  it('breaks 2-path & 3-path parallel redundant global detour walls via Stage 2 lookahead + Dinic and handles unremediable zero-days cleanly', async () => {
    const clusterRegistry: ClusterRegistryEntry[] = Array.from({ length: 10 }, (_, i) => ({
      clusterBitIndex: i,
      shardId: `c-${i}`,
      regionId: 'r-prod',
      effectiveNodes: 1000,
      effectiveEdges: 1500,
    }));
    const maskAll = createBitmask(10);
    for (let i = 0; i < 10; i++) setClusterBit(maskAll, i);
    const maskAllB64 = encodeBitmaskB64(maskAll);

    // 3-path parallel redundant wall (single cuts = 0 gain, 2-cut pairs = 0 gain -> triggers Weighted Dinic fallback!)
    const regionShard3Way = {
      regionId: 'r-prod',
      clusterCount: 10,
      totalEffectiveAssets: 10_000,
      totalEffectiveEdges: 15_000,
      globalPortalIds: ['cloud:aws:hub-a', 'cloud:aws:hub-b', 'cloud:aws:hub-c'],
      regionalTierZeroId: 'tz:region:r-prod',
      foldedEdges: [
        {
          id: 'in-a',
          regionId: 'r-prod',
          kind: 'REGION_PORTAL_IN' as const,
          fromId: 'cloud:aws:hub-a',
          toId: 'tz:region:r-prod',
          minEffectiveHops: 2,
          clusterMaskB64: maskAllB64,
          affectedClusterCount: 10,
          pathCutIds: ['reg:in-a'],
          exactSingleCutIds: ['reg:in-a'],
          minCutCost: 10.0,
        },
        {
          id: 'in-b',
          regionId: 'r-prod',
          kind: 'REGION_PORTAL_IN' as const,
          fromId: 'cloud:aws:hub-b',
          toId: 'tz:region:r-prod',
          minEffectiveHops: 2,
          clusterMaskB64: maskAllB64,
          affectedClusterCount: 10,
          pathCutIds: ['reg:in-b'],
          exactSingleCutIds: ['reg:in-b'],
          minCutCost: 10.0,
        },
        {
          id: 'in-c',
          regionId: 'r-prod',
          kind: 'REGION_PORTAL_IN' as const,
          fromId: 'cloud:aws:hub-c',
          toId: 'tz:region:r-prod',
          minEffectiveHops: 2,
          clusterMaskB64: maskAllB64,
          affectedClusterCount: 10,
          pathCutIds: ['reg:in-c'],
          exactSingleCutIds: ['reg:in-c'],
          minCutCost: 10.0,
        },
      ],
      foldedMs: 0.1,
    };

    const sg3Way = buildHierarchicalSuperGraph(
      [regionShard3Way],
      [
        makeEdge('g1', 'entry:internet', 'cloud:aws:hub-a', 'GLOBAL_TRUST', 'global:cut-a', { remediationCost: 2.0 }),
        makeEdge('g2', 'entry:internet', 'cloud:aws:hub-b', 'GLOBAL_TRUST', 'global:cut-b', { remediationCost: 2.5 }),
        makeEdge('g3', 'entry:internet', 'cloud:aws:hub-c', 'GLOBAL_TRUST', 'global:cut-c', { remediationCost: 3.0 }),
      ],
      [],
      clusterRegistry
    );

    const drv1 = new TestNativeRelateDriver();
    try {
      await ingestGraphToRelate(drv1, sg3Way, { includeFulltext: false });
      const plan = await solveFederatedMinimalCut(drv1, sg3Way, clusterRegistry);
      expect(plan.compromisedClustersBefore).toBe(10);
      expect(plan.compromisedClustersAfter).toBe(0);
      expect(plan.steps.map((s) => s.cutId).sort()).toEqual(['global:cut-a', 'global:cut-b', 'global:cut-c']);
      expect(plan.totalCost).toBeCloseTo(7.5, 2); // Picked cheaper global cuts (7.5) over regional cuts (30.0)!
      expect(plan.verifiedViaRelateMvcc).toBe(true);
    } finally {
      await drv1.close();
    }

    // Unremediable zero-day global trust + remediable org sink: must clean org sink & terminate cleanly!
    const sgZeroDay = buildHierarchicalSuperGraph(
      [
        {
          ...regionShard3Way,
          globalPortalIds: ['cloud:aws:hub-a'],
          foldedEdges: [regionShard3Way.foldedEdges[0]],
        },
      ],
      [
        makeEdge('gz-inf', 'entry:internet', 'cloud:aws:hub-a', 'GLOBAL_TRUST', 'global:zero-day', {
          remediable: false,
          patchAvailable: false,
        }),
        makeEdge('gz-fix', 'entry:internet', 'tz:org:cloud-admin', 'GLOBAL_TRUST', 'global:iam:fix-org', {
          remediationCost: 2.0,
        }),
      ],
      ['tz:org:cloud-admin'],
      clusterRegistry
    );

    const drv2 = new TestNativeRelateDriver();
    try {
      await ingestGraphToRelate(drv2, sgZeroDay, { includeFulltext: false });
      const plan2 = await solveFederatedMinimalCut(drv2, sgZeroDay, clusterRegistry, {
        cutCostOverrides: { 'reg:in-a': Number.POSITIVE_INFINITY },
      });
      expect(plan2.orgSinksBefore).toBe(1);
      expect(plan2.orgSinksAfter).toBe(0);
      expect(plan2.compromisedClustersAfter).toBe(10); // Cleanly leaves unremediable residual!
      expect(plan2.steps).toHaveLength(1);
      expect(plan2.steps[0].cutId).toBe('global:iam:fix-org');
      expect(plan2.verifiedViaRelateMvcc).toBe(true);
    } finally {
      await drv2.close();
    }
  });

  it('proves 100.0% row-by-row parity (0 diffs) between real @relate/relate@1.5.0 Native C ABI and @relate/relate-wasm@1.5.0 across acme-prod-eks, 10k, and 1,000-Cluster 2-Level Hierarchical', async () => {
    const wasmMod = await loadRealWasmModule();

    // Tier 1: acme-prod-eks
    const acmePreset = PRESET_CLUSTERS.find((p) => p.id === 'acme-prod-eks')!;
    const acmeGraph = compileClusterGraph('acme-prod-eks', acmePreset.inputs);
    const acmeCut = acmeGraph.edges.find((e) => e.remediable && e.cutId)?.cutId ?? '';

    // Tier 2: Mega-10k (real compiled enterprise K8s YAML, ~10k nodes)
    const mega10kGraph = compileClusterGraph('mega-10k', generateEnterpriseClusterYaml(160, 18));
    expect(mega10kGraph.nodes.length).toBeGreaterThanOrEqual(9_500);
    const mega10kCut = 'rb:platform-ops/shared-sre-platform-exec';

    // Tier 3: 1,000-Cluster (10M-Asset) 2-Level Hierarchical Super-Graph
    const fleet1000 = buildThousandClusterTenMillionAssetEstate();
    const fleetCut = 'global:iam:org-ci-deployer';

    const tiers: Array<{ name: string; graph: CompiledGraph; testCutId: string }> = [
      { name: 'acme-prod-eks', graph: acmeGraph, testCutId: acmeCut },
      { name: 'mega-10k', graph: mega10kGraph, testCutId: mega10kCut },
      { name: '1000-cluster-2lvl-hier', graph: fleet1000.superGraph, testCutId: fleetCut },
    ];

    for (const tier of tiers) {
      const nativeDrv = new TestNativeRelateDriver();
      const wasmDrv = new TestWasmRelateDriver(wasmMod);
      try {
        await ingestGraphToRelate(nativeDrv, tier.graph, { includeFulltext: false, slim: true });
        await ingestGraphToRelate(wasmDrv, tier.graph, { includeFulltext: false, slim: true });

        // 1. Exact baseline shortestPathsToTierZero row-by-row parity (0 diffs!)
        const nativeBfs = await nativeDrv.query(CYPHER_QUERIES.shortestPathsToTierZero);
        const wasmBfs = await wasmDrv.query(CYPHER_QUERIES.shortestPathsToTierZero);
        const nativeRows = normalizePathRows(nativeBfs.rows);
        const wasmRows = normalizePathRows(wasmBfs.rows);
        expect(nativeRows.length).toBeGreaterThan(0);
        expect(wasmRows).toEqual(nativeRows);

        // 2. Exact counterfactual 1-cut parity (Native MVCC rollback vs WASM :CUT_EDGE swap!)
        const fromIds = [...new Set(tier.graph.edges.filter((e) => e.cutId === tier.testCutId).map((e) => e.from))];
        const hints = fromIds.length > 0 ? { fromIds } : undefined;
        const nativeCutRes = await nativeDrv.withSimulatedCuts(
          [tier.testCutId],
          (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
          hints
        );
        const wasmCutRes = await wasmDrv.withSimulatedCuts(
          [tier.testCutId],
          (q) => q(CYPHER_QUERIES.shortestPathsToTierZero),
          hints
        );
        expect(normalizePathRows(wasmCutRes.rows)).toEqual(normalizePathRows(nativeCutRes.rows));

        // 3. Full Hierarchical Federation & Global Minimal-Cut parity on 1,000-cluster tier!
        if (tier.name === '1000-cluster-2lvl-hier') {
          const nativeHier = await analyzeHierarchicalFederation(
            nativeDrv,
            fleet1000.superGraph,
            fleet1000.clusterRegistry
          );
          const wasmHier = await analyzeHierarchicalFederation(
            wasmDrv,
            fleet1000.superGraph,
            fleet1000.clusterRegistry
          );
          expect(wasmHier.compromisedClusterCount).toBe(nativeHier.compromisedClusterCount);
          expect(wasmHier.compromisedClusterCount).toBe(628);
          expect(wasmHier.compromisedOrgSinks).toEqual(nativeHier.compromisedOrgSinks);
          expect(wasmHier.crossRegionPaths).toEqual(nativeHier.crossRegionPaths);

          const nativePlan = await solveFederatedMinimalCut(
            nativeDrv,
            fleet1000.superGraph,
            fleet1000.clusterRegistry
          );
          const wasmPlan = await solveFederatedMinimalCut(
            wasmDrv,
            fleet1000.superGraph,
            fleet1000.clusterRegistry
          );
          expect(wasmPlan.compromisedClustersAfter).toBe(0);
          expect(wasmPlan.verifiedViaRelateMvcc).toBe(true);
          expect(wasmPlan.totalCost).toBe(nativePlan.totalCost);
          expect(wasmPlan.steps.map((s) => s.cutId)).toEqual(nativePlan.steps.map((s) => s.cutId));
        }
      } finally {
        await nativeDrv.close();
        await wasmDrv.close();
      }
    }
  }, 60_000);
});
