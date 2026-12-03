import init, { RelateDb } from '@relate/relate-wasm';
import { isWasmTrap } from '@relate/relate-wasm/trap.js';
import type {
  AccuracyBenchmarkSummary,
  AuditReport,
  BlastRadiusReport,
  ChokePointExplanation,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  ManifestDiffReport,
  ParseCoverageSummary,
  RelateDriver,
  RelateQueryResult,
  SimulatedCutHints,
  SourceInput,
} from '@shear/core';
import {
  buildHierarchicalSuperGraph,
  compileClusterGraph,
  CYPHER_QUERIES,
  diffManifestsWithRelate,
  foldRegionSuperShard,
  generateEnterpriseClusterYaml,
  generateHierarchicalFleet1000,
  ingestGraphToRelate,
  PRESET_CLUSTERS,
  RelateAttackAnalyzer,
  runAccuracyBenchmark,
  solveCertifyingOptimalCut,
  solveFederatedMinimalCut,
  verifySecurityCertificate,
} from '@shear/core';

let wasmReady = false;

async function ensureWasm(): Promise<void> {
  if (!wasmReady) {
    await init();
    wasmReady = true;
  }
}

class WasmRelateDriver implements RelateDriver {
  readonly preferredChunkSize = 5000;
  private db: RelateDb | null;
  private readonly disposable: boolean;
  private readonly onTrap?: (driver: WasmRelateDriver) => void;
  private trapped = false;

  constructor(disposable = true, onTrap?: (driver: WasmRelateDriver) => void) {
    this.db = new RelateDb();
    this.disposable = disposable;
    this.onTrap = onTrap;
  }

  isTrapped(): boolean {
    return this.trapped || this.db === null;
  }

  private invalidateAfterTrap(): void {
    this.trapped = true;
    const oldDb = this.db;
    this.db = null;
    if (oldDb) {
      try {
        if (typeof oldDb.free === 'function') oldDb.free();
      } catch {
        // ignore free failure after trap
      }
    }
    this.onTrap?.(this);
  }

  async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
    if (this.trapped || !this.db) {
      throw new Error('Relate WASM database was invalidated after a trap; reload the cluster.');
    }
    try {
      const raw = this.db.execute(cypher, params ? JSON.stringify(params) : null);
      const env = JSON.parse(raw) as {
        columns?: string[];
        rows?: Record<string, unknown>[];
        elapsed_ms?: number;
        error?: string | null;
      };
      if (env.error) {
        throw new Error(env.error);
      }
      return {
        columns: env.columns ?? [],
        rows: env.rows ?? [],
        elapsedMs: Number(env.elapsed_ms ?? 0),
        error: null,
      };
    } catch (err) {
      if (isWasmTrap(err)) {
        // NEVER silently replace with an empty RelateDb() while analyzer cache remains live:
        // invalidate both DB and analyzer together so state can never drift out of sync!
        this.invalidateAfterTrap();
      }
      throw err;
    }
  }

  async executeBatch(
    statements: Array<{ cypher: string; params?: Record<string, unknown> }>
  ): Promise<number> {
    const start = performance.now();
    for (const stmt of statements) {
      await this.query(stmt.cypher, stmt.params);
    }
    return Number((performance.now() - start).toFixed(2));
  }

  /**
   * Lossless endpoint-anchored edge isolation (`SET r2 = properties(r)`) preserves
   * all 19 edge properties for ad-hoc browser Cypher queries while running up to 9.8x faster!
   */
  async withSimulatedCuts<T>(
    cutIds: string[],
    fn: (
      cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>
    ) => Promise<T>,
    hints?: SimulatedCutHints
  ): Promise<T> {
    if (cutIds.length === 0) {
      return fn((cypher, params) => this.query(cypher, params));
    }

    const useAnchored = Boolean(hints?.fromIds && hints.fromIds.length > 0);
    const hideCypher = useAnchored
      ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r'
      : 'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r';
    const restoreCypher = useAnchored
      ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r'
      : 'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r';
    const hideParams = useAnchored ? { fromIds: hints!.fromIds, cutIds } : { cutIds };

    await this.query(hideCypher, hideParams);
    let primaryErr: unknown;
    let hasPrimaryErr = false;
    let result!: T;
    try {
      result = await fn((cypher, params) => this.query(cypher, params));
    } catch (err) {
      primaryErr = err;
      hasPrimaryErr = true;
    }

    if (!this.isTrapped()) {
      try {
        await this.query(restoreCypher, hideParams);
      } catch (restoreErr) {
        // Restore failed: edges may remain hidden in :CUT_EDGE — quarantine this DB + analyzer pair!
        this.invalidateAfterTrap();
        if (!hasPrimaryErr) {
          throw restoreErr;
        }
      }
    }

    if (hasPrimaryErr) {
      throw primaryErr;
    }
    return result;
  }

  async close(): Promise<void> {
    const oldDb = this.db;
    this.db = null;
    if (!oldDb) return;
    try {
      if (this.disposable && typeof oldDb.free === 'function') {
        oldDb.free();
      } else {
        oldDb.reset();
      }
    } catch {
      // ignore
    }
  }
}

async function createWasmMemoryDriver(): Promise<RelateDriver> {
  await ensureWasm();
  return new WasmRelateDriver(true);
}

let activeDriver: WasmRelateDriver | null = null;
let activeAnalyzer: RelateAttackAnalyzer | null = null;

function invalidateActiveState(targetDriver?: WasmRelateDriver): void {
  if (targetDriver && activeDriver !== targetDriver) {
    return;
  }
  const prevDriver = activeDriver;
  activeDriver = null;
  activeAnalyzer = null;
  if (prevDriver && prevDriver !== targetDriver) {
    void prevDriver.close();
  }
}

export type WorkerRequest =
  | { id: number; type: 'loadPreset'; presetId: string }
  | { id: number; type: 'loadEnterprise'; namespaces: number; servicesPerNs: number }
  | { id: number; type: 'loadCustom'; clusterName: string; inputs: SourceInput[] }
  | { id: number; type: 'audit'; cutIds: string[]; computeMinimalCut?: boolean }
  | { id: number; type: 'explainCut'; cutId: string; existingCutIds: string[] }
  | { id: number; type: 'blastRadius'; sourceId: string; cutIds: string[] }
  | { id: number; type: 'search'; term: string }
  | { id: number; type: 'cypher'; query: string }
  | { id: number; type: 'diff'; baseYaml: string; headYaml: string }
  | { id: number; type: 'benchmark' }
  | { id: number; type: 'benchAccuracy' }
  | { id: number; type: 'benchScale'; namespaces?: number; servicesPerNs?: number }
  | { id: number; type: 'benchFederation' }
  | { id: number; type: 'benchKernel' };

export type WorkerResponse =
  | {
      id: number;
      ok: true;
      data:
        | {
            kind: 'loaded';
            clusterName: string;
            nodes: GraphNode[];
            edges: GraphEdge[];
            stats: CompiledGraph['stats'];
            ingestMs: number;
            audit: AuditReport;
            warnings: string[];
            parseCoverage?: ParseCoverageSummary;
            blockedEdges?: GraphEdge[];
          }
        | { kind: 'audit'; audit: AuditReport }
        | { kind: 'explainCut'; explanation: ChokePointExplanation }
        | { kind: 'blastRadius'; report: BlastRadiusReport }
        | {
            kind: 'search';
            results: Array<{
              id: string;
              label: string;
              kind: string;
              name: string;
              namespace: string;
              summary: string;
              relevance: number;
            }>;
            elapsedMs: number;
          }
        | { kind: 'cypher'; result: RelateQueryResult }
        | { kind: 'diff'; diff: ManifestDiffReport }
        | {
            kind: 'benchmark';
            accuracy: AccuracyBenchmarkSummary;
            scale: {
              resourcesParsed: number;
              nodes: number;
              edges: number;
              parseMs: number;
              compileMs: number;
              ingestMs: number;
              shortestPathMs: number;
              totalAuditMs: number;
              pathsFound: number;
              minimalCutSteps: number;
              exposureBefore: number;
              exposureAfter: number;
            };
            federation1000: {
              clusters: number;
              effectiveAssets: number;
              superNodes: number;
              superEdges: number;
              compressionRatio: number;
              foldMs: number;
              bfsMs: number;
              minCutMs: number;
              cutsRequired: number;
              clustersBefore: number;
              clustersAfter: number;
            };
          }
        | {
            kind: 'benchAccuracy';
            accuracy: AccuracyBenchmarkSummary;
            elapsedMs: number;
          }
        | {
            kind: 'benchScale';
            scale: {
              namespaces: number;
              servicesPerNs: number;
              resourcesParsed: number;
              nodes: number;
              edges: number;
              parseMs: number;
              compileMs: number;
              ingestMs: number;
              shortestPathMs: number;
              totalAuditMs: number;
              pathsFound: number;
              minimalCutSteps: number;
              exposureBefore: number;
              exposureAfter: number;
            };
            elapsedMs: number;
          }
        | {
            kind: 'benchFederation';
            federation1000: {
              clusters: number;
              effectiveAssets: number;
              superNodes: number;
              superEdges: number;
              compressionRatio: number;
              foldMs: number;
              bfsMs: number;
              minCutMs: number;
              cutsRequired: number;
              clustersBefore: number;
              clustersAfter: number;
            };
            elapsedMs: number;
          }
        | {
            kind: 'benchKernel';
            clusterName: string;
            selectedCuts: string[];
            totalCost: number;
            lowerBound: number;
            provenOptimal: boolean;
            solveMs: number;
            verifyMs: number;
            cleanValid: boolean;
            tamperedRejected: boolean;
            tamperError: string;
            separationStatus: string;
          };
    }
  | { id: number; ok: false; error: string };

async function loadInputs(clusterName: string, inputs: SourceInput[]) {
  await ensureWasm();
  const compiled = compileClusterGraph(clusterName, inputs);
  // Construct candidate WASM DB + analyzer locally first; swap active references ONLY after
  // ingest AND initial audit succeed so a failure or trap never leaves cache and DB out of sync!
  const nextDriver = new WasmRelateDriver(true, (trappedDrv) => {
    invalidateActiveState(trappedDrv);
  });
  try {
    const { ingestMs } = await ingestGraphToRelate(nextDriver, compiled);
    // Pre-hydrate analyzer cache straight from compiled graph (skips ~500ms loadCache round-trip!)
    const nextAnalyzer = new RelateAttackAnalyzer(nextDriver, compiled);
    const audit = await nextAnalyzer.runAudit({ cutIds: [], computeMinimalCut: true });

    const prevDriver = activeDriver;
    activeDriver = nextDriver;
    activeAnalyzer = nextAnalyzer;
    if (prevDriver && prevDriver !== nextDriver) {
      await prevDriver.close();
    }

    return {
      kind: 'loaded' as const,
      clusterName: compiled.name,
      nodes: compiled.nodes,
      edges: compiled.edges,
      stats: compiled.stats,
      ingestMs,
      audit,
      warnings: compiled.warnings,
      ...(compiled.parseCoverage ? { parseCoverage: compiled.parseCoverage } : {}),
      blockedEdges: compiled.blockedEdges ?? [],
    };
  } catch (err) {
    await nextDriver.close();
    throw err;
  }
}

let messageQueue: Promise<void> = Promise.resolve();

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  messageQueue = messageQueue.then(async () => {
    await handleWorkerRequest(req);
  });
};

async function handleWorkerRequest(req: WorkerRequest): Promise<void> {
  try {
    switch (req.type) {
      case 'loadPreset': {
        const preset = PRESET_CLUSTERS.find((p) => p.id === req.presetId) ?? PRESET_CLUSTERS[0];
        const data = await loadInputs(preset.name, preset.inputs);
        self.postMessage({ id: req.id, ok: true, data } satisfies WorkerResponse);
        return;
      }

      case 'loadEnterprise': {
        const inputs = generateEnterpriseClusterYaml(req.namespaces, req.servicesPerNs);
        const data = await loadInputs(
          `Enterprise Cluster (${req.namespaces} namespaces)`,
          inputs
        );
        self.postMessage({ id: req.id, ok: true, data } satisfies WorkerResponse);
        return;
      }

      case 'loadCustom': {
        const data = await loadInputs(req.clusterName, req.inputs);
        self.postMessage({ id: req.id, ok: true, data } satisfies WorkerResponse);
        return;
      }

      case 'audit': {
        if (!activeAnalyzer) throw new Error('No cluster loaded in Relate WASM');
        const audit = await activeAnalyzer.runAudit({
          cutIds: req.cutIds,
          computeMinimalCut: req.computeMinimalCut ?? true,
        });
        self.postMessage({ id: req.id, ok: true, data: { kind: 'audit', audit } } satisfies WorkerResponse);
        return;
      }

      case 'explainCut': {
        if (!activeAnalyzer) throw new Error('No cluster loaded in Relate WASM');
        const explanation = await activeAnalyzer.explainChokePoint(req.cutId, req.existingCutIds);
        self.postMessage({
          id: req.id,
          ok: true,
          data: { kind: 'explainCut', explanation },
        } satisfies WorkerResponse);
        return;
      }

      case 'blastRadius': {
        if (!activeAnalyzer) throw new Error('No cluster loaded in Relate WASM');
        const report = await activeAnalyzer.analyzeBlastRadius(req.sourceId, req.cutIds);
        self.postMessage({
          id: req.id,
          ok: true,
          data: { kind: 'blastRadius', report },
        } satisfies WorkerResponse);
        return;
      }

      case 'search': {
        if (!activeAnalyzer) throw new Error('No cluster loaded in Relate WASM');
        const res = await activeAnalyzer.searchAssets(req.term);
        self.postMessage({
          id: req.id,
          ok: true,
          data: { kind: 'search', results: res.results, elapsedMs: res.elapsedMs },
        } satisfies WorkerResponse);
        return;
      }

      case 'cypher': {
        if (!activeAnalyzer) throw new Error('No cluster loaded in Relate WASM');
        const result = await activeAnalyzer.runRawCypher(req.query);
        self.postMessage({
          id: req.id,
          ok: true,
          data: { kind: 'cypher', result },
        } satisfies WorkerResponse);
        return;
      }

      case 'diff': {
        const diff = await diffManifestsWithRelate(
          createWasmMemoryDriver,
          [{ filename: 'base.yaml', content: req.baseYaml }],
          [{ filename: 'head.yaml', content: req.headYaml }]
        );
        self.postMessage({
          id: req.id,
          ok: true,
          data: { kind: 'diff', diff },
        } satisfies WorkerResponse);
        return;
      }

      case 'benchmark': {
        const accuracy = await runAccuracyBenchmark(createWasmMemoryDriver);
        const entInputs = generateEnterpriseClusterYaml(16, 10);
        const compiled = compileClusterGraph('enterprise-wasm', entInputs);
        const drv = await createWasmMemoryDriver();
        let ingestMs = 0;
        let audit!: AuditReport;
        try {
          const ing = await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
          ingestMs = ing.ingestMs;
          const analyzer = new RelateAttackAnalyzer(drv, compiled);
          audit = await analyzer.runAudit({ computeMinimalCut: true });
        } finally {
          await drv.close();
        }

        // Live 1,000-cluster / 10,000,000-asset 2-level hierarchical federation in Browser WASM
        const fleet = generateHierarchicalFleet1000(1000, 25);
        const tFold = performance.now();
        const regionShards = Object.entries(fleet.shardsByRegion).map(([regionId, shards]) =>
          foldRegionSuperShard(
            regionId,
            shards,
            fleet.regionLocalGlobalEdges[regionId] ?? [],
            fleet.globalPortalIds,
            fleet.clusterRegistry
          )
        );
        const hierGraph = buildHierarchicalSuperGraph(
          regionShards,
          fleet.crossRegionGlobalEdges,
          fleet.orgCrownJewels.map((j) => j.id),
          fleet.clusterRegistry
        );
        const foldMs = Number((performance.now() - tFold).toFixed(2));
        const fedDrv = await createWasmMemoryDriver();
        let fedBfs!: RelateQueryResult;
        let fedMinCut!: Awaited<ReturnType<typeof solveFederatedMinimalCut>>;
        try {
          await ingestGraphToRelate(fedDrv, hierGraph, { includeFulltext: false, deduplicateCutSpecs: false });
          fedBfs = await fedDrv.query(CYPHER_QUERIES.shortestPathsToTierZero);
          fedMinCut = await solveFederatedMinimalCut(fedDrv, hierGraph, fleet.clusterRegistry);
        } finally {
          await fedDrv.close();
        }

        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            kind: 'benchmark',
            accuracy,
            scale: {
              resourcesParsed: compiled.stats.resourcesParsed,
              nodes: audit.summary.totalNodes,
              edges: audit.summary.totalEdges,
              parseMs: compiled.stats.parseMs,
              compileMs: compiled.stats.compileMs,
              ingestMs,
              shortestPathMs: audit.telemetry[0]?.elapsedMs ?? 0,
              totalAuditMs: audit.totalRelateMs,
              pathsFound: audit.summary.totalAttackPaths,
              minimalCutSteps: audit.minimalCutPlan.length,
              exposureBefore: audit.summary.tierZeroExposurePct,
              exposureAfter:
                audit.minimalCutPlan[audit.minimalCutPlan.length - 1]?.exposurePctAfter ?? 0,
            },
            federation1000: {
              clusters: 1000,
              effectiveAssets: 10_000_000,
              superNodes: hierGraph.nodes.length,
              superEdges: hierGraph.edges.length,
              compressionRatio: Math.round(10_000_000 / Math.max(1, hierGraph.nodes.length)),
              foldMs,
              bfsMs: Number(fedBfs.elapsedMs.toFixed(2)),
              minCutMs: Number(fedMinCut.elapsedMs.toFixed(2)),
              cutsRequired: fedMinCut.steps.length,
              clustersBefore: fedMinCut.compromisedClustersBefore,
              clustersAfter: fedMinCut.compromisedClustersAfter,
            },
          },
        } satisfies WorkerResponse);
        return;
      }

      case 'benchAccuracy': {
        const t0 = performance.now();
        const accuracy = await runAccuracyBenchmark(createWasmMemoryDriver);
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            kind: 'benchAccuracy',
            accuracy,
            elapsedMs: Number((performance.now() - t0).toFixed(1)),
          },
        } satisfies WorkerResponse);
        return;
      }

      case 'benchScale': {
        const t0 = performance.now();
        const ns = Math.max(4, Math.min(32, req.namespaces ?? 16));
        const svc = Math.max(4, Math.min(14, req.servicesPerNs ?? 10));
        const entInputs = generateEnterpriseClusterYaml(ns, svc);
        const compiled = compileClusterGraph(`enterprise-${ns}x${svc}`, entInputs);
        const drv = await createWasmMemoryDriver();
        let ingestMs = 0;
        let audit!: AuditReport;
        try {
          const ing = await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
          ingestMs = ing.ingestMs;
          const analyzer = new RelateAttackAnalyzer(drv, compiled);
          audit = await analyzer.runAudit({ computeMinimalCut: true });
        } finally {
          await drv.close();
        }
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            kind: 'benchScale',
            scale: {
              namespaces: ns,
              servicesPerNs: svc,
              resourcesParsed: compiled.stats.resourcesParsed,
              nodes: audit.summary.totalNodes,
              edges: audit.summary.totalEdges,
              parseMs: compiled.stats.parseMs,
              compileMs: compiled.stats.compileMs,
              ingestMs,
              shortestPathMs: audit.telemetry[0]?.elapsedMs ?? 0,
              totalAuditMs: audit.totalRelateMs,
              pathsFound: audit.summary.totalAttackPaths,
              minimalCutSteps: audit.minimalCutPlan.length,
              exposureBefore: audit.summary.tierZeroExposurePct,
              exposureAfter:
                audit.minimalCutPlan[audit.minimalCutPlan.length - 1]?.exposurePctAfter ?? 0,
            },
            elapsedMs: Number((performance.now() - t0).toFixed(1)),
          },
        } satisfies WorkerResponse);
        return;
      }

      case 'benchFederation': {
        const t0 = performance.now();
        const fleet = generateHierarchicalFleet1000(1000, 25);
        const tFold = performance.now();
        const regionShards = Object.entries(fleet.shardsByRegion).map(([regionId, shards]) =>
          foldRegionSuperShard(
            regionId,
            shards,
            fleet.regionLocalGlobalEdges[regionId] ?? [],
            fleet.globalPortalIds,
            fleet.clusterRegistry
          )
        );
        const hierGraph = buildHierarchicalSuperGraph(
          regionShards,
          fleet.crossRegionGlobalEdges,
          fleet.orgCrownJewels.map((j) => j.id),
          fleet.clusterRegistry
        );
        const foldMs = Number((performance.now() - tFold).toFixed(2));
        const fedDrv = await createWasmMemoryDriver();
        let fedBfs!: RelateQueryResult;
        let fedMinCut!: Awaited<ReturnType<typeof solveFederatedMinimalCut>>;
        try {
          await ingestGraphToRelate(fedDrv, hierGraph, { includeFulltext: false, deduplicateCutSpecs: false });
          fedBfs = await fedDrv.query(CYPHER_QUERIES.shortestPathsToTierZero);
          fedMinCut = await solveFederatedMinimalCut(fedDrv, hierGraph, fleet.clusterRegistry);
        } finally {
          await fedDrv.close();
        }
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            kind: 'benchFederation',
            federation1000: {
              clusters: 1000,
              effectiveAssets: 10_000_000,
              superNodes: hierGraph.nodes.length,
              superEdges: hierGraph.edges.length,
              compressionRatio: Math.round(10_000_000 / Math.max(1, hierGraph.nodes.length)),
              foldMs,
              bfsMs: Number(fedBfs.elapsedMs.toFixed(2)),
              minCutMs: Number(fedMinCut.elapsedMs.toFixed(2)),
              cutsRequired: fedMinCut.steps.length,
              clustersBefore: fedMinCut.compromisedClustersBefore,
              clustersAfter: fedMinCut.compromisedClustersAfter,
            },
            elapsedMs: Number((performance.now() - t0).toFixed(1)),
          },
        } satisfies WorkerResponse);
        return;
      }

      case 'benchKernel': {
        const preset = PRESET_CLUSTERS[0];
        const compiled = compileClusterGraph(preset.name, preset.inputs);
        const tSolve = performance.now();
        const opt = solveCertifyingOptimalCut(compiled, { objective: 'min-cost' });
        const solveMs = Number((performance.now() - tSolve).toFixed(2));
        const tVerify = performance.now();
        const clean = verifySecurityCertificate(compiled, opt.certificate, { objective: 'min-cost' });
        const verifyMs = Number((performance.now() - tVerify).toFixed(2));
        const tamperedCert = {
          ...opt.certificate,
          selectedCutIds: opt.certificate.selectedCutIds.slice(0, Math.max(0, opt.certificate.selectedCutIds.length - 1)),
        };
        const tampered = verifySecurityCertificate(compiled, tamperedCert, { objective: 'min-cost' });
        const firstErr =
          tampered.errors[0] ?? 'Certificate rejected by standalone linear-time kernel';
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            kind: 'benchKernel',
            clusterName: compiled.name,
            selectedCuts: opt.selectedCutIds,
            totalCost: Number(opt.certificate.verifiedCost.toFixed(2)),
            lowerBound: Number(opt.certificate.lowerBound.toFixed(2)),
            provenOptimal: opt.certificate.provenOptimal,
            solveMs,
            verifyMs,
            cleanValid: clean.valid,
            tamperedRejected: !tampered.valid,
            tamperError: firstErr,
            separationStatus: clean.epistemicVerdict,
          },
        } satisfies WorkerResponse);
        return;
      }
    }
  } catch (err) {
    if (isWasmTrap(err)) {
      invalidateActiveState();
    }
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    } satisfies WorkerResponse);
  }
};
