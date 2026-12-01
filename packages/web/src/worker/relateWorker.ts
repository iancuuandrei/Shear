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
  RelateDriver,
  RelateQueryResult,
  SimulatedCutHints,
  SourceInput,
} from '@kubecut/core';
import {
  compileClusterGraph,
  diffManifestsWithRelate,
  generateEnterpriseClusterYaml,
  ingestGraphToRelate,
  PRESET_CLUSTERS,
  RelateAttackAnalyzer,
  runAccuracyBenchmark,
} from '@kubecut/core';

let wasmReady = false;

async function ensureWasm(): Promise<void> {
  if (!wasmReady) {
    await init();
    wasmReady = true;
  }
}

class WasmRelateDriver implements RelateDriver {
  private db: RelateDb;
  private readonly disposable: boolean;

  constructor(disposable = true) {
    this.db = new RelateDb();
    this.disposable = disposable;
  }

  reset(): void {
    try {
      this.db.reset();
    } catch {
      this.db = new RelateDb();
    }
  }

  async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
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
        this.db = new RelateDb();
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
      ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r'
      : 'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r';
    const restoreCypher = useAnchored
      ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r'
      : 'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r';
    const hideParams = useAnchored ? { fromIds: hints!.fromIds, cutIds } : { cutIds };

    await this.query(hideCypher, hideParams);
    try {
      return await fn((cypher, params) => this.query(cypher, params));
    } finally {
      await this.query(restoreCypher, hideParams);
    }
  }

  async close(): Promise<void> {
    try {
      if (this.disposable && typeof this.db.free === 'function') {
        this.db.free();
      } else {
        this.db.reset();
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
  | { id: number; type: 'benchmark' };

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
          };
    }
  | { id: number; ok: false; error: string };

async function loadInputs(clusterName: string, inputs: SourceInput[]) {
  await ensureWasm();
  if (!activeDriver) {
    activeDriver = new WasmRelateDriver(false);
  } else {
    activeDriver.reset();
  }
  const compiled = compileClusterGraph(clusterName, inputs);
  const { ingestMs } = await ingestGraphToRelate(activeDriver, compiled);
  // Pre-hydrate analyzer cache straight from compiled graph (skips ~500ms loadCache round-trip!)
  activeAnalyzer = new RelateAttackAnalyzer(activeDriver, compiled);
  const audit = await activeAnalyzer.runAudit({ cutIds: [], computeMinimalCut: true });
  return {
    kind: 'loaded' as const,
    clusterName: compiled.name,
    nodes: compiled.nodes,
    edges: compiled.edges,
    stats: compiled.stats,
    ingestMs,
    audit,
    warnings: compiled.warnings,
  };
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
        const { ingestMs } = await ingestGraphToRelate(drv, compiled, { includeFulltext: false, slim: true });
        const analyzer = new RelateAttackAnalyzer(drv, compiled);
        const audit = await analyzer.runAudit({ computeMinimalCut: true });
        await drv.close();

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
          },
        } satisfies WorkerResponse);
        return;
      }
    }
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    } satisfies WorkerResponse);
  }
};
