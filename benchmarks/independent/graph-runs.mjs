import { statSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { isDeepStrictEqual } from 'node:util';
import * as core from '../../packages/core/dist/index.js';
import { NativeRelateDriver } from '../../packages/cli/dist/driver.js';
import { NodeWasmRelateDriver } from './wasm.mjs';
import { sha256 } from './score.mjs';

export const sizes = [[4,6],[8,8],[16,10],[32,12],[56,14],[88,16],[164,18]];

function foldedFleet() {
  const fleet = core.generateHierarchicalFleet1000(1000, 25);
  const regions = Object.entries(fleet.shardsByRegion).map(([id, shards]) =>
    core.foldRegionSuperShard(id, shards, fleet.regionLocalGlobalEdges[id] ?? [],
      fleet.globalPortalIds, fleet.clusterRegistry));
  return core.buildHierarchicalSuperGraph(regions, fleet.crossRegionGlobalEdges,
    fleet.orgCrownJewels.map(j => j.id), fleet.clusterRegistry);
}

function fixture(name) {
  if (name.startsWith('scale-')) {
    const [namespaces, services] = sizes[Number(name.slice(6))];
    return core.compileClusterGraph('scale', core.generateEnterpriseClusterYaml(namespaces, services));
  }
  if (name.startsWith('fleet-')) {
    const estate = core.generateFederatedEstate(Number(name.slice(6)), 10000);
    return core.buildFederatedSuperGraph(estate.shards, estate.globalEdges);
  }
  switch (name) {
    case 'classic': return core.compileClusterGraph('classic', core.PRESET_CLUSTERS.find(p => p.id === 'acme-prod-eks').inputs);
    case 'enterprise': return core.compileClusterGraph('enterprise', core.generateEnterpriseClusterYaml(12, 8));
    case 'pivot': return core.compileClusterGraph('pivot', core.generateF4CrossCloudScenarios()[0].inputs);
    case 'call': return core.compileClusterGraph('call', core.generateF6CallGraphScenarios()[0].inputs);
    case 'mesh': return core.generateF7MeshEbpfScenarios().zeroDowntimeTopologies[0].graph;
    case 'folded': return foldedFleet();
    case 'flat': {
      const fleet = core.generateHierarchicalFleet1000(1000, 25);
      return core.buildFederatedSuperGraph(fleet.allShards, fleet.crossRegionGlobalEdges, 'flat');
    }
    case '250k': return core.generateDualLayer250k().graph;
    case '15k': case '50k': case '105k': return core.generateDualLayerHyperscale(name).graph;
    default: throw new Error('Unregistered generated workload');
  }
}

function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, stable(value[key])]));
}

function capture(rows) {
  if (!Array.isArray(rows)) throw new Error('Missing result set');
  const serialized = rows.map(row => JSON.stringify(stable(row))).sort();
  return { rows: rows.length, digest: sha256(JSON.stringify(serialized)) };
}

async function sample(driver, graph, name, parity) {
  const start = performance.now();
  await core.ingestGraphToRelate(driver, graph, { includeFulltext: false, deduplicateCutSpecs: true,
    includeSbom: Boolean(graph.sbomGraph), includeCallGraph: Boolean(graph.callGraph), chunkSize: 5000 });
  const ingestMs = performance.now() - start;
  const count = await driver.query('MATCH (n) RETURN count(n) AS total');
  const storedNodes = Number(count.rows[0]?.total);
  if (!Number.isSafeInteger(storedNodes) || storedNodes < 1) throw new Error('Missing stored node count');
  const samples = [];
  for (let i = -1; i < 5; i++) {
    const before = performance.now();
    const result = await driver.query(core.CYPHER_QUERIES.shortestPathsToTierZero);
    const ms = performance.now() - before;
    if (result.error) throw new Error(String(result.error));
    samples.push({ warmup: i < 0, ms, ...capture(result.rows) });
  }
  const times = samples.slice(1).map(s => s.ms).sort((a,b) => a-b);
  const output = { storedNodes, ingestMs, samples, medianMs: times[2], bfs: samples[0].digest,
    stable: samples.every(s => s.digest === samples[0].digest) };
  if (name.startsWith('fleet-')) {
    output.analysisMs = [];
    for (let i = 0; i < 10; i++) {
      const start = performance.now();
      const report = await core.analyzeFederatedSuperGraph(driver, graph);
      output.analysisMs.push(performance.now() - start);
      output.crossClusterPaths = report.crossClusterPaths.length;
    }
  }
  if (parity) {
    const analyzer = new core.RelateAttackAnalyzer(driver, graph);
    const report = await analyzer.runAudit({ computeMinimalCut: true });
    if (!Array.isArray(report.minimalCutPlan)) throw new Error('Missing cut plan');
    output.cut = report.minimalCutPlan.map(step => ({
      cutId: step.cutId, exposureAfter: step.exposurePctAfter, remaining: step.pathsRemaining ?? null,
    }));
    if (graph.sbomGraph) {
      const result = await core.queryToxicReachableCves(driver, {
        minEpss: 0.5, minCvss: 9, limit: 10000, internetExposedOnly: true,
      });
      output.cve = capture(result.reachableTierZeroCves);
    }
  }
  return output;
}

export async function graphRun(name, parity) {
  const started = performance.now();
  const graph = fixture(name);
  const result = { name, buildMs: performance.now() - started, nodes: graph.nodes.length,
    edges: graph.edges.length, native: null, wasm: null };
  const dir = mkdtempSync(join(tmpdir(), 'shear-measure-'));
  const file = join(dir, 'graph.rl');
  try {
    for (const backend of parity || name.startsWith('scale-') ? ['native','wasm'] : ['native']) {
      const driver = backend === 'native' ? new NativeRelateDriver(file) : new NodeWasmRelateDriver();
      try {
        result[backend] = await sample(driver, graph, name, parity);
      } catch (error) {
        result[backend] = { error: error.message };
      } finally {
        await driver.close();
      }
      if (backend === 'native') result.fileBytes = statSync(file).size;
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const dimensions = parity ? ['bfs','cut','cve'] : result.wasm ? ['bfs'] : [];
  result.dimensions = {};
  for (const dimension of dimensions) {
    const a = result.native[dimension];
    const b = result.wasm[dimension];
    result.dimensions[dimension] = a == null || b == null ? 'unmeasured'
      : isDeepStrictEqual(a, b) ? 'match' : 'mismatch';
  }
  result.status = [result.native,result.wasm].some(r => r?.error || r?.stable === false) ? 'error'
    : Object.values(result.dimensions).includes('mismatch') ? 'mismatch'
    : Object.values(result.dimensions).includes('unmeasured') ? 'incomplete' : 'completed';
  return result;
}
