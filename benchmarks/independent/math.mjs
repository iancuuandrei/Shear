import { isDeepStrictEqual } from 'node:util';
import { sha256 } from './score.mjs';
import { csv, writeReports } from './report.mjs';
import { proportion } from '../../packages/core/src/benchmarks/metrics.js';

export async function measureMath(output) {
  const { generateF7MeshEbpfScenarios, computeAttackDominators, analyzeSecurityMargin,
    extractLatentGuards, ingestGraphToRelate, RelateAttackAnalyzer } = await import('../../packages/core/dist/index.js');
  const { NativeRelateDriver } = await import('../../packages/cli/dist/driver.js');
  const fixtures = generateF7MeshEbpfScenarios().dominatorMarginTopologies;
  const rows = [];
  for (const fixture of fixtures) {
    const { graph, id } = fixture;
    const row = { id, inputSha256: sha256(JSON.stringify(graph)) };
    const db = new NativeRelateDriver(':memory:');
    try {
      await ingestGraphToRelate(db, graph, { includeFulltext: false, deduplicateCutSpecs: true });
      const { paths } = await new RelateAttackAnalyzer(db, graph).runAudit({ computeMinimalCut: false });
      const tree = computeAttackDominators(graph.nodes, graph.edges, paths);
      row.bridges = [...new Set(tree.certifiedBridges.map(item => item.cutId))].sort();
      const margin = analyzeSecurityMargin(graph, paths, extractLatentGuards(graph)).clusterMargin;
      row.margin = Number.isFinite(margin) ? margin : null;
      row.status = row.margin === null ? 'unverified' : 'completed';
    } catch (error) {
      row.status = 'error';
      row.error = error.message;
    } finally {
      await db.close();
    }
    row.expectedBridges = [...fixture.expectedCertifiedBridgeCutIds].sort();
    row.expectedMargin = fixture.expectedClusterMargin;
    row.bridgeMatch = isDeepStrictEqual(row.bridges, row.expectedBridges);
    row.marginMatch = Number.isFinite(row.margin) && row.margin === row.expectedMargin;
    rows.push(row);
  }
  const metrics = ['bridgeMatch','marginMatch'].map(name => {
    const correct = rows.filter(r => r[name]).length;
    return { name, correct, total: rows.length, ...proportion(correct, rows.length) };
  });
  const result = { scope: 'Authored graph references', metrics, rows };
  writeReports(output, { 'math.json': JSON.stringify(result,null,2),
    'math.csv': csv(rows, ['id','inputSha256','status','bridgeMatch','marginMatch','margin','expectedMargin','error']) });
  console.table(metrics);
  if (!rows.length || metrics.some(m => m.correct !== m.total)) process.exitCode = 1;
}
