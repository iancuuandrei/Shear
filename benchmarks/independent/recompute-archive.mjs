import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { emptyMatrix, sha256, summarizeMatrix } from './score.mjs';
import { countColumns, csv, metricColumns, writeReports } from './report.mjs';

const archives = ['latest.json', 'enterprise-head-to-head.json', 'v2-latest.json', 'v2-head-to-head.json',
  'v3-latest.json', 'v3-head-to-head.json', 'v3-wasm-parity.json'];
const matrixFields = ['tp', 'tn', 'fp', 'fn'];

function historicalCounts(node, path = []) {
  if (!node || typeof node !== 'object') return [];
  const found = [];
  if (matrixFields.every((key) => Number.isSafeInteger(node[key]) && node[key] >= 0)) {
    const matrix = emptyMatrix();
    matrix.positive.positive = node.tp;
    matrix.positive.negative = node.fn;
    matrix.negative.positive = node.fp;
    matrix.negative.negative = node.tn;
    const { metrics } = summarizeMatrix(matrix);
    const conditionalMetrics = Object.fromEntries(
      ['accuracy', 'precision', 'recall', 'specificity', 'f1', 'balancedAccuracy', 'mcc']
        .map((metric) => [metric, metrics[metric].value]),
    );
    const recorded = Object.fromEntries(Object.entries(node).filter(([key, value]) =>
      ['total', 'correct', 'available', 'scoredCases'].includes(key) || key.endsWith('Pct') && typeof value === 'number'));
    found.push({
      pointer: '/' + path.join('/'), status: 'archived-counts-arithmetic-only',
      countSum: node.tp + node.tn + node.fp + node.fn,
      ...Object.fromEntries(matrixFields.map((key) => [key, node[key]])),
      recorded, metrics: conditionalMetrics,
    });
  }
  for (const [key, value] of Object.entries(node)) {
    found.push(...historicalCounts(value, [...path, key.replaceAll('~', '~0').replaceAll('/', '~1')]));
  }
  return found;
}

function readArchiveRows(file, pointer, rows, n, label, prediction, variant, outcomeFor = null) {
  if (rows.length !== n || new Set(rows.map(({ id }) => id)).size !== n) {
    throw new Error(`Incomplete or duplicate archived cases at ${file}#${pointer}`);
  }
  const matrix = emptyMatrix();
  const cases = rows.map((row) => {
    if (typeof row.id !== 'string' || typeof row[label] !== 'boolean' || typeof row[prediction] !== 'boolean') {
      throw new Error(`Missing archived label or outcome at ${file}#${pointer}`);
    }
    const truth = row[label] ? 'positive' : 'negative';
    const reported = row[prediction] ? 'positive' : 'negative';
    const outcome = outcomeFor?.(row) ?? reported;
    matrix[truth][outcome]++;
    return { caseId: row.id, truth, reported, outcome };
  });
  return { file, pointer, variant, status: 'archived-rows-recomputed-descriptive', origin: 'internal',
    ...summarizeMatrix(matrix), cases };
}

export function replay(root) {
  const sources = {};
  const data = {};
  for (const file of archives) {
    const bytes = readFileSync(join(root, 'benchmarks/results', file));
    const doc = JSON.parse(bytes);
    sources[file] = { sha256: sha256(bytes), generatedAt: doc.generatedAt, sourceSha: doc.sourceSha ?? null };
    data[file] = doc;
  }
  const sourcesBytes = readFileSync(join(root, 'benchmarks/corpora/SOURCES.json'));
  const allCounts = archives.flatMap((file) => historicalCounts(data[file]).map((row) => ({ file, ...row })));
  const wave1 = data['latest.json'].suites;
  const wave2 = data['v2-latest.json'].suites;
  const wave3 = data['v3-latest.json'];
  const head3 = data['v3-head-to-head.json'];
  const read = readArchiveRows;
  const k8s = wave1.accuracy30Native.results;
  const crossPlane = wave2.suite15CicdGitOps.crossPlane20.details;
  const cloud = wave3.suite18MultiCloud.crossCloudF4b.details;
  const code = wave3.suite19CallGraph.f6aFortyCaseMatrix.details;
  const mesh = wave3.suite20MeshEbpfGameTheory.f7aMeshL7.details;
  const guard = wave3.suite23IdpGuardrailsAndCollectors.f9IdpAndGuardrails.details;
  const codePointer = '/suite19CallGraph/f6aFortyCaseMatrix/details';
  const byRows = [
    read('latest.json', '/suites/accuracy30Native/results', k8s, 30, 'expected', 'relateDetected', 'Suite 11 Shear as recorded'),
    read('latest.json', '/suites/accuracy30Native/results', k8s, 30, 'expected', 'flatDetected', 'Suite 11 flat rule as recorded'),
    read('v2-latest.json', '/suites/suite15CicdGitOps/crossPlane20/details', crossPlane, 20, 'expected', 'detected', 'Suite 15 as recorded'),
    read('v3-latest.json', '/suite18MultiCloud/crossCloudF4b/details', cloud, 24, 'expectedReachable', 'detected', 'F4b suite as recorded'),
    read('v3-latest.json', codePointer, code, 40, 'expectedReachable', 'detected', 'F6a suite as recorded'),
    read('v3-latest.json', codePointer, code, 40, 'expectedReachable', 'detected', 'F6a strict evidence sensitivity',
      ({ detectedState }) => detectedState === 'CALL_GRAPH_PROVEN' ? null : 'unverified'),
    read('v3-latest.json', '/suite20MeshEbpfGameTheory/f7aMeshL7/details', mesh, 24, 'expected', 'detected', 'F7a suite as recorded'),
    read('v3-latest.json', '/suite23IdpGuardrailsAndCollectors/f9IdpAndGuardrails/details', guard, 24, 'expectedReachable', 'detected', 'F9 suite as recorded'),
  ];
  const traffic = wave3.suite20MeshEbpfGameTheory.f7bZeroDowntime.rows;
  const bridge = wave3.suite20MeshEbpfGameTheory.f7cGameTheoryResilience.details;
  const timelines = wave3.suite21TemporalBisect.rows;
  const parity = data['v3-wasm-parity.json'].rows;
  const dimensions = ['bfs', 'cut', 'cve'];
  const parityCounts = Object.fromEntries(dimensions.map((dim) => [
    dim, Object.fromEntries(['pass', 'fail', 'skipped'].map((status) => [
      status, parity.filter((row) => row[dim + 'Parity'] === status).length,
    ])),
  ]));
  const measured = traffic.filter((row) => Number.isFinite(row.liveRpsPreservedPct));
  const marginCases = guard.filter((row) => Number.isFinite(row.expectedMinMargin));
  return {
    schemaVersion: 1,
    interpretation: 'Archived arithmetic and row replay only. The original task rules, evidence and status receipts are incomplete. Row intervals use a working independence model. No tooling or oracle was rerun.',
    sources, corpusSourceManifestSha256: sha256(sourcesBytes), byRows, allCounts,
    comparisons: { status: 'unavailable', reason: 'Archived paired tools lack comparable case outcomes, equivalent decision criteria, or both.' },
    other: {
      f7b: {
        measured: measured.length, total: traffic.length,
        fullyRemediated: traffic.filter((r) => Array.isArray(r.residualPairIds) && r.residualPairIds.length === 0).length,
        meanModeledTrafficPreserved: measured.length
          ? measured.reduce((sum, row) => sum + row.liveRpsPreservedPct, 0) / measured.length : null,
        meanResidualExposure: traffic.length && traffic.every((row) => Number.isFinite(row.exposureAfterPct))
          ? traffic.reduce((sum, row) => sum + row.exposureAfterPct, 0) / traffic.length : null,
        availabilityStatusRecorded: traffic.filter((row) => Object.hasOwn(row, 'availabilityStatus')).length,
      },
      f7c: {
        total: bridge.length,
        exactBridgeSets: bridge.filter((row) => JSON.stringify([...new Set(row.expectedBridges)].sort())
          === JSON.stringify([...new Set(row.foundBridges)].sort())).length,
        exactMargins: bridge.filter((row) => row.actualClusterMargin === row.expectedClusterMargin).length,
      },
      f8: { total: timelines.length,
        exact: timelines.filter((row) => row.expectedGuiltySeq === row.detectedGuiltySeq
          && Number.isInteger(row.detectedGuiltySeq)).length },
      f9: {
        marginLowerBoundsChecked: marginCases.length,
        marginLowerBoundsMatched: marginCases.filter((row) => Number.isFinite(row.clusterMargin)
          && row.clusterMargin >= row.expectedMinMargin).length,
      },
      parity: { tiers: parity.length,
        completeTiers: parity.filter(row => dimensions.every(dim => ['pass','fail'].includes(row[dim + 'Parity']))).length,
        fullExact: parity.filter((row) => dimensions
        .every((dim) => row[dim + 'Parity'] === 'pass')).length, dimensions: parityCounts },
      qualification: { suite: wave3.qualification, comparisons: head3.qualification },
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) try {
  const [root, outputDir, ...extra] = process.argv.slice(2);
  if (!root || !outputDir || extra.length) throw new Error('Usage: node benchmarks/independent/recompute-archive.mjs REPO_ROOT NEW_OUTPUT_DIR');
  const report = replay(root);
  const rows = report.byRows.map((row) => ({
    file: row.file, pointer: row.pointer, variant: row.variant, status: row.status, origin: row.origin,
    ...countColumns(row), ...metricColumns(row),
  }));
  const counts = report.allCounts.map(({ recorded, metrics, ...row }) => ({
    ...row, recordedTotal: recorded.total, recordedCorrect: recorded.correct, available: recorded.available, ...metrics,
  }));
  writeReports(outputDir, {
    'archived-rows.csv': csv(rows, Object.keys(rows[0])),
    'archived-counts.csv': csv(counts, Object.keys(counts[0])),
    'archive-recomputation.json': JSON.stringify(report, null, 2) + '\n',
  });
  console.log(`Recomputed ${rows.length} row views and ${counts.length} archived aggregate matrices`);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
