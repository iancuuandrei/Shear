// Reporting only. This module consumes frozen labels and explicit tool outcomes.
import { createHash } from 'node:crypto';
import { emptyMatrix, labels, outcomes, pool, proportion, summarizeMatrix } from '../../packages/core/src/benchmarks/metrics.js';
export { emptyMatrix, summarizeMatrix };

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const origins = ['external', 'internal', 'mixed', 'held-out'];
const rate = (n, d) => d > 0 ? n / d : null;
const mean = (values) => values.reduce((sum, v) => sum + v, 0) / values.length;
const compareText = (a, b) => a < b ? -1 : Number(a > b);
const hash = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const nonBlank = (value) => typeof value === 'string' && value.trim().length > 0;
const record = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonEmptyArray = (value) => Array.isArray(value) && value.length > 0;

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

function macroAverage(matrices) {
  const groups = matrices.map((matrix) => summarizeMatrix(matrix, 0.05 / matrices.length));
  return Object.fromEntries(Object.keys(groups[0].metrics).map((metric) => {
    const components = groups.map((group) => group.metrics[metric]);
    if (components.some(({ value }) => value === null)) {
      return [metric, { value: null, interval: null }];
    }
    const average = (select) => mean(components.map(select).sort((a, b) => a - b));
    return [metric, {
      value: average(({ value }) => value),
      interval: [0, 1].map((i) => average(({ interval }) => interval[i])),
    }];
  }));
}

export function pairedCorrectness(pairs) {
  const table = { bothCorrect: 0, leftOnly: 0, rightOnly: 0, neitherCorrect: 0 };
  for (const [left, right] of pairs) {
    if (left && right) table.bothCorrect++;
    else if (left) table.leftOnly++;
    else if (right) table.rightOnly++;
    else table.neitherCorrect++;
  }
  const discordant = table.leftOnly + table.rightOnly;
  const tailEnd = Math.min(table.leftOnly, table.rightOnly);
  // Sum the smaller binomial tail on the log scale to avoid underflow near its mode.
  let logTerm = -discordant * Math.LN2;
  let logTail = logTerm;
  for (let k = 1; k <= tailEnd; k++) {
    logTerm += Math.log(discordant - k + 1) - Math.log(k);
    logTail = logTerm + Math.log1p(Math.exp(logTail - logTerm));
  }
  const leftInterval = proportion(table.leftOnly, pairs.length, 0.025).interval;
  const rightInterval = proportion(table.rightOnly, pairs.length, 0.025).interval;
  return {
    ...table,
    total: pairs.length,
    accuracyDifference: rate(table.leftOnly - table.rightOnly, pairs.length),
    accuracyDifferenceInterval: leftInterval
      ? [leftInterval[0] - rightInterval[1], leftInterval[1] - rightInterval[0]]
      : null,
    pValue: pairs.length > 0 ? Math.min(1, 2 * Math.exp(logTail)) : null,
  };
}

function adjustHolm(tests) {
  const ranked = tests.filter((test) => test.pValue !== null).sort((a, b) => a.pValue - b.pValue);
  let largest = 0;
  for (const [rank, test] of ranked.entries()) {
    largest = Math.min(1, Math.max(largest, test.pValue * (ranked.length - rank)));
    test.holmPValue = largest;
  }
}

function validateManifest(manifest) {
  requireThat(record(manifest) && manifest.schemaVersion === 1, 'Expected manifest schemaVersion 1');
  const { task } = manifest;
  requireThat(record(task) && ['id', 'unit', 'decisionRule', 'preparation', 'protocolRevision']
    .every((field) => nonBlank(task[field])) && hash(task.executionPolicySha256),
  'Task requires id, unit, decisionRule, preparation, protocolRevision and executionPolicySha256');
  requireThat(nonEmptyArray(manifest.datasets), 'Manifest requires datasets');
  const expected = new Map();
  const inputs = new Set();
  const datasets = new Set();
  for (const dataset of manifest.datasets) {
    requireThat(record(dataset) && nonBlank(dataset.id), 'Dataset requires id');
    requireThat(!datasets.has(dataset.id), `Duplicate dataset: ${dataset.id}`);
    datasets.add(dataset.id);
    const { provenance } = dataset;
    if (dataset.origin === 'held-out') {
      requireThat(hash(provenance?.splitReceiptSha256) && hash(provenance?.accessLogSha256)
        && ['internal', 'external', 'mixed'].includes(provenance?.sourceOrigin), 'Missing holdout evidence');
    }
    requireThat(origins.includes(dataset.origin), `Invalid origin: ${dataset.id}`);
    requireThat(record(provenance) && ['source', 'revision', 'labelSource', 'selection']
      .every((field) => nonBlank(provenance[field])) && hash(provenance.snapshotSha256),
    `Incomplete dataset provenance: ${dataset.id}`);
    requireThat(['independent', 'descriptive'].includes(dataset.inference),
      `Invalid inference mode: ${dataset.id}`);
    requireThat(nonEmptyArray(dataset.cases), `Dataset requires cases: ${dataset.id}`);
    for (const row of dataset.cases) {
      requireThat(record(row) && nonBlank(row.caseId), 'Case requires caseId');
      requireThat(!expected.has(row.caseId), `Duplicate manifest case: ${row.caseId}`);
      requireThat(labels.includes(row.label), `Invalid label: ${row.caseId}`);
      requireThat(hash(row.inputSha256), `Invalid input digest: ${row.caseId}`);
      requireThat(!inputs.has(row.inputSha256), `Duplicate input digest: ${row.caseId}`);
      inputs.add(row.inputSha256);
      expected.set(row.caseId, row);
    }
  }
  requireThat(nonEmptyArray(manifest.plannedRuns), 'Manifest requires plannedRuns');
  const planned = new Map();
  for (const run of manifest.plannedRuns) {
    requireThat(record(run) && nonBlank(run.tool) && nonBlank(run.version)
      && hash(run.adapterSha256) && hash(run.configurationSha256), 'Invalid planned run');
    requireThat(!planned.has(run.tool), `Duplicate planned tool: ${run.tool}`);
    planned.set(run.tool, run);
  }
  return { expected, planned };
}

function validateRuns(document, manifestSha256, { expected, planned }) {
  requireThat(record(document) && document.schemaVersion === 1, 'Expected predictions schemaVersion 1');
  requireThat(document.manifestSha256 === manifestSha256, 'Predictions must bind the exact shared manifest');
  requireThat(nonEmptyArray(document.runs), 'Prediction file requires runs');
  const tools = new Set();
  const validated = document.runs.map((run) => {
    requireThat(record(run) && nonBlank(run.tool) && nonBlank(run.version), 'Run requires tool and version');
    requireThat(!tools.has(run.tool), `Duplicate tool: ${run.tool}`);
    tools.add(run.tool);
    requireThat(run.manifestSha256 === manifestSha256, `Different evaluation criteria or manifest: ${run.tool}`);
    const specification = planned.get(run.tool);
    requireThat(specification, `Unexpected tool: ${run.tool}`);
    requireThat(['version', 'adapterSha256', 'configurationSha256'].every((key) => specification[key] === run[key]),
      `Run differs from its frozen specification: ${run.tool}`);
    requireThat(hash(run.rawOutputSha256), `Invalid rawOutputSha256: ${run.tool}`);
    requireThat(Array.isArray(run.predictions), `Missing predictions array: ${run.tool}`);
    const predictions = new Map();
    for (const row of run.predictions) {
      requireThat(record(row) && expected.has(row.caseId), `Unexpected case in ${run.tool}: ${row?.caseId}`);
      requireThat(!predictions.has(row.caseId), `Duplicate prediction in ${run.tool}: ${row.caseId}`);
      requireThat(row.inputSha256 === expected.get(row.caseId).inputSha256,
        `Different input in ${run.tool}: ${row.caseId}`);
      requireThat(outcomes.includes(row.outcome), `Invalid outcome in ${run.tool}: ${row.caseId}`);
      predictions.set(row.caseId, row.outcome);
    }
    const missing = [...expected.keys()].filter((id) => !predictions.has(id));
    requireThat(missing.length === 0, `Missing ${missing.length} cases in ${run.tool}: ${missing.slice(0, 10).join(', ')}`);
    return { run, predictions };
  });
  const missing = [...planned.keys()].filter((tool) => !tools.has(tool));
  requireThat(missing.length === 0, `Missing planned tools: ${missing.join(', ')}`);
  return validated.sort((a, b) => compareText(a.run.tool, b.run.tool));
}

// Byte digests use exactly the same bytes as JSON parsing and the run receipts.
export function score(manifestBytes, predictionBytes) {
  const manifestSha256 = sha256(manifestBytes);
  const manifest = JSON.parse(manifestBytes);
  const plan = validateManifest(manifest);
  const runs = validateRuns(JSON.parse(predictionBytes), manifestSha256, plan);
  const datasets = manifest.datasets.map(({ id, origin, inference, provenance, cases }) => ({
    id, origin, inference, provenance,
    cases: cases.length,
    caseManifestSha256: sha256(JSON.stringify(cases.map(({ caseId, label, inputSha256 }) => [
      caseId, label, inputSha256,
    ]).sort(([a], [b]) => compareText(a, b)))),
  }));
  const pools = origins.map((origin) => ({
    origin, datasets: manifest.datasets.filter((dataset) => dataset.origin === origin),
  })).filter((group) => group.datasets.length > 0);
  const results = runs.map(({ run, predictions }) => {
    const byDataset = manifest.datasets.map(({ id, origin, inference, cases }) => {
      const matrix = emptyMatrix();
      for (const row of cases) matrix[row.label][predictions.get(row.caseId)]++;
      return { id, origin, inference, ...summarizeMatrix(matrix) };
    });
    const pooled = pools.map(({ origin }) => {
      const members = byDataset.filter((dataset) => dataset.origin === origin);
      const matrices = members.map(({ matrix }) => matrix);
      return {
        origin,
        inference: members.every(({ inference }) => inference === 'independent') ? 'independent' : 'descriptive',
        datasetIds: members.map(({ id }) => id),
        micro: summarizeMatrix(pool(matrices)),
        macro: { datasets: matrices.length, metrics: macroAverage(matrices) },
      };
    });
    const { tool, version, adapterSha256, configurationSha256, rawOutputSha256 } = run;
    return { tool, version, adapterSha256, configurationSha256, rawOutputSha256, byDataset, pooled };
  });
  const scopes = [
    ...manifest.datasets.map((dataset) => ({
      scope: 'dataset', id: dataset.id, inference: dataset.inference, cases: dataset.cases,
    })),
    ...pools.map(({ origin, datasets }) => ({
      scope: 'origin', id: origin,
      inference: datasets.every(({ inference }) => inference === 'independent') ? 'independent' : 'descriptive',
      cases: datasets.flatMap(({ cases }) => cases),
    })),
  ];
  const comparisons = [];
  for (const [i, left] of runs.entries()) {
    for (const right of runs.slice(i + 1)) {
      for (const { scope, id, inference, cases } of scopes) {
        comparisons.push({
          scope, id, inference, left: left.run.tool, right: right.run.tool,
          ...pairedCorrectness(cases.map(({ caseId, label }) => [
            left.predictions.get(caseId) === label, right.predictions.get(caseId) === label,
          ])),
        });
      }
    }
  }
  adjustHolm(comparisons);
  const cases = manifest.datasets.flatMap((dataset) => dataset.cases.flatMap((row) =>
    runs.map(({ run, predictions }) => ({
      datasetId: dataset.id, origin: dataset.origin, caseId: row.caseId, inputSha256: row.inputSha256,
      label: row.label, tool: run.tool, outcome: predictions.get(row.caseId),
    }))));
  return {
    schemaVersion: 1, manifestSha256, predictionsSha256: sha256(predictionBytes),
    task: manifest.task, confidenceLevel: 0.95, datasets, results, comparisons, cases,
  };
}
