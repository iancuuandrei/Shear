import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { emptyMatrix, pairedCorrectness, score, sha256, summarizeMatrix } from './score.mjs';
import { csv, reportFiles } from './report.mjs';

const encode = (value) => Buffer.from(JSON.stringify(value));
const provenance = {
  source: 'Synthetic fruit-color cards', revision: '1', labelSource: 'Fixture author',
  selection: 'All cards', snapshotSha256: sha256('fruit card archive'),
};

function fixture() {
  const cases = (prefix, truth) => truth.map((label, i) => ({
    caseId: prefix + (i + 1), filename: `${prefix}-card-${i + 1}.txt`, label, inputSha256: sha256(prefix + i),
  }));
  const manifest = {
    schemaVersion: 1,
    task: {
      id: 'fruit-color', unit: 'One printed card', decisionRule: 'Positive if the fruit on the card is red',
      preparation: 'Same card bytes for each run', protocolRevision: '1',
      executionPolicySha256: sha256('fruit card execution policy'),
    },
    datasets: [
      { id: 'cards', origin: 'internal', inference: 'descriptive', provenance,
        cases: cases('a', ['positive', 'positive', 'positive', 'negative', 'negative', 'negative', 'positive', 'negative']) },
      { id: 'postcards', origin: 'internal', inference: 'independent', provenance,
        cases: cases('b', ['positive', 'negative']) },
      { id: 'borrowed', origin: 'external', inference: 'independent', provenance,
        cases: cases('c', ['positive', 'negative']) },
    ],
  };
  const makeRun = (tool, values) => ({
    tool, version: '1', adapterSha256: sha256(tool + 'adapter'),
    configurationSha256: sha256(tool + 'configuration'), rawOutputSha256: sha256(tool + 'output'),
    predictions: manifest.datasets.flatMap(({ cases }) => cases.map(({ caseId, inputSha256 }) => ({
      caseId, inputSha256, filename: 'adapter-output.csv', outcome: values.shift(),
    }))),
  });
  const a = makeRun('Color reader A', ['positive', 'negative', 'abstention', 'negative', 'positive', 'error',
    'timeout', 'unverified', 'positive', 'negative', 'negative', 'positive']);
  const b = makeRun('Color reader B', ['positive', 'positive', 'positive', 'negative', 'positive', 'negative',
    'positive', 'negative', 'negative', 'positive', 'positive', 'negative']);
  manifest.plannedRuns = [a, b].map(({ tool, version, adapterSha256, configurationSha256 }) => ({
    tool, version, adapterSha256, configurationSha256,
  }));
  return { manifest, runs: [a, b] };
}

function documents({ manifest, runs }) {
  const manifestBytes = encode(manifest);
  const manifestSha256 = sha256(manifestBytes);
  const predictions = { schemaVersion: 1, manifestSha256, runs: runs.map((run) => ({ manifestSha256, ...run })) };
  return [manifestBytes, encode(predictions)];
}

const evaluate = (input = fixture()) => score(...documents(input));
const near = (value, expected, tolerance = 1e-10) => assert.ok(Math.abs(value - expected) < tolerance,
  `expected ${value} near ${expected}`);

test('separates all four nonprediction outcomes and calculates classification metrics from covered cases', () => {
  const [a] = evaluate().results;
  const { counts, matrix, metrics } = a.byDataset[0];
  assert.deepEqual(counts, { total: 8, positives: 4, negatives: 4, covered: 4, correct: 2,
    tp: 1, tn: 1, fp: 1, fn: 1, abstention: 1, unknown: 0, unverified: 1, error: 1, timeout: 1 });
  assert.equal(matrix.negative.error, 1);
  assert.equal(matrix.positive.abstention, 1);
  assert.equal(matrix.negative.unverified, 1);
  assert.equal(matrix.positive.timeout, 1);
  for (const field of ['accuracy', 'precision', 'recall', 'specificity', 'f1', 'balancedAccuracy', 'coverage']) {
    assert.equal(metrics[field].value, 0.5);
  }
  assert.equal(metrics.allCaseAccuracy.value, 0.25);
  assert.equal(metrics.mcc.value, 0);
  assert.equal(metrics.abstentionRate.value, 0.125);
});

test('metrics, confidence intervals and paired tests ignore row order, names and case identifiers', () => {
  const input = fixture();
  const original = evaluate(input);
  let next = 0;
  const names = new Map();
  for (const dataset of input.manifest.datasets) {
    for (const row of dataset.cases.reverse()) {
      const replacement = next++ === 0 ? 'neg-04' : 'different:' + next;
      names.set(row.caseId, replacement);
      row.caseId = replacement;
      row.filename = `new-${next}.csv`;
    }
  }
  for (const run of input.runs.reverse()) {
    for (const row of run.predictions.reverse()) {
      row.caseId = names.get(row.caseId);
      row.filename = 'any-renamed-file.tsv';
    }
  }
  const transformed = evaluate(input);
  assert.deepEqual(transformed.results, original.results);
  assert.deepEqual(transformed.comparisons, original.comparisons);
  assert.notEqual(transformed.manifestSha256, original.manifestSha256);
});

test('origin-specific micro weights cases and macro weights entire datasets equally', () => {
  const [a] = evaluate().results;
  const internal = a.pooled.find(({ origin }) => origin === 'internal');
  assert.equal(internal.micro.counts.covered, 6);
  assert.equal(internal.micro.metrics.accuracy.value, 4 / 6);
  assert.equal(internal.macro.metrics.accuracy.value, 0.75);
  assert.equal(internal.micro.metrics.allCaseAccuracy.value, 0.4);
  assert.equal(internal.macro.metrics.allCaseAccuracy.value, 0.625);
  assert.equal(a.pooled.find(({ origin }) => origin === 'external').micro.counts.total, 2);
});

test('paired exact McNemar includes failed and abstained cases and uses Holm adjustment', () => {
  const { comparisons } = evaluate();
  const cards = comparisons.find((row) => row.id === 'cards');
  assert.equal(cards.bothCorrect, 2);
  assert.equal(cards.neitherCorrect, 1);
  assert.equal(cards.leftOnly, 0);
  assert.equal(cards.rightOnly, 5);
  assert.equal(cards.accuracyDifference, -5 / 8);
  near(cards.pValue, 0.0625);
  near(cards.holmPValue, 0.3125);
  near(pairedCorrectness([[true, false], [false, true], [false, true]]).pValue, 1);
  near(pairedCorrectness([[false, false]]).pValue, 1);
  assert.equal(pairedCorrectness([]).pValue, null);
  const large = pairedCorrectness([
    ...Array.from({ length: 10_000 }, () => [true, false]),
    ...Array.from({ length: 10_000 }, () => [false, true]),
  ]);
  assert.equal(large.pValue, 1);
});

test('intervals have sensible boundaries and match Wilson for a 50/100 rate', () => {
  const matrix = emptyMatrix();
  matrix.positive.positive = 25;
  matrix.positive.negative = 25;
  matrix.negative.positive = 25;
  matrix.negative.negative = 25;
  const { metrics } = summarizeMatrix(matrix);
  near(metrics.accuracy.interval[0], 0.4038315304, 1e-6);
  near(metrics.accuracy.interval[1], 0.5961684696, 1e-6);
  assert.equal(metrics.coverage.interval[1], 1);
  assert.ok(metrics.coverage.interval[0] < 1);
  assert.ok(metrics.mcc.interval[0] < 0 && metrics.mcc.interval[1] > 0);
  matrix.positive.positive = 0;
  matrix.negative.negative = 0;
  assert.equal(summarizeMatrix(matrix).metrics.mcc.value, -1);
});

test('undefined denominators are null and macro retains missing components', () => {
  const input = fixture();
  input.runs[0].predictions.forEach((row) => { if (row.caseId.startsWith('b')) row.outcome = 'timeout'; });
  const [a] = evaluate(input).results;
  const m = a.byDataset.find(({ id }) => id === 'postcards').metrics;
  for (const field of ['accuracy', 'precision', 'recall', 'f1', 'specificity', 'balancedAccuracy', 'mcc']) {
    assert.deepEqual(m[field], { value: null, interval: null });
    assert.equal(a.pooled.find(({ origin }) => origin === 'internal').macro.metrics[field].value, null);
  }
  assert.equal(m.allCaseAccuracy.value, 0);
  assert.equal(m.timeoutRate.value, 1);
});

const firstRun = (input) => input.runs[0];
const firstPrediction = (input) => firstRun(input).predictions[0];
const firstDataset = (input) => input.manifest.datasets[0];
for (const [name, mutate, message] of [
  ['missing case', (f) => firstRun(f).predictions.pop(), /Missing 1 cases/],
  ['duplicate case', (f) => firstRun(f).predictions.push(firstPrediction(f)), /Duplicate prediction/],
  ['unexpected case', (f) => { firstPrediction(f).caseId = 'unknown'; }, /Unexpected case/],
  ['duplicate truth', (f) => firstDataset(f).cases.push(firstDataset(f).cases[0]), /Duplicate manifest case/],
  ['same input with a new identifier', (f) => {
    firstDataset(f).cases.push({ ...firstDataset(f).cases[0], caseId: 'new-alias' });
  }, /Duplicate input digest/],
  ['duplicate tool', (f) => f.runs.push(f.runs[0]), /Duplicate tool/],
  ['omitted tool', (f) => f.runs.pop(), /Missing planned tools/],
  ['unexpected tool', (f) => { firstRun(f).tool = 'unregistered'; }, /Unexpected tool/],
  ['changed adapter', (f) => { firstRun(f).adapterSha256 = sha256('different adapter'); }, /frozen specification/],
  ['unregistered status', (f) => { firstPrediction(f).outcome = 'clean'; }, /Invalid outcome/],
  ['missing outcome', (f) => { delete firstPrediction(f).outcome; }, /Invalid outcome/],
  ['different criteria', (f) => { firstRun(f).manifestSha256 = sha256('different protocol'); }, /Different evaluation criteria/],
  ['asymmetric input', (f) => { firstPrediction(f).inputSha256 = sha256('different input'); }, /Different input/],
  ['no provenance digest', (f) => { firstDataset(f).provenance = { ...provenance, snapshotSha256: 'unknown' }; },
    /Incomplete dataset provenance/],
]) {
  test(`rejects ${name}`, () => {
    const input = fixture();
    mutate(input);
    assert.throws(() => evaluate(input), message);
  });
}

test('strongly binds exact input files and emits all report tables with safe CSV escaping', () => {
  const [manifest, predictions] = documents(fixture());
  const report = score(manifest, predictions);
  assert.equal(report.manifestSha256, sha256(manifest));
  assert.equal(report.predictionsSha256, sha256(predictions));
  assert.throws(() => score(Buffer.concat([manifest, Buffer.from('\n')]), predictions), /exact shared manifest/);
  const files = reportFiles(report);
  assert.equal(JSON.parse(files['report.json']).cases.length, 24);
  assert.match(files['metrics.csv'], /negativeTruth_timeout/);
  assert.match(files['datasets.csv'], /caseManifestSha256/);
  assert.match(files['comparisons.csv'], /holmPValue/);
  assert.match(files['cases.csv'], /"unverified"/);
  assert.equal(csv([{ text: '=4+4' }, { text: 'a,"b"' }], ['text']), 'text\r\n"\'=4+4"\r\n"a,""b"""\r\n');
});

test('CLI validates before writing and refuses to overwrite a previous report', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shear-independent-test-'));
  try {
    const [manifest, predictions] = documents(fixture());
    const manifestPath = join(dir, 'labels.json');
    const predictionsPath = join(dir, 'results.json');
    const output = join(dir, 'report');
    const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
    const run = () => spawnSync(process.execPath, [cli, manifestPath, predictionsPath, output], { encoding: 'utf8' });
    writeFileSync(manifestPath, manifest);
    writeFileSync(predictionsPath, '{}');
    assert.equal(run().status, 1);
    assert.deepEqual(readdirSync(dir).sort(), ['labels.json', 'results.json']);
    writeFileSync(predictionsPath, predictions);
    const success = run();
    assert.equal(success.status, 0, success.stderr);
    const bytes = readFileSync(join(output, 'report.json'));
    assert.equal(run().status, 1);
    assert.deepEqual(readFileSync(join(output, 'report.json')), bytes);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
