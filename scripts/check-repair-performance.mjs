// Offline consistency check only. No engines, builds, browsers or benchmark runners.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';

const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const sha = value => createHash('sha256').update(value).digest('hex');
const digest = value => assert.match(value, /^[a-f0-9]{64}$/);
const files = ['policy-latency', 'repair-browser-latency', 'repair-process', 'review-endurance', 'policy-parity'];
export function readReports() {
  return files.map(name => JSON.parse(read('benchmarks/results/' + name + '.json')));
}

function fields(record, expected) {
  for (const [k, v] of Object.entries(expected)) assert.deepEqual(record[k], v, 'Incorrect ' + k);
}
const keys = (r, names) => assert.deepEqual(Object.keys(r).sort(), [...names].sort());
const size = (a, n) => assert(Array.isArray(a) && a.length === n, 'Incorrect sample count');
const valid = n => assert(Number.isFinite(n) && n >= 0, 'Invalid observation');
const positive = n => assert(Number.isSafeInteger(n) && n > 0);
const sorted = a => [...a].sort((a, b) => a - b);
const median = a => (a[Math.floor((a.length - 1) / 2)] + a[Math.floor(a.length / 2)]) / 2;
const rank = (a, p) => a[Math.ceil(a.length * p) - 1];
function distribution(values, browser = false) {
  const x = sorted(values);
  return browser ? { p50: +rank(x, .5).toFixed(2), p95: +rank(x, .95).toFixed(2) } :
    { p50: median(x), p95: x.length >= 20 ? rank(x, .95) : null };
}

// Producer uses a seeded paired bootstrap and rounds only after computing the statistics.
function latencyRun(r, n) {
  size(r.pairsMs, n);
  const ratios = r.pairsMs.map(pair => {
    size(pair, 2);
    pair.forEach(v => assert(Number.isFinite(v) && v > 0, 'Invalid latency'));
    return pair[0] / pair[1];
  });
  const round = x => +x.toFixed(4);
  for (const [i, key] of ['referenceMs', 'candidateMs'].entries()) {
    const { p50, p95 } = distribution(r.pairsMs.map(pair => pair[i]));
    assert.deepEqual(r[key], { p50: round(p50), p95: round(p95) });
  }
  assert.equal(r.pairedSpeedup, round(median(sorted(ratios))));
  let seed = 0x5ea12026;
  const draws = sorted(Array.from({ length: 2000 }, () => median(sorted(ratios.map(() => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return ratios[Math.floor(seed / 2 ** 32 * n)];
  })))));
  assert.deepEqual(r.bootstrap95, [round(draws[49]), round(draws[1949])]);
}

function latency(r, cli, parity) {
  fields(r, { schema: 1, quick: false, warmups: 3, sessions: true, reference: 'snapshot-one-shot',
    benchmarkSha256: sha(read('scripts/bench-policy-latency.mjs')) });
  positive(r.trials);
  assert(r.trials >= 20);
  assert.deepEqual(r.workloads.map(w => w.name), ['small', 'medium', 'large']);
  for (const variant of ['baseline', 'candidate']) {
    const build = r[variant];
    digest(build.distJsSha256);
    digest(build.rbacSha256);
    assert.equal(build.distJsSha256, cli.builds[variant].coreSha256);
    assert.equal(build.rbacSha256, variant === 'baseline' ? parity.priorEngineSha256 : parity.currentEngineSha256);
  }
  assert.notEqual(r.baseline.rbacSha256, r.candidate.rbacSha256);
  for (const w of r.workloads) {
    positive(w.bytes);
    [w.sourceSha256, w.contractSha256, w.candidateSha256].forEach(digest);
    keys(w.runs, ['review', 'compare', 'verifyProof', 'verifyReview', 'changingContract', 'changingCandidate',
      'repeatReview', 'repeatCompare', 'changingSource']);
    for (const run of Object.values(w.runs)) latencyRun(run, r.trials);
  }
  const [small, medium] = r.workloads;
  for (const [w, path] of [[small, 'examples/rbac-repair/access.yaml'],
    [medium, 'benchmarks/corpora/cncf-production/kubernetes-dashboard.yaml']]) {
    const text = read(path);
    fields(w, { sourceSha256: sha(text), bytes: Buffer.byteLength(text) });
  }
  assert.equal(small.contractSha256, sha(JSON.stringify(JSON.parse(read('examples/rbac-repair/contract.json')))));
  fields(parity.rows[0], { id: 'legacy', source: small.sourceSha256, contract: small.contractSha256,
    candidate: small.candidateSha256 });
  assert.equal(medium.sourceSha256, parity.rows.find(x => x.id === 'kubernetes-dashboard.yaml').source);
}

// Some runners fingerprint raw bytes. Support both line endings at checkout.
function fileMatches(path, record) {
  const text = read(path);
  assert([text, text.replaceAll('\n', '\r\n')].some(s => sha(s) === record.sha256 &&
    Buffer.byteLength(s) === record.bytes), 'Input drift: ' + path);
}

function browser(r, inputs) {
  fields(r, { smoke: false, format: 'shear-repair-browser-latency-v1' });
  assert.equal(r.method.samples, 20);
  size(r.pairs, 20);
  for (const b of [r.builds.before, r.builds.after]) {
    digest(b.sha256);
    positive(b.bytes);
  }
  assert.notEqual(r.builds.before.sha256, r.builds.after.sha256);
  fileMatches('benchmarks/corpora/cncf-production/ingress-nginx.yaml', r.ingress);
  const ids = r.sourceContractCandidateDigests;
  assert.deepEqual(ids.split, ['access.yaml', 'contract.json', 'candidate.yaml'].map(k => 'sha256:' + inputs.get(k).sha256));
  size(ids.ingress, 3);
  assert.deepEqual(ids.ingress.slice(0, 2), ['sha256:' + r.ingress.sha256, 'sha256:' + sha(JSON.stringify(r.contract, null, 2))]);
  assert.match(ids.ingress[2], /^sha256:[a-f0-9]{64}$/);
  const names = ['cold', 'splitReview', 'splitReplay', 'splitCompare', 'ingressFirstReview',
    'ingressReview', 'ingressReplay', 'ingressCompare'];
  keys(r.summary, names);
  for (const [i, pair] of r.pairs.entries()) {
    assert.deepEqual(pair.order, i % 2 ? ['after', 'before'] : ['before', 'after']);
    for (const variant of pair.order) {
      keys(pair[variant], names);
      for (const x of Object.values(pair[variant])) {
        valid(x.domMs);
        valid(x.paintMs);
        assert(x.paintMs >= x.domMs);
      }
    }
  }
  for (const name of names) {
    for (const metric of ['domMs', 'paintMs']) {
      const before = r.pairs.map(row => row.before[name][metric]);
      const after = r.pairs.map(row => row.after[name][metric]);
      assert.deepEqual(r.summary[name][metric], { before: distribution(before, true), after: distribution(after, true),
        pairedSavedMs: distribution(before.map((x, i) => x - after[i]), true) });
    }
  }
}

function processes(r) {
  fields(r, { version: 1, repetitions: { cold: 20, profiled: 4, largeCold: 4 } });
  for (const variant of ['baseline', 'candidate']) digest(r.builds[variant].cliSha256);
  assert.notEqual(r.builds.baseline.cliSha256, r.builds.candidate.cliSha256);
  assert.deepEqual(r.results.map(x => x.name), ['bootstrap', 'review', 'verify', 'compare', 'review-130-documents']);
  const inputs = new Map();
  const base = ['access.yaml', 'contract.json'];
  const expected = [[], base, [...base, 'review.json', 'candidate.yaml'], [...base, 'candidate.yaml'], ['large.yaml', 'contract.json']];
  const sequences = new Set();
  for (const [index, result] of r.results.entries()) {
    digest(result.normalizedOutputSha256);
    assert.deepEqual(result.inputs.map(x => x.file), expected[index]);
    assert.deepEqual(result.args, index === 2 ? [...expected[index], '--require-optimal'] : expected[index]);
    for (const x of result.inputs) {
      digest(x.sha256);
      positive(x.bytes);
      if (inputs.has(x.file)) assert.deepEqual(x, inputs.get(x.file));
      inputs.set(x.file, x);
    }
    for (const mode of ['cold', 'profiled']) {
      const rows = result[mode];
      size(rows, mode === 'cold' && index !== 4 ? 20 : 4);
      const metrics = ['wallMs', 'stdoutBytes', 'stderrBytes'];
      if (mode === 'profiled') metrics.push('userUs', 'systemUs', 'cpuMs', 'peakRssKiB');
      keys(result.summary[mode], metrics);
      for (const [i, row] of rows.entries()) {
        positive(row.sequence);
        assert(row.sequence <= 104 && !sequences.has(row.sequence));
        sequences.add(row.sequence);
        assert.deepEqual(row.order, (i + index) % 2 ? ['candidate', 'baseline'] : ['baseline', 'candidate']);
        for (const v of row.order) {
          const x = row[v];
          keys(x, metrics);
          Object.values(x).forEach(valid);
          if (mode === 'profiled') assert.equal(x.cpuMs, (x.userUs + x.systemUs) / 1000);
        }
      }
      for (const k of metrics) {
        const a = rows.map(x => x.baseline[k]);
        const b = rows.map(x => x.candidate[k]);
        assert.deepEqual(result.summary[mode][k], { baseline: distribution(a), candidate: distribution(b),
          pairedDelta: distribution(b.map((x, i) => x - a[i])) });
      }
    }
  }
  for (const name of base) fileMatches('examples/rbac-split/' + name, inputs.get(name));
  const lf = read('examples/rbac-split/access.yaml');
  const source = sha(lf) === inputs.get('access.yaml').sha256 ? lf : lf.replaceAll('\n', '\r\n');
  const large = [source, ...Array.from({ length: 64 }, (_, i) =>
    source.replaceAll('payments', 'extra-' + i).replaceAll('release-bot', 'other-' + i))].join('---\n');
  fields(inputs.get('large.yaml'), { bytes: Buffer.byteLength(large), sha256: sha(large) });
  assert.equal(r.results[0].normalizedOutputSha256, sha('null'));
  return inputs;
}

function endurance(r) {
  fields(r, { schema: 1, quick: false, batchCount: 10, cyclesPerBatch: 18, maxRetainedCharsPerSlot: 1024,
    reviews: 1440, comparisons: 1637, mutationProbes: 360,
    inputSequenceSha256: 'c5b36ea21e423dd1b6d77a8a1da1cbf6a61efdc6989333e0de0c836854d7bf88',
    outcomes: { optimal: 900, infeasible: 360, budget: 180, pass: 913, fail: 724, limitErrors: 180 } });
  assert.equal(r.runtime.explicitGc, true);
  [r.elapsedMs, r.statelessMs, r.sessionMs].forEach(valid);
  const { before, batches, afterClear } = r.memoryBytes;
  size(batches, r.batchCount);
  for (const x of [before, ...batches, afterClear]) {
    positive(x.heapUsed);
    positive(x.rss);
  }
  for (const x of [before, afterClear]) fields(x, { entries: 0, retainedChars: 0, hits: 0, misses: 0 });
  for (const [i, x] of batches.entries()) {
    fields(x, { entries: 2, retainedChars: 949, hits: 414 * (i + 1), misses: 180 * (i + 1) });
  }
}

function parity(r) {
  fields(r, { paired: true, corpus: 36, mismatches: 0, cases: 79 });
  size(r.rows, r.cases);
  digest(r.snapshotLockSha256);
  const lock = read('package-lock.json');
  assert([sha(lock), sha(lock.replaceAll('\n', '\r\n'))].includes(r.currentLockSha256), 'Lock mismatch');
  const ids = new Set(r.rows.map(x => x.id));
  assert.equal(ids.size, r.cases);
  const success = { valid: true, errors: [] };
  const replay = { proof: success, review: success };
  const validReplays = [replay, { ...replay, alternative: success }].map(x => sha(JSON.stringify(x)));
  const byId = new Map(r.rows.map(x => [x.id, x]));
  for (const [a, b] of [['split', 'split-restored'], ['default-7-payments', 'default-10-payments'],
    ['same-source-new-scope', 'restored']]) {
    assert(byId.has(a) && byId.has(b));
    assert.deepEqual(byId.get(b), { ...byId.get(a), id: b });
  }
  for (const x of r.rows) {
    assert(typeof x.id === 'string' && x.id);
    [x.source, x.contract, x.review, x.candidate, x.comparison].forEach(digest);
    assert(['optimal', 'infeasible', 'rejected'].includes(x.status));
    assert(['pass', 'fail', 'rejected'].includes(x.verdict));
    if (x.status === 'rejected') assert(!('verification' in x));
    else assert(validReplays.includes(x.verification), 'Unexpected verification digest');
  }
  const fixtures = JSON.parse(read('benchmarks/results/rbac-applicability.json')).files;
  size(fixtures, 36);
  for (const f of fixtures) {
    const row = r.rows.find(x => x.id === f.file);
    assert.equal(row.source, f.fixtureSha256);
    assert.equal(row.status !== 'rejected', f.rawAcceptedWithDefaultNamespace);
  }
  fields(r, { verified: r.rows.filter(x => x.verification).length,
    rejectedReviews: r.rows.filter(x => x.status === 'rejected').length,
    rejectedComparisons: r.rows.filter(x => x.verdict === 'rejected').length });
  fields(r, { verified: 60, rejectedReviews: 19, rejectedComparisons: 21 });
  positive(r.session.hits);
  positive(r.session.misses);
  positive(r.session.entries);
  positive(r.session.retainedChars);
  assert(r.session.entries <= 2 && r.session.retainedChars <= 1_000_000 * r.session.entries);
}

export function checkReports([timing, web, cli, soak, paired]) {
  const inputs = processes(cli);
  browser(web, inputs);
  endurance(soak);
  parity(paired);
  fields(paired.rows.find(r => r.id === 'split'), { source: inputs.get('access.yaml').sha256,
    candidate: inputs.get('candidate.yaml').sha256 });
  latency(timing, cli, paired);
}

if (import.meta.main ?? (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(new URL(import.meta.url)))) {
  checkReports(readReports());
  console.log('Checked five recorded repair reports. No performance thresholds applied.');
}
