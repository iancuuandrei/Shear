// Sequential, warm, paired measurements. No CLI startup, network, or disk I/O in timers.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { cpus } from 'node:os';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { stringify } from 'yaml';

const { values } = parseArgs({ options: {
  quick: { type: 'boolean' }, write: { type: 'boolean' },
  trials: { type: 'string' }, baseline: { type: 'string' },
} });
const quick = !!values.quick;
const trials = Number(values.trials ?? (quick ? 2 : 24));
const warmups = quick ? 1 : 3;
assert(Number.isSafeInteger(trials) && trials >= 2 && trials <= 500, 'Use --trials 2..500');
const root = new URL('../', import.meta.url);
const current = new URL('packages/core/dist/index.js', root);
const snapshot = values.baseline ? pathToFileURL(values.baseline) :
  new URL('dist/latency-before/node_modules/@shear/core/dist/index.js', root);
const hasSnapshot = existsSync(snapshot);
if (values.baseline) assert(hasSnapshot, 'Missing --baseline module');
const after = await import(current.href);
const before = hasSnapshot ? await import(snapshot.href) : after;
const sessions = typeof after.createRbacReviewSession === 'function';
assert(sessions, 'Rebuild @shear/core to enable session measurements');
if (values.write) {
  assert(hasSnapshot && !quick && trials >= 20, '--write requires a baseline and at least 20 non-quick trials');
}
const sha = text => createHash('sha256').update(text).digest('hex');
const read = file => readFileSync(new URL(file, root), 'utf8').replaceAll('\r\n', '\n');
function fingerprint(module) {
  const dist = new URL('./', module);
  const files = readdirSync(dist, { recursive: true }).map(x => x.replaceAll('\\', '/'))
    .filter(x => x.endsWith('.js') && !x.endsWith('.test.js')).sort();
  const hashes = files.map(file => [file, sha(readFileSync(new URL(file, dist)))]);
  return { distJsSha256: sha(JSON.stringify(hashes)), rbacSha256: new Map(hashes).get('engine/rbacRepair.js') };
}

function* workloads() {
  const small = JSON.parse(read('examples/rbac-repair/contract.json'));
  yield { name: 'small', source: read('examples/rbac-repair/access.yaml'), spec: small, cost: 3 };

  const namespace = 'kubernetes-dashboard';
  const subject = { namespace, name: namespace };
  const operation = { serviceAccount: subject, namespace, apiGroup: '', resource: 'configmaps',
    name: 'kubernetes-dashboard-settings' };
  const spec = { version: 1, scope: 'supplied-kubernetes-rbac',
    forbidden: [{ ...operation, verb: 'update' }], required: [{ ...operation, verb: 'get' }],
    edits: [
      { ...subject, id: 'unbind', cost: 1, op: 'remove-binding-subject', subject },
      { ...subject, id: 'narrow', cost: 3, op: 'remove-rule-verb', ruleIndex: 1, verb: 'update' },
    ] };
  yield { name: 'medium', source: read('benchmarks/corpora/cncf-production/kubernetes-dashboard.yaml'), spec, cost: 3 };

  // Independent protected operations plus unrelated service documents and rules.
  const mixed = { version: 1, scope: spec.scope, forbidden: [], required: [], edits: [] };
  const docs = [];
  const apiGroup = 'rbac.authorization.k8s.io';
  const apiVersion = apiGroup + '/v1';
  const active = 4;
  for (let i = 0; i < 16; i++) {
    const namespace = 'team-' + i;
    const metadata = { namespace, name: 'settings' };
    const subject = { namespace, name: 'reader' };
    const name = 'release-' + i;
    docs.push(
      { apiVersion: 'v1', kind: 'ConfigMap', metadata: { namespace, name }, data: { message: 'x'.repeat(384) } },
      { apiVersion, kind: 'Role', metadata, rules: [
        { apiGroups: [''], resources: ['configmaps'], resourceNames: [name], verbs: ['get', 'update'] },
        { apiGroups: [''], resources: ['services', 'endpoints'], verbs: ['get', 'list', 'watch'] },
      ] },
      { apiVersion, kind: 'RoleBinding', metadata, roleRef: { apiGroup, kind: 'Role', name: metadata.name },
        subjects: [{ ...subject, kind: 'ServiceAccount' }] },
    );
    if (i >= active) continue;
    const q = { serviceAccount: subject, namespace, apiGroup: '', resource: 'configmaps', name };
    mixed.forbidden.push({ ...q, verb: 'update' });
    mixed.required.push({ ...q, verb: 'get' });
    mixed.edits.push(
      { ...metadata, id: 'unbind-' + i, cost: 1, op: 'remove-binding-subject', subject },
      { ...metadata, id: 'narrow-' + i, cost: 3, op: 'remove-rule-verb', ruleIndex: 0, verb: 'update' },
    );
  }
  yield { name: 'large', source: docs.map(d => stringify(d)).join('---\n'), spec: mixed, cost: 3 * active };
}

const budget = { timeBudgetMs: 30_000 };
const review = (core, input) => core.reviewRbacRepairFromStrings(input.source, input.contract, budget);
const compare = (core, input) => core.compareRbacChangeFromStrings(input.source, input.contract, input.candidate);
const replay = (core, x) => core.verifyRbacRepairFromStrings(x.source, x.contract, x.report.bundle);
const replayReview = (core, x) => core.verifyRbacReviewFromStrings(x.source, x.contract, x.report, budget);
const sessionReview = (session, x) => session.review(x.source, x.contract, budget);
const sessionCompare = (session, x) => session.compare(x.source, x.contract, x.candidate);

const scenarios = [
  ['review', review], ['compare', compare], ['verifyProof', replay], ['verifyReview', replayReview],
  ['changingContract', review, sessionReview], ['changingCandidate', compare, sessionCompare],
  ['repeatReview', review, sessionReview], ['repeatCompare', compare, sessionCompare],
  ['changingSource', review, sessionReview],
];

function inputsFor({ name, source, spec, cost }) {
  const contract = JSON.stringify(spec);
  const report = review(before, { source, contract });
  assert.equal(report.choices.status, 'optimal', name);
  assert.equal(report.choices.cost, cost);
  const candidate = report.bundle.patchedSource;
  const input = { source, contract, report, candidate };
  assert.equal(compare(before, input).status, 'pass', name);
  const dynamic = Array.from({ length: trials + warmups }, (_, i) => {
    const edited = structuredClone(spec);
    edited.edits[1].cost += i + 1;
    // Balance both outcomes across reference-first and candidate-first trials.
    const invalid = [false, true, true, false][(i + 4 - warmups) % 4];
    const changed = invalid ? source.replaceAll(spec.required[0].name, 'retired-name') : source;
    return {
      changingContract: { ...input, contract: JSON.stringify(edited), cost: cost + i + 1 },
      changingCandidate: { ...input, candidate: '# change ' + i + '\n' + (invalid ? source : candidate),
        expected: invalid ? 'fail' : 'pass' },
      changingSource: { ...input, source: '# revision ' + i + '\n' + changed,
        expected: invalid ? 'infeasible' : 'optimal' },
    };
  });
  return { input, dynamic };
}

// Keep the full public wire payload including proofs, costs, and choice statistics.
const stable = value => JSON.parse(JSON.stringify(value, (k, v) => k === 'elapsedMs' ? undefined : v));
function check(label, op, x, left, right) {
  if (op === review) {
    assert.equal(left.choices.status, x.expected ?? 'optimal', label);
    assert.equal(left.bundle.plan.status, left.choices.status, label);
    if (x.cost !== undefined) assert.equal(left.choices.cost, x.cost, label);
  } else if (op === compare) assert.equal(left.status, x.expected ?? 'pass', label);
  else assert.equal(left.valid, true, label);
  assert.deepEqual(stable(right), stable(left), label);
}

const median = sorted => {
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
};
const sorted = a => [...a].sort((x, y) => x - y);
const round = value => +value.toFixed(4);
function summarize(pairs) {
  function timings(column) {
    const times = sorted(pairs.map(p => p[column]));
    return { p50: round(median(times)), ...(times.length >= 20 &&
      { p95: round(times[Math.ceil(times.length * 0.95) - 1]) }) };
  }
  const ratios = pairs.map(([a, b]) => a / b);
  const ratio = round(median(sorted(ratios)));
  const summary = { referenceMs: timings(0), candidateMs: timings(1), pairedSpeedup: ratio };
  if (pairs.length >= 20) {
    // Resample *pairs*, retaining both observations and their shared input.
    let seed = 0x5ea12026;
    const draws = sorted(Array.from({ length: 2000 }, () => median(sorted(ratios.map(() => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return ratios[Math.floor((seed / 2 ** 32) * ratios.length)];
    })))));
    summary.bootstrap95 = [round(draws[49]), round(draws[1949])];
  }
  return summary;
}

function measured(fn, api, input) {
  const start = process.hrtime.bigint();
  const result = fn(api, input);
  const elapsed = Number(process.hrtime.bigint() - start) / 1e6;
  return { elapsed, result };
}
function benchmark(workload) {
  const { input, dynamic } = inputsFor(workload);
  const runs = {};
  for (const [label, op, sessionOp] of scenarios) {
    const session = sessionOp ? after.createRbacReviewSession() : null;
    const pairs = [];
    for (let i = 0; i < warmups + trials; i++) {
      const x = dynamic[i][label] ?? input;
      let a, b;
      if ((i - warmups) % 2 === 0) {
        a = measured(op, before, x);
        b = measured(sessionOp ?? op, session ?? after, x);
      } else {
        b = measured(sessionOp ?? op, session ?? after, x);
        a = measured(op, before, x);
      }
      check(workload.name + '/' + label + '/' + i, op, x, a.result, b.result);
      if (i >= warmups) pairs.push([a.elapsed, b.elapsed]);
    }
    if (session) {
      session.clear();
      check(label + '/afterClear', op, input, op(before, input), sessionOp(session, input));
      session.clear();
    }
    runs[label] = { ...summarize(pairs), pairsMs: pairs };
  }
  return { name: workload.name, bytes: Buffer.byteLength(input.source), sourceSha256: sha(input.source),
    contractSha256: sha(input.contract), candidateSha256: sha(input.candidate), runs };
}

const report = {
  schema: 1, quick, trials, warmups, sessions,
  reference: hasSnapshot ? 'snapshot-one-shot' : 'current-one-shot',
  runtime: { node: process.version, platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model },
  baseline: fingerprint(hasSnapshot ? snapshot : current), candidate: fingerprint(current),
  benchmarkSha256: sha(read('scripts/bench-policy-latency.mjs')),
  workloads: [...workloads()].map(benchmark),
};
if (values.write) {
  writeFileSync(new URL('benchmarks/results/policy-latency.json', root), JSON.stringify(report) + '\n');
}
console.log('Reference: ' + report.reference + ', paired trials: ' + trials + ', warm-ups: ' + warmups);
console.table(report.workloads.flatMap(w => Object.entries(w.runs).map(([name, r]) => ({
  workload: w.name, operation: name, refP50: r.referenceMs.p50, newP50: r.candidateMs.p50,
  ...(r.bootstrap95 && { refP95: r.referenceMs.p95, newP95: r.candidateMs.p95 }),
  pairedSpeedup: r.pairedSpeedup, ...(r.bootstrap95 && { bootstrap95: r.bootstrap95.join(' to ') }),
}))));
