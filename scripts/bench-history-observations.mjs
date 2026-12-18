#!/usr/bin/env node
// Offline Relate native and WASM comparison on the same verified review stream.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { cpus, tmpdir } from 'node:os';
import { join } from 'node:path';

const options = process.argv.slice(2);
assert.ok(options.length <= 1 && options.every(v => ['--quick', '--write', '--check'].includes(v)), 'Expected --quick, --write or --check');
const quick = options.includes('--quick');
const write = options.includes('--write');
assert.ok(!(quick && write), 'Refusing to overwrite results with a smoke run');
const depths = quick ? [1, 4] : [1, 16, 64];
const size = depths.at(-1);
const samples = quick ? 2 : 30;
const require = createRequire(import.meta.url);
const read = file => readFileSync(new URL(file, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const fixture = file => read('../examples/rbac-split/' + file);
const source = fixture('access.yaml');
const { version, scope, forbidden, required } = JSON.parse(fixture('contract.json'));
const digest = value => 'sha256:' + createHash('sha256').update(value).digest('hex');
const bytes = value => Buffer.byteLength(JSON.stringify(value));
const reportFile = new URL('../benchmarks/results/relate-review-history.json', import.meta.url);
const lock = JSON.parse(read('../package-lock.json'));
const provenance = {
  nativeVersion: lock.packages['node_modules/@relate/relate'].version,
  wasmVersion: lock.packages['node_modules/@relate/relate-wasm'].version,
  sourceDigest: digest(source), fixtureDigest: digest(fixture('contract.json')),
  historyDigest: digest(read('../packages/core/src/engine/reviewHistory.ts')),
  benchmarkDigest: digest(read('./bench-history-observations.mjs')),
};

async function timed(fn) {
  const start = process.hrtime.bigint();
  const result = await fn();
  return { result, ms: Number(process.hrtime.bigint() - start) / 1e6 };
}

function stats(xs) {
  const a = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(a.length / 2);
  return {
    n: a.length, p50: a.length % 2 ? a[mid] : (a[mid - 1] + a[mid]) / 2,
    p95: a.length < 20 ? null : a[Math.ceil(a.length * 0.95) - 1],
  };
}

function wasmDriver(db) {
  async function query(text, params) {
    const { error, rows = [], columns } = JSON.parse(db.execute(text, params ? JSON.stringify(params) : null));
    if (error) throw new Error(error);
    return { rows: rows.map(row => Array.isArray(row)
      ? Object.fromEntries(columns.map((name, i) => [name, row[i]])) : row) };
  }
  return {
    query,
    async executeBatch(statements) {
      for (const { cypher, params } of statements) await query(cypher, params);
    },
    close: () => db.free(),
  };
}

function contractFor(seq) {
  const followup = seq === size;
  const protectUpdate = seq % 2 === 1;
  const target = { namespace: 'payments', name: 'release-editor', ruleIndex: 0, verb: 'update' };
  const spec = followup ? {
    version, scope, forbidden: [required[0]], required: [],
    edits: [{ id: 'binding', op: 'remove-binding-subject', cost: 1, namespace: 'payments',
      name: 'release-operators', subject: required[0].serviceAccount }],
  } : {
    version, scope, forbidden, required: required.slice(0, protectUpdate ? 3 : 2),
    edits: [
      { ...target, id: 'cell', op: 'remove-rule-cell', resource: 'configmaps', cost: seq + 1 },
      { ...target, id: 'verb', op: 'remove-rule-verb', cost: 1 },
    ],
  };
  return JSON.stringify(spec);
}

function expectedRow(seq, yaml, contract, candidate) {
  const spec = JSON.parse(contract);
  const sourceDigest = digest(yaml);
  const contractDigest = digest(contract);
  return {
    id: digest(JSON.stringify([sourceDigest, contractDigest])), seq, status: 'optimal',
    sourceDigest, contractDigest, candidateDigest: digest(candidate),
    cost: seq % 2 ? seq + 1 : 1, optimalSets: '1', required: spec.required.length,
    forbidden: 1, selected: 1, edits: spec.edits.length,
  };
}

async function makeRecord(seq, first) {
  const followup = seq === size;
  const yaml = followup ? first.report.bundle.patchedSource : source;
  const contract = contractFor(seq);
  const report = reviewRbacRepairFromStrings(yaml, contract);
  const serialized = JSON.stringify(report);
  const input = JSON.parse(serialized);
  const replay = await timed(() => verifyRbacReviewFromStrings(yaml, contract, input));
  assert.ok(replay.result.valid, replay.result.errors.join(', '));
  const expected = expectedRow(seq, yaml, contract, input.bundle.patchedSource);
  assert.deepEqual(input.bundle.plan.selectedCutIds, [followup ? 'binding' : seq % 2 ? 'cell' : 'verb']);
  return { yaml, contract, report: input, expected, replayMs: replay.ms, reportBytes: Buffer.byteLength(serialized) };
}

async function record(history, item, inserted = true) {
  const { yaml, contract, report, expected } = item;
  const { result, ms } = await timed(() => history.record(yaml, contract, report));
  assert.deepEqual(result, { inserted, review: expected });
  return ms;
}

function checkDelta(delta, left, right) {
  assert.deepEqual(delta.left, left);
  assert.deepEqual(delta.right, right);
  assert.equal(delta.sameSource, true);
  assert.equal(delta.sameContract, false);
  assert.equal(delta.costDelta, -1);
  assert.equal(delta.changes.length, 2);
  const cell = delta.changes.find(c => c.before.cost === 2);
  const verb = delta.changes.find(c => c.before.cost === 1);
  const state = (selected, cost, breaks) => ({ selected, frequency: selected ? 'always' : 'never', cost, breaks });
  assert.deepEqual(cell.before, state(true, 2, 0));
  assert.deepEqual(cell.after, state(false, right.seq + 1, 0));
  assert.deepEqual(verb.before, state(false, 1, 1));
  assert.deepEqual(verb.after, state(true, 1, 0));
  assert.equal(delta.operations.length, 1);
  assert.equal(delta.operations[0].before, 'required');
  assert.equal(delta.operations[0].after, null);
  assert.match(delta.operations[0].label, /update.*services/);
}

function queries(rows) {
  const last = rows.at(-1);
  const first = rows[0];
  const followed = rows.length === size;
  const right = followed ? rows.at(-3) : last;
  const operations = {
    list: [h => h.list(), value => assert.deepEqual(value, [...rows].reverse())],
    trace: [h => h.trace(first.id), trace => {
      assert.deepEqual(trace.parents, []);
      assert.deepEqual(trace.children, followed ? [last.id] : []);
      assert.equal(trace.impacts.length, 1);
      assert.match(trace.impacts[0].operation, /update.*services/);
    }],
  };
  if (rows.length > 1)
    operations.compare = [h => h.compare(first.id, right.id), value => checkDelta(value, first, right)];
  if (followed)
    operations.traceParents = [h => h.trace(last.id), trace => {
      const expected = rows.filter(r => r.seq % 2 === 1).map(r => r.id).sort();
      assert.deepEqual(trace, { parents: expected, children: [], impacts: [] });
    }];
  return operations;
}

const order = i => i % 2 ? ['wasm', 'native'] : ['native', 'wasm'];
function graphAt(depth) {
  const final = Number(depth === size);
  const regular = depth - final;
  const odds = Math.ceil(regular / 2);
  const nodes = { ShearReviewStore: 1, ShearReview: depth, ReviewManifest: depth === 1 ? 2 : 3 + final,
    ShearOperation: 4, ShearEdit: 2 + final };
  const edges = { USES_SOURCE: depth, PRODUCES: depth, WEIGHS: regular * 2 + final,
    DECIDES: regular * 3 + odds + final, BLOCKS: odds };
  const total = obj => Object.values(obj).reduce((a, b) => a + b, 0);
  return { nodes, edges, totalNodes: total(nodes), totalRelationships: total(edges) };
}

async function verifyGraph(db, depth) {
  const graph = graphAt(depth);
  async function count(pattern, expected, distinct = '*') {
    const result = await db.query('MATCH ' + pattern + ' RETURN count(' + distinct + ') AS n');
    assert.ok(!result.error, result.error);
    assert.equal(Number(result.rows[0].n), expected, pattern + ' count ' + distinct);
  }
  await count('(n)', graph.totalNodes);
  await count('()-[r]->()', graph.totalRelationships);
  for (const [label, n] of Object.entries(graph.nodes)) {
    await count('(n:' + label + ')', n);
    if (['ShearOperation', 'ShearEdit'].includes(label)) await count('(n:' + label + ')', n, 'DISTINCT n.key');
  }
  for (const [type, n] of Object.entries(graph.edges)) await count('()-[r:' + type + ']->()', n);
  return graph;
}

async function measureQueries(histories, rows) {
  const measurements = {};
  for (const [name, [run, check]] of Object.entries(queries(rows))) {
    const raw = [];
    let reference;
    for (let i = -2; i < samples; i++) {
      const pair = { order: order(i) };
      for (const key of pair.order) {
        const { result, ms } = await timed(() => run(histories[key]));
        check(result);
        reference ??= result;
        assert.deepEqual(result, reference);
        pair[key] = ms;
      }
      if (i >= 0) raw.push(pair);
    }
    measurements[name] = {
      result: reference, resultBytes: bytes(reference), resultDigest: digest(JSON.stringify(reference)),
      nativeMs: stats(raw.map(p => p.native)), wasmMs: stats(raw.map(p => p.wasm)), rawMs: raw,
    };
  }
  return measurements;
}

async function persistence(Driver, items, rows, memoryResults) {
  const dir = mkdtempSync(join(tmpdir(), 'shear-history-'));
  const file = join(dir, 'history.rl');
  try {
    const writable = new Driver(file);
    const history = new ReviewHistory(writable);
    const recordMs = [];
    let checkpointMs;
    try {
      await history.initialize();
      for (const item of items) recordMs.push(await record(history, item));
      checkpointMs = (await timed(() => writable.checkpoint())).ms;
    } finally { await writable.close(); }
    const before = digest(readFileSync(file));
    const { result: reader, ms: openMs } = await timed(() => new Driver(file, { readOnly: true }));
    const readonly = new ReviewHistory(reader);
    const readMs = {};
    let assertStoreMs;
    try {
      assertStoreMs = (await timed(() => readonly.assertStore())).ms;
      for (const [name, [query, check]] of Object.entries(queries(rows))) {
        const { result, ms } = await timed(() => query(readonly));
        check(result);
        assert.equal(digest(JSON.stringify(result)), memoryResults[name].resultDigest);
        readMs[name] = ms;
      }
      await verifyGraph(reader, size);
    } finally { await reader.close(); }
    const after = digest(readFileSync(file));
    assert.equal(after, before);
    return { fileBytes: statSync(file).size, checkpointMs, openMs, assertStoreMs, readMs,
      recordMs, summaryMs: stats(recordMs), unchangedAfterRead: true, before, after, graph: graphAt(size) };
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 3 }); }
}

if (options.includes('--check')) {
  validate(JSON.parse(readFileSync(reportFile, 'utf8')));
  console.log('Relate review history evidence verified.');
  process.exit(0);
}
const { ReviewHistory, reviewRbacRepairFromStrings, verifyRbacReviewFromStrings } = await import('@shear/core');
const native = await timed(() => import('../packages/cli/dist/driver.js'));
const wasm = await timed(async () => {
  const module = await import('@relate/relate-wasm');
  module.initSync({ module: readFileSync(require.resolve('@relate/relate-wasm/relate_bg.wasm')) });
  return module;
});
const Driver = native.result.NativeRelateDriver;
const resources = {};
const histories = {};
const initialMs = { nativeImport: native.ms, wasmImportReadInit: wasm.ms };
const items = [];
const rows = [];
const records = [];
const snapshots = [];
try {
  for (const name of order(0)) {
    const { ms } = await timed(async () => {
      resources[name] = name === 'native' ? new Driver(':memory:') : wasmDriver(new wasm.result.RelateDb());
      histories[name] = new ReviewHistory(resources[name]);
      await histories[name].initialize();
    });
    initialMs[name + 'OpenInitialize'] = ms;
  }
  for (let i = 0; i < size; i++) {
    const item = await makeRecord(i + 1, items[0]);
    items.push(item);
    rows.push(item.expected);
    const pair = { seq: i + 1, order: order(i), replayMs: item.replayMs, reportBytes: item.reportBytes };
    for (const key of pair.order) pair[key + 'Ms'] = await record(histories[key], item);
    records.push(pair);
    if (depths.includes(i + 1)) {
      const measurements = await measureQueries(histories, rows);
      const graph = await verifyGraph(resources.native, i + 1);
      assert.deepEqual(await verifyGraph(resources.wasm, i + 1), graph);
      snapshots.push({ depth: i + 1, graph, measurements });
      console.log('Verified history at depth', i + 1, Object.keys(measurements));
    }
  }
  for (const h of Object.values(histories)) {
    await record(h, items[0], false);
    assert.deepEqual(await h.list(), [...rows].reverse());
  }
} finally {
  for (const driver of Object.values(resources)) await driver.close();
}
const disk = quick ? null : await persistence(Driver, items, rows, snapshots.at(-1).measurements);
const output = {
  version: 1, node: process.version, platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model,
  ...provenance,
  candidates: [items[0], items[1], items.at(-1)].map(i => i.report.bundle.patchedSource),
  initialMs, samples, records, snapshots, disk,
  summary: { nativeRecordMs: stats(records.map(r => r.nativeMs)), wasmRecordMs: stats(records.map(r => r.wasmMs)),
    standaloneReplayMs: stats(records.map(r => r.replayMs)), expectedRowsDigest: digest(JSON.stringify(rows)) },
};
console.log(output.summary);
output.evidenceDigest = digest(JSON.stringify(output));
validate(output);
writeFileSync(process.env.SHEAR_HISTORY_OUTPUT, JSON.stringify(output, null, 2) + '\n', { flag: 'wx' });

function validate(report) {
  const { evidenceDigest, ...payload } = report;
  assert.equal(evidenceDigest, digest(JSON.stringify(payload)), 'Report content digest mismatch');
  for (const [k, v] of Object.entries(provenance)) assert.equal(report[k], v, k);
  assert.equal(report.version, 1);
  assert.match(report.node, /^v\d+\.\d+\.\d+$/);
  assert.equal(report.samples, samples);
  assert.equal(report.records.length, size);
  assert.deepEqual(report.snapshots.map(s => s.depth), depths);
  assert.equal(report.candidates.length, 3);
  assert.equal(new Set([source, ...report.candidates]).size, 4);
  const checkMs = ms => assert.ok(Number.isFinite(ms) && ms >= 0, 'Invalid duration ' + ms);
  const positive = n => assert.ok(Number.isSafeInteger(n) && n > 0);
  for (const name of ['nativeImport', 'wasmImportReadInit', 'nativeOpenInitialize', 'wasmOpenInitialize'])
    checkMs(report.initialMs[name]);
  const expected = report.records.map((r, i) => {
    assert.equal(r.seq, i + 1);
    assert.deepEqual(r.order, order(i));
    for (const t of [r.nativeMs, r.wasmMs, r.replayMs]) checkMs(t);
    positive(r.reportBytes);
    const followup = r.seq === size;
    return expectedRow(r.seq, followup ? report.candidates[0] : source,
      contractFor(r.seq), report.candidates[followup ? 2 : i % 2]);
  });
  assert.deepEqual(report.summary, {
    nativeRecordMs: stats(report.records.map(r => r.nativeMs)), wasmRecordMs: stats(report.records.map(r => r.wasmMs)),
    standaloneReplayMs: stats(report.records.map(r => r.replayMs)), expectedRowsDigest: digest(JSON.stringify(expected)),
  });
  for (const { depth, graph, measurements } of report.snapshots) {
    assert.deepEqual(graph, graphAt(depth));
    const checks = queries(expected.slice(0, depth));
    assert.deepEqual(Object.keys(measurements).sort(), Object.keys(checks).sort());
    for (const [name, m] of Object.entries(measurements)) {
      checks[name][1](m.result);
      assert.equal(m.resultDigest, digest(JSON.stringify(m.result)));
      assert.equal(m.resultBytes, bytes(m.result));
      assert.equal(m.rawMs.length, samples);
      m.rawMs.forEach((p, i) => {
        assert.deepEqual(p.order, order(i));
        checkMs(p.native);
        checkMs(p.wasm);
      });
      for (const engine of ['native', 'wasm'])
        assert.deepEqual(m[engine + 'Ms'], stats(m.rawMs.map(p => p[engine])));
    }
  }
  const { disk } = report;
  if (quick) return assert.equal(disk, null);
  assert.equal(disk.unchangedAfterRead, true);
  assert.match(disk.before, /^sha256:[0-9a-f]{64}$/);
  assert.equal(disk.after, disk.before);
  assert.deepEqual(disk.graph, graphAt(size));
  positive(disk.fileBytes);
  assert.equal(disk.recordMs.length, size);
  assert.deepEqual(Object.keys(disk.readMs).sort(), Object.keys(queries(expected)).sort());
  for (const t of [disk.checkpointMs, disk.openMs, disk.assertStoreMs, ...disk.recordMs, ...Object.values(disk.readMs)])
    checkMs(t);
  assert.deepEqual(disk.summaryMs, stats(disk.recordMs));
}
