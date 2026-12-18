// Offline verification only. Use the same synthetic contracts and pinned
// distribution bytes as check-policy-parity.mjs. Never create a disk store.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { parseAllDocuments } from 'yaml';
import * as wasm from '@relate/relate-wasm';
import { NativeRelateDriver } from '../packages/cli/dist/driver.js';
import {
  ReviewHistory, reviewRbacRepairFromStrings, verifyRbacRepairFromStrings, verifyRbacReviewFromStrings,
} from '../packages/core/dist/index.js';

const require = createRequire(import.meta.url);
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const study = JSON.parse(read('benchmarks/results/rbac-applicability.json'));
const parity = JSON.parse(read('benchmarks/results/policy-parity.json'));
const rows = parity.rows.filter(r => r.id.endsWith('.yaml'));
assert.equal(parity.mismatches, 0);
assert.equal(rows.length, 36);
assert.equal(new Set(rows.map(r => r.id)).size, rows.length);
assert.deepEqual(rows.map(r => r.id), study.files.map(f => f.file).sort());
const sha = value => createHash('sha256').update(value).digest('hex');
const digest = value => 'sha256:' + sha(value);
const key = fields => digest(JSON.stringify(fields));
const wireHash = value => sha(JSON.stringify(value, (k, v) => k === 'elapsedMs' ? undefined : v));
const budget = { timeBudgetMs: 30_000 };

function contractFor(fixture) {
  const task = fixture.fullBundleTasks[0];
  const [namespace, name] = task?.serviceAccount.split('/') ?? ['parity', fixture.file.slice(0, -5)];
  const q = { serviceAccount: { namespace, name }, namespace: task?.bindingNamespace ?? 'parity',
    apiGroup: task?.apiGroup ?? '', resource: task?.resource ?? 'configmaps', name: task?.objectName ?? 'sample' };
  return JSON.stringify({ version: 1, scope: 'supplied-kubernetes-rbac', forbidden: [{ ...q, verb: 'update' }],
    required: task ? [{ ...q, verb: 'get' }] : [], ...(!fixture.rawAccepted && { defaultNamespace: 'default' }) });
}

function replay(row, source, contract) {
  let value;
  try {
    value = reviewRbacRepairFromStrings(source, contract, budget);
  } catch (error) {
    assert.equal(row.status, 'rejected', row.id + ': ' + error.message);
    assert.equal(wireHash({ error: { name: error.name, message: error.message } }), row.review, row.id);
    assert.equal(row.verification, undefined);
    return null;
  }
  assert.equal(value.choices.status, row.status, row.id);
  assert(['optimal', 'infeasible'].includes(row.status));
  assert.equal(wireHash({ value }), row.review, row.id + ' report');
  const report = JSON.parse(JSON.stringify(value));
  const outcomes = {
    proof: verifyRbacRepairFromStrings(source, contract, report.bundle),
    review: verifyRbacReviewFromStrings(source, contract, report, budget),
    ...(report.alternative && { alternative: verifyRbacRepairFromStrings(source, contract, report.alternative) }),
  };
  for (const result of Object.values(outcomes)) assert.equal(result.valid, true, row.id + ': ' + result.errors.join(' '));
  assert.equal(wireHash(outcomes), row.verification, row.id + ' verification');
  assert.equal(sha(report.bundle.patchedSource ?? source), row.candidate, row.id + ' candidate');
  return report;
}

// Reconstruct the expected graph from the raw contract and replayed report.
// This corpus has only explicit resource requests by service accounts.
function expected(seq, source, contract, { bundle, choices, catalog }) {
  const policy = JSON.parse(contract);
  const sourceDigest = digest(source), contractDigest = digest(contract);
  const selected = new Set(bundle.plan.selectedCutIds);
  const summary = {
    id: key([sourceDigest, contractDigest]), seq, status: choices.status, sourceDigest, contractDigest,
    candidateDigest: bundle.patchedSource === null ? null : digest(bundle.patchedSource),
    cost: choices.cost ?? null, optimalSets: choices.count ?? null,
    required: policy.required.length, forbidden: policy.forbidden.length, selected: selected.size, edits: catalog.length,
  };
  const operations = new Map(), edits = new Map(), impacts = [];
  for (const intent of ['required', 'forbidden']) {
    for (const q of policy[intent]) {
      const account = q.serviceAccount;
      const id = key(['ServiceAccount', account.namespace, account.name, q.verb, 'resource',
        q.namespace, q.apiGroup, q.resource, q.name]);
      const subject = 'ServiceAccount ' + account.namespace + '/' + account.name;
      const target = q.resource + (q.apiGroup ? '.' + q.apiGroup : '');
      const label = subject + ' · ' + q.verb + ' ' + [q.namespace, target, q.name].filter(Boolean).join('/');
      assert(!operations.has(id));
      operations.set(id, { label, value: intent });
    }
  }
  const required = [...operations.values()].filter(o => o.value === 'required');
  for (const e of catalog) {
    const id = key([sourceDigest, e.op, e.targetKind, e.namespace, e.name, e.field, e.index, e.verb, e.resource]);
    const object = [e.namespace, e.name].filter(Boolean).join('/');
    const change = [e.op, e.verb, e.resource].filter(Boolean).join(' ');
    const label = e.targetKind + ' ' + object + ' · ' + e.field + '[' + e.index + '] ' + change;
    assert(!edits.has(id));
    edits.set(id, { label, value: {
      selected: selected.has(e.id), cost: e.cost, breaks: e.breaks.length,
      frequency: choices.status === 'optimal' ? choices.choices.find(c => c.id === e.id).frequency : 'infeasible',
    } });
    for (const index of new Set(e.breaks.map(b => b.index))) {
      impacts.push({ edit: label, operation: required[index].label });
    }
  }
  const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
  impacts.sort((a, b) => compare(a.edit, b.edit) || compare(a.operation, b.operation));
  return { summary, operations, edits, impacts };
}

function diff(a, b) {
  const left = a.summary, right = b.summary;
  function changes(before, after) {
    const keys = [...new Set([...before.keys(), ...after.keys()])].sort();
    return keys.map(k => ({
      key: k, label: (before.get(k) ?? after.get(k)).label,
      before: before.get(k)?.value ?? null, after: after.get(k)?.value ?? null,
    })).filter(c => JSON.stringify(c.before) !== JSON.stringify(c.after));
  }
  return {
    left, right, sameSource: left.sourceDigest === right.sourceDigest,
    sameContract: left.contractDigest === right.contractDigest,
    costDelta: left.cost === null || right.cost === null ? null : right.cost - left.cost,
    changes: changes(a.edits, b.edits), operations: changes(a.operations, b.operations),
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
    query, close: () => db.free(),
    async executeBatch(statements) {
      for (const { cypher, params } of statements) await query(cypher, params);
    },
  };
}

async function counts(db, reviews) {
  const distinct = values => new Set(values).size;
  const sum = values => values.reduce((n, value) => n + value, 0);
  const nodes = {
    ShearReviewStore: 1, ShearReview: reviews.length,
    ReviewManifest: distinct(reviews.flatMap(({ summary: s }) => [s.sourceDigest, s.candidateDigest]).filter(Boolean)),
    ShearEdit: distinct(reviews.flatMap(r => [...r.edits.keys()])),
    ShearOperation: distinct(reviews.flatMap(r => [...r.operations.keys()])),
  };
  const edges = {
    USES_SOURCE: reviews.length, PRODUCES: reviews.filter(r => r.summary.candidateDigest).length,
    WEIGHS: sum(reviews.map(r => r.edits.size)), DECIDES: sum(reviews.map(r => r.operations.size)),
    BLOCKS: sum(reviews.map(r => r.impacts.length)),
  };
  async function check(pattern, expected) {
    const result = await db.query('MATCH ' + pattern + ' RETURN count(*) AS n');
    assert(!result.error, result.error);
    assert.equal(Number(result.rows[0].n), expected, pattern);
  }
  for (const [label, n] of Object.entries(nodes)) await check('(n:' + label + ')', n);
  for (const [type, n] of Object.entries(edges)) await check('()-[r:' + type + ']->()', n);
  const total = { nodes: sum(Object.values(nodes)), edges: sum(Object.values(edges)), impacts: edges.BLOCKS };
  await check('(n)', total.nodes);
  await check('()-[r]->()', total.edges);
  return total;
}

wasm.initSync({ module: readFileSync(require.resolve('@relate/relate-wasm/relate_bg.wasm')) });
const drivers = [new NativeRelateDriver(':memory:'), wasmDriver(new wasm.RelateDb())];
try {
  const histories = drivers.map(db => new ReviewHistory(db));
  for (const history of histories) await history.initialize();
  const reviews = [];
  let docs = 0, rejected = 0, diffs = 0;
  for (const row of rows) {
    assert.match(row.id, /^[a-z0-9-]+\.yaml$/);
    const fixture = study.files.find(f => f.file === row.id);
    const source = read('benchmarks/corpora/cncf-production/' + row.id);
    const contract = contractFor(fixture);
    assert.equal(sha(source), fixture.fixtureSha256, row.id);
    assert.equal(sha(source), row.source, row.id);
    assert.equal(sha(contract), row.contract, row.id);
    assert.equal(row.status === 'rejected', !fixture.rawAcceptedWithDefaultNamespace, row.id);
    const documents = parseAllDocuments(source).filter(d => d.toJS()).length;
    assert.equal(documents, fixture.documents, row.id);
    docs += documents;
    const report = replay(row, source, contract);
    if (!report) { rejected++; continue; }
    const item = expected(reviews.length + 1, source, contract, report);
    for (const h of histories) {
      assert.deepEqual(await h.record(source, contract, report), { inserted: true, review: item.summary }, row.id);
    }
    reviews.push(item);
  }
  assert.equal(docs, study.summary.totalNonemptyDocuments);
  assert.equal(rejected, 6);
  const summaries = reviews.map(r => r.summary);
  for (const h of histories) assert.deepEqual(await h.list(), [...summaries].reverse());
  for (const [i, item] of reviews.entries()) {
    const { summary: s, impacts } = item;
    const trace = {
      parents: summaries.filter(p => p.seq < s.seq && p.candidateDigest === s.sourceDigest).map(p => p.id).sort(),
      children: summaries.filter(c => c.seq > s.seq && c.sourceDigest === s.candidateDigest).map(c => c.id).sort(),
      impacts,
    };
    for (const h of histories) assert.deepEqual(await h.trace(s.id), trace);
    for (const other of reviews.slice(i + 1)) {
      const delta = diff(item, other);
      assert.equal(delta.sameSource, false);
      for (const h of histories) assert.deepEqual(await h.compare(s.id, other.summary.id), delta);
      diffs++;
    }
  }
  const graph = await counts(drivers[0], reviews);
  assert.deepEqual(await counts(drivers[1], reviews), graph);
  console.log(JSON.stringify({
    files: rows.length, docs, optimal: summaries.filter(r => r.status === 'optimal').length,
    infeasible: summaries.filter(r => r.status === 'infeasible').length, rejected,
    traces: reviews.length, diffs, ...graph,
  }));
} finally {
  for (const driver of drivers) await driver.close();
}
