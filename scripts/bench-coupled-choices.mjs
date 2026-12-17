// Synthetic Boolean formulas only. Run at the repository root with Node 20+.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { cpus } from 'node:os';
import ts from 'typescript';

const args = process.argv.slice(2);
const baselinePath = args.find(arg => arg.startsWith('--baseline='))?.slice(11);
assert(args.every(arg => ['--check', '--write'].includes(arg) || arg.startsWith('--baseline=')));
assert(!args.includes('--check') || !args.includes('--write'));
const resultPath = new URL('../benchmarks/results/coupled-choices.json', import.meta.url);
const enginePath = new URL('../packages/core/src/engine/repairChoices.ts', import.meta.url);
const hash = text => createHash('sha256').update(text).digest('hex');
async function load(path) {
  const source = readFileSync(path, 'utf8').replace(/^\uFEFF/, '').replaceAll('\r\n', '\n');
  const js = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const module = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));
  return { solve: module.analyzeRepairChoices, sha256: hash(source) };
}
const engine = await load(enginePath);
const baseline = baselinePath && await load(baselinePath === '-' ? 0 : baselinePath);
const previousHash = '34335acca6ec4de9debe49fc657a6e4f5f5026a9db225755faeb24ccf43d2e1a';
const timing = { warmups: 2, samples: 12, order: 'alternating-previous-first', statistic: 'median-ms' };
if (args.includes('--write')) assert.equal(baseline?.sha256, previousHash, 'Expected the frozen frontier baseline');
const bit = (mask, i) => (mask >> i) & 1;
const id = i => 'v' + i;

// The comb has only the first horizontal rail. Each rung has equal endpoint
// costs. Its optimal assignments are binary strings with no adjacent omissions.
function strip(width, length, kind = 'grid') {
  const edits = [], forbidden = [], required = [];
  for (let x = 0; x < length; x++) {
    for (let y = 0; y < width; y++) {
      const i = x * width + y;
      const cost = kind === 'comb' ? 1 + x % 5 : 1 + ((x * 19 + y * 31 + x * y) % 7);
      edits.push({ id: id(i), cost });
      if (y) forbidden.push([id(i - 1), id(i)]);
      if (x && (kind !== 'comb' || y === 0)) forbidden.push([id(i - width), id(i)]);
    }
    if (kind === 'protected' && x % 3 === 0) {
      required.push([[id(x * width)], [id(x * width + 1)]]);
    }
  }
  return { edits, forbidden, required };
}

// Independent transfer DP over whole column masks, without calling the engine
// or parsing its clauses. Forward counts and a reverse cost pass recover every
// conditional minimum. Costs in each table include its current column.
function transfer(width, length, kind, edits) {
  const full = 2 ** width - 1;
  const rail = kind === 'comb' ? 1 : full;
  const masks = Array.from({ length: full + 1 }, (_, m) => m)
    .filter(m => ((m | (m >> 1)) & (full >> 1)) === (full >> 1));
  const neighbors = masks.map(m => masks.flatMap((p, i) => ((m | p) & rail) === rail ? [i] : []));
  const weights = Array.from({ length }, (_, x) => masks.map(m => {
    if (kind === 'protected' && x % 3 === 0 && (m & 3) === 3) return Infinity;
    let cost = 0;
    for (let y = 0; y < width; y++) cost += bit(m, y) * edits[x * width + y].cost;
    return cost;
  }));
  const prefix = [weights[0]];
  let counts = weights[0].map(c => Number.isFinite(c) ? 1n : 0n);
  for (let x = 1; x < length; x++) {
    const nextCounts = [];
    prefix.push(weights[x].map((w, j) => {
      let best = Infinity, ways = 0n;
      for (const k of neighbors[j]) {
        const c = prefix[x - 1][k] + w;
        if (c < best) { best = c; ways = 0n; }
        if (c === best && Number.isFinite(c)) ways += counts[k];
      }
      nextCounts.push(ways);
      return best;
    }));
    counts = nextCounts;
  }
  const last = prefix.at(-1);
  const cost = Math.min(...last);
  const count = counts.reduce((s, n, j) => last[j] === cost ? s + n : s, 0n);
  const minima = edits.map(() => [Infinity, Infinity]);
  let suffix = weights.at(-1);
  for (let x = length - 1; x >= 0; x--) {
    masks.forEach((m, j) => {
      if (!Number.isFinite(suffix[j])) return;
      const c = prefix[x][j] + suffix[j] - weights[x][j];
      for (let y = 0; y < width; y++) {
        const pair = minima[x * width + y];
        pair[bit(m, y)] = Math.min(pair[bit(m, y)], c);
      }
    });
    if (x) suffix = weights[x - 1].map((w, j) =>
      w + Math.min(...neighbors[j].map(k => suffix[k])));
  }
  return { cost, count, minima };
}

function dense(n, seed) {
  const draw = limit => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return Math.floor(seed / 2 ** 32 * limit);
  };
  const edits = Array.from({ length: n }, (_, i) => ({ id: id(i), cost: 1 + draw(7) }));
  const forbidden = [], required = [];
  // A planted feasible set consists of the even indices.
  for (let i = 0; i < n; i++) {
    forbidden.push([id(i), id((i + 1) % n)]);
    for (let j = 0; j < 3; j++) {
      const triple = new Set([id(2 * draw(n / 2))]);
      while (triple.size < 3) triple.add(id(draw(n)));
      forbidden.push([...triple]);
    }
    required.push([[id(2 * draw(n / 2) + 1)], [id(draw(n)), id(draw(n))]]);
  }
  return { edits, forbidden, required };
}

function exhaustive({ edits, forbidden, required }) {
  const maskOf = ids => ids.reduce((m, name) => m | (1 << Number(name.slice(1))), 0);
  const hit = forbidden.map(maskOf);
  const keep = required.map(op => op.map(maskOf));
  const minima = edits.map(() => [Infinity, Infinity]);
  let cost = Infinity, count = 0n;
  for (let m = 0; m < 2 ** edits.length; m++) {
    if (!hit.every(c => m & c) || !keep.every(op => op.some(g => !(m & g)))) continue;
    const c = edits.reduce((s, e, i) => s + bit(m, i) * e.cost, 0);
    if (c < cost) { cost = c; count = 0n; }
    if (c === cost) count++;
    for (let i = 0; i < edits.length; i++) {
      const b = bit(m, i);
      minima[i][b] = Math.min(minima[i][b], c);
    }
  }
  return { cost, count, minima };
}

function measure(solver, input, oracle, maxStates) {
  const t = performance.now();
  const result = solver({ ...input, maxStates, deadlineMs: Date.now() + 30_000 });
  const elapsedMs = Number((performance.now() - t).toFixed(4));
  const resultSha256 = hash(JSON.stringify(result));
  const { status, stats } = result;
  assert.equal(stats.components, 1);
  if (status === 'budget') {
    assert.equal(stats.states, maxStates, 'unexpected time exhaustion');
    assert.deepEqual(Object.keys(result).sort(), ['stats', 'status']);
    return { status, ...stats, resultSha256, elapsedMs };
  }
  assert.equal(status, 'optimal');
  assert.equal(result.cost, oracle.cost);
  assert.equal(result.count, String(oracle.count));
  const selected = new Set(result.witness);
  const hits = g => g.some(v => selected.has(v));
  assert.equal(selected.size, result.witness.length);
  assert.deepEqual(input.edits.filter(e => selected.has(e.id)).map(e => e.id), result.witness);
  assert(input.forbidden.every(hits));
  assert(input.required.every(op => op.some(g => !hits(g))));
  assert.equal(input.edits.reduce((s, e) => s + (selected.has(e.id) ? e.cost : 0), 0), oracle.cost);
  assert.deepEqual(result.choices, input.edits.map(({ id }, i) => {
    const [no, yes] = oracle.minima[i];
    return { id, forcedCost: Number.isFinite(yes) ? yes : null, excludedCost: Number.isFinite(no) ? no : null,
      frequency: yes > oracle.cost ? 'never' : no > oracle.cost ? 'always' : 'sometimes' };
  }));
  return { status, ...stats, resultSha256, elapsedMs };
}

function median(samples) {
  const ordered = [...samples].sort((a, b) => a - b);
  const mid = ordered.length >> 1;
  return ordered.length % 2 ? ordered[mid] : Number(((ordered[mid - 1] + ordered[mid]) / 2).toFixed(5));
}

const cases = [];
function run(name, input, oracle, maxStates, compare = true, pressure = false) {
  const paired = compare && baseline;
  const repeated = Boolean(baseline);
  const versions = paired ? [baseline, engine] : [engine];
  const samples = new Map(versions.map(v => [v, []]));
  let observed;
  for (let i = repeated ? -timing.warmups : 0; i < (repeated ? timing.samples : 1); i++) {
    for (const version of i % 2 ? [...versions].reverse() : versions) {
      const { elapsedMs, ...result } = measure(version.solve, input, oracle, maxStates);
      observed ??= result;
      assert.deepEqual(result, observed, name + ' output changed across trials');
      if (i >= 0) samples.get(version).push(elapsedMs);
    }
  }
  function summary(version) {
    const samplesMs = samples.get(version);
    return { ...observed, elapsedMs: median(samplesMs), samplesMs };
  }
  const previous = paired ? summary(baseline) : undefined;
  const current = summary(engine);
  assert.equal(current.status, pressure ? 'budget' : 'optimal', name);
  const record = {
    name, variables: input.edits.length, clauses: input.forbidden.length, required: input.required.length,
    maxStates, oracle: { cost: oracle.cost, count: String(oracle.count),
      minimaSha256: hash(JSON.stringify(oracle.minima)) },
    previous, current,
  };
  cases.push(record);
  console.log(name, current.status, current.states, current.elapsedMs + 'ms', previous?.elapsedMs ?? '');
}

for (const [width, length, kind, cap, compare, pressure] of [
  [2, 100, 'grid', 8000, true], [3, 24, 'grid', 8000, true], [4, 32, 'grid', 8000, true],
  [5, 40, 'grid', 8000, true], [4, 48, 'protected', 8000, true],
  [2, 512, 'comb', 8000, false], [8, 96, 'grid', 50000, false],
  [9, 96, 'grid', 50000, false, true], [9, 96, 'grid', 100000, false],
]) {
  const input = strip(width, length, kind);
  const oracle = transfer(width, length, kind, input.edits);
  const tiny = strip(width, 2, kind);
  assert.deepEqual(transfer(width, 2, kind, tiny.edits), exhaustive(tiny));
  run(kind + '-' + width + 'x' + length, input, oracle, cap, compare, pressure);
}
for (const n of [14, 16, 18, 20]) {
  const input = dense(n, 0x5ea12026 + n);
  run('dense-' + n, input, exhaustive(input), 8000);
}

const report = {
  format: 'shear-coupled-choices-v1', node: process.version, cpu: cpus()[0]?.model.trim(), timing,
  sourceSha256: engine.sha256, baselineSha256: baseline?.sha256, cases,
};
if (args.includes('--write')) {
  assert(baseline, 'Supply --baseline=<previous standalone engine.ts> to refresh comparison evidence');
  writeFileSync(resultPath, JSON.stringify(report, null, 2) + '\n');
}
if (args.includes('--check')) {
  const recorded = JSON.parse(readFileSync(resultPath, 'utf8'));
  const stable = rows => rows.map(({ previous, current: { elapsedMs, samplesMs, ...current }, ...rest }) => ({ ...rest, current }));
  assert.equal(recorded.format, report.format);
  assert.equal(recorded.sourceSha256, engine.sha256);
  assert.equal(recorded.baselineSha256, previousHash);
  assert.deepEqual(recorded.timing, timing);
  for (const { name, current, previous } of recorded.cases) {
    assert.equal(Boolean(previous), !['comb-2x512', 'grid-8x96', 'grid-9x96'].includes(name));
    for (const { elapsedMs, samplesMs, ...result } of previous ? [previous, current] : [current]) {
      assert.equal(samplesMs.length, timing.samples);
      assert(samplesMs.every(ms => Number.isFinite(ms) && ms >= 0));
      assert.equal(elapsedMs, median(samplesMs));
      const { elapsedMs: _, samplesMs: __, ...expected } = current;
      assert.deepEqual(result, expected);
    }
  }
  assert.deepEqual(stable(cases), stable(recorded.cases));
}
