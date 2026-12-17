#!/usr/bin/env node
// Performance-claim audit for Shear.
//
// 1. Reads ARCHIVED evidence (benchmarks/results/*.json, never modified) for every published performance claim.
// 2. Takes FRESH local measurements (labelled with timestamp + machine) for the claims that can be re-measured
//    cheaply without external scanners:
//      (a) F8 temporal bisect vs linear scan: warm in-process, archive-protocol replica, cold process
//      (b) native vs WASM Relate: cold init (fresh process) vs warm query, Card aggregate + real graph workload
//      (c) scaling curve of parse / compile / ingest / path query / audit with memory, fresh process per tier
//      (d) admission check: cold CLI wall vs self-reported in-process latency
//      (e) shear-cli on the 128 BadPods manifests (Shear only; no external scanner is executed)
// 3. Writes benchmarks/results/complete-audit/performance/{performance-audit.json, claims.csv, fresh-samples.csv}.
//
// Usage: node benchmarks/independent/performance/perf-audit.mjs [--quick] [--claims-only]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, pairedRatio, logLogSlope } from './perf-stats.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const OUT = path.join(ROOT, 'benchmarks', 'results', 'complete-audit', 'performance');
const WORKER = path.join(ROOT, 'benchmarks', 'independent', 'performance', 'perf-worker.mjs');
const QUICK = process.argv.includes('--quick');
const REPS = QUICK ? 3 : 10;
const imp = (p) => import(pathToFileURL(path.join(ROOT, p)).href);
const core = await imp('packages/core/dist/index.js');
const { NativeRelateDriver } = await imp('packages/cli/dist/driver.js');
const { NodeWasmRelateDriver } = await imp('benchmarks/independent/wasm.mjs');
const archive = (f) => JSON.parse(fs.readFileSync(path.join(ROOT, 'benchmarks', 'results', f), 'utf8'));

let startedAtOverride = null;
let prevWall = null;
const startedAt0 = new Date().toISOString();
const machine = {
  cpu: os.cpus()[0].model.trim(), logicalCpus: os.cpus().length, totalMemGb: Number((os.totalmem() / 2 ** 30).toFixed(1)),
  platform: process.platform, arch: process.arch, osRelease: os.release(), node: process.version,
  uvThreadpoolSize: process.env.UV_THREADPOOL_SIZE ?? 'default(4)',
};
const samplesCsv = []; // {section, key, repetition, metric, valueMs}
const record = (section, key, repetition, metric, value) => samplesCsv.push({ section, key, repetition, metric, value: Number(Number(value).toFixed(4)) });

function runWorker(args, extraNodeArgs = []) {
  const t = performance.now();
  const r = spawnSync(process.execPath, [...extraNodeArgs, WORKER, ...args], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 2 ** 20 });
  const wallMs = performance.now() - t;
  let json = null;
  try { json = JSON.parse(r.stdout.trim().split('\n').pop()); } catch { json = { ok: false, error: r.stderr?.slice(0, 500) }; }
  return { wallMs, exit: r.status, ...json };
}

function countingDriver(drv) {
  let n = 0;
  return { proxy: new Proxy(drv, { get(t, p) { if (p === 'query') return async (...a) => { n++; return t.query(...a); }; const v = t[p]; return typeof v === 'function' ? v.bind(t) : v; } }), count: () => n, reset: () => { n = 0; } };
}

// ---------------------------------------------------------------------------------------------- (a) F8
async function linearFull(drv, tl) {
  for (let seq = 1; seq <= tl.commitCount; seq++) await core.queryPathsAtCommit(drv, seq);
}
async function linearBackward(drv, tl) {
  for (let seq = tl.commitCount; seq >= 1; seq--) {
    const snap = await core.queryPathsAtCommit(drv, seq);
    if (snap.paths.length === 0) return seq + 1;
  }
  return 1;
}

async function measureF8() {
  const timelines = core.generateF8TemporalTimelines();
  const result = { timelines: [] };
  for (const tl of timelines) {
    const b0 = performance.now();
    const ledger = core.buildTemporalLedger(tl.snapshots, { clusterName: tl.id });
    const buildMs = performance.now() - b0;
    const row = { id: tl.id, commitCount: tl.commitCount, expectedGuiltySeq: tl.expectedGuiltySeq, ledgerBuildMsSingle: buildMs };

    // Warm, in-process, same driver; rotate order each repetition; 3 discarded warm-ups.
    const raw = new NativeRelateDriver(':memory:');
    const i0 = performance.now();
    await core.ingestTemporalLedger(raw, ledger);
    row.ingestMsSingle = performance.now() - i0;
    const { proxy, count, reset } = countingDriver(raw);
    const methods = {
      bisectNoRevert: async () => (await core.bisectTemporalAttackPath(proxy, { mode: 'exposure', computeSurgicalRevert: false })).guiltyCommit?.seq,
      bisectDefault: async () => (await core.bisectTemporalAttackPath(proxy, { mode: 'exposure' })).guiltyCommit?.seq,
      linearFull: async () => { await linearFull(proxy, tl); return null; },
      linearBackward: async () => linearBackward(proxy, tl),
    };
    const warm = Object.fromEntries(Object.keys(methods).map((k) => [k, { samples: [], queries: null, detected: null }]));
    const names = Object.keys(methods);
    for (let rep = -3; rep < 15; rep++) {
      const order = names.map((_, i) => names[(i + rep + 3) % names.length]);
      for (const k of order) {
        reset();
        const t = performance.now();
        const det = await methods[k]();
        const ms = performance.now() - t;
        if (rep >= 0) { warm[k].samples.push(ms); record('F8-warm', `${tl.id}:${k}`, rep, 'searchMs', ms); }
        warm[k].queries = count();
        if (det != null) warm[k].detected = det;
      }
    }
    await raw.close();
    row.warm = Object.fromEntries(Object.entries(warm).map(([k, v]) => [k, { ...describe(v.samples), driverQueries: v.queries, detected: v.detected, exact: v.detected == null ? null : v.detected === tl.expectedGuiltySeq }]));
    row.warm.ratioLinearFullOverBisectNoRevert = pairedRatio(warm.linearFull.samples, warm.bisectNoRevert.samples);
    row.warm.ratioLinearBackwardOverBisectNoRevert = pairedRatio(warm.linearBackward.samples, warm.bisectNoRevert.samples);
    row.warm.ratioLinearFullOverBisectDefault = pairedRatio(warm.linearFull.samples, warm.bisectDefault.samples);

    // Archive-protocol replica: fresh driver + ingest, FIRST bisect (default options), then linear-full on same driver.
    const ap = { bisect: [], linear: [], ratio: [] };
    for (let rep = 0; rep < REPS; rep++) {
      const d = new NativeRelateDriver(':memory:');
      await core.ingestTemporalLedger(d, ledger);
      let t = performance.now();
      await core.bisectTemporalAttackPath(d, { mode: 'exposure' });
      const bMs = performance.now() - t;
      t = performance.now();
      await linearFull(d, tl);
      const lMs = performance.now() - t;
      await d.close();
      ap.bisect.push(bMs); ap.linear.push(lMs); ap.ratio.push(lMs / bMs);
      record('F8-archive-protocol', tl.id, rep, 'bisectMs', bMs); record('F8-archive-protocol', tl.id, rep, 'linearFullMs', lMs);
    }
    row.archiveProtocolReplica = { bisectMs: describe(ap.bisect), linearFullMs: describe(ap.linear), ratio: describe(ap.ratio) };

    // Cold process end-to-end: import + ledger build + ingest + search, fresh Node process each time.
    const cold = { bisect: [], linearBackward: [], bisectSearch: [], linearSearch: [], ok: true };
    for (let rep = 0; rep < REPS; rep++) {
      for (const m of rep % 2 ? ['linear-backward', 'bisect'] : ['bisect', 'linear-backward']) {
        const w = runWorker(['f8-cold', tl.id, m]);
        cold.ok &&= Boolean(w.ok);
        const key = m === 'bisect' ? 'bisect' : 'linearBackward';
        cold[key].push(w.wallMs);
        cold[key === 'bisect' ? 'bisectSearch' : 'linearSearch'].push(w.searchMs);
        record('F8-cold-process', `${tl.id}:${m}`, rep, 'processWallMs', w.wallMs);
        record('F8-cold-process', `${tl.id}:${m}`, rep, 'searchMs', w.searchMs);
        record('F8-cold-process', `${tl.id}:${m}`, rep, 'buildMs', w.buildMs);
        record('F8-cold-process', `${tl.id}:${m}`, rep, 'ingestMs', w.ingestMs);
      }
    }
    row.coldProcess = {
      allExact: cold.ok,
      bisectProcessWallMs: describe(cold.bisect), linearBackwardProcessWallMs: describe(cold.linearBackward),
      endToEndRatio: pairedRatio(cold.linearBackward, cold.bisect),
      bisectSearchOnlyMs: describe(cold.bisectSearch), linearBackwardSearchOnlyMs: describe(cold.linearSearch),
      searchOnlyRatioCold: pairedRatio(cold.linearSearch, cold.bisectSearch),
    };
    result.timelines.push(row);
    console.log(`[F8] ${tl.id}: warm full/bisect ${row.warm.ratioLinearFullOverBisectNoRevert.medianPairedRatio}x, backward/bisect ${row.warm.ratioLinearBackwardOverBisectNoRevert.medianPairedRatio}x, cold e2e ${row.coldProcess.endToEndRatio.medianPairedRatio}x`);
  }
  return result;
}

// ------------------------------------------------------------------------------------- (b) native vs WASM
async function measureNativeWasm() {
  const res = { coldInit: {}, cardWarm: [], graphWarm: null };
  for (const mode of ['init-native', 'init-wasm']) {
    const rows = [];
    for (let rep = 0; rep < REPS; rep++) {
      const w = runWorker([mode]);
      rows.push(w);
      for (const k of ['wallMs', 'importMs', 'initMs', 'firstQueryMs']) record('NW-cold-init', mode, rep, k, w[k]);
    }
    res.coldInit[mode] = Object.fromEntries(['wallMs', 'importMs', 'initMs', 'firstQueryMs'].map((k) => [k, describe(rows.map((r) => r[k]))]));
    res.coldInit[mode].allOk = rows.every((r) => r.ok);
  }
  const sizes = QUICK ? [1000] : [1000, 10000, 50000];
  for (const size of sizes) {
    const cards = Array.from({ length: size }, (_, i) => i + 1);
    const expected = [size, (size * (size + 1)) / 2];
    const drivers = { native: new NativeRelateDriver(':memory:'), wasm: new NodeWasmRelateDriver() };
    const row = { size, expected };
    for (const [name, d] of Object.entries(drivers)) {
      const t = performance.now();
      for (let i = 0; i < size; i += 1000) await d.query('UNWIND $cards AS v CREATE (:Card {value: v})', { cards: cards.slice(i, i + 1000) });
      row[`${name}InsertMs`] = performance.now() - t;
      record('NW-card', `${name}:${size}`, 0, 'insertMs', row[`${name}InsertMs`]);
    }
    const s = { native: [], wasm: [] };
    let parity = true;
    for (let rep = -3; rep < 30; rep++) {
      for (const name of rep % 2 ? ['wasm', 'native'] : ['native', 'wasm']) {
        const t = performance.now();
        const r = await drivers[name].query('MATCH (c:Card) RETURN count(c) AS n, sum(c.value) AS total');
        const ms = performance.now() - t;
        const v = r.rows[0];
        const got = Array.isArray(v) ? v : [v.n, v.total];
        parity &&= got[0] === expected[0] && got[1] === expected[1];
        if (rep >= 0) { s[name].push(ms); record('NW-card', `${name}:${size}`, rep, 'queryMs', ms); }
      }
    }
    row.native = describe(s.native); row.wasm = describe(s.wasm); row.parityAndCorrect = parity;
    row.wasmOverNative = pairedRatio(s.wasm, s.native);
    row.wasmLinearMemoryMb = drivers.wasm.linearMemoryMb;
    for (const d of Object.values(drivers)) await d.close();
    res.cardWarm.push(row);
  }
  // Real graph workload: acme-prod-eks example compiled once, ingested into both engines.
  const yaml = fs.readFileSync(path.join(ROOT, 'examples', 'acme-prod-eks.yaml'), 'utf8');
  const graph = core.compileClusterGraph('acme-prod-eks', [{ filename: 'acme-prod-eks.yaml', content: yaml }]);
  const g = { nodes: graph.nodes.length, edges: graph.edges.length };
  const drivers = { native: new NativeRelateDriver(':memory:'), wasm: new NodeWasmRelateDriver() };
  for (const [name, d] of Object.entries(drivers)) {
    const t = performance.now();
    await core.ingestGraphToRelate(d, graph, { includeFulltext: false, deduplicateCutSpecs: true });
    g[`${name}IngestMs`] = performance.now() - t;
  }
  const q = core.CYPHER_QUERIES.shortestPathsToTierZero;
  const s = { native: [], wasm: [] };
  const canon = (r) => JSON.stringify(r.rows.map((x) => JSON.stringify(x)).sort());
  let parity = true, rowsN = null;
  for (let rep = -3; rep < 30; rep++) {
    const outs = {};
    for (const name of rep % 2 ? ['wasm', 'native'] : ['native', 'wasm']) {
      const t = performance.now();
      outs[name] = await drivers[name].query(q);
      const ms = performance.now() - t;
      if (rep >= 0) { s[name].push(ms); record('NW-graph', name, rep, 'queryMs', ms); }
    }
    parity &&= canon(outs.native) === canon(outs.wasm);
    rowsN = outs.native.rows.length;
  }
  g.pathRows = rowsN; g.rowSetParity = parity; g.native = describe(s.native); g.wasm = describe(s.wasm);
  g.wasmOverNative = pairedRatio(s.wasm, s.native);
  for (const d of Object.values(drivers)) await d.close();
  res.graphWarm = g;
  console.log(`[NW] cold init native ${res.coldInit['init-native'].wallMs.median}ms vs wasm ${res.coldInit['init-wasm'].wallMs.median}ms; graph warm wasm/native ${g.wasmOverNative.medianPairedRatio}x parity=${parity}`);
  return res;
}

// ------------------------------------------------------------------------------------------ (c) scaling
function measureScaling() {
  const tiers = QUICK ? [[4, 6], [16, 10], [32, 12]] : [[4, 6], [8, 8], [16, 10], [32, 12], [56, 14], [88, 16], [164, 18]];
  const rows = [];
  for (const [ns, svc] of tiers) {
    const reps = [];
    for (let rep = 0; rep < (QUICK ? 1 : 3); rep++) {
      const w = runWorker(['scale-tier', String(ns), String(svc)], ['--expose-gc']);
      reps.push(w);
      for (const k of ['parseOnlyMs', 'parseAndCompileMs', 'ingestMs', 'auditNoCutMs', 'maxRssMb', 'wallMs']) record('scaling', `${ns}x${svc}`, rep, k, w[k]);
    }
    const ok = reps.every((r) => r.ok);
    const last = reps[reps.length - 1];
    const allQuery = reps.flatMap((r) => r.querySamplesMs ?? []);
    rows.push({
      tier: `${ns}ns x ${svc}svc`, ok, nodes: last.nodes, edges: last.edges, documents: last.documents, inputBytes: last.inputBytes,
      pathRows: last.pathRows, auditPaths: last.auditPaths,
      parseOnlyMs: describe(reps.map((r) => r.parseOnlyMs)), parseAndCompileMs: describe(reps.map((r) => r.parseAndCompileMs)),
      ingestMs: describe(reps.map((r) => r.ingestMs)), pathQueryWarmMs: describe(allQuery), auditNoCutMs: describe(reps.map((r) => r.auditNoCutMs)),
      processWallMs: describe(reps.map((r) => r.wallMs)), maxRssMb: describe(reps.map((r) => r.maxRssMb)),
      heapAfterIngestMb: describe(reps.map((r) => r.memAfterIngest?.heapUsedMb)), rssAfterAuditMb: describe(reps.map((r) => r.memAfterAudit?.rssMb)),
      error: ok ? undefined : reps.find((r) => !r.ok)?.error?.slice(0, 300),
    });
    console.log(`[scale] ${ns}x${svc}: ${last.nodes}n ingest ${rows.at(-1).ingestMs.median}ms query ${rows.at(-1).pathQueryWarmMs.median}ms rss ${rows.at(-1).maxRssMb.median}MB`);
  }
  const n = rows.map((r) => r.nodes);
  const fits = Object.fromEntries(['parseOnlyMs', 'parseAndCompileMs', 'ingestMs', 'pathQueryWarmMs', 'auditNoCutMs', 'maxRssMb'].map((k) => [k, logLogSlope(n, rows.map((r) => r[k].median))]));
  return { tiers: rows, logLogSlopeVsNodes: fits, caveat: 'Empirical slope over 7 generated tiers (~100-10k nodes) only; generator topology is fixed, so this is not an asymptotic complexity bound.' };
}

// ----------------------------------------------------------------------------------- (d) admission check
function measureAdmission() {
  const wall = [], self = [];
  let verdicts = new Set(), baselineComplete = new Set();
  for (let rep = -1; rep < REPS; rep++) {
    const t = performance.now();
    const r = spawnSync(process.execPath, ['packages/cli/dist/index.js', 'admit-check', 'stores/acme-prod-eks.rl', 'examples/pr-diff/head-risky-pr.yaml'], { cwd: ROOT, encoding: 'utf8' });
    const ms = performance.now() - t;
    const lat = Number((r.stdout.match(/Latency:\s*([\d.]+)\s*ms/) ?? [])[1]);
    verdicts.add(`${(r.stdout.match(/Borrow-Checker:\s*(\w+)/) ?? [])[1]}/exit${r.status}`);
    baselineComplete.add((r.stdout.match(/Baseline Complete:\s*(\w+)/) ?? [])[1]);
    if (rep >= 0) { wall.push(ms); self.push(lat); record('admission', 'acme-prod-eks/head-risky-pr', rep, 'cliWallMs', ms); record('admission', 'acme-prod-eks/head-risky-pr', rep, 'selfReportedLatencyMs', lat); }
  }
  return { cliWallMs: describe(wall), selfReportedInProcessMs: describe(self), verdicts: [...verdicts], baselineComplete: [...baselineComplete],
    note: 'Self-reported latency excludes Node start, module import, store open and YAML read; it is the speculative check only.' };
}

// ------------------------------------------------------------------------------- (e) shear-cli BadPods
function measureBadpodsCli() {
  const dir = path.join(ROOT, 'benchmarks', 'corpora', 'bishopfox-badpods');
  const wall = [];
  let exits = new Set(), bytes = null;
  for (let rep = -1; rep < (QUICK ? 2 : 7); rep++) {
    const t = performance.now();
    // Write the scan's store to a throw-away path: without --out the CLI writes ./shear-audit.rl in the repo root.
    const storeOut = path.join(os.tmpdir(), `shear-perf-badpods-${process.pid}-${rep + 1}.rl`);
    const r = spawnSync(process.execPath, ['packages/cli/dist/index.js', 'scan', dir, '--format', 'json', '--out', storeOut], { cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 2 ** 20 });
    try { fs.rmSync(storeOut, { force: true }); } catch {}
    const ms = performance.now() - t;
    exits.add(r.status); bytes = r.stdout.length;
    if (rep >= 0) { wall.push(ms); record('badpods-cli', 'shear-cli scan (128 files, upstream names)', rep, 'wallMs', ms); }
  }
  return { wallMs: describe(wall), exits: [...exits], stdoutBytes: bytes,
    note: 'Upstream filenames, not the opaque case-XXXX names used by the archived head-to-head; external scanners are NOT re-run.' };
}

// ------------------------------------------------------------------------------------------------ claims
function buildClaims(fresh) {
  const v3 = archive('v3-latest.json'), h3 = archive('v3-head-to-head.json'), v2 = archive('v2-latest.json'),
    h2 = archive('v2-head-to-head.json'), l1 = archive('latest.json'), ent = archive('enterprise-head-to-head.json'),
    par = archive('v3-wasm-parity.json'), h2h = archive('head-to-head-reconstructed/head-to-head-summary.json');
  const s22 = v3.suite22ScaleAblationParity;
  const f8 = h3.protocolF8TemporalBisect.kubecutV3.results;
  const f8_100 = f8.find((r) => r.commitCount === 100);
  const fr100 = fresh.f8?.timelines.find((t) => t.commitCount === 100);
  const fmt = (x, d = 2) => (x == null || Number.isNaN(x) ? '' : Number(x).toFixed(d));
  const nwGraph = fresh.nativeWasm?.graphWarm;
  const sc = fresh.scaling;
  const tierMax = sc?.tiers.at(-1);
  const C = [];
  const add = (o) => C.push(o);

  add({ id: 'F8-20x', claim: 'T=100 in 5 queries (20.0x vs linear) [bisect speed]', source: 'docs/benchmarks.md@dc74f87 Suite 21/F8 row; withdrawn in docs/BENCHMARK_UNSUPPORTED_CLAIMS.md:24',
    archived: `query ratio ${f8_100.querySpeedupVsLinearX}x (2 Relate q vs 100); total driver q ratio ${f8_100.totalDriverQuerySpeedupVsLinearX}x (15 vs 100); single-sample e2e search ratio ${f8_100.endToEndLatencySpeedupX}x (${f8_100.linearElapsedMs} vs ${f8_100.bisectMs} ms)`,
    fresh: fr100 ? `warm search median: linear-full/bisect ${fr100.warm.ratioLinearFullOverBisectNoRevert.medianPairedRatio}x [${fr100.warm.ratioLinearFullOverBisectNoRevert.ci95}], linear-backward/bisect ${fr100.warm.ratioLinearBackwardOverBisectNoRevert.medianPairedRatio}x [${fr100.warm.ratioLinearBackwardOverBisectNoRevert.ci95}]; bisect driver queries ${fr100.warm.bisectNoRevert.driverQueries} vs linear-full ${fr100.warm.linearFull.driverQueries} vs backward ${fr100.warm.linearBackward.driverQueries}; cold-process end-to-end linear-backward/bisect ${fr100.coldProcess.endToEndRatio.medianPairedRatio}x [${fr100.coldProcess.endToEndRatio.ci95}]` : '',
    equivalent: 'partial', timed: 'archive: search phase only, single sample, bisect cold then linear warm; fresh: search warm (15 rotated samples) + full cold process (import+ledger build+ingest+search)',
    verdict: 'withdraw', reason: '20x is a 5-query operation count (later run: 2 Relate queries but 15 total driver queries), not wall time. Wall-time advantage is real for the search phase but much smaller, and vanishes end-to-end because ledger build/ingest dominate.' });
  add({ id: 'F8-16.06x', claim: '16.06x recorded latency ratio (T=100)', source: 'benchmarks/results/v3-head-to-head.json protocolF8 endToEndLatencySpeedupX',
    archived: `${f8_100.endToEndLatencySpeedupX}x single sample (search only)`, fresh: fr100 ? `archive-protocol replica ratio median ${fmt(fr100.archiveProtocolReplica.ratio.median)}x (IQR ${fmt(fr100.archiveProtocolReplica.ratio.q1)}-${fmt(fr100.archiveProtocolReplica.ratio.q3)}, n=${fr100.archiveProtocolReplica.ratio.n})` : '',
    equivalent: 'yes (same protocol replicated)', timed: 'search phase only (excludes ledger build and ingest); bisect default includes surgical revert',
    verdict: 'supported-with-qualification', reason: 'Name it a search-phase latency ratio on authored timelines, report with spread; it is not end-to-end and compares against an unoptimised full linear scan.' });
  add({ id: 'F8-e2e', claim: 'End-to-end bisect speedup (prior fresh note: 1.23x)', source: 'prior audit notes (not in published docs)',
    archived: '', fresh: fr100 ? `cold process linear-backward/bisect ${fr100.coldProcess.endToEndRatio.medianPairedRatio}x [${fr100.coldProcess.endToEndRatio.ci95}] at T=100; bisect process ${fmt(fr100.coldProcess.bisectProcessWallMs.median, 0)} ms of which search ${fmt(fr100.coldProcess.bisectSearchOnlyMs.median, 1)} ms` : '',
    equivalent: 'yes', timed: 'fresh Node process: import + ledger build + ingest + search', verdict: 'supported-with-qualification', reason: 'Small end-to-end advantage; dominated by ledger construction, which both methods share.' });

  add({ id: 'S22a', claim: '4-way ablation 5.63x combined speedup', source: 'docs/benchmarks.md@dc74f87 Suite 22a',
    archived: `${s22.ablation22a.combinedSpeedupX}x combined (${s22.ablation22a.baselineSeqMs} -> ${s22.ablation22a.combinedMs} ms), dom ${s22.ablation22a.domSpeedupX}x, par ${s22.ablation22a.parSpeedupX}x, MVCC queries ${s22.ablation22a.baselineMvccQueries} -> ${s22.ablation22a.domMvccQueries}`,
    fresh: '', equivalent: 'no (published differs from saved run)', timed: 'single unpaired run per configuration, in-process',
    verdict: 'withdraw', reason: 'Published 5.63x is not in the saved archive (4.03x). No repetitions or spread; 130->2 MVCC queries is an operation count, not a wall-time factor.' });
  add({ id: 'S22b-throughput', claim: 'Borrow-checker 2,133 req/s at 250k; atomic rollback exact', source: 'docs/benchmarks.md@dc74f87 Suite 22b',
    archived: `${s22.ceiling250k22b.borrowChecker250k.throughputReqSec} attempts/s, p50 ${s22.ceiling250k22b.borrowChecker250k.p50Ms} ms`, fresh: '', equivalent: 'no',
    timed: 'attempted concurrent mutations / elapsed; errors caught are not excluded', verdict: 'withdraw', reason: 'Archive records 176.1 attempted/s, 12x below the published figure; numerator counts attempts not completed verdicts; rollback check is edge-count only.' });
  add({ id: 'S22b-bfs', claim: '250,365 assets, shortest paths in 1.95 ms (README) / BFS 0.964 ms (benchmarks.md)', source: 'README.md@dc74f87:260,272; docs/benchmarks.md@dc74f87 Suite 22b',
    archived: `bfsP50 ${s22.ceiling250k22b.bfsP50Ms} ms, p95 ${s22.ceiling250k22b.bfsP95Ms} ms; ingest ${s22.ceiling250k22b.ingestMs} ms (published 16.48 s); rssDelta ${s22.ceiling250k22b.rssDeltaMb} MB`,
    fresh: '', equivalent: 'partial', timed: 'warm query only on generated plane-A of 8,265 nodes (plane-B nodes not traversed by BFS); ingest excluded',
    verdict: 'supported-with-qualification', reason: '1.95 ms matches the archive; 0.964 ms and 16.48 s ingest do not. Query touches the 8k-node attack plane, so "250k assets" overstates the traversed graph; ingest (36.7 s) dominates.' });
  add({ id: 'S22c', claim: '1,000 clusters / 10M assets in 332 KB, BFS 1.012 ms, 17.14x vs flat', source: 'docs/benchmarks.md@dc74f87 Suite 22c; README 368 KB',
    archived: `${s22.hierarchicalFederation1000_22c.hierarchical2Level.rlSizeKb} KB, native BFS p50 ${s22.hierarchicalFederation1000_22c.hierarchical2Level.nativeBfsP50Ms} ms, ${s22.hierarchicalFederation1000_22c.hierarchical2Level.speedupVsFlatX}x vs flat`, fresh: '', equivalent: 'no',
    timed: 'query on a 50-node folded summary; 10M is a modelled effective inventory', verdict: 'not supported', reason: '332 KB / 1.012 ms / 17.14x are not the saved run (368 KB / 1.801 ms / 20.55x). No 10M-asset inventory is ever stored or queried; size/latency describe a 50-node, 146-edge summary.' });
  add({ id: 'S22d-native-wasm', claim: '9-tier native vs WASM: 9/9 exact parity, WASM 0.88x-2.41x, 105k WASM 5.75 ms', source: 'docs/benchmarks.md@dc74f87 Part III',
    archived: `${par.fullExactTiers}/9 full-exact tiers, executed-dimension parity ${par.executedDimensionsParityPct}%; ratios ${par.rows.map((r) => r.wasmOverNativeRatio).join(', ')}; 105k wasm BFS p50 ${par.rows[7].wasmBfsP50Ms} ms`,
    fresh: nwGraph ? `acme-prod-eks (${nwGraph.nodes}n): warm path query wasm/native ${nwGraph.wasmOverNative.medianPairedRatio}x [${nwGraph.wasmOverNative.ci95}], row-set parity ${nwGraph.rowSetParity}; cold init native ${fmt(fresh.nativeWasm.coldInit['init-native'].initMs.median)} ms vs wasm ${fmt(fresh.nativeWasm.coldInit['init-wasm'].initMs.median)} ms` : '',
    equivalent: 'partial', timed: 'warm BFS p50 per tier; WASM compile/init excluded', verdict: 'supported-with-qualification', reason: 'Published per-tier ms differ from the saved run (e.g. tier1 0.882/1.412 vs archived 1.706/4.389). WASM is slower warm (archived 1.25-2.63x) and much slower cold (compile). "9/9 exact parity" contradicts 0/9 tiers with every dimension executed.' });
  add({ id: 'S12', claim: '7-tier scaling: Mega-10k BFS 10.29 ms, MVCC-5 4.76 ms', source: 'docs/benchmarks.md@dc74f87 Suite 12',
    archived: `10,269n: native SP p50 ${l1.suites.scaling.at(-1).nativeSpP50Ms} ms, ingest ${l1.suites.scaling.at(-1).nativeIngestMs} ms; WASM null at 10k`,
    fresh: tierMax ? `${tierMax.nodes}n: path query warm p50 ${fmt(tierMax.pathQueryWarmMs.median)} ms (p95 ${fmt(tierMax.pathQueryWarmMs.p95)}), ingest ${fmt(tierMax.ingestMs.median, 0)} ms, parse+compile ${fmt(tierMax.parseAndCompileMs.median, 0)} ms, peak RSS ${fmt(tierMax.maxRssMb.median, 0)} MB; slope(query) ${sc.logLogSlopeVsNodes.pathQueryWarmMs?.slope}, slope(ingest) ${sc.logLogSlopeVsNodes.ingestMs?.slope}` : '',
    equivalent: 'partial (same generator and tier parameters and query text; archived source revision unknown)', timed: 'warm query p50 separately from parse/compile/ingest',
    verdict: (tierMax && tierMax.pathQueryWarmMs.median > 2 * l1.suites.scaling.at(-1).nativeSpP50Ms) ? 'not supported' : 'supported-with-qualification',
    reason: 'Fresh warm path-query latency is several times the archived value at the same tier (fresh run shared the machine with other audit workloads; archived revision unavailable), so the archived millisecond figures are not reproduced. Ingest grows ~linearly and dominates end-to-end; seven generated points do not establish asymptotic complexity.' });
  const b105 = v2.suites.suite16HyperscaleAndBorrow.borrowChecker105k;
  add({ id: 'S16', claim: '105k: BFS 4.39 ms; Borrow-Checker 100% acc / 1.47 ms p50 / 2,315 req/s / 0 conflicts', source: 'docs/benchmarks.md@dc74f87 Suite 16',
    archived: `bfsP50 ${v2.suites.suite16HyperscaleAndBorrow.tiers[2].bfsP50Ms} ms; borrow p50 ${b105.p50Ms} ms, ${b105.throughputReqSec} attempts/s, accuracy ${b105.verdictAccuracyPct}% (sequential 50 only)`, fresh: '', equivalent: 'partial',
    timed: 'warm query; throughput = 40 attempted concurrent mutations / elapsed', verdict: 'supported-with-qualification', reason: 'Query and sequential p50 match the archive. Throughput counts attempts (errors caught silently); concurrent verdict correctness and state identity were never recorded, so "100% acc" applies to the 50 sequential checks only.' });
  add({ id: 'S17', claim: '100 clusters (1M effective assets) analyzeP50 6.29 ms, 2,469x compression', source: 'docs/benchmarks.md@dc74f87 Suite 17',
    archived: `analyzeP50 ${v2.suites.suite17Federation.at(-1).analyzeP50Ms} ms, compression ${v2.suites.suite17Federation.at(-1).compressionRatio}x`, fresh: '', equivalent: 'partial',
    timed: 'warm analysis on folded super-graph', verdict: 'supported-with-qualification', reason: 'Matches archive; but "1M assets" and compression are modelled inputs to the generator, not ingested inventory.' });
  const f5 = h2.protocols.f5PipelineColdLatency;
  add({ id: 'F5', claim: 'Shear cold CLI 678.4 ms = +10.9% over Trivy, +0.6% over Grype', source: 'docs/benchmarks.md@dc74f87 F5',
    archived: `${f5.kubecutV2ColdCliGraphAuditMs} ms vs Trivy ${f5.trivyOfflineSbomScanMs} / Grype ${f5.grypeOfflineSbomScanMs} ms`, fresh: '', equivalent: 'no',
    timed: 'one sample each; scanner exit status unchecked; Shear consumes precomputed scan data', verdict: 'withdraw', reason: 'Overhead percentages add a Shear run on precomputed data to scanner runs; no repetitions, no success receipts, different workloads.' });
  const sst = ent.benchmarks.scaleStress;
  add({ id: 'K8S-scale', claim: '5,479 manifests: Shear 0.40 s vs KubeLinter 0.18 s, Trivy 96.7x slower, Kubescape 56.1x slower', source: 'docs/benchmarks.md@dc74f87 core head-to-head',
    archived: `Shear cold ${sst[1].kubecutCliColdMs} ms (in-proc ${sst[1].kubecutInProcMs}), KubeLinter ${sst[1].kubeLinterMs}, Polaris ${sst[1].polarisMs}, Trivy ${sst[1].trivyMs}, Kubescape ${sst[1].kubescapeMs} ms`, fresh: '', equivalent: 'no',
    timed: 'one sample per tool; different work (graph paths vs single-object rules)', verdict: 'not supported', reason: 'Single unrepeated run, tools perform different tasks, execution success not recorded; speed ratios are not equivalent-work comparisons.' });
  const tb = h2h.timingBadpods128;
  const fb = fresh.badpods;
  add({ id: 'BadPods-128-latency', claim: 'shear-cli 930 ms; 5.0x faster than Trivy config, 10.0x than Kubescape; KubeLinter 132 ms, Polaris 238 ms faster', source: 'README.md:286',
    archived: tb.map((r) => `${r.tool} ${r.medianMs} ms (n=${r.measuredRepeats})`).join('; '),
    fresh: fb ? `shear-cli ${fmt(fb.wallMs.median, 1)} ms median (IQR ${fmt(fb.wallMs.q1, 1)}-${fmt(fb.wallMs.q3, 1)}, n=${fb.wallMs.n}); scanners not re-run` : '',
    equivalent: 'partial', timed: 'process wall time on 128 identical files; tools do different analyses', verdict: 'supported-with-qualification', reason: 'Wall-time figures are honest cold-process timings with n=3; ratios compare different analyses (graph vs rule checks) and must not be read as equivalent work. Shear figure re-measured; scanner figures archival only.' });
  const sb = h2h.sbomReal50;
  add({ id: 'SBOM-50', claim: 'Trivy 188.9 ms median, Grype 4,818.6 ms median, Shear ingest 11.36 ms', source: 'README.md:287',
    archived: `trivy ${sb.trivyMedianMs}/${sb.trivyP95Ms} ms, grype ${sb.grypeMedianMs}/${sb.grypeP95Ms} ms, shear ingest ${sb.shearIngestMedianMs} ms`, fresh: '', equivalent: 'no',
    timed: 'scanner process wall vs Shear in-process ingest of scanner output', verdict: 'supported-with-qualification', reason: 'README already states Shear has no CVE DB; numbers must never be juxtaposed as a speed comparison.' });
  const adm = fresh.admission;
  add({ id: 'Admission-sub5ms', claim: 'Sub-5 ms speculative MVCC admission borrow-checker', source: 'AGENTS.md:55,82; docs/getting-started.md:3,112; docs/mcp-and-agents.md:71',
    archived: `S16 borrow p50 ${b105.p50Ms} ms (105k), S22b p50 ${s22.ceiling250k22b.borrowChecker250k.p50Ms} ms (250k)`,
    fresh: adm ? `self-reported check ${fmt(adm.selfReportedInProcessMs.median, 3)} ms median (p95 ${fmt(adm.selfReportedInProcessMs.p95, 3)}); cold CLI wall ${fmt(adm.cliWallMs.median, 0)} ms (p95 ${fmt(adm.cliWallMs.p95, 0)}); baselineComplete=${adm.baselineComplete.join('/')}` : '',
    equivalent: 'partial', timed: 'in-process speculative check only', verdict: 'supported-with-qualification', reason: 'Holds for the in-process check on small stores (and p50 at 105k); fails at 250k p50 (6.55 ms) and for the CLI user experience (~0.6-0.7 s). On the shipped example the check reports an incomplete baseline.' });
  add({ id: 'F4a-30.8x', claim: 'F4a Shear 30.8x faster than trivy config (31.9 ms)', source: 'docs/benchmarks.md@dc74f87 Suite 18/F4a',
    archived: `${h3.protocolF4MultiCloudIac.f4aDomainLocalIac.kubecutV3.wallClockMs} ms vs ${h3.protocolF4MultiCloudIac.f4aDomainLocalIac.trivyConfigOffline.wallClockMs} ms = ${h3.protocolF4MultiCloudIac.f4aDomainLocalIac.speedupVsTrivyX}x`, fresh: '', equivalent: 'no',
    timed: 'Shear in-memory text vs Trivy process on disk files', verdict: 'withdraw', reason: 'Published ratio does not match the saved run (187.5x); in-process function call vs external process is not a comparable latency.' });
  add({ id: 'F7a-14.4x', claim: 'F7a Shear 14.4x faster than trivy k8s (88.0 ms)', source: 'docs/benchmarks.md@dc74f87 Suite 20/F7a',
    archived: `${h3.protocolF7MeshEbpfZeroDowntime.f7aMeshL7.kubecutV3.wallClockMs} ms vs ${h3.protocolF7MeshEbpfZeroDowntime.f7aMeshL7.trivyK8sOffline.wallClockMs} ms`, fresh: '', equivalent: 'no',
    timed: 'in-process vs external process', verdict: 'withdraw', reason: 'Saved run disagrees with published (266.3 vs 88.0 ms); not equivalent work.' });

  const pl = archive('policy-latency.json'), rb = archive('repair-browser-latency.json'), re = archive('review-endurance.json'), hb = archive('history-browser.json');
  add({ id: 'policy-latency', claim: 'Warm policy API paired ratios (e.g. repeat comparison 15.66x-29.59x)', source: 'docs/performance-results.md:21-63',
    archived: `${pl.trials ?? ''} trials, ${pl.warmups ?? ''} warm-ups; paired bootstrap intervals recorded`, fresh: '', equivalent: 'yes (same inputs both builds)', timed: 'warm in-process API, paired earlier vs current build',
    verdict: 'supported-with-qualification', reason: 'Proper paired design with intervals. Large ratios on "repeat" rows measure cache hits in the current review session versus stateless recomputation, not faster analysis.' });
  add({ id: 'repair-browser-latency', claim: 'Standalone browser click-to-DOM medians/p95 (20 contexts)', source: 'docs/performance-results.md:65-78',
    archived: `${rb.pairs?.length ?? '?'} pairs recorded`, fresh: '', equivalent: 'yes', timed: 'click to result DOM / second animation frame', verdict: 'supported-with-qualification', reason: 'Machine-specific; navigation is not faster (377 vs 373 ms); bundle grew 911 KB -> 4.9 MB.' });
  add({ id: 'review-endurance', claim: 'Session endurance 180 cycles', source: 'docs/performance-results.md:115',
    archived: `${re.batchCount} batches x ${re.cyclesPerBatch} cycles, memoryBytes recorded`, fresh: '', equivalent: 'yes', timed: 'cycles and retained memory', verdict: 'supported-with-qualification', reason: 'Doc itself states it cannot establish capacity or worst-case latency.' });
  add({ id: 'history-browser', claim: 'Real browser history actions (first record 274 ms etc.)', source: 'docs/performance-results.md:99-111',
    archived: `${hb.count ?? '?'} samples`, fresh: '', equivalent: 'yes', timed: 'click to DOM incl. worker+WASM init on first record', verdict: 'supported-with-qualification', reason: 'Small n=20, single machine; first record explicitly includes WASM init.' });
  return C;
}

// --------------------------------------------------------------------------------------------------- main
const t0 = performance.now();
let fresh = {};
let freshSamples = null;
if (process.argv.includes('--claims-only')) {
  // Re-derive the claim table from the last FRESH run without re-measuring (keeps the original timestamps).
  const prev = JSON.parse(fs.readFileSync(path.join(OUT, 'performance-audit.json'), 'utf8'));
  fresh = prev.fresh;
  freshSamples = fs.readFileSync(path.join(OUT, 'fresh-samples.csv'), 'utf8');
  Object.assign(machine, prev.machine);
  startedAtOverride = prev.startedAt;
  prevWall = prev.totalWallSeconds;
} else {
  fresh.f8 = await measureF8();
  fresh.nativeWasm = await measureNativeWasm();
  fresh.scaling = measureScaling();
  fresh.admission = measureAdmission();
  console.log(`[admission] self ${fresh.admission.selfReportedInProcessMs.median} ms, cli ${fresh.admission.cliWallMs.median} ms`);
  fresh.badpods = measureBadpodsCli();
  console.log(`[badpods] shear-cli ${fresh.badpods.wallMs.median} ms`);
}
const claims = buildClaims(fresh);
const report = {
  schema: 'shear-performance-audit-v1', label: 'FRESH measurements unless a field is explicitly named archived',
  startedAt: startedAtOverride ?? startedAt0, finishedAt: new Date().toISOString(), totalWallSeconds: prevWall ?? Number(((performance.now() - t0) / 1000).toFixed(1)), claimsRegeneratedAt: prevWall == null ? undefined : new Date().toISOString(), quick: QUICK, machine,
  archivedMachine: archive('v3-latest.json').runtime,
  methodology: {
    median: 'mean of middle two for even n', p95: 'nearest rank', iqr: 'type-7 quartiles', ratios: 'median of paired per-repetition ratios with deterministic percentile bootstrap 95% interval (2000 resamples)',
    warmup: 'warm sections discard 3 rotated warm-up iterations; cold sections spawn a fresh Node process per sample', order: 'method order rotated/alternated per repetition',
  },
  fresh,
  claims,
};
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'performance-audit.json'), JSON.stringify(report, null, 2) + '\n');
const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
const cc = ['id', 'claim', 'source', 'archived', 'fresh', 'equivalent', 'timed', 'verdict', 'reason'];
fs.writeFileSync(path.join(OUT, 'claims.csv'), [['id', 'claim_text', 'source_location', 'archived_value', 'fresh_value', 'workload_equivalent', 'what_is_timed', 'verdict', 'reason'].join(','), ...claims.map((c) => cc.map((k) => esc(c[k])).join(','))].join('\n') + '\n');
if (!freshSamples) fs.writeFileSync(path.join(OUT, 'fresh-samples.csv'), ['section,key,repetition,metric,value_ms_or_mb,measured_at', ...samplesCsv.map((s) => [s.section, s.key, s.repetition, s.metric, s.value, startedAt0].map(esc).join(','))].join('\n') + '\n');
console.log(`wrote ${path.relative(ROOT, OUT)} in ${report.totalWallSeconds}s`);
