#!/usr/bin/env node
// Single-shot measurement worker, spawned in a FRESH Node process by perf-audit.mjs so that
// cold-start costs (module import, native FFI load, WASM compile, JIT warm-up) are observable.
// Prints one JSON line on stdout. Never writes files.
import { performance } from 'node:perf_hooks';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const t0 = performance.now();
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const imp = (p) => import(pathToFileURL(path.join(ROOT, p)).href);
const [mode, ...args] = process.argv.slice(2);
const out = { mode, args, processStartToMainMs: performance.now() };

function mem() {
  if (global.gc) global.gc();
  const m = process.memoryUsage();
  return { rssMb: m.rss / 2 ** 20, heapUsedMb: m.heapUsed / 2 ** 20, externalMb: m.external / 2 ** 20, arrayBuffersMb: m.arrayBuffers / 2 ** 20 };
}

try {
  if (mode === 'init-native' || mode === 'init-wasm') {
    const a = performance.now();
    let drv;
    if (mode === 'init-native') {
      const { NativeRelateDriver } = await imp('packages/cli/dist/driver.js');
      out.importMs = performance.now() - a;
      const b = performance.now();
      drv = new NativeRelateDriver(':memory:');
      out.initMs = performance.now() - b;
    } else {
      const { NodeWasmRelateDriver } = await imp('benchmarks/independent/wasm.mjs');
      out.importMs = performance.now() - a;
      const b = performance.now();
      drv = new NodeWasmRelateDriver(); // includes reading + compiling relate_bg.wasm (initSync)
      out.initMs = performance.now() - b;
    }
    const c = performance.now();
    const r = await drv.query('RETURN 1 AS one');
    out.firstQueryMs = performance.now() - c;
    out.ok = (r.rows?.[0]?.one ?? r.rows?.[0]?.[0]) === 1;
    await drv.close();
  } else if (mode === 'f8-cold') {
    const [timelineId, method] = args;
    const core = await imp('packages/core/dist/index.js');
    const { NativeRelateDriver } = await imp('packages/cli/dist/driver.js');
    out.importMs = performance.now() - t0;
    const tl = core.generateF8TemporalTimelines().find((t) => t.id === timelineId);
    let s = performance.now();
    const ledger = core.buildTemporalLedger(tl.snapshots, { clusterName: tl.id });
    out.buildMs = performance.now() - s;
    const drv = new NativeRelateDriver(':memory:');
    s = performance.now();
    await core.ingestTemporalLedger(drv, ledger);
    out.ingestMs = performance.now() - s;
    s = performance.now();
    if (method === 'bisect') {
      const bis = await core.bisectTemporalAttackPath(drv, { mode: 'exposure', computeSurgicalRevert: false });
      out.detected = bis.guiltyCommit?.seq ?? -1;
    } else {
      // linear-backward: newest commit first, stop at the first non-exposed commit
      let guilty = -1;
      for (let seq = tl.commitCount; seq >= 1; seq--) {
        const snap = await core.queryPathsAtCommit(drv, seq);
        if (snap.paths.length === 0) { guilty = seq + 1; break; }
        if (seq === 1) guilty = 1;
      }
      out.detected = guilty;
    }
    out.searchMs = performance.now() - s;
    out.expected = tl.expectedGuiltySeq;
    out.ok = out.detected === out.expected;
    await drv.close();
  } else if (mode === 'scale-tier') {
    const [ns, svc] = args.map(Number);
    const core = await imp('packages/core/dist/index.js');
    const { NativeRelateDriver } = await imp('packages/cli/dist/driver.js');
    out.memBaseline = mem();
    const inputs = core.generateEnterpriseClusterYaml(ns, svc);
    out.inputBytes = inputs.reduce((a, i) => a + i.content.length, 0);
    let s = performance.now();
    const parsed = core.parseManifests(inputs);
    out.parseOnlyMs = performance.now() - s;
    out.documents = parsed.documents.length;
    s = performance.now();
    const graph = core.compileClusterGraph(`scale-${ns}x${svc}`, inputs);
    out.parseAndCompileMs = performance.now() - s;
    out.nodes = graph.nodes.length;
    out.edges = graph.edges.length;
    out.memAfterCompile = mem();
    const drv = new NativeRelateDriver(':memory:');
    s = performance.now();
    await core.ingestGraphToRelate(drv, graph); // default options, as in the archived Suite 12 runner
    out.ingestMs = performance.now() - s;
    out.memAfterIngest = mem();
    const q = core.CYPHER_QUERIES.shortestPathsToTierZero;
    const samples = [];
    for (let i = -3; i < 15; i++) {
      const a = performance.now();
      const r = await drv.query(q);
      if (i >= 0) samples.push(performance.now() - a);
      out.pathRows = r.rows.length;
    }
    out.querySamplesMs = samples;
    s = performance.now();
    const audit = await new core.RelateAttackAnalyzer(drv, graph).runAudit({ computeMinimalCut: false });
    out.auditNoCutMs = performance.now() - s;
    out.auditPaths = audit.paths.length;
    out.memAfterAudit = mem();
    out.maxRssMb = process.resourceUsage().maxRSS / 1024;
    await drv.close();
    out.ok = true;
  } else {
    throw new Error(`unknown mode ${mode}`);
  }
} catch (e) {
  out.ok = false;
  out.error = String(e?.stack ?? e);
}
out.workerTotalMs = performance.now() - t0;
process.stdout.write(JSON.stringify(out) + '\n');
