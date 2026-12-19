// Native (@relate/relate C ABI) vs WebAssembly (@relate/relate-wasm) result-set equivalence on randomized,
// domain-neutral graphs. Identical Cypher statements and parameters are sent to both engines; complete
// result sets (all rows, all columns, ordered) are compared row-by-row, and the reachability rows are also
// compared with the independent BFS oracle. Every dimension reports executed / skipped / error counts.
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import * as O from './graph-oracles.mjs';
import { randomGraph } from './random-graphs.mjs';

const QUERIES = {
  reachablePairs: `MATCH (e:N {entry: true})-[:E*1..14]->(t:N {tz: true}) WHERE e.id <> t.id
    RETURN DISTINCT e.id AS e, t.id AS t ORDER BY e, t`,
  shortestHops: `MATCH (t:N {tz: true}) MATCH p = ANY SHORTEST (e:N {entry: true})-[:E]->{1,14}(t) WHERE e.id <> t.id
    RETURN e.id AS e, t.id AS t, length(p) AS hops ORDER BY e, t`,
  outDegree: `MATCH (a:N) OPTIONAL MATCH (a)-[r:E]->() RETURN a.id AS id, count(r) AS deg ORDER BY id`,
  cutRemovedPairs: `MATCH p = (e:N {entry: true})-[:E*1..14]->(t:N {tz: true})
    WHERE e.id <> t.id AND ALL(r IN relationships(p) WHERE r.permanent OR NOT r.cut IN $cuts)
    RETURN DISTINCT e.id AS e, t.id AS t ORDER BY e, t`,
};

function bfsHops(graph) {
  const adj = new Map();
  for (const e of graph.edges) { if (!adj.has(e.from)) adj.set(e.from, []); adj.get(e.from).push(e.to); }
  const rows = [];
  for (const en of graph.nodes.filter((n) => n.isEntryPoint).map((n) => n.id).sort()) {
    const dist = new Map([[en, 0]]); const q = [en];
    while (q.length) { const u = q.shift(); for (const v of adj.get(u) ?? []) if (!dist.has(v)) { dist.set(v, dist.get(u) + 1); q.push(v); } }
    for (const t of graph.nodes.filter((n) => n.tierZero).map((n) => n.id).sort()) if (t !== en && dist.has(t)) rows.push({ e: en, t, hops: dist.get(t) });
  }
  return rows;
}

export async function nativeWasmEquivalence({ instances = 40, seed0 = 101 } = {}) {
  const { NativeRelateDriver } = await import('../../../packages/cli/dist/driver.js');
  const { initSync, RelateDb } = await import('@relate/relate-wasm');
  initSync({ module: readFileSync('node_modules/@relate/relate-wasm/relate_bg.wasm') });
  const dims = Object.fromEntries(Object.keys(QUERIES).map((k) => [k, { executed: 0, nativeWasmMatch: 0, oracleMatch: 0, oracleChecked: 0, errors: 0, skipped: 0 }]));
  const mismatches = [];
  for (let i = 0; i < instances; i++) {
    const seed = seed0 + i * 104729;
    const g = randomGraph(seed, { n: 6 + (i % 6), density: 0.25, entries: 2, targets: 2, cutShare: 0.25, permanent: 0.15 });
    const native = new NativeRelateDriver(':memory:');
    const wasm = new RelateDb();
    const runBoth = async (q, p) => {
      const a = await native.query(q, p);
      const b = JSON.parse(wasm.execute(q, p ? JSON.stringify(p) : null));
      if (a.error || b.error) throw new Error(`native=${a.error} wasm=${b.error}`);
      return [a.rows, b.rows];
    };
    try {
      await runBoth('UNWIND $xs AS x CREATE (:N {id: x.id, entry: x.entry, tz: x.tz})',
        { xs: g.nodes.map((n) => ({ id: n.id, entry: n.isEntryPoint, tz: n.tierZero })) });
      await runBoth('UNWIND $es AS e MATCH (a:N {id: e.f}), (b:N {id: e.t}) CREATE (a)-[:E {id: e.id, cut: e.c, permanent: e.p}]->(b)',
        { es: g.edges.map((e) => ({ f: e.from, t: e.to, id: e.id, c: e.cutId, p: e.remediable === false })) });
      const cuts = Object.keys(g.cutWeights).filter((_, j) => (j + i) % 3 === 0);
      for (const [name, q] of Object.entries(QUERIES)) {
        const d = dims[name];
        try {
          const [a, b] = await runBoth(q, name === 'cutRemovedPairs' ? { cuts } : undefined);
          d.executed++;
          if (isDeepStrictEqual(a, b)) d.nativeWasmMatch++;
          else if (mismatches.length < 10) mismatches.push({ seed, name, native: a, wasm: b });
          let exp = null;
          if (name === 'reachablePairs') exp = [...O.reachablePairs(g)].sort().map((k) => { const [e, t] = k.split('=>'); return { e, t }; });
          if (name === 'cutRemovedPairs') exp = [...O.reachablePairs(g, new Set(cuts))].sort().map((k) => { const [e, t] = k.split('=>'); return { e, t }; });
          if (name === 'shortestHops') exp = bfsHops(g);
          if (exp) {
            d.oracleChecked++;
            const sortRows = (rs) => [...rs].sort((x, y) => (x.e + '\u0000' + x.t).localeCompare(y.e + '\u0000' + y.t));
            if (isDeepStrictEqual(sortRows(a), sortRows(exp))) d.oracleMatch++;
            else if (mismatches.length < 10) mismatches.push({ seed, name, oracle: exp, native: a });
          }
        } catch (err) { d.errors++; if (mismatches.length < 10) mismatches.push({ seed, name, error: err.message }); }
      }
    } catch (err) {
      for (const d of Object.values(dims)) d.skipped++;
      if (mismatches.length < 10) mismatches.push({ seed, setupError: err.message });
    } finally { await native.close(); wasm.free(); }
  }
  return {
    scope: 'Randomized generic graphs (6-11 nodes), identical Cypher on native and WASM Relate; full ordered result-set equality plus BFS oracle',
    instances, dimensions: dims, mismatches,
    doesNotProve: 'Equivalence of Shear\'s full audit pipeline on WASM (only Cypher result sets are compared), equivalence on large graphs, or timing parity.',
  };
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('native-wasm-equivalence.mjs')) {
  const r = await nativeWasmEquivalence();
  console.log(JSON.stringify(r, null, 2));
}
