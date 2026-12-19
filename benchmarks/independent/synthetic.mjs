import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { isDeepStrictEqual } from 'node:util';
import { cpus } from 'node:os';
import { sha256 } from './score.mjs';
import { csv, writeReports } from './report.mjs';

// Measure a neutral relational workload with an analytic answer at every size.
// Deliberately independent of policy evaluation, provider inputs and graph labels.
export async function measureScale(output) {
  const { NativeRelateDriver } = await import('../../packages/cli/dist/driver.js');
  const { initSync, RelateDb } = await import('@relate/relate-wasm');
  const bytes = readFileSync('node_modules/@relate/relate-wasm/relate_bg.wasm');
  initSync({ module: bytes });
  const samples = [];
  const query = 'MATCH (c:Card) RETURN count(c) AS n, sum(c.value) AS total';
  const insert = 'UNWIND $cards AS v CREATE (:Card {value: v})';
  const sizes = [100, 1000, 10000, 50000];
  for (const [index, size] of sizes.entries()) {
    const native = new NativeRelateDriver(':memory:');
    const wasm = new RelateDb();
    const drivers = {
      native: async (q, params) => native.query(q, params),
      wasm: async (q, params) => JSON.parse(wasm.execute(q, params ? JSON.stringify(params) : null)),
    };
    const cards = Array.from({ length: size }, (_, i) => i + 1);
    const inputSha256 = sha256(JSON.stringify(cards));
    const expected = [size, size * (size + 1) / 2];
    const errors = new Map();
    try {
      for (let repetition = -1; repetition < 10; repetition++) {
        const order = (index + repetition) % 2 ? ['native','wasm'] : ['wasm','native'];
        for (const tool of order) {
          const execute = drivers[tool];
          const row = { size, inputSha256, tool, repetition, expected, order: order.indexOf(tool) };
          try {
            if (errors.has(tool)) throw errors.get(tool);
            if (repetition === -1) {
              const start = performance.now();
              for (let i = 0; i < size; i += 1000) {
                const result = await execute(insert, { cards: cards.slice(i, i + 1000) });
                if (result.error) throw new Error(result.error);
              }
              row.insertMs = performance.now() - start;
            }
            const start = performance.now();
            const result = await execute(query);
            row.elapsedMs = performance.now() - start;
            if (result.error || result.rows?.length !== 1) throw new Error(result.error ?? 'Missing aggregate row');
            const value = result.rows[0];
            row.actual = Array.isArray(value) ? value : [value.n, value.total];
            row.status = isDeepStrictEqual(row.actual, expected) ? 'pass' : 'mismatch';
          } catch (error) {
            row.status = 'error';
            row.error = error.message;
            if (repetition === -1) errors.set(tool, error);
          }
          samples.push(row);
        }
      }
    } finally {
      await native.close();
      wasm.free();
    }
  }
  const summary = sizes.flatMap(size => ['native','wasm'].map(tool => {
    const rows = samples.filter(r => r.size === size && r.tool === tool);
    const valid = rows.filter(r => r.status === 'pass' && r.repetition >= 0);
    const times = valid.map(r => r.elapsedMs).sort((a,b) => a-b);
    const complete = rows.every(r => r.status === 'pass');
    const mid = Math.floor(times.length / 2);
    return { size, tool, attempts: rows.length - 1, matches: valid.length, complete,
      medianMs: complete ? (times[mid] + times[mid - 1]) / 2 : null };
  }));
  const record = { scope: 'Synthetic Card aggregation only', node: process.version, cpu: cpus()[0].model,
    query, insert, wasmSha256: sha256(bytes), summary, samples };
  writeReports(output, { 'scale.json': JSON.stringify(record, null, 2),
    'scale.csv': csv(summary, Object.keys(summary[0])) });
  console.table(summary);
  if (summary.some(row => !row.complete)) process.exitCode = 1;
}
