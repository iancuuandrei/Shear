import fs from 'node:fs';
import { initSync, RelateDb } from '@relate/relate-wasm';

const WASM_PATH = 'node_modules/@relate/relate-wasm/relate_bg.wasm';
let wasmExports;

function ensureWasmInit() {
  if (!wasmExports) {
    const wasmBytes = fs.readFileSync(WASM_PATH);
    wasmExports = initSync({ module: wasmBytes });
  }
  return wasmExports;
}

export class NodeWasmRelateDriver {
  preferredChunkSize = 5000;
  constructor() {
    ensureWasmInit();
    this.db = new RelateDb();
  }
  get linearMemoryMb() {
    const bytes = wasmExports?.memory?.buffer?.byteLength ?? 0;
    return Number((bytes / (1024 * 1024)).toFixed(2));
  }
  async query(cypher, params) {
    const raw = this.db.execute(cypher, params ? JSON.stringify(params) : null);
    const env = JSON.parse(raw);
    if (env.error) throw new Error(env.error);
    return {
      columns: env.columns ?? [],
      rows: env.rows.map(row => Array.isArray(row)
        ? Object.fromEntries(env.columns.map((name, i) => [name, row[i]])) : row),
      elapsedMs: env.elapsed_ms ?? null,
      error: null,
    };
  }
  async executeBatch(statements) {
    const t0 = performance.now();
    for (const s of statements) {
      await this.query(s.cypher, s.params);
    }
    return Number((performance.now() - t0).toFixed(2));
  }
  async withSimulatedCuts(cutIds, fn, hints) {
    if (!cutIds || cutIds.length === 0) return fn((c, p) => this.query(c, p));
    const useAnchored = Boolean(hints?.fromIds?.length);
    const hideCypher = useAnchored
      ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r'
      : 'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r';
    const restoreCypher = useAnchored
      ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r'
      : 'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r';
    const params = useAnchored ? { fromIds: hints.fromIds, cutIds } : { cutIds };
    await this.query(hideCypher, params);
    try {
      return await fn((c, p) => this.query(c, p));
    } finally {
      await this.query(restoreCypher, params);
    }
  }
  async close() {
    try {
      if (typeof this.db.free === 'function') this.db.free();
    } catch {
      // ignore
    }
  }
}
