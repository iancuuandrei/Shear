import os from 'node:os';
import { createRequire } from 'node:module';
import type { RelateDriver, RelateQueryResult, SimulatedCutHints } from '@kubecut/core';

const require = createRequire(import.meta.url);
const RS = '\x1e';
const US = '\x1f';

interface NativeResult {
  columns: string[];
  rows: Record<string, unknown>[];
  consume(): { elapsedMs: number };
}

interface NativeConnection {
  query(cypher: string, params?: Record<string, unknown>): NativeResult;
  queryAsync(cypher: string, params?: Record<string, unknown>): Promise<NativeResult>;
  begin(): void;
  commit(): string | null;
  rollback(): void;
}

interface NativeDatabase {
  connect(namespace?: string): NativeConnection;
  checkpoint(): void;
}

interface RelateNativeModule {
  Database: {
    open(uri: string, options?: { readOnly?: boolean }): NativeDatabase;
  };
}

const relateNative = require('@relate/relate') as RelateNativeModule;

export class NativeRelateDriver implements RelateDriver {
  private db: NativeDatabase;
  private conn: NativeConnection;
  private shadowDb: NativeDatabase | null = null;
  private shadowConn: NativeConnection | null = null;
  private parallelPool: NativeConnection[] | null = null;
  private readonly readOnly: boolean;
  private readonly isMemory: boolean;
  private dirty = false;
  private cutLock: Promise<void> = Promise.resolve();

  private withCutLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.cutLock;
    let release!: () => void;
    this.cutLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    return prev.then(fn).finally(() => release());
  }

  constructor(uri: string, options?: { readOnly?: boolean }) {
    this.readOnly = Boolean(options?.readOnly);
    this.isMemory = uri === ':memory:';
    this.db = relateNative.Database.open(uri, options);
    this.conn = this.db.connect();
  }

  private execOn(
    connection: NativeConnection,
    cypher: string,
    params?: Record<string, unknown>
  ): RelateQueryResult {
    const res = params ? connection.query(cypher, params) : connection.query(cypher);
    const summary = res.consume();
    return {
      columns: res.columns,
      rows: res.rows,
      elapsedMs: Number(summary?.elapsedMs ?? 0),
      error: null,
    };
  }

  private async execAsyncOn(
    connection: NativeConnection,
    cypher: string,
    params?: Record<string, unknown>
  ): Promise<RelateQueryResult> {
    const res = params ? await connection.queryAsync(cypher, params) : await connection.queryAsync(cypher);
    const summary = res.consume();
    return {
      columns: res.columns,
      rows: res.rows,
      elapsedMs: Number(summary?.elapsedMs ?? 0),
      error: null,
    };
  }

  async query(cypher: string, params?: Record<string, unknown>): Promise<RelateQueryResult> {
    return this.execOn(this.conn, cypher, params);
  }

  private ensureWritableTarget(): { db: NativeDatabase; conn: NativeConnection } {
    if (!this.readOnly) return { db: this.db, conn: this.conn };
    if (this.shadowDb && this.shadowConn) {
      return { db: this.shadowDb, conn: this.shadowConn };
    }

    // For read-only .rl files, hydrate an ephemeral slim :memory: shadow once using
    // 1-packed-column reads + string-blob UNWIND ingest (0 writes to user's .rl file!)
    const shadowDb = relateNative.Database.open(':memory:');
    const sc = shadowDb.connect();
    sc.query('CREATE INDEX asset_id_idx IF NOT EXISTS FOR (n:Asset) ON (n.id)');

    const nodeRows = this.conn.query(
      `MATCH (n:Asset) RETURN n.id + $us + n.label + $us + CASE WHEN n.tierZero THEN '1' ELSE '0' END + $us + CASE WHEN n.isEntryPoint THEN '1' ELSE '0' END + $us + CASE WHEN n.internetExposed THEN '1' ELSE '0' END AS row`,
      { us: US }
    ).rows;

    const edgeRows = this.conn.query(
      `MATCH (a:Asset)-[r:ATTACK]->(b:Asset) RETURN r.id + $us + a.id + $us + b.id + $us + coalesce(r.cutId, '') AS row`,
      { us: US }
    ).rows;

    sc.begin();
    const NODE_CHUNK = 5000;
    for (let i = 0; i < nodeRows.length; i += NODE_CHUNK) {
      const blob = nodeRows
        .slice(i, i + NODE_CHUNK)
        .map((r) => {
          const f = String(r.row ?? '').split(US);
          const labels = [f[1] || 'Asset'];
          if (f[2] === '1') labels.push('TierZero');
          if (f[3] === '1') labels.push('AttackEntry');
          return [f[0], labels.join(','), f[2], f[3], f[4]].join(US);
        })
        .join(RS);
      if (blob) {
        sc.query(
          `UNWIND split($blob, $rs) AS line WITH split(line, $us) AS f CREATE (n:Asset:$(split(f[1], ',')) {id: f[0], tierZero: f[2] = '1', isEntryPoint: f[3] = '1', internetExposed: f[4] = '1'})`,
          { blob, rs: RS, us: US }
        );
      }
    }

    const EDGE_CHUNK = 6000;
    for (let i = 0; i < edgeRows.length; i += EDGE_CHUNK) {
      const blob = edgeRows
        .slice(i, i + EDGE_CHUNK)
        .map((r) => String(r.row ?? ''))
        .join(RS);
      if (blob) {
        sc.query(
          `UNWIND split($blob, $rs) AS line WITH split(line, $us) AS f MATCH (a:Asset {id: f[1]}), (b:Asset {id: f[2]}) CREATE (a)-[:ATTACK {id: f[0], cutId: f[3]}]->(b)`,
          { blob, rs: RS, us: US }
        );
      }
    }
    sc.commit();
    this.shadowDb = shadowDb;
    this.shadowConn = sc;
    return { db: shadowDb, conn: sc };
  }

  private getParallelPool(): NativeConnection[] {
    if (this.parallelPool) return this.parallelPool;
    const { db } = this.ensureWritableTarget();
    const workers = Math.max(2, Math.min(4, os.availableParallelism ? os.availableParallelism() : 4));
    this.parallelPool = Array.from({ length: workers }, () => db.connect());
    return this.parallelPool;
  }

  private deleteCutsOn(c: NativeConnection, cutIds: string[], hints?: SimulatedCutHints): void {
    if (hints?.fromIds && hints.fromIds.length > 0) {
      c.query(
        'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r',
        { fromIds: hints.fromIds, cutIds }
      );
    } else {
      c.query('MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r', { cutIds });
    }
  }

  private async deleteCutsAsyncOn(
    c: NativeConnection,
    cutIds: string[],
    hints?: SimulatedCutHints
  ): Promise<void> {
    if (hints?.fromIds && hints.fromIds.length > 0) {
      await c.queryAsync(
        'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r',
        { fromIds: hints.fromIds, cutIds }
      );
    } else {
      await c.queryAsync('MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r', { cutIds });
    }
  }

  async withSimulatedCuts<T>(
    cutIds: string[],
    fn: (
      cutQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>
    ) => Promise<T>,
    hints?: SimulatedCutHints
  ): Promise<T> {
    if (cutIds.length === 0) {
      return fn((cypher, params) => this.query(cypher, params));
    }
    return this.withCutLock(async () => {
      const { conn: c } = this.ensureWritableTarget();
      c.begin();
      try {
        this.deleteCutsOn(c, cutIds, hints);
        return await fn(async (cypher, params) => this.execOn(c, cypher, params));
      } finally {
        try {
          c.rollback();
        } catch {
          // ignore rollback error
        }
      }
    });
  }

  /**
   * Executes multiple rollback-only MVCC counterfactual queries concurrently across
   * distinct Relate connections via koffi worker threads (zero lock contention!).
   */
  async withParallelSimulatedCuts<T>(
    tasks: Array<{
      cutIds: string[];
      hints?: SimulatedCutHints;
      cypher: string;
      params?: Record<string, unknown>;
      map?: (res: RelateQueryResult) => T;
    }>
  ): Promise<Array<{ result: RelateQueryResult; mapped?: T }>> {
    if (tasks.length === 0) return [];
    return this.withCutLock(async () => {
      const pool = this.getParallelPool();
      const outputs: Array<{ result: RelateQueryResult; mapped?: T }> = new Array(tasks.length);
      let nextIdx = 0;

      const runWorker = async (conn: NativeConnection) => {
        while (true) {
          const idx = nextIdx++;
          if (idx >= tasks.length) break;
          const task = tasks[idx];
          if (task.cutIds.length === 0) {
            const result = await this.execAsyncOn(conn, task.cypher, task.params);
            outputs[idx] = { result, mapped: task.map ? task.map(result) : undefined };
            continue;
          }
          conn.begin();
          try {
            await this.deleteCutsAsyncOn(conn, task.cutIds, task.hints);
            const result = await this.execAsyncOn(conn, task.cypher, task.params);
            outputs[idx] = { result, mapped: task.map ? task.map(result) : undefined };
          } finally {
            try {
              conn.rollback();
            } catch {
              // ignore rollback error
            }
          }
        }
      };

      await Promise.all(pool.slice(0, Math.min(pool.length, tasks.length)).map((c) => runWorker(c)));
      return outputs;
    });
  }

  async executeBatch(
    statements: Array<{ cypher: string; params?: Record<string, unknown> }>
  ): Promise<number> {
    const start = performance.now();
    this.conn.begin();
    try {
      for (const stmt of statements) {
        if (stmt.params) {
          this.conn.query(stmt.cypher, stmt.params);
        } else {
          this.conn.query(stmt.cypher);
        }
      }
      this.conn.commit();
      if (!this.readOnly && !this.isMemory) {
        this.db.checkpoint();
        this.dirty = false;
      } else {
        this.dirty = false;
      }
    } catch (err) {
      try {
        this.conn.rollback();
      } catch {
        // ignore rollback error
      }
      throw err;
    }
    return Number((performance.now() - start).toFixed(2));
  }

  /**
   * Resets an in-memory Relate database cleanly for pool reuse in long benchmark runs
   * (works around @relate/relate@1.5.0 not exposing relate_database_close).
   */
  resetMemory(): void {
    if (!this.isMemory) return;
    this.conn.begin();
    this.conn.query('MATCH (n) DETACH DELETE n');
    this.conn.commit();
  }

  checkpoint(): void {
    if (!this.readOnly && !this.isMemory) {
      this.db.checkpoint();
      this.dirty = false;
    }
  }

  async close(): Promise<void> {
    if (!this.readOnly && !this.isMemory && this.dirty) {
      try {
        this.db.checkpoint();
        this.dirty = false;
      } catch {
        // ignore if already checkpointed
      }
    }
  }
}

export async function createNativeMemoryDriver(): Promise<RelateDriver> {
  return new NativeRelateDriver(':memory:');
}
