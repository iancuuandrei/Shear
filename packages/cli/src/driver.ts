import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import type { RelateDriver, RelateQueryNotification, RelateQueryResult, SimulatedCutHints } from '@shear/core';

const require = createRequire(import.meta.url);
const RS = '\x1e';
const US = '\x1f';

interface NativeResult {
  columns: string[];
  rows: Record<string, unknown>[];
  notifications?: RelateQueryNotification[];
  plan?: unknown;
  bookmark?: string | null;
  consume(): {
    elapsedMs: number;
    notifications?: RelateQueryNotification[];
    plan?: unknown;
    bookmark?: string | null;
  };
}

interface NativeConnection {
  handle?: unknown;
  query(cypher: string, params?: Record<string, unknown>): NativeResult;
  queryAsync(cypher: string, params?: Record<string, unknown>): Promise<NativeResult>;
  begin(): void;
  commit(): string | null;
  rollback(): void;
  setStatementTimeout(milliseconds: number): void;
}

interface NativeDatabase {
  handle?: unknown;
  connect(namespace?: string): NativeConnection;
  checkpoint(): void;
}

interface RelateNativeModule {
  Database: {
    open(uri: string, options?: { readOnly?: boolean }): NativeDatabase;
  };
}

interface NativeLifecycleHooks {
  disconnect: (connHandle: unknown) => number;
  databaseClose: (dbHandle: unknown) => number;
}

const relateNative = require('@relate/relate') as RelateNativeModule;

let cachedLifecycleHooks: NativeLifecycleHooks | null | undefined;

function getNativeLifecycleHooks(): NativeLifecycleHooks | null {
  if (cachedLifecycleHooks !== undefined) return cachedLifecycleHooks;
  try {
    const koffi = require('koffi') as {
      load: (libPath: string) => { func: (sig: string) => (handle: unknown) => number };
    };
    const platformLibs: Record<string, string> = {
      'linux-x64': 'librelate_ffi.so',
      'linux-arm64': 'librelate_ffi.so',
      'darwin-x64': 'librelate_ffi.dylib',
      'darwin-arm64': 'librelate_ffi.dylib',
      'win32-x64': 'relate_ffi.dll',
    };
    const platformKey = `${process.platform}-${process.arch}`;
    let libPath = process.env.RELATE_LIB;
    if (!libPath && platformLibs[platformKey]) {
      const pkgDir = path.dirname(require.resolve(`@relate/relate-${platformKey}/package.json`));
      const candidate = path.join(pkgDir, 'lib', platformLibs[platformKey]);
      if (fs.existsSync(candidate)) {
        libPath = candidate;
      }
    }
    if (!libPath) {
      cachedLifecycleHooks = null;
      return null;
    }
    const lib = koffi.load(libPath);
    cachedLifecycleHooks = {
      disconnect: lib.func('int relate_disconnect(void *conn)'),
      databaseClose: lib.func('int relate_database_close(void *db)'),
    };
    return cachedLifecycleHooks;
  } catch {
    cachedLifecycleHooks = null;
    return null;
  }
}

function createSpeculativeTimeoutError(message: string): Error {
  const err = new Error(message) as Error & { code?: string };
  err.name = 'TimeoutError';
  err.code = 'Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration';
  return err;
}

/**
 * Generates a unique sibling staging path ending with `.rl` (required by `@relate/relate@1.5.0`
 * to persist single-file database stores cleanly before atomic publication).
 */
export function createStagingStorePath(targetPath: string, tag = 'staging'): string {
  const absTarget = path.resolve(targetPath);
  const nonce = crypto.randomBytes(4).toString('hex');
  return `${absTarget}.${tag}.${process.pid}.${Date.now()}.${nonce}.rl`;
}

/**
 * Atomically publishes `stagingPath` over `targetPath`, preserving any existing `targetPath`
 * intact if replacement fails (safe on both POSIX and Windows).
 */
export function replaceFileAtomically(stagingPath: string, targetPath: string): void {
  const absStage = path.resolve(stagingPath);
  const absTarget = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(absTarget), { recursive: true });

  try {
    fs.renameSync(absStage, absTarget);
    return;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (
      process.platform !== 'win32' ||
      !fs.existsSync(absTarget) ||
      (code !== 'EPERM' && code !== 'EACCES' && code !== 'EBUSY' && code !== 'EEXIST')
    ) {
      throw err;
    }
  }

  // Windows fallback when direct replace hits transient lock/EEXIST: backup existing -> move stage -> remove backup
  const backupPath = `${absTarget}.bak.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.renameSync(absTarget, backupPath);
  try {
    fs.renameSync(absStage, absTarget);
    try {
      if (fs.existsSync(backupPath)) fs.unlinkSync(backupPath);
    } catch {
      // Best-effort backup cleanup
    }
  } catch (swapErr) {
    try {
      if (!fs.existsSync(absTarget) && fs.existsSync(backupPath)) {
        fs.renameSync(backupPath, absTarget);
      }
    } catch {
      // ignore restore failure; rethrow primary error
    }
    throw swapErr;
  }
}

interface SpeculativeWaiter {
  resolve: (conn: NativeConnection) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout> | null;
}

export class NativeRelateDriver implements RelateDriver {
  readonly preferredChunkSize = 20000;
  private db: NativeDatabase;
  private conn: NativeConnection;
  private shadowDb: NativeDatabase | null = null;
  private shadowConn: NativeConnection | null = null;
  private parallelPool: NativeConnection[] | null = null;
  private speculativePool: NativeConnection[] | null = null;
  private idleSpecConnections: NativeConnection[] = [];
  private specWaiters: SpeculativeWaiter[] = [];
  private readonly readOnly: boolean;
  private readonly isMemory: boolean;
  private dirty = false;
  private closed = false;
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

  private disconnectNativeConn(conn: NativeConnection | null | undefined): void {
    if (!conn || conn.handle == null) return;
    const hooks = getNativeLifecycleHooks();
    if (!hooks) return;
    const h = conn.handle;
    conn.handle = null;
    try {
      hooks.disconnect(h);
    } catch {
      // ignore disconnect error on already-closed handle
    }
  }

  private closeNativeDb(db: NativeDatabase | null | undefined): void {
    if (!db || db.handle == null) return;
    const hooks = getNativeLifecycleHooks();
    if (!hooks) return;
    const h = db.handle;
    db.handle = null;
    try {
      hooks.databaseClose(h);
    } catch {
      // ignore close error on already-closed handle
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error('NativeRelateDriver has been closed.');
    }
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
      notifications: summary?.notifications ?? res.notifications,
      plan: summary?.plan ?? res.plan,
      bookmark: summary?.bookmark ?? res.bookmark ?? null,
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
      notifications: summary?.notifications ?? res.notifications,
      plan: summary?.plan ?? res.plan,
      bookmark: summary?.bookmark ?? res.bookmark ?? null,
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
    const NODE_CHUNK = this.preferredChunkSize;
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

    const EDGE_CHUNK = this.preferredChunkSize;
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

  private resolveOptimalPoolSize(explicitSize?: number): number {
    const cpuCount = os.availableParallelism ? os.availableParallelism() : 4;
    const uvPool = Number(process.env.UV_THREADPOOL_SIZE ?? 4) || 4;
    const autoSize = Math.max(4, Math.min(8, uvPool, cpuCount));
    if (explicitSize !== undefined && explicitSize > 0) {
      return Math.max(1, Math.min(16, Math.round(explicitSize)));
    }
    return autoSize;
  }

  private getParallelPool(): NativeConnection[] {
    if (this.parallelPool) return this.parallelPool;
    const { db } = this.ensureWritableTarget();
    const workers = this.resolveOptimalPoolSize();
    this.parallelPool = Array.from({ length: workers }, () => db.connect());
    return this.parallelPool;
  }

  private deleteCutsOn(c: NativeConnection, cutIds: string[], hints?: SimulatedCutHints): void {
    if (hints?.fromIds && hints.fromIds.length > 0) {
      c.query(
        'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
        { fromIds: hints.fromIds, cutIds }
      );
    } else {
      c.query(
        'MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
        { cutIds }
      );
    }
  }

  private async deleteCutsAsyncOn(
    c: NativeConnection,
    cutIds: string[],
    hints?: SimulatedCutHints
  ): Promise<void> {
    if (hints?.fromIds && hints.fromIds.length > 0) {
      await c.queryAsync(
        'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
        { fromIds: hints.fromIds, cutIds }
      );
    } else {
      await c.queryAsync(
        'MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds AND coalesce(r.remediable, true) = true DELETE r',
        { cutIds }
      );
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

  /**
   * Pre-warms a bounded pool of dedicated MVCC connections for concurrent
   * rollback-only speculative transactions (Borrow-Checker / Zero-Day simulation).
   */
  openPool(size?: number): number {
    this.assertOpen();
    if (this.speculativePool) return this.speculativePool.length;
    const { db } = this.ensureWritableTarget();
    const count = this.resolveOptimalPoolSize(size);
    this.speculativePool = Array.from({ length: count }, () => db.connect());
    this.idleSpecConnections = [...this.speculativePool];
    return this.speculativePool.length;
  }

  private acquireSpeculativeConn(deadlineMs = 0): Promise<NativeConnection> {
    this.assertOpen();
    if (!this.speculativePool) {
      this.openPool();
    }
    const idle = this.idleSpecConnections.pop();
    if (idle) return Promise.resolve(idle);

    if (deadlineMs > 0) {
      const remainingMs = Math.floor(deadlineMs - performance.now());
      if (remainingMs <= 0) {
        return Promise.reject(
          createSpeculativeTimeoutError('Speculative transaction deadline exceeded while waiting for connection pool')
        );
      }
      return new Promise<NativeConnection>((resolve, reject) => {
        const waiter: SpeculativeWaiter = {
          resolve,
          reject,
          timer: null,
        };
        waiter.timer = setTimeout(() => {
          const idx = this.specWaiters.indexOf(waiter);
          if (idx >= 0) this.specWaiters.splice(idx, 1);
          reject(
            createSpeculativeTimeoutError('Speculative transaction deadline exceeded while waiting for connection pool')
          );
        }, remainingMs);
        if (typeof waiter.timer.unref === 'function') waiter.timer.unref();
        this.specWaiters.push(waiter);
      });
    }

    return new Promise<NativeConnection>((resolve, reject) => {
      this.specWaiters.push({ resolve, reject, timer: null });
    });
  }

  private releaseSpeculativeConn(conn: NativeConnection): void {
    const next = this.specWaiters.shift();
    if (next) {
      if (next.timer) clearTimeout(next.timer);
      next.resolve(conn);
    } else {
      this.idleSpecConnections.push(conn);
    }
  }

  private replacePoisonedSpeculativeConn(poisonedConn: NativeConnection): void {
    if (this.speculativePool) {
      const idx = this.speculativePool.indexOf(poisonedConn);
      if (idx >= 0) {
        this.speculativePool.splice(idx, 1);
      }
    }
    this.disconnectNativeConn(poisonedConn);

    if (this.closed) {
      while (this.specWaiters.length > 0) {
        const w = this.specWaiters.shift()!;
        if (w.timer) clearTimeout(w.timer);
        w.reject(new Error('NativeRelateDriver has been closed.'));
      }
      return;
    }

    const { db } = this.ensureWritableTarget();
    const fresh = db.connect();
    if (this.speculativePool) {
      this.speculativePool.push(fresh);
    }
    this.releaseSpeculativeConn(fresh);
  }

  /**
   * Executes a rollback-only MVCC speculative transaction on a dedicated pooled
   * connection with a single end-to-end deadline across pool acquisition and all statements,
   * guaranteed rollback in `finally`, and automatic connection quarantine/replacement if
   * `ROLLBACK` or timeout reset fails.
   */
  async withSpeculativeTransaction<T>(
    fn: (
      txQuery: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>
    ) => Promise<T>,
    options?: { timeoutMs?: number }
  ): Promise<T> {
    this.assertOpen();
    const timeoutMs = options?.timeoutMs && options.timeoutMs > 0 ? Math.round(options.timeoutMs) : 0;
    const deadlineMs = timeoutMs > 0 ? performance.now() + timeoutMs : 0;
    const conn = await this.acquireSpeculativeConn(deadlineMs);
    let poisoned = false;
    let began = false;

    const enforceRemainingDeadline = (): void => {
      if (deadlineMs <= 0) return;
      const remainingMs = Math.floor(deadlineMs - performance.now());
      if (remainingMs <= 0) {
        throw createSpeculativeTimeoutError(`Speculative transaction exceeded ${timeoutMs}ms end-to-end deadline`);
      }
      if (typeof conn.setStatementTimeout === 'function') {
        conn.setStatementTimeout(Math.max(1, remainingMs));
      }
    };

    try {
      enforceRemainingDeadline();
      conn.begin();
      began = true;
      try {
        return await fn(async (cypher, params) => {
          enforceRemainingDeadline();
          return this.execAsyncOn(conn, cypher, params);
        });
      } finally {
        if (began) {
          try {
            conn.rollback();
          } catch {
            // Quarantine connection with uncertain transaction state — NEVER return to pool!
            poisoned = true;
          }
        }
      }
    } finally {
      if (!poisoned && timeoutMs > 0 && typeof conn.setStatementTimeout === 'function') {
        try {
          conn.setStatementTimeout(0);
        } catch {
          poisoned = true;
        }
      }
      if (poisoned) {
        this.replacePoisonedSpeculativeConn(conn);
      } else {
        this.releaseSpeculativeConn(conn);
      }
    }
  }

  async executeBatch(
    statements: Array<{ cypher: string; params?: Record<string, unknown> }>
  ): Promise<number> {
    this.assertOpen();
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
   * Resets an in-memory Relate database cleanly for pool reuse in long benchmark runs.
   */
  resetMemory(): void {
    this.assertOpen();
    if (!this.isMemory) return;
    this.conn.begin();
    this.conn.query('MATCH (n) DETACH DELETE n');
    this.conn.commit();
  }

  checkpoint(): void {
    this.assertOpen();
    if (!this.readOnly && !this.isMemory) {
      this.db.checkpoint();
      this.dirty = false;
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    if (!this.readOnly && !this.isMemory && this.dirty) {
      try {
        this.db.checkpoint();
        this.dirty = false;
      } catch {
        // ignore if already checkpointed
      }
    }

    while (this.specWaiters.length > 0) {
      const waiter = this.specWaiters.shift()!;
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.reject(new Error('NativeRelateDriver closed while waiting for speculative connection.'));
    }

    const seenConns = new Set<NativeConnection>();
    const allConns: Array<NativeConnection | null | undefined> = [
      this.conn,
      this.shadowConn,
      ...(this.parallelPool ?? []),
      ...(this.speculativePool ?? []),
      ...this.idleSpecConnections,
    ];
    for (const c of allConns) {
      if (!c || seenConns.has(c)) continue;
      seenConns.add(c);
      this.disconnectNativeConn(c);
    }
    this.parallelPool = null;
    this.speculativePool = null;
    this.idleSpecConnections = [];

    if (this.shadowDb) {
      this.closeNativeDb(this.shadowDb);
      this.shadowDb = null;
      this.shadowConn = null;
    }
    this.closeNativeDb(this.db);
  }
}

/**
 * Builds a single-file `.rl` store into a unique sibling staging file, verifies it is non-empty
 * and readable via a fresh read-only open, and atomically publishes it over `targetPath`.
 * If building or verification fails, any pre-existing `targetPath` remains completely untouched.
 */
export async function publishRelateStoreAtomically<T>(
  targetPath: string,
  buildFn: (driver: NativeRelateDriver) => Promise<T>,
  options?: {
    tag?: string;
    verify?: (roDriver: NativeRelateDriver) => Promise<void>;
  }
): Promise<{ result: T; absTargetPath: string; sizeBytes: number }> {
  const absTargetPath = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(absTargetPath), { recursive: true });
  const stagingPath = createStagingStorePath(absTargetPath, options?.tag ?? 'tmp');

  let result: T;
  const stagingDriver = new NativeRelateDriver(stagingPath);
  try {
    result = await buildFn(stagingDriver);
    stagingDriver.checkpoint();
  } catch (err) {
    await stagingDriver.close();
    try {
      if (fs.existsSync(stagingPath)) fs.unlinkSync(stagingPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
  await stagingDriver.close();

  try {
    if (!fs.existsSync(stagingPath)) {
      throw new Error(`Staged Relate store missing after close: ${stagingPath}`);
    }
    const sizeBytes = fs.statSync(stagingPath).size;
    if (sizeBytes <= 0) {
      throw new Error(`Staged Relate store is empty (0 bytes): ${stagingPath}`);
    }

    // Reopen read-only to verify persisted store integrity before atomic publish
    const verifyDriver = new NativeRelateDriver(stagingPath, { readOnly: true });
    try {
      const sanity = await verifyDriver.query('RETURN 1 AS ok');
      if (sanity.rows.length !== 1) {
        throw new Error('Staged Relate store failed basic read-only verification query.');
      }
      if (options?.verify) {
        await options.verify(verifyDriver);
      }
    } finally {
      await verifyDriver.close();
    }

    replaceFileAtomically(stagingPath, absTargetPath);
    return { result, absTargetPath, sizeBytes };
  } catch (err) {
    try {
      if (fs.existsSync(stagingPath)) fs.unlinkSync(stagingPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

export async function createNativeMemoryDriver(): Promise<RelateDriver> {
  return new NativeRelateDriver(':memory:');
}
