import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as shearCore from '@shear/core';
import {
  analyzeSecurityMargin,
  buildTemporalIntervalIndex,
  ClusterDocumentIndex,
  compileClusterGraph,
  computeExactUnboundedReachability,
  computeTemporalLedgerDigest,
  EPOCH_INF,
  ingestGraphToRelate,
  ingestTemporalLedger,
  parseManifests,
  queryHistoryTimeline,
  queryTemporalIndexWithSpine,
  RelateAttackAnalyzer,
  validateTemporalIntervalIndex,
  type BitemporalEdge,
  type BitemporalNode,
  type CollectorAccountStatus,
  type CollectorRunReport,
  type CollectorSourceKind,
  type CommitDeltaRecord,
  type CommitRecord,
  type CompiledGraph,
  type GraphEdge,
  type GraphNode,
  type ParsedDocument,
  type RelateDriver,
  type SourceInput,
  type TemporalCommitSpineEntry,
  type TemporalLedger,
  type WatchEpochAlert,
  type WatchSummaryReport,
} from '@shear/core';
import { NativeRelateDriver, publishRelateStoreAtomically } from '../driver.js';
import {
  collectAwsAccount,
  collectAzureSubscription,
  collectGcpProject,
  collectGithubOrg,
  collectKubernetesContext,
  collectOktaTenant,
  type AwsAccountTarget,
  type AwsCollectOptions,
  type AzureCollectOptions,
  type GcpCollectOptions,
  type GithubCollectOptions,
  type KubernetesCollectOptions,
  type OktaCollectOptions,
  type ProviderTargetResult,
} from './providers.js';
import {
  CollectorTransport,
  CollectorTransportError,
  runWithConcurrency,
  sanitizeFixtureSegment,
  type CollectorTransportOptions,
} from './transport.js';

// ============================================================================
// Public Option Contracts
// ============================================================================

export const ALL_COLLECTOR_PROVIDERS: readonly CollectorSourceKind[] = [
  'k8s',
  'aws',
  'gcp',
  'azure',
  'github',
  'okta',
] as const;

export interface AccountCircuitBreakerOptions {
  /** Number of consecutive failures before tripping an account's circuit open (default: 3). */
  failureThreshold?: number;
  /** Cooldown period in ms before an open circuit allows a half-open probe (default: 30_000). */
  cooldownMs?: number;
}

export interface AccountCircuitState {
  state: 'closed' | 'open' | 'half-open';
  consecutiveFailures: number;
  openedAtMs?: number;
  lastError?: string;
}

/**
 * Per-account circuit breaker that isolates persistently failing or timing-out cloud accounts
 * inside large multi-account fan-outs without blocking or degrading healthy accounts.
 */
export class AccountCircuitBreaker {
  readonly failureThreshold: number;
  readonly cooldownMs: number;
  private readonly entries = new Map<string, AccountCircuitState>();

  constructor(options: AccountCircuitBreakerOptions = {}) {
    this.failureThreshold = Math.max(1, Math.floor(options.failureThreshold ?? 3));
    this.cooldownMs = Math.max(0, Math.floor(options.cooldownMs ?? 30_000));
  }

  canAttempt(accountKey: string, nowMs = Date.now()): boolean {
    const entry = this.entries.get(accountKey);
    if (!entry || entry.state === 'closed') return true;
    if (entry.state === 'open') {
      if (entry.openedAtMs !== undefined && nowMs - entry.openedAtMs >= this.cooldownMs) {
        entry.state = 'half-open';
        return true;
      }
      return false;
    }
    return true;
  }

  recordSuccess(accountKey: string): void {
    this.entries.set(accountKey, {
      state: 'closed',
      consecutiveFailures: 0,
    });
  }

  recordFailure(accountKey: string, errorMessage: string, nowMs = Date.now()): AccountCircuitState {
    const prev = this.entries.get(accountKey);
    const consecutiveFailures = (prev?.consecutiveFailures ?? 0) + 1;
    const shouldOpen = prev?.state === 'half-open' || consecutiveFailures >= this.failureThreshold;
    const next: AccountCircuitState = {
      state: shouldOpen ? 'open' : 'closed',
      consecutiveFailures,
      ...(shouldOpen ? { openedAtMs: nowMs } : {}),
      lastError: errorMessage,
    };
    this.entries.set(accountKey, next);
    return { ...next };
  }

  getState(accountKey: string, nowMs = Date.now()): AccountCircuitState {
    const entry = this.entries.get(accountKey);
    if (!entry) {
      return { state: 'closed', consecutiveFailures: 0 };
    }
    if (
      entry.state === 'open' &&
      entry.openedAtMs !== undefined &&
      nowMs - entry.openedAtMs >= this.cooldownMs
    ) {
      return { ...entry, state: 'half-open' };
    }
    return { ...entry };
  }

  reset(accountKey?: string): void {
    if (accountKey === undefined) {
      this.entries.clear();
    } else {
      this.entries.delete(accountKey);
    }
  }
}

export const DEFAULT_MAX_LKG_CACHE_AGE_MS = 24 * 60 * 60 * 1000;

export interface CollectOptions {
  /** Providers to collect. If omitted, auto-detected from explicit configs or replayDir. */
  providers?: CollectorSourceKind[];
  /** Maximum concurrent provider/account tasks (default: 4). */
  concurrency?: number;
  /** Hard wall-clock timeout per account/target task in ms (default: 60_000). */
  accountTimeoutMs?: number;
  /** Optional per-account circuit breaker instance or thresholds. */
  circuitBreaker?: AccountCircuitBreaker | AccountCircuitBreakerOptions;
  /** Offline deterministic replay directory (0 network calls). */
  replayDir?: string;
  /** Optional directory to record sanitized live API payloads for future replay. */
  recordDir?: string;
  /** Optional Last-Known-Good (LKG) shard cache directory for partial-failure resilience. */
  cacheDir?: string;
  /** Maximum permitted age in ms for LKG cache fallback shards (default: 24 hours). */
  maxCacheAgeMs?: number;
  /** Optional AbortSignal for cooperative cancellation of the entire collection run. */
  signal?: AbortSignal;
  /** Optional pre-configured transport (primarily for testing / custom fetch hooks). */
  transport?: CollectorTransport;
  /** Optional transport retry/timeout settings. */
  transportOptions?: Omit<CollectorTransportOptions, 'replayDir' | 'recordDir'>;
  k8s?: KubernetesCollectOptions;
  aws?: AwsCollectOptions;
  gcp?: GcpCollectOptions;
  azure?: AzureCollectOptions;
  github?: GithubCollectOptions;
  okta?: OktaCollectOptions;
}

export interface WatchEpochCallbackEvent {
  seq: number;
  timestamp: string;
  collectionReport: CollectorRunReport;
  exposurePct: number;
  securityMargin: number;
  resilienceGrade: string;
  totalPaths: number;
  alerts: WatchEpochAlert[];
}

export interface WatchOptions {
  /** Cluster / estate name recorded in the bitemporal `.rl` ledger. */
  clusterName?: string;
  /** Output path for the bitemporal `.rl` ledger (or `:memory:` for ephemeral tests). */
  ledgerPath: string;
  /** Polling interval in seconds for live watch mode (default: 60; ignored in replaySequenceDir mode). */
  intervalSeconds?: number;
  /** Optional finite number of watch ticks (defaults to all epochs in replaySequenceDir mode, or Infinity in live mode). */
  iterations?: number;
  /** Offline deterministic drift sequence directory containing `epoch-01/`, `epoch-02/`, ... */
  replaySequenceDir?: string;
  /** Optional LKG cache directory persisted across watch ticks. */
  cacheDir?: string;
  /** Maximum permitted age in ms for LKG cache fallback shards (default: 24 hours). */
  maxCacheAgeMs?: number;
  /** Optional collector options forwarded to each tick's `runMultiCloudCollection()`. */
  collectOptions?: Omit<CollectOptions, 'replayDir'>;
  /** Optional HTTP webhook URL that receives JSON alerts whenever `WatchEpochAlert` fires. */
  webhookUrl?: string;
  /** Optional headers for webhook delivery (e.g. Authorization or custom secret header). */
  webhookHeaders?: Record<string, string>;
  /** Custom webhook fetch implementation (defaults to globalThis.fetch). */
  webhookFetchFn?: typeof fetch;
  /** Optional AbortSignal for programmatic graceful shutdown. */
  signal?: AbortSignal;
  /** Optional progress hook invoked after every tick. */
  onEpoch?: (event: WatchEpochCallbackEvent) => void;
  /** Optional hook invoked with the open ledger RelateDriver immediately after final persistence. */
  onLedgerReady?: (driver: RelateDriver) => Promise<void> | void;
  /** Optional pre-opened RelateDriver for the ledger (caller retains ownership). */
  ledgerDriver?: RelateDriver;
  /** Persist ledger on every tick during live polling (default: true in live mode, false in finite replay). */
  persistEachTick?: boolean;
}

// ============================================================================
// Last-Known-Good (LKG) Shard Cache Helpers with SHA-256 Integrity Guard
// ============================================================================

export interface CachedShardPayload {
  schemaVersion?: number;
  version?: number;
  cachedAt: string;
  provider: CollectorSourceKind;
  targetId: string;
  documentsCollected: number;
  inputs: SourceInput[];
  sha256?: string;
}

export interface ReadLkgCacheOptions {
  /** Maximum allowed cache age in ms (default: 24h; pass Infinity to allow arbitrary age). */
  maxCacheAgeMs?: number;
  /** Override current timestamp in ms for deterministic tests. */
  nowMs?: number;
}

export function resolveLkgShardPath(
  cacheDir: string,
  provider: CollectorSourceKind,
  targetId: string
): string {
  return path.join(
    path.resolve(cacheDir),
    sanitizeFixtureSegment(provider),
    `${sanitizeFixtureSegment(targetId)}.json`
  );
}

/**
 * Computes a deterministic SHA-256 integrity digest over an LKG cache shard's metadata and files.
 */
export function computeShardInputsSha256(
  provider: CollectorSourceKind,
  targetId: string,
  documentsCollected: number,
  inputs: readonly SourceInput[]
): string {
  const h = crypto.createHash('sha256');
  h.update(`shear-lkg-v2\0${provider}\0${targetId}\0${documentsCollected}\0${inputs.length}\0`);
  for (const inp of inputs) {
    h.update(`${inp.filename}\0${inp.content}\0`);
  }
  return h.digest('hex');
}

/**
 * Validates that collected shard documents are structurally well-formed (valid JSON for `.json` files,
 * non-empty text for HCL/YAML files) so corrupt or truncated payloads can never overwrite LKG cache.
 */
export function validateShardInputs(
  inputs: readonly SourceInput[]
): { valid: true } | { valid: false; reason: string } {
  if (!Array.isArray(inputs)) {
    return { valid: false, reason: 'inputs is not an array' };
  }
  for (const inp of inputs) {
    if (!inp || typeof inp.filename !== 'string' || !inp.filename.trim()) {
      return { valid: false, reason: 'input entry missing filename' };
    }
    if (typeof inp.content !== 'string' || inp.content.trim().length === 0) {
      return { valid: false, reason: `input ${inp.filename} has empty content` };
    }
    if (inp.filename.toLowerCase().endsWith('.json')) {
      try {
        const parsed: unknown = JSON.parse(inp.content);
        if (parsed === null || typeof parsed !== 'object') {
          return { valid: false, reason: `input ${inp.filename} is not a structured JSON object/array` };
        }
      } catch (err) {
        return {
          valid: false,
          reason: `input ${inp.filename} contains corrupt JSON: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    }
  }
  return { valid: true };
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function writeLkgShardCache(
  cacheDir: string | undefined,
  result: ProviderTargetResult
): boolean {
  if (!cacheDir) return false;
  // Never overwrite a valid LKG shard with truncated, empty, or structurally corrupt payloads
  if (result.truncated) return false;
  if (!Array.isArray(result.inputs) || result.inputs.length === 0) return false;
  const validation = validateShardInputs(result.inputs);
  if (!validation.valid) return false;

  const cachePath = resolveLkgShardPath(cacheDir, result.provider, result.targetId);
  fs.mkdirSync(path.dirname(cachePath), { recursive: true });
  const sha256 = computeShardInputsSha256(
    result.provider,
    result.targetId,
    result.documentsCollected,
    result.inputs
  );
  const payload: CachedShardPayload = {
    schemaVersion: 2,
    cachedAt: new Date().toISOString(),
    provider: result.provider,
    targetId: result.targetId,
    documentsCollected: result.documentsCollected,
    inputs: result.inputs,
    sha256,
  };
  const tmpPath = `${cachePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), 'utf8');
    fs.renameSync(tmpPath, cachePath);
    return true;
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

export function readLkgShardCache(
  cacheDir: string | undefined,
  provider: CollectorSourceKind,
  targetId: string,
  options?: ReadLkgCacheOptions
): CachedShardPayload | null {
  if (!cacheDir) return null;
  const cachePath = resolveLkgShardPath(cacheDir, provider, targetId);
  if (!fs.existsSync(cachePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(cachePath, 'utf8')) as CachedShardPayload;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.inputs)) {
      return null;
    }
    if (parsed.provider !== provider || parsed.targetId !== targetId) {
      return null;
    }
    if (typeof parsed.documentsCollected !== 'number' || !Number.isFinite(parsed.documentsCollected)) {
      return null;
    }
    const cachedAtMs = typeof parsed.cachedAt === 'string' ? Date.parse(parsed.cachedAt) : Number.NaN;
    if (!Number.isFinite(cachedAtMs)) {
      return null;
    }
    const maxCacheAgeMs = options?.maxCacheAgeMs ?? DEFAULT_MAX_LKG_CACHE_AGE_MS;
    const nowMs = options?.nowMs ?? Date.now();
    if (Number.isFinite(maxCacheAgeMs) && maxCacheAgeMs >= 0 && nowMs - cachedAtMs > maxCacheAgeMs) {
      return null;
    }
    const validation = validateShardInputs(parsed.inputs);
    if (!validation.valid) {
      return null;
    }
    const declaredVersion =
      typeof parsed.schemaVersion === 'number'
        ? parsed.schemaVersion
        : typeof parsed.version === 'number'
          ? parsed.version
          : undefined;
    const requiresDigest = declaredVersion !== undefined && declaredVersion >= 2;
    const hasDigest = typeof parsed.sha256 === 'string' && parsed.sha256.trim().length > 0;
    // Mandatory SHA-256 verification on v2+ envelopes (never accept unsigned v2 payloads)
    if (requiresDigest && !hasDigest) {
      return null;
    }
    if (hasDigest) {
      const digest = parsed.sha256!.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(digest)) {
        return null;
      }
      const expected = computeShardInputsSha256(
        parsed.provider,
        parsed.targetId,
        parsed.documentsCollected,
        parsed.inputs
      );
      if (!timingSafeHexEqual(digest, expected.toLowerCase())) {
        return null;
      }
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Runs an account collection task with a strict wall-clock timeout ceiling and cooperative
 * AbortController cancellation, guaranteeing zero unhandled promise rejections even if the
 * underlying task settles after timeout.
 */
function runAccountWithTimeout<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  meta: { provider: CollectorSourceKind; targetId: string; parentSignal?: AbortSignal }
): Promise<T> {
  const controller = new AbortController();
  const onParentAbort = () => {
    controller.abort(meta.parentSignal?.reason ?? new Error('Collection cancelled'));
  };
  if (meta.parentSignal) {
    if (meta.parentSignal.aborted) {
      onParentAbort();
    } else {
      meta.parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }
  }

  const cleanupParent = () => {
    if (meta.parentSignal) {
      meta.parentSignal.removeEventListener('abort', onParentAbort);
    }
  };

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return Promise.resolve()
      .then(() => fn(controller.signal))
      .finally(cleanupParent);
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let taskSettled = false;
    let resolveUnwind: (() => void) | null = null;
    const unwindPromise = new Promise<void>((res) => {
      resolveUnwind = res;
    });

    const timeoutErr = new CollectorTransportError(
      `Account collection timed out after ${timeoutMs}ms for ${meta.provider}/${meta.targetId}`,
      {
        provider: meta.provider,
        targetId: meta.targetId,
        endpointKey: 'account-timeout',
        retries: 0,
        code: 'TIMEOUT',
      }
    );

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // Cooperatively cancel active HTTP sockets, pagination loops, and backoff timers
      controller.abort(timeoutErr);
      cleanupParent();
      if (taskSettled) {
        reject(timeoutErr);
        return;
      }
      const graceMs = Math.min(50, Math.max(10, Math.floor(timeoutMs / 4)));
      const graceTimer = setTimeout(() => {
        reject(timeoutErr);
      }, graceMs);
      void unwindPromise.then(() => {
        clearTimeout(graceTimer);
        reject(timeoutErr);
      });
    }, timeoutMs);

    Promise.resolve()
      .then(() => fn(controller.signal))
      .then(
        (value) => {
          taskSettled = true;
          resolveUnwind?.();
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          cleanupParent();
          resolve(value);
        },
        (err) => {
          taskSettled = true;
          resolveUnwind?.();
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          cleanupParent();
          reject(err);
        }
      );
  });
}

// ============================================================================
// Target Discovery & Multi-Cloud Orchestrator
// ============================================================================

function listSubdirs(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort((a, b) => a.localeCompare(b));
}

function resolveEnabledProviders(options: CollectOptions): CollectorSourceKind[] {
  if (options.providers && options.providers.length > 0) {
    return [...new Set(options.providers)];
  }
  const detected: CollectorSourceKind[] = [];
  if (options.k8s) detected.push('k8s');
  if (options.aws) detected.push('aws');
  if (options.gcp) detected.push('gcp');
  if (options.azure) detected.push('azure');
  if (options.github) detected.push('github');
  if (options.okta) detected.push('okta');
  if (detected.length > 0) return detected;

  if (options.replayDir) {
    const replayRoot = path.resolve(options.replayDir);
    const replayProviders = ALL_COLLECTOR_PROVIDERS.filter((p) =>
      fs.existsSync(path.join(replayRoot, p))
    );
    if (replayProviders.length > 0) return replayProviders;
  }

  return ['k8s'];
}

interface CollectionTask {
  provider: CollectorSourceKind;
  targetId: string;
  run: (signal: AbortSignal) => Promise<ProviderTargetResult>;
}

function buildCollectionTasks(
  options: CollectOptions,
  transport: CollectorTransport,
  providers: CollectorSourceKind[]
): CollectionTask[] {
  const tasks: CollectionTask[] = [];
  const replayRoot = options.replayDir ? path.resolve(options.replayDir) : undefined;

  const discoverTargets = (provider: CollectorSourceKind, fallback: string[]): string[] => {
    if (replayRoot) {
      const dirs = listSubdirs(path.join(replayRoot, provider));
      if (dirs.length > 0) return dirs;
    }
    return fallback;
  };

  for (const provider of providers) {
    switch (provider) {
      case 'k8s': {
        const contexts =
          options.k8s?.contexts && options.k8s.contexts.length > 0
            ? options.k8s.contexts
            : discoverTargets('k8s', ['default']);
        for (const ctx of contexts) {
          tasks.push({
            provider: 'k8s',
            targetId: ctx,
            run: (signal) =>
              collectKubernetesContext(transport, ctx, { ...(options.k8s ?? {}), signal }),
          });
        }
        break;
      }
      case 'aws': {
        let accounts: AwsAccountTarget[];
        if (options.aws?.accounts && options.aws.accounts.length > 0) {
          accounts = options.aws.accounts;
        } else {
          accounts = discoverTargets('aws', ['default']).map((accountId) => ({
            accountId,
            region: options.aws?.region,
          }));
        }
        for (const acc of accounts) {
          tasks.push({
            provider: 'aws',
            targetId: acc.accountId,
            run: (signal) => collectAwsAccount(transport, acc, { ...(options.aws ?? {}), signal }),
          });
        }
        break;
      }
      case 'gcp': {
        const projects =
          options.gcp?.projects && options.gcp.projects.length > 0
            ? options.gcp.projects
            : discoverTargets('gcp', ['default']);
        for (const proj of projects) {
          tasks.push({
            provider: 'gcp',
            targetId: proj,
            run: (signal) => collectGcpProject(transport, proj, { ...(options.gcp ?? {}), signal }),
          });
        }
        break;
      }
      case 'azure': {
        const subs =
          options.azure?.subscriptions && options.azure.subscriptions.length > 0
            ? options.azure.subscriptions
            : discoverTargets('azure', ['default']);
        for (const sub of subs) {
          tasks.push({
            provider: 'azure',
            targetId: sub,
            run: (signal) =>
              collectAzureSubscription(transport, sub, { ...(options.azure ?? {}), signal }),
          });
        }
        break;
      }
      case 'github': {
        const orgs =
          options.github?.orgs && options.github.orgs.length > 0
            ? options.github.orgs
            : options.github?.org
              ? [options.github.org]
              : discoverTargets('github', ['default']);
        for (const org of orgs) {
          tasks.push({
            provider: 'github',
            targetId: org,
            run: (signal) => collectGithubOrg(transport, org, { ...(options.github ?? {}), signal }),
          });
        }
        break;
      }
      case 'okta': {
        const domains =
          options.okta?.domains && options.okta.domains.length > 0
            ? options.okta.domains
            : options.okta?.domain
              ? [options.okta.domain]
              : discoverTargets('okta', ['default.okta.com']);
        for (const dom of domains) {
          tasks.push({
            provider: 'okta',
            targetId: dom,
            run: (signal) => collectOktaTenant(transport, dom, { ...(options.okta ?? {}), signal }),
          });
        }
        break;
      }
    }
  }

  return tasks;
}

/**
 * Orchestrates concurrent, bounded, read-only collection across Kubernetes, AWS, GCP, Azure,
 * GitHub, and Okta with per-account circuit breaker, cooperative timeout cancellation,
 * pagination truncation guards, and SHA-256 verified Last-Known-Good (LKG) partial-failure fallback.
 */
export async function runMultiCloudCollection(
  options: CollectOptions
): Promise<{ inputs: SourceInput[]; report: CollectorRunReport }> {
  const startedAt = new Date().toISOString();
  const startMs = performance.now();

  const transport =
    options.transport ??
    new CollectorTransport({
      ...(options.transportOptions ?? {}),
      replayDir: options.replayDir,
      recordDir: options.recordDir,
    });

  const providers = resolveEnabledProviders(options);
  const concurrency = Math.max(1, Math.floor(options.concurrency ?? 4));
  const accountTimeoutMs = options.accountTimeoutMs ?? 60_000;
  const maxCacheAgeMs = options.maxCacheAgeMs ?? DEFAULT_MAX_LKG_CACHE_AGE_MS;
  const breaker =
    options.circuitBreaker instanceof AccountCircuitBreaker
      ? options.circuitBreaker
      : new AccountCircuitBreaker(options.circuitBreaker);
  const tasks = buildCollectionTasks(options, transport, providers);

  interface TaskOutcome {
    inputs: SourceInput[];
    status: CollectorAccountStatus;
  }

  const outcomes = await runWithConcurrency<CollectionTask, TaskOutcome>(
    tasks,
    concurrency,
    async (task) => {
      const t0 = performance.now();
      const accountKey = `${task.provider}:${task.targetId}`;

      const fallbackOrFail = (
        errMsg: string,
        retries: number,
        failureReason: CollectorAccountStatus['completionReason'] = 'error'
      ): TaskOutcome => {
        const nowMs = Date.now();
        const cached = readLkgShardCache(options.cacheDir, task.provider, task.targetId, {
          maxCacheAgeMs,
          nowMs,
        });
        if (cached) {
          const cachedAtMs = Date.parse(cached.cachedAt);
          const cacheAgeMs = Number.isFinite(cachedAtMs) ? Math.max(0, Math.round(nowMs - cachedAtMs)) : undefined;
          return {
            inputs: cached.inputs,
            status: {
              provider: task.provider,
              targetId: task.targetId,
              status: 'degraded-cached',
              documentsCollected: cached.documentsCollected,
              durationMs: Number((performance.now() - t0).toFixed(2)),
              retries,
              completionReason: 'cached',
              truncated: false,
              capturedAt: cached.cachedAt,
              ...(cacheAgeMs !== undefined ? { cacheAgeMs } : {}),
              error: errMsg,
            },
          };
        }
        return {
          inputs: [],
          status: {
            provider: task.provider,
            targetId: task.targetId,
            status: 'failed',
            documentsCollected: 0,
            durationMs: Number((performance.now() - t0).toFixed(2)),
            retries,
            completionReason: failureReason,
            truncated: false,
            error: errMsg,
          },
        };
      };

      // Per-account circuit breaker short-circuit (zero wasted retries/latency while open)
      if (!breaker.canAttempt(accountKey)) {
        const state = breaker.getState(accountKey);
        return fallbackOrFail(
          `Circuit breaker open for ${task.provider}/${task.targetId} after ${state.consecutiveFailures} consecutive failure(s)${state.lastError ? `: ${state.lastError}` : ''}`,
          0,
          'error'
        );
      }

      try {
        const res = await runAccountWithTimeout(task.run, accountTimeoutMs, {
          provider: task.provider,
          targetId: task.targetId,
          parentSignal: options.signal,
        });
        const validation = validateShardInputs(res.inputs);
        if (!validation.valid) {
          throw new CollectorTransportError(
            `Shard integrity check failed for ${task.provider}/${task.targetId}: ${validation.reason}`,
            {
              provider: task.provider,
              targetId: task.targetId,
              endpointKey: 'shard-integrity',
              retries: res.retries,
              code: 'INVALID_JSON',
            }
          );
        }
        const capturedAt = new Date().toISOString();
        if (res.truncated) {
          // NEVER mark truncated inventory as 'ok' and NEVER overwrite LKG cache with truncated data!
          return {
            inputs: res.inputs,
            status: {
              provider: task.provider,
              targetId: task.targetId,
              status: 'partial-truncated',
              documentsCollected: res.documentsCollected,
              durationMs: Number((performance.now() - t0).toFixed(2)),
              retries: res.retries,
              completionReason: res.completionReason ?? 'page-cap',
              truncated: true,
              capturedAt,
              error:
                res.warnings && res.warnings.length > 0
                  ? res.warnings.join(' ')
                  : `Inventory collection truncated (${res.completionReason ?? 'page-cap'})`,
            },
          };
        }
        breaker.recordSuccess(accountKey);
        writeLkgShardCache(options.cacheDir, res);
        return {
          inputs: res.inputs,
          status: {
            provider: task.provider,
            targetId: task.targetId,
            status: 'ok',
            documentsCollected: res.documentsCollected,
            durationMs: Number((performance.now() - t0).toFixed(2)),
            retries: res.retries,
            completionReason: res.completionReason ?? 'exhausted',
            truncated: false,
            capturedAt,
          },
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        const retries = err instanceof CollectorTransportError ? err.retries : 0;
        const failureReason: CollectorAccountStatus['completionReason'] =
          err instanceof CollectorTransportError
            ? err.code === 'TIMEOUT'
              ? 'timeout'
              : err.status === 403
                ? 'denied'
                : 'error'
            : 'error';
        breaker.recordFailure(accountKey, errMsg);
        return fallbackOrFail(errMsg, retries, failureReason);
      }
    }
  );

  // Combine inputs deterministically (sorted by filename)
  const inputs: SourceInput[] = [];
  const statuses: CollectorAccountStatus[] = [];
  let totalDocuments = 0;
  let accountsOk = 0;
  let accountsDegradedCached = 0;
  let accountsFailed = 0;

  for (const outcome of outcomes) {
    inputs.push(...outcome.inputs);
    statuses.push(outcome.status);
    totalDocuments += outcome.status.documentsCollected;
    if (outcome.status.status === 'ok') accountsOk++;
    else if (outcome.status.status === 'degraded-cached') accountsDegradedCached++;
    else accountsFailed++;
  }

  inputs.sort((a, b) => a.filename.localeCompare(b.filename));

  const report: CollectorRunReport = {
    startedAt,
    completedAt: new Date().toISOString(),
    mode: transport.mode,
    providers,
    totalDocuments,
    totalFilesEmitted: inputs.length,
    accountsOk,
    accountsDegradedCached,
    accountsFailed,
    elapsedMs: Number((performance.now() - startMs).toFixed(2)),
    statuses,
  };

  return { inputs, report };
}

// Carry known inventory gaps into the same coverage metadata consumed by strict verification.
export function compileCollectedSnapshot(name: string, inputs: SourceInput[], report: CollectorRunReport): CompiledGraph {
  const graph = compileClusterGraph(name, inputs);
  const gaps = report.statuses
    .filter(row => row.status !== 'ok' || row.truncated)
    .map(row => `Inventory ${row.provider}/${row.targetId}: ${row.status} (${row.completionReason ?? 'unknown'}).`);
  if (gaps.length && graph.parseCoverage) {
    graph.parseCoverage = { ...graph.parseCoverage, complete: false, warnings: [...graph.parseCoverage.warnings, ...gaps] };
    graph.warnings.push(...gaps);
  }
  return graph;
}

// ============================================================================
// Continuous Drift Watch Daemon & Deterministic Multi-Epoch Replay
// ============================================================================

interface EpochMetaFile {
  sha?: string;
  author?: string;
  timestamp?: string;
  message?: string;
}

function readOptionalEpochMeta(epochDir: string | undefined): EpochMetaFile {
  if (!epochDir) return {};
  const metaPath = path.join(epochDir, 'epoch-meta.json');
  if (!fs.existsSync(metaPath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as EpochMetaFile;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function computeSnapshotSha(seq: number, inputs: SourceInput[]): string {
  const h = crypto.createHash('sha256');
  h.update(`epoch:${seq}\n`);
  for (const inp of inputs) {
    h.update(`${inp.filename}\0${inp.content}\0`);
  }
  return h.digest('hex').slice(0, 12);
}

function normalizeFiniteMargin(rawMargin: number): number {
  if (!Number.isFinite(rawMargin)) return 3;
  return Math.max(0, Math.round(rawMargin));
}

async function sleepInterruptible(ms: number, shouldStop: () => boolean): Promise<void> {
  if (ms <= 0 || shouldStop()) return;
  const stepMs = Math.min(250, ms);
  let remaining = ms;
  while (remaining > 0 && !shouldStop()) {
    await new Promise((resolve) => setTimeout(resolve, Math.min(stepMs, remaining)));
    remaining -= stepMs;
  }
}

async function deliverWebhookAlerts(
  webhookUrl: string,
  payload: Record<string, unknown>,
  headers: Record<string, string> | undefined,
  fetchFn: typeof fetch
): Promise<void> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    await fetchFn(webhookUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'shear-watch/3.1',
        ...(headers ?? {}),
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
  } catch {
    // Non-fatal: webhook outage must never interrupt drift detection or ledger persistence
  } finally {
    clearTimeout(timer);
  }
}

type WatchCommitSpineEntry = TemporalCommitSpineEntry & { topologyDigest?: string };

function computeWatchSnapshotTopologyDigest(
  graph: Pick<CompiledGraph, 'nodes' | 'edges'>
): string | undefined {
  const fn = (shearCore as Record<string, unknown>).computeSnapshotTopologyDigest;
  if (typeof fn !== 'function') return undefined;
  return fn.length >= 2
    ? (fn as (nodes: readonly GraphNode[], edges: readonly GraphEdge[]) => string)(
        graph.nodes,
        graph.edges
      )
    : (fn as (g: Pick<CompiledGraph, 'nodes' | 'edges'>) => string)(graph);
}

async function verifyIngestedWatchLedger(
  driver: RelateDriver,
  expectedCommitCount: number,
  expectedDigest: string
): Promise<void> {
  const verifiedTimeline = await queryHistoryTimeline(driver);
  if (verifiedTimeline.commitCount < expectedCommitCount) {
    throw new Error(
      `Staged watch ledger verification failed: expected >= ${expectedCommitCount} committed epoch(s), found ${verifiedTimeline.commitCount}`
    );
  }
  const { index: verifiedIndex, metaLedgerDigest } = await queryTemporalIndexWithSpine(driver);
  if (metaLedgerDigest && metaLedgerDigest !== expectedDigest) {
    throw new Error(
      `Staged watch ledger digest mismatch: expected=${expectedDigest}, got=${metaLedgerDigest}`
    );
  }
  const idxCheck = validateTemporalIntervalIndex(verifiedIndex, expectedDigest);
  if (!idxCheck.valid) {
    throw new Error(
      `Staged watch ledger temporal interval index validation failed: ${idxCheck.reason ?? 'invalid_index'}`
    );
  }
}

interface IncrementalWatchLedgerState {
  clusterName: string;
  activeNodes: Map<string, BitemporalNode>;
  retiredNodes: BitemporalNode[];
  activeEdges: Map<string, BitemporalEdge>;
  historicalEdges: BitemporalEdge[];
  cutSpecById: Map<string, GraphEdge>;
  commits: CommitRecord[];
  deltas: CommitDeltaRecord[];
  snapshotGraphs: Array<{ seq: number; graph: CompiledGraph }>;
  commitSpine: WatchCommitSpineEntry[];
  commitShaBySeq: Map<number, string>;
  deltaMetaByKey: Record<string, { sharedFileResourceCount: number; ambiguousCutIds: string[] }>;
  prevDocMap: Map<string, { doc: ParsedDocument; fp: string }>;
  knownResourceKeys: Map<string, string>;
  headGraph: CompiledGraph | null;
  edgeInstanceSeq: number;
}

function createEmptyWatchLedgerState(clusterName: string): IncrementalWatchLedgerState {
  return {
    clusterName,
    activeNodes: new Map(),
    retiredNodes: [],
    activeEdges: new Map(),
    historicalEdges: [],
    cutSpecById: new Map(),
    commits: [],
    deltas: [],
    snapshotGraphs: [],
    commitSpine: [],
    commitShaBySeq: new Map(),
    deltaMetaByKey: {},
    prevDocMap: new Map(),
    knownResourceKeys: new Map(),
    headGraph: null,
    edgeInstanceSeq: 0,
  };
}

function semanticEdgeKey(e: GraphEdge): string {
  return `${e.from}|${e.to}|${e.kind}|${e.cutId}`;
}

function summarizeResourceFingerprint(doc: ParsedDocument): string {
  return JSON.stringify({
    apiVersion: doc.apiVersion,
    kind: doc.kind,
    metadata: doc.metadata,
    spec: doc.spec,
    rules: doc.rules,
    subjects: doc.subjects,
    roleRef: doc.roleRef,
    automountServiceAccountToken: doc.automountServiceAccountToken,
    arn: doc.arn,
    trustPolicy: doc.trustPolicy,
    policies: doc.policies,
    managedPolicyArns: doc.managedPolicyArns,
  });
}

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function buildSyntheticCompiledGraph(
  clusterName: string,
  nodes: GraphNode[],
  edges: GraphEdge[]
): CompiledGraph {
  const namespaces = new Set<string>();
  let workloads = 0;
  let principals = 0;
  let roles = 0;
  let secrets = 0;
  let cloudRoles = 0;
  let tierZeroCount = 0;
  let internetExposedCount = 0;
  for (const n of nodes) {
    if (n.namespace) namespaces.add(n.namespace);
    if (n.label === 'Workload') workloads++;
    if (n.label === 'Principal') principals++;
    if (n.label === 'Role') roles++;
    if (n.label === 'Secret') secrets++;
    if (n.label === 'CloudRole') cloudRoles++;
    if (n.tierZero) tierZeroCount++;
    if (n.internetExposed) internetExposedCount++;
  }
  return {
    name: clusterName,
    nodes,
    edges,
    warnings: [],
    stats: {
      resourcesParsed: nodes.length,
      namespaces: namespaces.size,
      workloads,
      principals,
      roles,
      secrets,
      cloudRoles,
      tierZeroCount,
      internetExposedCount,
      parseMs: 0,
      compileMs: 0,
    },
  };
}

function mapRowToBitemporalNode(row: Record<string, unknown>, defaultValidTo: number): BitemporalNode {
  const rawMeta = safeJsonParse<Record<string, unknown>>(row.metadataJson, {});
  const metadata: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(rawMeta)) {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      metadata[k] = v;
    }
  }
  return {
    id: String(row.id ?? ''),
    label: String(row.label ?? 'Workload') as GraphNode['label'],
    kind: String(row.kind ?? 'Asset'),
    name: String(row.name ?? row.id ?? ''),
    namespace: String(row.namespace ?? ''),
    tierZero: row.tierZero === true,
    isEntryPoint: row.isEntryPoint === true,
    internetExposed: row.internetExposed === true,
    riskScore: Number(row.riskScore ?? 0) || 0,
    summary: String(row.summary ?? ''),
    sourceFile: String(row.sourceFile ?? ''),
    sourceLine: Number(row.sourceLine ?? 1) || 1,
    metadata,
    validFrom: Number(row.validFrom ?? 1) || 1,
    validTo: Number(row.validTo ?? defaultValidTo) || defaultValidTo,
  };
}

function mapRowToBitemporalEdge(
  row: Record<string, unknown>,
  cutSpecById: Map<string, GraphEdge>,
  defaultValidTo: number
): BitemporalEdge {
  const cutId = String(row.cutId ?? '');
  const spec = cutId ? cutSpecById.get(cutId) : undefined;
  const rawCost = Number(row.remediationCost);
  const remediationCost = Number.isFinite(rawCost) && rawCost >= 0 ? rawCost : spec?.remediationCost;
  return {
    id: String(row.id ?? ''),
    from: String(row.from ?? ''),
    to: String(row.to ?? ''),
    kind: String(row.kind ?? 'ATTACK') as GraphEdge['kind'],
    layer: String(row.layer ?? 'rbac') as GraphEdge['layer'],
    technique: String(row.technique ?? ''),
    mitreId: String(row.mitreId ?? ''),
    severity: String(row.severity ?? 'MEDIUM') as GraphEdge['severity'],
    weight: Number(row.weight ?? 1) || 1,
    remediable: row.remediable === true,
    cutId,
    remediationKind: spec?.remediationKind ?? 'none',
    remediationTitle: spec?.remediationTitle ?? '',
    remediationSummary: spec?.remediationSummary ?? '',
    remediationPatch: spec?.remediationPatch ?? '',
    resourceRef: spec?.resourceRef ?? '',
    reason: String(row.reason ?? ''),
    sourceFile: String(row.sourceFile ?? ''),
    sourceLine: Number(row.sourceLine ?? 1) || 1,
    ...(remediationCost !== undefined ? { remediationCost } : {}),
    ...(spec?.cutCategory ? { cutCategory: spec.cutCategory } : {}),
    ...(spec?.patchAvailable !== undefined ? { patchAvailable: spec.patchAvailable } : {}),
    ...(spec?.isVirtualPatch !== undefined ? { isVirtualPatch: spec.isVirtualPatch } : {}),
    validFrom: Number(row.validFrom ?? 1) || 1,
    validTo: Number(row.validTo ?? defaultValidTo) || defaultValidTo,
  };
}

async function loadExistingWatchLedgerState(
  driver: RelateDriver,
  fallbackClusterName: string
): Promise<{
  state: IncrementalWatchLedgerState;
  headSeq: number;
  prevExposurePct: number;
  prevMargin: number;
  prevPathKeys: Set<string>;
} | null> {
  const timeline = await queryHistoryTimeline(driver);
  if (timeline.commitCount === 0 || timeline.commits.length === 0) {
    return null;
  }

  const state = createEmptyWatchLedgerState(timeline.clusterName || fallbackClusterName);
  const [liveNodesRes, retiredNodesRes, cutSpecsRes, liveEdgesRes, histEdgesRes, deltasRes] =
    await Promise.all([
      driver.query(
        'MATCH (n:Asset) RETURN n.id AS id, n.label AS label, n.kind AS kind, n.name AS name, n.namespace AS namespace, n.tierZero AS tierZero, n.isEntryPoint AS isEntryPoint, n.internetExposed AS internetExposed, n.riskScore AS riskScore, n.summary AS summary, n.sourceFile AS sourceFile, n.sourceLine AS sourceLine, n.metadataJson AS metadataJson, n.validFrom AS validFrom, n.validTo AS validTo'
      ),
      driver.query(
        'MATCH (n:AssetHist) RETURN n.id AS id, n.label AS label, n.kind AS kind, n.name AS name, n.namespace AS namespace, n.tierZero AS tierZero, n.isEntryPoint AS isEntryPoint, n.internetExposed AS internetExposed, n.riskScore AS riskScore, n.summary AS summary, n.sourceFile AS sourceFile, n.sourceLine AS sourceLine, n.metadataJson AS metadataJson, n.validFrom AS validFrom, n.validTo AS validTo'
      ),
      driver.query(
        'MATCH (c:CutSpec) RETURN c.cutId AS cutId, c.remediationKind AS remediationKind, c.remediationTitle AS remediationTitle, c.remediationSummary AS remediationSummary, c.remediationPatch AS remediationPatch, c.resourceRef AS resourceRef, c.cutCategory AS cutCategory, c.remediationCost AS remediationCost, c.patchAvailable AS patchAvailable, c.isVirtualPatch AS isVirtualPatch'
      ),
      driver.query(
        'MATCH (a:Asset)-[r:ATTACK]->(b:Asset) RETURN r.id AS id, a.id AS from, b.id AS to, r.kind AS kind, r.layer AS layer, r.technique AS technique, r.mitreId AS mitreId, r.severity AS severity, r.weight AS weight, r.remediable AS remediable, r.cutId AS cutId, r.reason AS reason, r.sourceFile AS sourceFile, r.sourceLine AS sourceLine, r.remediationCost AS remediationCost, r.validFrom AS validFrom, r.validTo AS validTo'
      ),
      driver.query(
        'MATCH (a:Asset|AssetHist)-[r:ATTACK_HIST]->(b:Asset|AssetHist) RETURN r.id AS id, a.id AS from, b.id AS to, r.kind AS kind, r.layer AS layer, r.technique AS technique, r.mitreId AS mitreId, r.severity AS severity, r.weight AS weight, r.remediable AS remediable, r.cutId AS cutId, r.reason AS reason, r.sourceFile AS sourceFile, r.sourceLine AS sourceLine, r.remediationCost AS remediationCost, r.validFrom AS validFrom, r.validTo AS validTo'
      ),
      driver.query(
        'MATCH (d:CommitDelta) RETURN d.seq AS seq, d.sha AS sha, d.resourceKey AS resourceKey, d.action AS action, d.sourceFile AS sourceFile, d.hunkSummary AS hunkSummary, d.addedCutIdsJson AS addedCutIdsJson, d.removedCutIdsJson AS removedCutIdsJson, d.sharedFileResourceCount AS sharedFileResourceCount, d.ambiguousCutIdsJson AS ambiguousCutIdsJson ORDER BY d.seq ASC'
      ),
    ]);

  for (const row of cutSpecsRes.rows) {
    const cutId = String(row.cutId ?? '');
    if (!cutId) continue;
    const rawCost = Number(row.remediationCost);
    state.cutSpecById.set(cutId, {
      id: `cutspec:${cutId}`,
      from: '',
      to: '',
      kind: 'RBAC_BIND_ROLE',
      layer: 'rbac',
      technique: '',
      mitreId: '',
      severity: 'MEDIUM',
      weight: 1,
      remediable: Boolean(row.remediationTitle || row.remediationPatch),
      cutId,
      remediationKind: String(row.remediationKind ?? 'none') as GraphEdge['remediationKind'],
      remediationTitle: String(row.remediationTitle ?? ''),
      remediationSummary: String(row.remediationSummary ?? ''),
      remediationPatch: String(row.remediationPatch ?? ''),
      resourceRef: String(row.resourceRef ?? ''),
      reason: '',
      sourceFile: '',
      sourceLine: 1,
      ...(row.cutCategory ? { cutCategory: String(row.cutCategory) as GraphEdge['cutCategory'] } : {}),
      ...(Number.isFinite(rawCost) && rawCost >= 0 ? { remediationCost: rawCost } : {}),
      ...(row.patchAvailable !== undefined ? { patchAvailable: row.patchAvailable !== false } : {}),
      ...(row.isVirtualPatch !== undefined ? { isVirtualPatch: row.isVirtualPatch === true } : {}),
    });
  }

  for (const row of liveNodesRes.rows) {
    const node = mapRowToBitemporalNode(row, EPOCH_INF);
    if (node.id) state.activeNodes.set(node.id, node);
  }
  for (const row of retiredNodesRes.rows) {
    const node = mapRowToBitemporalNode(row, timeline.headSeq);
    if (node.id) state.retiredNodes.push(node);
  }

  let maxEdgeSeq = 0;
  const trackEdgeId = (id: string) => {
    const m = /^te_(\d+)$/.exec(id);
    if (m) {
      const n = Number.parseInt(m[1], 10);
      if (n > maxEdgeSeq) maxEdgeSeq = n;
    }
  };

  for (const row of liveEdgesRes.rows) {
    const edge = mapRowToBitemporalEdge(row, state.cutSpecById, EPOCH_INF);
    if (!edge.from || !edge.to) continue;
    trackEdgeId(edge.id);
    state.activeEdges.set(semanticEdgeKey(edge), edge);
    if (edge.cutId && !state.cutSpecById.has(edge.cutId)) {
      state.cutSpecById.set(edge.cutId, edge);
    }
  }
  for (const row of histEdgesRes.rows) {
    const edge = mapRowToBitemporalEdge(row, state.cutSpecById, timeline.headSeq);
    if (!edge.from || !edge.to) continue;
    trackEdgeId(edge.id);
    state.historicalEdges.push(edge);
    if (edge.cutId && !state.cutSpecById.has(edge.cutId)) {
      state.cutSpecById.set(edge.cutId, edge);
    }
  }
  state.edgeInstanceSeq = Math.max(
    maxEdgeSeq,
    state.activeEdges.size + state.historicalEdges.length
  );

  const deltasBySeq = new Map<number, CommitDeltaRecord[]>();
  for (const row of deltasRes.rows) {
    const seq = Number(row.seq ?? 0);
    const resourceKey = String(row.resourceKey ?? '');
    if (!seq || !resourceKey) continue;
    const actionRaw = String(row.action ?? 'MODIFY');
    const action: CommitDeltaRecord['action'] =
      actionRaw === 'ADD' || actionRaw === 'DELETE' ? actionRaw : 'MODIFY';
    const sourceFile = String(row.sourceFile ?? '');
    const rec: CommitDeltaRecord = {
      seq,
      sha: String(row.sha ?? ''),
      resourceKey,
      action,
      sourceFile,
      hunkSummary: String(row.hunkSummary ?? ''),
      addedCutIds: safeJsonParse<string[]>(row.addedCutIdsJson, []),
      removedCutIds: safeJsonParse<string[]>(row.removedCutIdsJson, []),
    };
    state.deltas.push(rec);
    const list = deltasBySeq.get(seq) ?? [];
    list.push(rec);
    deltasBySeq.set(seq, list);
    const sharedCount = Number(row.sharedFileResourceCount ?? 1);
    state.deltaMetaByKey[`${seq}|${resourceKey}`] = {
      sharedFileResourceCount: Number.isFinite(sharedCount) && sharedCount >= 1 ? sharedCount : 1,
      ambiguousCutIds: safeJsonParse<string[]>(row.ambiguousCutIdsJson, []),
    };
    if (action === 'DELETE') {
      state.knownResourceKeys.delete(resourceKey);
    } else {
      state.knownResourceKeys.set(resourceKey, sourceFile);
    }
  }

  const allNodes: BitemporalNode[] = [...state.activeNodes.values(), ...state.retiredNodes];
  const allEdges: BitemporalEdge[] = [...state.activeEdges.values(), ...state.historicalEdges];

  for (const c of [...timeline.commits].sort((a, b) => a.seq - b.seq)) {
    const commitRec: CommitRecord = {
      ...c,
      deltas: deltasBySeq.get(c.seq) ?? c.deltas ?? [],
    };
    state.commits.push(commitRec);
    state.commitShaBySeq.set(commitRec.seq, commitRec.sha);
    const nodesAtSeq = allNodes.filter((n) => n.validFrom <= commitRec.seq && commitRec.seq < n.validTo);
    const edgesAtSeq = allEdges.filter((e) => e.validFrom <= commitRec.seq && commitRec.seq < e.validTo);
    const graphAtSeq = buildSyntheticCompiledGraph(state.clusterName, nodesAtSeq, edgesAtSeq);
    const topologyDigest = computeWatchSnapshotTopologyDigest(graphAtSeq);
    state.snapshotGraphs.push({ seq: commitRec.seq, graph: graphAtSeq });
    state.commitSpine.push({
      seq: commitRec.seq,
      sha: commitRec.sha,
      nodeCount: nodesAtSeq.length,
      edgeCount: edgesAtSeq.length,
      ...(topologyDigest ? { topologyDigest } : {}),
    });
  }

  const headNodes = [...state.activeNodes.values()];
  const headEdges = [...state.activeEdges.values()];
  state.headGraph = buildSyntheticCompiledGraph(state.clusterName, headNodes, headEdges);

  const lastCommit = state.commits[state.commits.length - 1];
  const exactHead = computeExactUnboundedReachability(headNodes, headEdges);
  const prevPathKeys = new Set<string>();
  for (const w of exactHead.witnesses) {
    prevPathKeys.add(`${w.entryId}=>${w.targetId}`);
  }

  return {
    state,
    headSeq: lastCommit.seq,
    prevExposurePct: lastCommit.tierZeroExposurePct,
    prevMargin: lastCommit.securityMargin,
    prevPathKeys,
  };
}

function appendCompiledEpochToLedger(
  state: IncrementalWatchLedgerState,
  params: {
    seq: number;
    sha: string;
    parentSha: string;
    author: string;
    timestamp: string;
    message: string;
    compiled: CompiledGraph;
    currentDocs: ParsedDocument[];
    exposurePct: number;
    totalPaths: number;
    toxicCount: number;
    securityMargin: number;
    latentFragilityCount: number;
  }
): void {
  const { seq, sha, parentSha, author, timestamp, message, compiled, currentDocs } = params;
  const isInitialCommit = state.commits.length === 0;
  const resumedWithoutPrevDocs = !isInitialCommit && state.prevDocMap.size === 0;

  // Update bitemporal vertices incrementally (O(|V|), zero recompilation of prior epochs!)
  const curNodeMap = new Map<string, GraphNode>(compiled.nodes.map((n) => [n.id, n]));
  for (const [nid, existing] of [...state.activeNodes.entries()]) {
    if (!curNodeMap.has(nid)) {
      state.retiredNodes.push({ ...existing, validTo: seq });
      state.activeNodes.delete(nid);
    } else {
      const fresh = curNodeMap.get(nid)!;
      state.activeNodes.set(nid, {
        ...fresh,
        validFrom: existing.validFrom,
        validTo: EPOCH_INF,
      });
    }
  }
  for (const n of compiled.nodes) {
    if (!state.activeNodes.has(n.id)) {
      state.activeNodes.set(n.id, {
        ...n,
        validFrom: seq,
        validTo: EPOCH_INF,
      });
    }
  }

  // Update bitemporal edges incrementally
  const curEdgeBySemKey = new Map<string, GraphEdge>();
  for (const e of compiled.edges) {
    const sk = semanticEdgeKey(e);
    if (!curEdgeBySemKey.has(sk)) {
      curEdgeBySemKey.set(sk, e);
    }
    if (e.cutId) {
      const prevSpec = state.cutSpecById.get(e.cutId);
      if (!prevSpec || (!prevSpec.remediable && e.remediable)) {
        state.cutSpecById.set(e.cutId, e);
      }
    }
  }

  const addedEdgesThisCommit: BitemporalEdge[] = [];
  const removedEdgesThisCommit: BitemporalEdge[] = [];

  for (const [sk, existing] of [...state.activeEdges.entries()]) {
    if (!curEdgeBySemKey.has(sk)) {
      const closed: BitemporalEdge = { ...existing, validTo: seq };
      state.historicalEdges.push(closed);
      removedEdgesThisCommit.push(closed);
      state.activeEdges.delete(sk);
    } else {
      const fresh = curEdgeBySemKey.get(sk)!;
      state.activeEdges.set(sk, {
        ...fresh,
        id: existing.id,
        validFrom: existing.validFrom,
        validTo: EPOCH_INF,
      });
    }
  }
  for (const [sk, fresh] of curEdgeBySemKey.entries()) {
    if (!state.activeEdges.has(sk)) {
      const opened: BitemporalEdge = {
        ...fresh,
        id: `te_${++state.edgeInstanceSeq}`,
        validFrom: seq,
        validTo: EPOCH_INF,
      };
      state.activeEdges.set(sk, opened);
      addedEdgesThisCommit.push(opened);
    }
  }

  // Diff parsed resources for CommitDeltaRecord attribution
  const curDocMap = new Map<string, { doc: ParsedDocument; fp: string }>();
  const fileResourceCountAtSeq = new Map<string, number>();
  for (const d of currentDocs) {
    const rk = ClusterDocumentIndex.getResourceKey(d);
    curDocMap.set(rk, { doc: d, fp: summarizeResourceFingerprint(d) });
    const sf = d.__sourceFile || '';
    if (sf) {
      fileResourceCountAtSeq.set(sf, (fileResourceCountAtSeq.get(sf) ?? 0) + 1);
    }
  }

  const matchesEdgeResource = (edge: GraphEdge, rk: string, sourceFile: string, changedCount: number): boolean => {
    const refLower = (edge.resourceRef || '').toLowerCase();
    const rkLower = rk.toLowerCase();
    if (refLower === rkLower) return true;
    const parts = rkLower.split('/');
    const namePart = parts[parts.length - 1];
    if (namePart && namePart.length >= 3 && (edge.cutId.toLowerCase().includes(namePart) || refLower.includes(namePart))) {
      return true;
    }
    if (sourceFile && edge.sourceFile === sourceFile && changedCount === 1) {
      return true;
    }
    return false;
  };

  const commitChangedResources: Array<{
    resourceKey: string;
    action: 'ADD' | 'MODIFY' | 'DELETE';
    sourceFile: string;
    hunkSummary: string;
  }> = [];

  if (isInitialCommit) {
    for (const [rk, entry] of curDocMap.entries()) {
      commitChangedResources.push({
        resourceKey: rk,
        action: 'ADD',
        sourceFile: entry.doc.__sourceFile,
        hunkSummary: `Initial baseline resource ${rk}`,
      });
    }
  } else if (resumedWithoutPrevDocs) {
    const changedEdges = [...addedEdgesThisCommit, ...removedEdgesThisCommit];
    for (const [rk, entry] of curDocMap.entries()) {
      if (!state.knownResourceKeys.has(rk)) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'ADD',
          sourceFile: entry.doc.__sourceFile,
          hunkSummary: `Added ${rk}`,
        });
      } else if (changedEdges.some((e) => matchesEdgeResource(e, rk, entry.doc.__sourceFile, 2))) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'MODIFY',
          sourceFile: entry.doc.__sourceFile,
          hunkSummary: `Modified ${rk}`,
        });
      }
    }
    for (const [rk, prevSource] of state.knownResourceKeys.entries()) {
      if (!curDocMap.has(rk)) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'DELETE',
          sourceFile: prevSource,
          hunkSummary: `Deleted ${rk}`,
        });
      }
    }
  } else {
    for (const [rk, entry] of curDocMap.entries()) {
      const prev = state.prevDocMap.get(rk);
      if (!prev) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'ADD',
          sourceFile: entry.doc.__sourceFile,
          hunkSummary: `Added ${rk}`,
        });
      } else if (prev.fp !== entry.fp) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'MODIFY',
          sourceFile: entry.doc.__sourceFile,
          hunkSummary: `Modified ${rk}`,
        });
      }
    }
    for (const [rk, prev] of state.prevDocMap.entries()) {
      if (!curDocMap.has(rk)) {
        commitChangedResources.push({
          resourceKey: rk,
          action: 'DELETE',
          sourceFile: prev.doc.__sourceFile,
          hunkSummary: `Deleted ${rk}`,
        });
      }
    }
  }

  const commitDeltaList: CommitDeltaRecord[] = [];
  const assignedAddedCuts = new Set<string>();
  const changedCount = commitChangedResources.length;

  for (const ch of commitChangedResources) {
    const addedCuts = new Set<string>();
    const removedCuts = new Set<string>();
    for (const ae of addedEdgesThisCommit) {
      if (ae.remediable && ae.cutId && matchesEdgeResource(ae, ch.resourceKey, ch.sourceFile, changedCount)) {
        addedCuts.add(ae.cutId);
        assignedAddedCuts.add(ae.cutId);
      }
    }
    for (const re of removedEdgesThisCommit) {
      if (re.remediable && re.cutId && matchesEdgeResource(re, ch.resourceKey, ch.sourceFile, changedCount)) {
        removedCuts.add(re.cutId);
      }
    }
    const deltaRec: CommitDeltaRecord = {
      seq,
      sha,
      resourceKey: ch.resourceKey,
      action: ch.action,
      sourceFile: ch.sourceFile,
      hunkSummary: ch.hunkSummary,
      addedCutIds: [...addedCuts],
      removedCutIds: [...removedCuts],
    };
    commitDeltaList.push(deltaRec);
    state.deltas.push(deltaRec);
    state.deltaMetaByKey[`${seq}|${ch.resourceKey}`] = {
      sharedFileResourceCount: Math.max(
        1,
        fileResourceCountAtSeq.get(ch.sourceFile) ??
          commitChangedResources.filter((r) => r.sourceFile === ch.sourceFile).length
      ),
      ambiguousCutIds: [],
    };
  }

  const unassignedAdded = [
    ...new Set(
      addedEdgesThisCommit
        .filter((e) => e.remediable && e.cutId && !assignedAddedCuts.has(e.cutId))
        .map((e) => e.cutId)
    ),
  ];
  if (unassignedAdded.length > 0 && commitDeltaList.length > 0) {
    const deletedGuardDeltas = commitDeltaList.filter(
      (d) =>
        d.action === 'DELETE' &&
        /NetworkPolicy|Namespace|AuthorizationPolicy|Cilium/i.test(d.resourceKey)
    );
    if (commitDeltaList.length === 1) {
      commitDeltaList[0].addedCutIds = [...new Set([...commitDeltaList[0].addedCutIds, ...unassignedAdded])];
    } else if (deletedGuardDeltas.length === 1) {
      deletedGuardDeltas[0].addedCutIds = [...new Set([...deletedGuardDeltas[0].addedCutIds, ...unassignedAdded])];
    } else {
      const candidateGuard =
        commitDeltaList.find(
          (d) =>
            d.action === 'DELETE' ||
            /NetworkPolicy|Namespace|AuthorizationPolicy|Cilium|ServiceAccount|Role|Binding/i.test(
              d.resourceKey
            )
        ) ?? commitDeltaList[0];
      const meta = state.deltaMetaByKey[`${seq}|${candidateGuard.resourceKey}`];
      if (meta) {
        meta.ambiguousCutIds = [...new Set([...meta.ambiguousCutIds, ...unassignedAdded])];
      }
    }
  }

  state.commits.push({
    seq,
    sha,
    parentSha,
    author,
    timestamp,
    message,
    tierZeroExposurePct: params.exposurePct,
    totalPaths: params.totalPaths,
    toxicCount: params.toxicCount,
    securityMargin: params.securityMargin,
    latentFragilityCount: params.latentFragilityCount,
    changedResourceCount: commitChangedResources.length,
    deltas: commitDeltaList,
  });

  state.headGraph = compiled;
  state.snapshotGraphs.push({ seq, graph: compiled });
  state.commitShaBySeq.set(seq, sha);
  const topologyDigest = computeWatchSnapshotTopologyDigest(compiled);
  state.commitSpine.push({
    seq,
    sha,
    nodeCount: compiled.nodes.length,
    edgeCount: compiled.edges.length,
    ...(topologyDigest ? { topologyDigest } : {}),
  });
  state.prevDocMap = curDocMap;
  state.knownResourceKeys.clear();
  for (const [rk, entry] of curDocMap.entries()) {
    state.knownResourceKeys.set(rk, entry.doc.__sourceFile);
  }
}

function finalizeWatchTemporalLedger(state: IncrementalWatchLedgerState): TemporalLedger {
  const start = performance.now();
  const headCommit = state.commits[state.commits.length - 1];
  const liveNodes = [...state.activeNodes.values()];
  const liveEdges = [...state.activeEdges.values()];
  const ledgerDigest = computeTemporalLedgerDigest(state.commitSpine);
  const intervalIndex = buildTemporalIntervalIndex(state.snapshotGraphs, {
    commitShaBySeq: state.commitShaBySeq,
    ledgerDigest,
  });
  return {
    clusterName: state.clusterName,
    headSeq: headCommit.seq,
    headSha: headCommit.sha,
    liveNodes,
    retiredNodes: [...state.retiredNodes],
    liveEdges,
    historicalEdges: [...state.historicalEdges],
    cutSpecs: [...state.cutSpecById.values()],
    commits: [...state.commits],
    deltas: [...state.deltas],
    headGraph: {
      ...state.headGraph!,
      nodes: liveNodes,
      edges: liveEdges,
    },
    intervalIndex,
    commitSpine: [...state.commitSpine],
    deltaMetaByKey: { ...state.deltaMetaByKey },
    buildMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * Continuous Read-Only Drift Watch Daemon & Deterministic Multi-Epoch Replay Engine.
 *
 * On each epoch:
 * 1. Runs `runMultiCloudCollection()` (with SHA-256 + max-age verified LKG partial-failure protection)
 * 2. Compiles the multi-plane graph ONCE per tick (O(1) incremental ledger append, no O(T^2) rebuild)
 * 3. Preserves previously committed epochs when restarting against an existing `.rl` ledger on disk
 * 4. Detects `NEW_TIER_ZERO_PATH`, `MARGIN_DECAY`, `EXPOSURE_SPIKE`, and `COLLECTOR_DEGRADED`
 * 5. Atomically stages, verifies, and publishes the bitemporal `.rl` ledger so interrupted writes
 *    or restarts can NEVER erase committed history.
 */
export async function runContinuousWatch(options: WatchOptions): Promise<WatchSummaryReport> {
  const startMs = performance.now();
  let clusterName = options.clusterName ?? 'shear-live-watch';
  const webhookFetch = options.webhookFetchFn ?? globalThis.fetch.bind(globalThis);

  let replayEpochDirs: string[] = [];
  if (options.replaySequenceDir) {
    const seqRoot = path.resolve(options.replaySequenceDir);
    if (!fs.existsSync(seqRoot)) {
      throw new Error(`Replay sequence directory not found: ${seqRoot}`);
    }
    replayEpochDirs = fs
      .readdirSync(seqRoot, { withFileTypes: true })
      .filter((d) => d.isDirectory() && /^epoch-/i.test(d.name))
      .map((d) => d.name)
      .sort((a, b) => a.localeCompare(b))
      .map((name) => path.join(seqRoot, name));
    if (replayEpochDirs.length === 0) {
      throw new Error(`No epoch-* subdirectories found inside replaySequenceDir: ${seqRoot}`);
    }
  }

  const isReplaySequence = replayEpochDirs.length > 0;
  const maxIterations =
    options.iterations !== undefined
      ? Math.max(1, Math.floor(options.iterations))
      : isReplaySequence
        ? replayEpochDirs.length
        : Number.POSITIVE_INFINITY;
  const intervalMs = isReplaySequence
    ? 0
    : Math.max(0, Math.round((options.intervalSeconds ?? 60) * 1000));
  const persistEachTick =
    options.persistEachTick ?? (!isReplaySequence && options.ledgerPath !== ':memory:');

  // Register graceful SIGINT / SIGTERM + optional AbortSignal stop flags
  let stopRequested = Boolean(options.signal?.aborted);
  const onStopSignal = () => {
    stopRequested = true;
  };
  process.once('SIGINT', onStopSignal);
  process.once('SIGTERM', onStopSignal);
  options.signal?.addEventListener('abort', onStopSignal, { once: true });

  const memDriver = new NativeRelateDriver(':memory:');
  let inMemoryLedgerDriver: NativeRelateDriver | null = null;
  const absLedgerPath = options.ledgerPath === ':memory:' ? ':memory:' : path.resolve(options.ledgerPath);

  // Preserve committed history across restarts: load existing ledger read-only if present on disk!
  let ledgerState = createEmptyWatchLedgerState(clusterName);
  let initialHeadSeq = 0;
  let prevExposurePct = 0;
  let prevMargin = 3;
  let prevPathKeys = new Set<string>();
  let latestExposurePct = 0;
  let latestSecurityMargin = 3;
  let latestResilienceGrade = 'A+';

  let lastCommittedLedger: TemporalLedger | null = null;

  if (options.ledgerDriver) {
    const existing = await loadExistingWatchLedgerState(options.ledgerDriver, clusterName);
    if (existing) {
      ledgerState = existing.state;
      clusterName = existing.state.clusterName;
      initialHeadSeq = existing.headSeq;
      prevExposurePct = existing.prevExposurePct;
      prevMargin = existing.prevMargin;
      prevPathKeys = existing.prevPathKeys;
      latestExposurePct = existing.prevExposurePct;
      latestSecurityMargin = existing.prevMargin;
      lastCommittedLedger = finalizeWatchTemporalLedger(ledgerState);
    }
  } else if (absLedgerPath !== ':memory:' && fs.existsSync(absLedgerPath)) {
    const stat = fs.statSync(absLedgerPath);
    if (stat.size > 0) {
      const roDriver = new NativeRelateDriver(absLedgerPath, { readOnly: true });
      try {
        const existing = await loadExistingWatchLedgerState(roDriver, clusterName);
        if (existing) {
          ledgerState = existing.state;
          clusterName = existing.state.clusterName;
          initialHeadSeq = existing.headSeq;
          prevExposurePct = existing.prevExposurePct;
          prevMargin = existing.prevMargin;
          prevPathKeys = existing.prevPathKeys;
          latestExposurePct = existing.prevExposurePct;
          latestSecurityMargin = existing.prevMargin;
          lastCommittedLedger = finalizeWatchTemporalLedger(ledgerState);
        }
      } finally {
        await roDriver.close();
      }
    }
  }

  const persistLedgerState = async (): Promise<RelateDriver | null> => {
    if (ledgerState.commits.length === 0) return null;
    if (!options.ledgerDriver && absLedgerPath === ':memory:' && !options.onLedgerReady) return null;

    const ledger = finalizeWatchTemporalLedger(ledgerState);
    const expectedCommitCount = ledger.commits.length;
    const expectedDigest =
      ledger.intervalIndex?.ledgerDigest ?? computeTemporalLedgerDigest(ledger.commitSpine ?? ledgerState.commitSpine);

    // Pre-validate built temporal interval index & ledgerDigest BEFORE touching any live store!
    const preCheck = validateTemporalIntervalIndex(ledger.intervalIndex, expectedDigest);
    if (!preCheck.valid) {
      throw new Error(
        `Watch ledger pre-persistence index validation failed: ${preCheck.reason ?? 'invalid_index'}`
      );
    }

    if (options.ledgerDriver) {
      // Stage and validate the new ledger in an isolated in-memory Relate instance FIRST
      // so validation/ingest failures never wipe caller-supplied options.ledgerDriver!
      const stagingDriver = new NativeRelateDriver(':memory:');
      try {
        await ingestTemporalLedger(stagingDriver, ledger, { includeFulltext: false });
        await verifyIngestedWatchLedger(stagingDriver, expectedCommitCount, expectedDigest);
      } finally {
        await stagingDriver.close();
      }

      try {
        await options.ledgerDriver.query('MATCH (n) DETACH DELETE n');
        await ingestTemporalLedger(options.ledgerDriver, ledger, { includeFulltext: false });
        await verifyIngestedWatchLedger(options.ledgerDriver, expectedCommitCount, expectedDigest);
        if (options.ledgerDriver instanceof NativeRelateDriver) {
          options.ledgerDriver.checkpoint();
        }
        lastCommittedLedger = ledger;
        return options.ledgerDriver;
      } catch (commitErr) {
        // Restore previously validated ledger snapshot so prior epochs are preserved on mid-commit failure
        if (lastCommittedLedger) {
          try {
            await options.ledgerDriver.query('MATCH (n) DETACH DELETE n');
            await ingestTemporalLedger(options.ledgerDriver, lastCommittedLedger, {
              includeFulltext: false,
            });
            if (options.ledgerDriver instanceof NativeRelateDriver) {
              options.ledgerDriver.checkpoint();
            }
          } catch {
            // Preserve original commit error
          }
        }
        throw commitErr;
      }
    }

    if (absLedgerPath === ':memory:') {
      // Build & verify a fresh :memory: Relate instance before swapping inMemoryLedgerDriver
      // so a mid-write error NEVER wipes prior in-memory epochs!
      const nextDriver = new NativeRelateDriver(':memory:');
      try {
        await ingestTemporalLedger(nextDriver, ledger, { includeFulltext: false });
        await verifyIngestedWatchLedger(nextDriver, expectedCommitCount, expectedDigest);
      } catch (err) {
        await nextDriver.close();
        throw err;
      }
      const prevDriver = inMemoryLedgerDriver;
      inMemoryLedgerDriver = nextDriver;
      lastCommittedLedger = ledger;
      if (prevDriver) {
        await prevDriver.close();
      }
      return inMemoryLedgerDriver;
    }

    // File-backed ledger: build in unique staging sibling (.rl), close, reopen to verify commitCount,
    // ledgerDigest, and TemporalIntervalIndex validity, then atomically swap over absLedgerPath!
    await publishRelateStoreAtomically(
      absLedgerPath,
      async (stagingDriver) => {
        await ingestTemporalLedger(stagingDriver, ledger, { includeFulltext: false });
      },
      {
        tag: 'staging',
        verify: async (verifyDriver) => {
          await verifyIngestedWatchLedger(verifyDriver, expectedCommitCount, expectedDigest);
        },
      }
    );
    lastCommittedLedger = ledger;
    return null;
  };

  const allAlerts: WatchEpochAlert[] = [];
  const watchBreaker =
    options.collectOptions?.circuitBreaker instanceof AccountCircuitBreaker
      ? options.collectOptions.circuitBreaker
      : new AccountCircuitBreaker(options.collectOptions?.circuitBreaker);

  let newEpochsRecorded = 0;

  try {
    for (let tick = 1; tick <= maxIterations; tick++) {
      if (stopRequested) break;
      if (isReplaySequence && tick > replayEpochDirs.length) break;

      const seq = initialHeadSeq + tick;
      const epochDir = isReplaySequence ? replayEpochDirs[tick - 1] : undefined;
      const epochMeta = readOptionalEpochMeta(epochDir);
      const timestamp = epochMeta.timestamp ?? new Date().toISOString();

      const { inputs, report: collectionReport } = await runMultiCloudCollection({
        ...(options.collectOptions ?? {}),
        circuitBreaker: watchBreaker,
        replayDir: epochDir,
        cacheDir: options.cacheDir ?? options.collectOptions?.cacheDir,
        maxCacheAgeMs: options.maxCacheAgeMs ?? options.collectOptions?.maxCacheAgeMs,
        signal: options.signal ?? options.collectOptions?.signal,
      });

      const compiled = compileCollectedSnapshot(clusterName, inputs, collectionReport);
      const parsed = parseManifests(inputs);

      memDriver.resetMemory();
      await ingestGraphToRelate(memDriver, compiled, {
        includeFulltext: false,
        deduplicateCutSpecs: false,
      });
      const analyzer = new RelateAttackAnalyzer(memDriver, compiled);
      const audit = await analyzer.runAudit({
        computeMinimalCut: false,
        maxChokeCandidates: 0,
      });

      const marginReport = analyzeSecurityMargin(compiled, audit.paths, undefined, parsed.documents);
      const exposurePct = audit.summary.tierZeroExposurePct;
      const securityMargin = normalizeFiniteMargin(marginReport.clusterMargin);
      const resilienceGrade = marginReport.resilienceGrade;

      const currentPathKeys = new Set<string>();
      for (const p of audit.paths) {
        currentPathKeys.add(`${p.entryId}=>${p.targetId}`);
      }

      const epochAlerts: WatchEpochAlert[] = [];
      const truncatedCount = collectionReport.statuses.filter(
        (s) => s.status === 'partial-truncated' || s.truncated === true
      ).length;

      // Alert 1: Collector degradation / partial-failure fallback / pagination truncation
      if (
        collectionReport.accountsDegradedCached > 0 ||
        collectionReport.accountsFailed > 0 ||
        truncatedCount > 0
      ) {
        epochAlerts.push({
          seq,
          timestamp,
          severity: collectionReport.accountsFailed > 0 || truncatedCount > 0 ? 'HIGH' : 'MEDIUM',
          kind: 'COLLECTOR_DEGRADED',
          summary: `Collector degraded on epoch ${seq}: ${collectionReport.accountsDegradedCached} account(s) served from LKG cache, ${truncatedCount} truncated, ${collectionReport.accountsFailed} failed.`,
          exposureBeforePct: seq === 1 ? exposurePct : prevExposurePct,
          exposureAfterPct: exposurePct,
          marginBefore: seq === 1 ? securityMargin : prevMargin,
          marginAfter: securityMargin,
          newPathCount: 0,
        });
      }

      // Alerts 2-4: Epoch-over-epoch security drift (detects drift even on first tick after restart!)
      if (seq > 1) {
        let newPathCount = 0;
        for (const pk of currentPathKeys) {
          if (!prevPathKeys.has(pk)) newPathCount++;
        }

        if (newPathCount > 0) {
          epochAlerts.push({
            seq,
            timestamp,
            severity: 'CRITICAL',
            kind: 'NEW_TIER_ZERO_PATH',
            summary: `Epoch ${seq} opened ${newPathCount} new live Tier-Zero attack path(s) (exposure ${prevExposurePct}% -> ${exposurePct}%, M* ${prevMargin} -> ${securityMargin}).`,
            exposureBeforePct: prevExposurePct,
            exposureAfterPct: exposurePct,
            marginBefore: prevMargin,
            marginAfter: securityMargin,
            newPathCount,
          });
        } else if (exposurePct > prevExposurePct) {
          epochAlerts.push({
            seq,
            timestamp,
            severity: 'HIGH',
            kind: 'EXPOSURE_SPIKE',
            summary: `Epoch ${seq} Tier-Zero exposure increased ${prevExposurePct}% -> ${exposurePct}%.`,
            exposureBeforePct: prevExposurePct,
            exposureAfterPct: exposurePct,
            marginBefore: prevMargin,
            marginAfter: securityMargin,
            newPathCount: 0,
          });
        }

        if (securityMargin < prevMargin && securityMargin > 0) {
          epochAlerts.push({
            seq,
            timestamp,
            severity: 'HIGH',
            kind: 'MARGIN_DECAY',
            summary: `Epoch ${seq} Security Margin decayed M*=${prevMargin} -> M*=${securityMargin} (${marginReport.latentFragilityCount} fragile 1-edge guard hotspot(s) remaining before live breach).`,
            exposureBeforePct: prevExposurePct,
            exposureAfterPct: exposurePct,
            marginBefore: prevMargin,
            marginAfter: securityMargin,
            newPathCount: 0,
          });
        }
      }

      allAlerts.push(...epochAlerts);

      if (options.webhookUrl && epochAlerts.length > 0) {
        await deliverWebhookAlerts(
          options.webhookUrl,
          {
            clusterName,
            ledgerPath: absLedgerPath,
            seq,
            timestamp,
            exposurePct,
            securityMargin,
            resilienceGrade,
            alerts: epochAlerts,
          },
          options.webhookHeaders,
          webhookFetch
        );
      }

      const sha = epochMeta.sha ?? computeSnapshotSha(seq, inputs);
      const parentSha =
        ledgerState.commits.length > 0
          ? ledgerState.commits[ledgerState.commits.length - 1].sha
          : '';
      const toxicCount = audit.paths.filter((p) => p.isToxicCombination).length;

      appendCompiledEpochToLedger(ledgerState, {
        seq,
        sha,
        parentSha,
        author: epochMeta.author ?? 'shear-watch',
        timestamp,
        message:
          epochMeta.message ??
          `Live watch snapshot #${seq} (exposure=${exposurePct}%, M*=${securityMargin}, paths=${audit.paths.length})`,
        compiled,
        currentDocs: parsed.documents,
        exposurePct,
        totalPaths: audit.paths.length,
        toxicCount,
        securityMargin,
        latentFragilityCount: marginReport.latentFragilityCount,
      });
      newEpochsRecorded++;

      if (persistEachTick && absLedgerPath !== ':memory:') {
        await persistLedgerState();
      }

      options.onEpoch?.({
        seq,
        timestamp,
        collectionReport,
        exposurePct,
        securityMargin,
        resilienceGrade,
        totalPaths: audit.paths.length,
        alerts: epochAlerts,
      });

      prevExposurePct = exposurePct;
      prevMargin = securityMargin;
      prevPathKeys = currentPathKeys;
      latestExposurePct = exposurePct;
      latestSecurityMargin = securityMargin;
      latestResilienceGrade = resilienceGrade;

      if (tick < maxIterations && intervalMs > 0 && !stopRequested) {
        await sleepInterruptible(intervalMs, () => stopRequested);
      }
    }

    // Final atomic persistence for finite / replay runs
    let finalDriver: RelateDriver | null = options.ledgerDriver ?? inMemoryLedgerDriver;
    if (!persistEachTick && newEpochsRecorded > 0) {
      finalDriver = await persistLedgerState();
    }
    if (options.onLedgerReady && ledgerState.commits.length > 0) {
      if (finalDriver) {
        await options.onLedgerReady(finalDriver);
      } else if (absLedgerPath !== ':memory:' && fs.existsSync(absLedgerPath)) {
        const readyDriver = new NativeRelateDriver(absLedgerPath);
        try {
          await options.onLedgerReady(readyDriver);
        } finally {
          await readyDriver.close();
        }
      }
    }
  } finally {
    process.removeListener('SIGINT', onStopSignal);
    process.removeListener('SIGTERM', onStopSignal);
    options.signal?.removeEventListener('abort', onStopSignal);
    await memDriver.close();
    if (inMemoryLedgerDriver) {
      await inMemoryLedgerDriver.close();
    }
  }

  return {
    ledgerPath: absLedgerPath,
    epochsRecorded: ledgerState.commits.length,
    alertsFired: allAlerts,
    latestExposurePct,
    latestSecurityMargin,
    latestResilienceGrade,
    totalElapsedMs: Number((performance.now() - startMs).toFixed(2)),
  };
}
