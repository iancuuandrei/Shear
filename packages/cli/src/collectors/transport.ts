import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { parse as parseYaml } from 'yaml';
import type { CollectorSourceKind } from '@shear/core';

// ============================================================================
// Types
// ============================================================================

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface AwsSigV4Input {
  method: string;
  url: string;
  region: string;
  service: string;
  credentials: AwsCredentials;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
  /** Optional ISO8601 basic timestamp YYYYMMDDTHHMMSSZ (defaults to current UTC time). */
  amzDate?: string;
  /** Include x-amz-content-sha256 header (defaults to true for S3, false otherwise). */
  includePayloadHashHeader?: boolean;
}

export interface AwsSigV4Result {
  authorization: string;
  signature: string;
  signedHeaders: string;
  canonicalRequest: string;
  canonicalRequestHash: string;
  stringToSign: string;
  credentialScope: string;
  amzDate: string;
  payloadHash: string;
  headers: Record<string, string>;
}

export interface GcpJwtSignInput {
  clientEmail: string;
  privateKey: string;
  scope: string;
  tokenUri?: string;
  /** Optional UNIX epoch seconds for deterministic testing. */
  nowSeconds?: number;
  /** Token lifetime in seconds (default 3600, max 3600). */
  lifetimeSeconds?: number;
}

export interface GcpJwtSignResult {
  assertion: string;
  issuedAt: number;
  expiresAt: number;
}

export interface KubeClientConfig {
  contextName: string;
  server: string;
  caPem?: string;
  certPem?: string;
  keyPem?: string;
  token?: string;
  username?: string;
  password?: string;
  insecureSkipTlsVerify: boolean;
}

export interface K8sHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface ReplayFixtureStep {
  status: number;
  headers?: Record<string, string>;
  body: unknown;
}

export interface ReplayFixtureEnvelope {
  __kubecutFixture: true;
  provider?: CollectorSourceKind;
  targetId?: string;
  endpointKey?: string;
  status?: number;
  headers?: Record<string, string>;
  body?: unknown;
  /** Optional multi-attempt sequence for deterministic retry / fault-injection verification. */
  sequence?: ReplayFixtureStep[];
}

export type CollectorTransportErrorCode =
  | 'HTTP_ERROR'
  | 'NETWORK_ERROR'
  | 'TIMEOUT'
  | 'TLS_ERROR'
  | 'INVALID_JSON'
  | 'UNEXPECTED_HTML'
  | 'PROXY_ERROR'
  | 'FIXTURE_NOT_FOUND'
  | 'CIRCUIT_OPEN'
  | 'RETRY_EXHAUSTED';

export type ResponseFormatMode = 'auto' | 'json' | 'xml' | 'text';

export type EndpointOverrideFn = (
  url: string,
  req: Pick<TransportRequest, 'provider' | 'targetId' | 'endpointKey'>
) => string;

export interface TransportRequest {
  provider: CollectorSourceKind;
  targetId: string;
  endpointKey: string;
  url: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  /** If true, 404 or missing replay fixture returns ok:false instead of throwing. */
  optional?: boolean;
  /** Skip record/replay (e.g. OAuth token exchange or STS AssumeRole if live-only). */
  skipRecordReplay?: boolean;
  /** Tag sensitive endpoints (e.g. Kubernetes /secrets) so only metadata + key names are ever persisted. */
  sensitiveMetadataOnly?: boolean;
  /** Optional AbortSignal for cooperative cancellation on account/request timeout. */
  signal?: AbortSignal;
  /** Expected response body format for strict payload validation (default: 'auto'). */
  responseFormat?: ResponseFormatMode;
  timeoutMs?: number;
  maxRetries?: number;
}

export interface K8sTransportRequest {
  targetId: string;
  endpointKey: string;
  apiPath: string;
  kubeConfig?: KubeClientConfig;
  optional?: boolean;
  /** Tag sensitive Kubernetes endpoints (e.g. /api/v1/secrets) for metadata-only redaction before persistence. */
  sensitiveMetadataOnly?: boolean;
  /** Optional AbortSignal for cooperative cancellation on account/request timeout. */
  signal?: AbortSignal;
  responseFormat?: ResponseFormatMode;
  timeoutMs?: number;
  maxRetries?: number;
}

export interface TransportResponse<T = unknown> {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  text: string;
  data: T | null;
  retries: number;
  fromReplay: boolean;
}

export interface CollectorTransportOptions {
  replayDir?: string;
  recordDir?: string;
  timeoutMs?: number;
  maxRetries?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  maxRetryAfterMs?: number;
  /** Enterprise custom CA PEM certificate(s) appended to Node's default root CAs for node:https. */
  caPem?: string | string[];
  /** Path to an enterprise PEM CA bundle file (also inspects NODE_EXTRA_CA_CERTS / SSL_CERT_FILE). */
  caBundlePath?: string;
  /** Fail-closed TLS certificate verification (default: true). */
  rejectUnauthorized?: boolean;
  /** Explicit HTTP/HTTPS proxy URL (falls back to HTTPS_PROXY / HTTP_PROXY for non-loopback targets). */
  proxyUrl?: string;
  /** Comma-separated NO_PROXY rules (hosts, .suffixes, host:port, IPv4 CIDRs, or '*'). */
  noProxy?: string;
  /** Map of URL origin/prefix, host, or provider keys to local/custom base URLs (no monkeypatching). */
  baseUrlOverrides?: Record<string, string>;
  /** Dynamic URL rewriter hook for directing provider requests to custom/local endpoints. */
  endpointOverride?: EndpointOverrideFn;
  fetchFn?: typeof fetch;
  k8sGetFn?: (
    config: KubeClientConfig,
    apiPath: string,
    options?: {
      timeoutMs?: number;
      extraCaPems?: string[];
      proxyUrl?: string;
      noProxy?: string;
      signal?: AbortSignal;
    }
  ) => Promise<K8sHttpResponse>;
  sleepFn?: (ms: number, signal?: AbortSignal) => Promise<void>;
  jitterFn?: () => number;
}

/** Alias for CollectorTransportOptions for ergonomic external imports. */
export type TransportOptions = CollectorTransportOptions;

export type PaginationCompletionReason = 'exhausted' | 'page-cap' | 'repeated-cursor' | 'error';

export interface PaginatePageContext<TCursor> {
  page: number;
  cursor: TCursor | undefined;
  endpointKey: string;
}

export interface PaginatePageResult<TItem, TCursor> {
  items: TItem[];
  nextCursor?: TCursor | null;
  retries: number;
}

export interface PaginateWithRetryOptions<TItem, TCursor> {
  baseEndpointKey: string;
  maxPages?: number;
  initialCursor?: TCursor;
  signal?: AbortSignal;
  fetchPage: (ctx: PaginatePageContext<TCursor>) => Promise<PaginatePageResult<TItem, TCursor>>;
  cursorKey?: (cursor: TCursor) => string;
  onPage?: (page: number, pageItems: TItem[], totalItems: number) => void;
}

export interface PaginateWithRetryResult<TItem> {
  items: TItem[];
  pagesFetched: number;
  retries: number;
  truncated: boolean;
  completionReason: PaginationCompletionReason;
}

export interface SanitizeEndpointMeta {
  provider?: CollectorSourceKind;
  targetId?: string;
  endpointKey?: string;
  url?: string;
  apiPath?: string;
  sensitiveMetadataOnly?: boolean;
}

export class CollectorTransportError extends Error {
  readonly status?: number;
  readonly retries: number;
  readonly provider: CollectorSourceKind;
  readonly targetId: string;
  readonly endpointKey: string;
  readonly code?: CollectorTransportErrorCode;

  constructor(
    message: string,
    meta: {
      provider: CollectorSourceKind;
      targetId: string;
      endpointKey: string;
      retries: number;
      status?: number;
      code?: CollectorTransportErrorCode;
      cause?: unknown;
    }
  ) {
    super(message, meta.cause !== undefined ? { cause: meta.cause } : undefined);
    this.name = 'CollectorTransportError';
    this.provider = meta.provider;
    this.targetId = meta.targetId;
    this.endpointKey = meta.endpointKey;
    this.retries = meta.retries;
    this.status = meta.status;
    this.code = meta.code;
  }
}

// ============================================================================
// Pure Utility Helpers: Sanitization, Retry-After, Bounded Concurrency
// ============================================================================

const RETRYABLE_HTTP_STATUS = new Set([429, 500, 502, 503, 504]);
const SENSITIVE_RECORD_HEADERS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'x-amz-security-token',
  'proxy-authorization',
]);

const PEM_PRIVATE_KEY_RE = new RegExp(
  '-----BEGIN [A-Z0-9 ]*PRIVATE ' + 'KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE ' + 'KEY-----',
  'g'
);
const AUTH_SCHEME_TOKEN_RE = /\b(Bearer|SSWS|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g;
const XML_SECRET_TAG_RE = /<(SecretAccessKey|SessionToken|AccessToken|RefreshToken|ClientSecret|Password)>([\s\S]*?)<\/\1>/gi;

const SAFE_K8S_SECRET_ANNOTATION_PREFIXES = [
  'kubernetes.io/service-account.',
  'kubecut.io/',
  'shear.io/',
];

const SENSITIVE_ANNOTATION_KEY_RE =
  /last-applied-configuration|token|secret|password|passwd|private[-_.]?key|credential|auth|cookie|bearer|apikey|api[-_.]?key/i;

const SENSITIVE_FIELD_NAMES = new Set([
  'clientsecret',
  'client_secret',
  'password',
  'passwd',
  'passphrase',
  'privatekey',
  'private_key',
  'secretaccesskey',
  'secret_access_key',
  'sessiontoken',
  'session_token',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'idtoken',
  'id_token',
  'apitoken',
  'api_token',
  'bearertoken',
  'bearer_token',
  'authtoken',
  'auth_token',
  'apikey',
  'api_key',
  'secretkey',
  'secret_key',
  'secretvalue',
  'secret_value',
  'connectionstring',
  'connection_string',
  'signingkey',
  'signing_key',
  'token',
]);

const NON_SECRET_TOKEN_FIELDS = new Set([
  'nexttoken',
  'nextpagetoken',
  'pagetoken',
  'skiptoken',
  '$skiptoken',
  'continue',
  'automountserviceaccounttoken',
  'hasstaticapitoken',
  'token_uri',
  'tokenuri',
  'token_type',
  'tokentype',
]);

/**
 * Scrubs PEM private keys, inline auth tokens, and XML credential tags from text before
 * recording fixtures, caches, or diagnostic logs.
 */
export function scrubSensitiveText(raw: string): string {
  if (!raw) return raw;
  return raw
    .replace(PEM_PRIVATE_KEY_RE, '[REDACTED_PRIVATE_KEY]')
    .replace(AUTH_SCHEME_TOKEN_RE, (_m, scheme: string) => `${scheme} [REDACTED]`)
    .replace(XML_SECRET_TAG_RE, (_m, tag: string) => `<${tag}>[REDACTED]</${tag}>`);
}

function isSensitiveSecretEndpoint(meta?: SanitizeEndpointMeta): boolean {
  if (!meta) return false;
  if (meta.sensitiveMetadataOnly) return true;
  const ep = (meta.endpointKey ?? '').toLowerCase();
  const apiPath = (meta.apiPath ?? '').toLowerCase();
  const url = (meta.url ?? '').toLowerCase();
  if (apiPath.includes('/secrets') || url.includes('/secrets')) return true;
  if (meta.provider === 'k8s' && (ep === 'secrets' || ep.startsWith('secrets-'))) return true;
  return false;
}

function sanitizeSafeAnnotations(
  annotations: Record<string, unknown>,
  strictSecretMode: boolean
): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const [k, v] of Object.entries(annotations)) {
    if (k === 'kubectl.kubernetes.io/last-applied-configuration') continue;
    const isExplicitSafe = SAFE_K8S_SECRET_ANNOTATION_PREFIXES.some((p) => k.startsWith(p));
    if (strictSecretMode && !isExplicitSafe && SENSITIVE_ANNOTATION_KEY_RE.test(k)) {
      continue;
    }
    if (!strictSecretMode && k.toLowerCase().includes('last-applied-configuration')) {
      continue;
    }
    const strVal = typeof v === 'string' ? scrubSensitiveText(v) : String(v ?? '');
    if (strictSecretMode && !isExplicitSafe && strVal.includes('[REDACTED')) {
      continue;
    }
    safe[k] = strVal;
  }
  return safe;
}

function sanitizeK8sSecretObject(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (typeof obj.apiVersion === 'string') out.apiVersion = obj.apiVersion;
  out.kind = typeof obj.kind === 'string' ? obj.kind : 'Secret';
  if (typeof obj.type === 'string') out.type = obj.type;
  if (typeof obj.immutable === 'boolean') out.immutable = obj.immutable;

  const rawMeta =
    obj.metadata && typeof obj.metadata === 'object' && !Array.isArray(obj.metadata)
      ? (obj.metadata as Record<string, unknown>)
      : undefined;
  if (rawMeta) {
    const safeMeta: Record<string, unknown> = {};
    for (const keepKey of ['name', 'namespace', 'uid', 'resourceVersion', 'creationTimestamp'] as const) {
      if (rawMeta[keepKey] !== undefined) safeMeta[keepKey] = rawMeta[keepKey];
    }
    if (rawMeta.labels && typeof rawMeta.labels === 'object' && !Array.isArray(rawMeta.labels)) {
      safeMeta.labels = sanitizeGenericValue(rawMeta.labels);
    }
    if (Array.isArray(rawMeta.ownerReferences)) {
      safeMeta.ownerReferences = sanitizeGenericValue(rawMeta.ownerReferences);
    }
    if (
      rawMeta.annotations &&
      typeof rawMeta.annotations === 'object' &&
      !Array.isArray(rawMeta.annotations)
    ) {
      const safeAnnos = sanitizeSafeAnnotations(rawMeta.annotations as Record<string, unknown>, true);
      if (Object.keys(safeAnnos).length > 0) {
        safeMeta.annotations = safeAnnos;
      }
    }
    out.metadata = safeMeta;
  }

  for (const mapField of ['data', 'stringData', 'binaryData'] as const) {
    const val = obj[mapField];
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      const keysOnly: Record<string, string> = {};
      for (const k of Object.keys(val as Record<string, unknown>)) {
        keysOnly[k] = '[REDACTED]';
      }
      out[mapField] = keysOnly;
    }
  }

  return out;
}

function sanitizeK8sSecretList(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (typeof obj.apiVersion === 'string') out.apiVersion = obj.apiVersion;
  if (typeof obj.kind === 'string') out.kind = obj.kind;
  if (obj.metadata && typeof obj.metadata === 'object' && !Array.isArray(obj.metadata)) {
    const meta = obj.metadata as Record<string, unknown>;
    const safeMeta: Record<string, unknown> = {};
    for (const k of ['continue', 'resourceVersion', 'remainingItemCount', 'selfLink'] as const) {
      if (meta[k] !== undefined) safeMeta[k] = meta[k];
    }
    out.metadata = safeMeta;
  }
  if (Array.isArray(obj.items)) {
    out.items = obj.items.map((item) =>
      item && typeof item === 'object' && !Array.isArray(item)
        ? sanitizeK8sSecretObject(item as Record<string, unknown>)
        : item
    );
  }
  return out;
}

function sanitizeGenericValue(value: unknown, forceSecretList = false): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return scrubSensitiveText(value);
  }
  if (typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeGenericValue(item, false));
  }

  const obj = value as Record<string, unknown>;
  const kind = typeof obj.kind === 'string' ? obj.kind : '';
  if (kind === 'SecretList' || (forceSecretList && Array.isArray(obj.items))) {
    return sanitizeK8sSecretList(obj);
  }
  if (kind === 'Secret' || (forceSecretList && !Array.isArray(obj.items))) {
    return sanitizeK8sSecretObject(obj);
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'kubectl.kubernetes.io/last-applied-configuration') {
      continue;
    }
    const lower = k.toLowerCase();
    if (
      !NON_SECRET_TOKEN_FIELDS.has(lower) &&
      SENSITIVE_FIELD_NAMES.has(lower) &&
      typeof v === 'string' &&
      v.length > 0
    ) {
      out[k] = '[REDACTED]';
      continue;
    }
    if (k === 'annotations' && v && typeof v === 'object' && !Array.isArray(v)) {
      out[k] = sanitizeSafeAnnotations(v as Record<string, unknown>, false);
      continue;
    }
    out[k] = sanitizeGenericValue(v, false);
  }
  return out;
}

/**
 * Deterministic payload sanitizer invoked BEFORE persisting ANY recorded fixture, cache,
 * or diagnostic log. Strips Kubernetes Secret values (`data`, `stringData`,
 * `kubectl.kubernetes.io/last-applied-configuration`, sensitive annotations) down to
 * metadata + key names only, and recursively scrubs PEM private keys, bearer/token,
 * password, and clientSecret values across all recorded bodies.
 */
export function sanitizePayloadForPersistence(
  body: unknown,
  endpointMeta?: SanitizeEndpointMeta
): unknown {
  const secretEndpoint = isSensitiveSecretEndpoint(endpointMeta);
  if (typeof body === 'string') {
    const trimmed = body.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        return JSON.stringify(sanitizeGenericValue(parsed, secretEndpoint));
      } catch {
        // Fall through to text scrubbing for non-JSON strings
      }
    }
    return scrubSensitiveText(body);
  }
  return sanitizeGenericValue(body, secretEndpoint);
}

export function sanitizeFixtureSegment(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'default';
}

export function resolveFixturePath(
  baseDir: string,
  provider: CollectorSourceKind,
  targetId: string,
  endpointKey: string
): string {
  return path.join(
    baseDir,
    sanitizeFixtureSegment(provider),
    sanitizeFixtureSegment(targetId),
    `${sanitizeFixtureSegment(endpointKey)}.json`
  );
}

/**
 * Parses an HTTP Retry-After header (seconds or HTTP-date) into delay milliseconds.
 * Returns null if header is missing or unparseable.
 */
export function parseRetryAfterMs(
  headerValue: string | undefined,
  nowMs = Date.now(),
  maxRetryAfterMs = 60_000
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;

  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(maxRetryAfterMs, Math.round(secs * 1000));
    }
  }

  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    return Math.min(maxRetryAfterMs, Math.max(0, parsedDate - nowMs));
  }
  return null;
}

/**
 * Executes an async mapper over `items` with strictly bounded concurrency (`maxInFlight <= limit`),
 * preserving original input ordering in the returned result array.
 */
export async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  if (items.length === 0) return [];
  const concurrency = Math.max(1, Math.min(items.length, Math.floor(limit) || 1));
  const results = new Array<R>(items.length);
  let nextIdx = 0;

  const worker = async (): Promise<void> => {
    while (true) {
      const idx = nextIdx++;
      if (idx >= items.length) break;
      results[idx] = await fn(items[idx], idx);
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  return results;
}

// ============================================================================
// Real AWS Signature Version 4 Signer (node:crypto HMAC-SHA256)
// ============================================================================

function sha256Hex(data: string | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

/** RFC 3986 percent-encoding required by AWS SigV4. */
export function awsUriEncode(value: string, encodeSlash = true): string {
  let encoded = encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
  if (!encodeSlash) {
    encoded = encoded.replace(/%2F/g, '/');
  }
  return encoded;
}

function formatAmzDate(date: Date): string {
  const yyyy = String(date.getUTCFullYear()).padStart(4, '0');
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return `${yyyy}${mm}${dd}T${hh}${mi}${ss}Z`;
}

function buildCanonicalUri(pathname: string, service: string): string {
  const rawPath = pathname || '/';
  if (rawPath === '/') return '/';
  const doubleEncode = service !== 's3';
  const segments = rawPath.split('/').map((seg) => {
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      decoded = seg;
    }
    const once = awsUriEncode(decoded, true);
    return doubleEncode ? awsUriEncode(once, true) : once;
  });
  return segments.join('/');
}

function buildCanonicalQueryString(rawSearch: string): string {
  const query = rawSearch.startsWith('?') ? rawSearch.slice(1) : rawSearch;
  if (!query) return '';
  const pairs: Array<[string, string]> = [];
  for (const part of query.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    const rawKey = eq >= 0 ? part.slice(0, eq) : part;
    const rawVal = eq >= 0 ? part.slice(eq + 1) : '';
    let decKey = rawKey;
    let decVal = rawVal;
    try {
      decKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
    } catch {
      decKey = rawKey;
    }
    try {
      decVal = decodeURIComponent(rawVal.replace(/\+/g, ' '));
    } catch {
      decVal = rawVal;
    }
    pairs.push([awsUriEncode(decKey, true), awsUriEncode(decVal, true)]);
  }
  pairs.sort((a, b) => {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
    return 0;
  });
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

function normalizeHeaderValue(val: string): string {
  return val.trim().replace(/\s+/g, ' ');
}

/**
 * Computes a complete AWS Signature Version 4 signed request (`AWS4-HMAC-SHA256`).
 * Verified bit-for-bit against the official AWS General Reference SigV4 test vector.
 */
export function signAwsV4(input: AwsSigV4Input): AwsSigV4Result {
  const parsedUrl = new URL(input.url);
  const method = input.method.toUpperCase();
  const amzDate = input.amzDate ?? formatAmzDate(new Date());
  const dateStamp = amzDate.slice(0, 8);
  const body = input.body ?? '';
  const payloadHash = sha256Hex(body);
  const includePayloadHash = input.includePayloadHashHeader ?? input.service === 's3';

  // Assemble lowercased canonical header map + preserve friendly output headers
  const canonicalMap = new Map<string, string>();
  const outHeaders: Record<string, string> = {};

  if (input.headers) {
    for (const [k, v] of Object.entries(input.headers)) {
      if (v === undefined || v === null) continue;
      const lower = k.toLowerCase().trim();
      if (!lower || lower === 'authorization') continue;
      const normVal = normalizeHeaderValue(String(v));
      canonicalMap.set(lower, normVal);
      outHeaders[k] = normVal;
    }
  }

  const hostValue = parsedUrl.host;
  if (!canonicalMap.has('host')) {
    canonicalMap.set('host', hostValue);
    outHeaders.Host = hostValue;
  }
  if (!canonicalMap.has('x-amz-date')) {
    canonicalMap.set('x-amz-date', amzDate);
    outHeaders['X-Amz-Date'] = amzDate;
  }
  if (includePayloadHash && !canonicalMap.has('x-amz-content-sha256')) {
    canonicalMap.set('x-amz-content-sha256', payloadHash);
    outHeaders['X-Amz-Content-Sha256'] = payloadHash;
  }
  if (input.credentials.sessionToken && !canonicalMap.has('x-amz-security-token')) {
    const tok = normalizeHeaderValue(input.credentials.sessionToken);
    canonicalMap.set('x-amz-security-token', tok);
    outHeaders['X-Amz-Security-Token'] = tok;
  }

  const sortedHeaderNames = [...canonicalMap.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalHeaders = sortedHeaderNames
    .map((name) => `${name}:${canonicalMap.get(name)}\n`)
    .join('');
  const signedHeaders = sortedHeaderNames.join(';');

  const canonicalUri = buildCanonicalUri(parsedUrl.pathname, input.service);
  const canonicalQueryString = buildCanonicalQueryString(parsedUrl.search);

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const canonicalRequestHash = sha256Hex(canonicalRequest);
  const credentialScope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    canonicalRequestHash,
  ].join('\n');

  const kDate = hmacSha256(`AWS4${input.credentials.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, input.region);
  const kService = hmacSha256(kRegion, input.service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  outHeaders.Authorization = authorization;

  return {
    authorization,
    signature,
    signedHeaders,
    canonicalRequest,
    canonicalRequestHash,
    stringToSign,
    credentialScope,
    amzDate,
    payloadHash,
    headers: outHeaders,
  };
}

// ============================================================================
// Real GCP Service Account RS256 JWT Signer & Token Exchange (node:crypto)
// ============================================================================

const DEFAULT_GCP_TOKEN_URI = 'https://oauth2.googleapis.com/token';

/**
 * Signs a Google OAuth 2.0 Service Account JWT assertion using RS256 (`RSA-SHA256`).
 */
export function signGcpServiceAccountJwt(input: GcpJwtSignInput): GcpJwtSignResult {
  const tokenUri = input.tokenUri ?? DEFAULT_GCP_TOKEN_URI;
  const iat = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const lifetime = Math.min(3600, Math.max(60, Math.floor(input.lifetimeSeconds ?? 3600)));
  const exp = iat + lifetime;

  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url');
  const payloadB64 = Buffer.from(
    JSON.stringify({
      iss: input.clientEmail,
      scope: input.scope,
      aud: tokenUri,
      iat,
      exp,
    }),
    'utf8'
  ).toString('base64url');

  const signingInput = `${headerB64}.${payloadB64}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingInput, 'utf8');
  signer.end();
  const signatureB64 = signer.sign(input.privateKey).toString('base64url');

  return {
    assertion: `${signingInput}.${signatureB64}`,
    issuedAt: iat,
    expiresAt: exp,
  };
}

export interface GcpAuthOptions {
  accessToken?: string;
  serviceAccountKeyPath?: string;
  scope?: string;
  signal?: AbortSignal;
}

/**
 * Resolves a GCP OAuth2 Bearer access token using:
 * 1. Explicit `accessToken` / `GCP_ACCESS_TOKEN` env var
 * 2. Service Account JSON key (`serviceAccountKeyPath` or `GOOGLE_APPLICATION_CREDENTIALS`) -> RS256 JWT exchange
 * 3. Ambient `gcloud auth print-access-token` CLI fallback
 */
export async function resolveGcpAccessToken(
  transport: CollectorTransport,
  opts: GcpAuthOptions = {}
): Promise<string> {
  if (transport.mode === 'replay') {
    return 'replay-gcp-token';
  }
  const direct = opts.accessToken ?? process.env.GCP_ACCESS_TOKEN;
  if (direct && direct.trim()) return direct.trim();

  const keyPath = opts.serviceAccountKeyPath ?? process.env.GOOGLE_APPLICATION_CREDENTIALS;
  if (keyPath && fs.existsSync(keyPath)) {
    const raw = JSON.parse(fs.readFileSync(keyPath, 'utf8')) as {
      client_email?: string;
      private_key?: string;
      token_uri?: string;
    };
    if (!raw.client_email || !raw.private_key) {
      throw new Error(`Invalid GCP service account key file ${keyPath}: missing client_email or private_key.`);
    }
    const tokenUri = raw.token_uri || DEFAULT_GCP_TOKEN_URI;
    const jwt = signGcpServiceAccountJwt({
      clientEmail: raw.client_email,
      privateKey: raw.private_key,
      scope: opts.scope ?? 'https://www.googleapis.com/auth/cloud-platform.read-only',
      tokenUri,
    });
    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwt.assertion,
    }).toString();

    const resp = await transport.request<{ access_token?: string }>({
      provider: 'gcp',
      targetId: 'oauth',
      endpointKey: 'oauth2-token',
      url: tokenUri,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      skipRecordReplay: true,
      signal: opts.signal,
    });
    const token = resp.data?.access_token;
    if (!token) {
      throw new Error('GCP OAuth2 token exchange succeeded without returning access_token.');
    }
    return token;
  }

  try {
    const out = execFileSync('gcloud', ['auth', 'print-access-token'], {
      encoding: 'utf8',
      timeout: 10_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    if (out) return out;
  } catch {
    // gcloud not installed or not authenticated
  }

  throw new Error(
    'Unable to resolve GCP credentials. Provide --gcp-key-file, GCP_ACCESS_TOKEN, GOOGLE_APPLICATION_CREDENTIALS, or authenticate via `gcloud auth login`.'
  );
}

// ============================================================================
// Kubeconfig Parser & node:https mTLS Client Helper
// ============================================================================

function decodeBase64OrReadFile(base64Data?: unknown, filePath?: unknown, baseDir?: string): string | undefined {
  if (typeof base64Data === 'string' && base64Data.trim()) {
    return Buffer.from(base64Data.trim(), 'base64').toString('utf8');
  }
  if (typeof filePath === 'string' && filePath.trim()) {
    const resolved = path.isAbsolute(filePath) || !baseDir ? filePath : path.resolve(baseDir, filePath);
    if (fs.existsSync(resolved)) {
      return fs.readFileSync(resolved, 'utf8');
    }
  }
  return undefined;
}

/**
 * Parses a Kubernetes kubeconfig YAML document and resolves cluster TLS + user credentials
 * (Bearer token, Basic auth, or client-certificate/key mTLS).
 */
export function parseKubeconfigYaml(
  yamlContent: string,
  contextName?: string,
  baseDir?: string
): KubeClientConfig {
  const parsed = parseYaml(yamlContent) as Record<string, unknown> | null;
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Invalid kubeconfig YAML: document is empty or not an object.');
  }

  const contexts = Array.isArray(parsed.contexts)
    ? (parsed.contexts as Array<{ name?: string; context?: Record<string, unknown> }>)
    : [];
  const clusters = Array.isArray(parsed.clusters)
    ? (parsed.clusters as Array<{ name?: string; cluster?: Record<string, unknown> }>)
    : [];
  const users = Array.isArray(parsed.users)
    ? (parsed.users as Array<{ name?: string; user?: Record<string, unknown> }>)
    : [];

  const desiredCtx = contextName || (typeof parsed['current-context'] === 'string' ? parsed['current-context'] : undefined) || contexts[0]?.name;
  const ctxEntry = contexts.find((c) => c.name === desiredCtx) ?? contexts[0];
  if (!ctxEntry?.context) {
    throw new Error(`Kubeconfig context "${desiredCtx ?? '(none)'}" not found.`);
  }

  const clusterName = String(ctxEntry.context.cluster ?? '');
  const userName = String(ctxEntry.context.user ?? '');
  const clusterEntry = clusters.find((c) => c.name === clusterName)?.cluster;
  if (!clusterEntry?.server) {
    throw new Error(`Cluster "${clusterName}" in kubeconfig is missing server URL.`);
  }

  const userEntry = users.find((u) => u.name === userName)?.user ?? {};
  let token = typeof userEntry.token === 'string' ? userEntry.token.trim() : undefined;
  if (!token && typeof userEntry.tokenFile === 'string' && fs.existsSync(userEntry.tokenFile)) {
    token = fs.readFileSync(userEntry.tokenFile, 'utf8').trim();
  }

  return {
    contextName: ctxEntry.name || desiredCtx || 'default',
    server: String(clusterEntry.server).replace(/\/+$/, ''),
    caPem: decodeBase64OrReadFile(
      clusterEntry['certificate-authority-data'],
      clusterEntry['certificate-authority'],
      baseDir
    ),
    certPem: decodeBase64OrReadFile(
      userEntry['client-certificate-data'],
      userEntry['client-certificate'],
      baseDir
    ),
    keyPem: decodeBase64OrReadFile(
      userEntry['client-key-data'],
      userEntry['client-key'],
      baseDir
    ),
    token: token || undefined,
    username: typeof userEntry.username === 'string' ? userEntry.username : undefined,
    password: typeof userEntry.password === 'string' ? userEntry.password : undefined,
    insecureSkipTlsVerify: clusterEntry['insecure-skip-tls-verify'] === true,
  };
}

const IN_CLUSTER_TOKEN_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/token';
const IN_CLUSTER_CA_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/ca.crt';

/**
 * Loads Kubernetes client config from either in-cluster ServiceAccount mount or kubeconfig file.
 */
export function loadKubeClientConfig(opts?: {
  kubeconfigPath?: string;
  context?: string;
  inCluster?: boolean;
}): KubeClientConfig {
  const useInCluster =
    opts?.inCluster === true ||
    (!opts?.kubeconfigPath &&
      !process.env.KUBECONFIG &&
      fs.existsSync(IN_CLUSTER_TOKEN_PATH) &&
      Boolean(process.env.KUBERNETES_SERVICE_HOST));

  if (useInCluster) {
    const host = process.env.KUBERNETES_SERVICE_HOST;
    const port = process.env.KUBERNETES_SERVICE_PORT || '443';
    if (!host) {
      throw new Error('In-cluster Kubernetes auth requested but KUBERNETES_SERVICE_HOST is not set.');
    }
    const token = fs.readFileSync(IN_CLUSTER_TOKEN_PATH, 'utf8').trim();
    const caPem = fs.existsSync(IN_CLUSTER_CA_PATH) ? fs.readFileSync(IN_CLUSTER_CA_PATH, 'utf8') : undefined;
    const bracketedHost = host.includes(':') ? `[${host}]` : host;
    return {
      contextName: opts?.context || 'in-cluster',
      server: `https://${bracketedHost}:${port}`,
      caPem,
      token,
      insecureSkipTlsVerify: false,
    };
  }

  const kubeconfigPath =
    opts?.kubeconfigPath ||
    process.env.KUBECONFIG?.split(path.delimiter).find((p) => p.trim() && fs.existsSync(p.trim())) ||
    path.join(os.homedir(), '.kube', 'config');

  if (!fs.existsSync(kubeconfigPath)) {
    throw new Error(`Kubeconfig file not found at ${kubeconfigPath}.`);
  }
  const yamlText = fs.readFileSync(kubeconfigPath, 'utf8');
  return parseKubeconfigYaml(yamlText, opts?.context, path.dirname(kubeconfigPath));
}

// ============================================================================
// Enterprise CA Bundles, HTTP/HTTPS Proxy & NO_PROXY Matching (Zero External Deps)
// ============================================================================

const caFileCache = new Map<string, { mtimeMs: number; pem: string }>();

function readPemFileCached(filePath: string): string {
  const resolved = path.resolve(filePath);
  const stat = fs.statSync(resolved);
  const cached = caFileCache.get(resolved);
  if (cached && cached.mtimeMs === stat.mtimeMs) {
    return cached.pem;
  }
  const pem = fs.readFileSync(resolved, 'utf8').trim();
  caFileCache.set(resolved, { mtimeMs: stat.mtimeMs, pem });
  return pem;
}

/**
 * Resolves enterprise custom CA PEM certificates from explicit options (`caPem`, `caBundlePath`)
 * and ambient standard environment variables (`SHEAR_COLLECTOR_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
 * `SSL_CERT_FILE`). Explicit `caBundlePath` is fail-closed and throws if missing or empty.
 */
export function resolveEnterpriseCaPems(options?: {
  caPem?: string | string[];
  caBundlePath?: string;
  includeEnv?: boolean;
}): string[] {
  const pems: string[] = [];
  const seen = new Set<string>();
  const pushPem = (raw?: string) => {
    if (!raw) return;
    const trimmed = raw.trim();
    if (!trimmed || seen.has(trimmed)) return;
    seen.add(trimmed);
    pems.push(trimmed);
  };

  if (options?.caPem) {
    if (Array.isArray(options.caPem)) {
      for (const p of options.caPem) pushPem(p);
    } else {
      pushPem(options.caPem);
    }
  }

  if (options?.caBundlePath) {
    const resolved = path.resolve(options.caBundlePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Enterprise CA bundle file not found: ${resolved}`);
    }
    const content = readPemFileCached(resolved);
    if (!content) {
      throw new Error(`Enterprise CA bundle file is empty: ${resolved}`);
    }
    pushPem(content);
  }

  if (options?.includeEnv !== false) {
    for (const envVar of ['SHEAR_COLLECTOR_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE']) {
      const envPath = process.env[envVar]?.trim();
      if (!envPath) continue;
      if (fs.existsSync(envPath)) {
        try {
          pushPem(readPemFileCached(envPath));
        } catch {
          // Ignore unreadable ambient env paths; explicit caBundlePath fails closed above.
        }
      }
    }
  }

  return pems;
}

function buildEffectiveTlsCa(extraCaPems?: readonly string[]): string[] | undefined {
  if (!extraCaPems || extraCaPems.length === 0) return undefined;
  return [...tls.rootCertificates, ...extraCaPems];
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value * 256) + n;
  }
  return value >>> 0;
}

function ipv4MatchesCidr(ip: string, cidr: string): boolean {
  const slash = cidr.indexOf('/');
  if (slash <= 0) return false;
  const baseIp = cidr.slice(0, slash);
  const prefixStr = cidr.slice(slash + 1);
  if (!/^\d{1,2}$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > 32) return false;
  const ipNum = parseIpv4ToUint32(ip);
  const baseNum = parseIpv4ToUint32(baseIp);
  if (ipNum === null || baseNum === null) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return ((ipNum & mask) >>> 0) === ((baseNum & mask) >>> 0);
}

export function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (clean === 'localhost' || clean.endsWith('.localhost') || clean === '::1' || clean === '0.0.0.0') {
    return true;
  }
  if (net.isIPv4(clean) && ipv4MatchesCidr(clean, '127.0.0.0/8')) {
    return true;
  }
  return false;
}

/**
 * Evaluates standard `NO_PROXY` rules against `targetUrl`, supporting:
 * - `*` wildcard
 * - exact hostnames and `:port` rules (`api.corp.internal:8443`)
 * - domain suffix rules (`.corp.internal` or `corp.internal`)
 * - IPv4 CIDR ranges (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.169.254/32`)
 */
export function shouldBypassProxy(targetUrl: string | URL, noProxy?: string): boolean {
  if (!noProxy || !noProxy.trim()) return false;
  const url = typeof targetUrl === 'string' ? new URL(targetUrl) : targetUrl;
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = url.port || (url.protocol === 'https:' ? '443' : '80');
  const isTargetV4 = net.isIPv4(host);

  for (const rawEntry of noProxy.split(/[,\s]+/)) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;

    // IPv4 CIDR rule (e.g. 10.0.0.0/8)
    if (entry.includes('/')) {
      if (isTargetV4 && ipv4MatchesCidr(host, entry)) return true;
      continue;
    }

    // Optional :port matching (handle bracketed IPv6 like [::1]:8080 cleanly)
    let ruleHost = entry;
    let rulePort: string | undefined;
    if (entry.startsWith('[')) {
      const closeIdx = entry.indexOf(']');
      if (closeIdx > 0) {
        ruleHost = entry.slice(1, closeIdx);
        if (entry[closeIdx + 1] === ':') {
          rulePort = entry.slice(closeIdx + 2);
        }
      }
    } else {
      const firstColon = entry.indexOf(':');
      const lastColon = entry.lastIndexOf(':');
      if (firstColon > 0 && firstColon === lastColon) {
        ruleHost = entry.slice(0, firstColon);
        rulePort = entry.slice(firstColon + 1);
      }
    }

    if (rulePort && rulePort !== port) continue;

    const bareRule = ruleHost.startsWith('.') ? ruleHost.slice(1) : ruleHost;
    if (!bareRule) continue;
    if (host === bareRule) return true;
    if (!net.isIP(host) && host.endsWith(`.${bareRule}`)) return true;
  }

  return false;
}

/**
 * Resolves the effective HTTP(S) proxy URL for `targetUrl`, respecting `NO_PROXY` rules
 * and keeping loopback targets exempt from ambient environment proxies.
 */
export function resolveProxyForUrl(
  targetUrl: string | URL,
  opts?: { proxyUrl?: string; noProxy?: string }
): string | null {
  const url = typeof targetUrl === 'string' ? new URL(targetUrl) : targetUrl;
  const effectiveNoProxy = opts?.noProxy ?? process.env.NO_PROXY ?? process.env.no_proxy ?? '';
  if (effectiveNoProxy && shouldBypassProxy(url, effectiveNoProxy)) {
    return null;
  }

  if (opts?.proxyUrl !== undefined) {
    const explicit = opts.proxyUrl.trim();
    return explicit || null;
  }

  // Ambient env proxies must never hijack local loopback servers
  if (isLoopbackHost(url.hostname)) {
    return null;
  }

  const envProxy =
    url.protocol === 'https:'
      ? process.env.HTTPS_PROXY || process.env.https_proxy || process.env.ALL_PROXY || process.env.all_proxy
      : process.env.HTTP_PROXY || process.env.http_proxy || process.env.ALL_PROXY || process.env.all_proxy;

  return envProxy?.trim() || null;
}

function buildProxyAuthHeader(proxyUrl: URL): string | undefined {
  if (!proxyUrl.username && !proxyUrl.password) return undefined;
  const user = decodeURIComponent(proxyUrl.username);
  const pass = decodeURIComponent(proxyUrl.password);
  return `Basic ${Buffer.from(`${user}:${pass}`, 'utf8').toString('base64')}`;
}

export interface NodeHttpRequestOptions {
  url: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  extraCaPems?: readonly string[];
  certPem?: string;
  keyPem?: string;
  rejectUnauthorized?: boolean;
  proxyUrl?: string;
  noProxy?: string;
  signal?: AbortSignal;
}

function normalizeNodeHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

function createAbortErrorFromSignal(signal: AbortSignal, fallbackMessage: string): Error {
  const reason = signal.reason;
  if (reason instanceof Error) return reason;
  const err = Object.assign(
    new Error(typeof reason === 'string' && reason ? reason : fallbackMessage),
    { code: 'ABORT_ERR' }
  );
  err.name = 'AbortError';
  return err;
}

/**
 * Low-level production HTTP/HTTPS request built strictly on Node built-ins (`node:http`, `node:https`,
 * `node:tls`, `node:net`) supporting enterprise CA bundles, HTTP CONNECT tunneling, strict wall-clock
 * timeouts, cooperative AbortSignal cancellation, and premature TCP reset / incomplete body detection.
 */
export function nodeHttpRequest(
  opts: NodeHttpRequestOptions
): Promise<{ status: number; headers: Record<string, string>; text: string }> {
  const fullUrl = new URL(opts.url);
  const isHttps = fullUrl.protocol === 'https:';
  const method = opts.method ?? 'GET';
  const timeoutMs = Math.max(1, opts.timeoutMs);
  const rejectUnauthorized = opts.rejectUnauthorized !== false;
  const effectiveCa = buildEffectiveTlsCa(opts.extraCaPems);
  const cleanHost = fullUrl.hostname.replace(/^\[|\]$/g, '');
  const sniServername = net.isIP(cleanHost) === 0 ? cleanHost : undefined;
  const resolvedProxyStr = resolveProxyForUrl(fullUrl, {
    proxyUrl: opts.proxyUrl,
    noProxy: opts.noProxy,
  });

  if (opts.signal?.aborted) {
    return Promise.reject(
      createAbortErrorFromSignal(
        opts.signal,
        `Request aborted before send: ${method} ${fullUrl.origin}${fullUrl.pathname}`
      )
    );
  }

  const reqHeaders: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.body !== undefined && opts.body.length > 0) {
    const hasContentLength = Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-length');
    if (!hasContentLength) {
      reqHeaders['Content-Length'] = String(Buffer.byteLength(opts.body, 'utf8'));
    }
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let activeReq: http.ClientRequest | null = null;
    let activeConnectReq: http.ClientRequest | null = null;
    let activeSocket: net.Socket | null = null;

    const onSignalAbort = () => {
      fail(
        createAbortErrorFromSignal(
          opts.signal!,
          `Request aborted: ${method} ${fullUrl.origin}${fullUrl.pathname}`
        )
      );
    };

    const cleanup = () => {
      clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onSignalAbort);
    };

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      const errorObj = err instanceof Error ? err : new Error(String(err));
      try {
        activeReq?.destroy();
      } catch {
        // ignore cleanup error
      }
      try {
        activeConnectReq?.destroy();
      } catch {
        // ignore cleanup error
      }
      try {
        activeSocket?.destroy();
      } catch {
        // ignore cleanup error
      }
      reject(errorObj);
    };

    const succeed = (res: { status: number; headers: Record<string, string>; text: string }) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
    };

    const timer = setTimeout(() => {
      const timeoutErr = Object.assign(
        new Error(`Request timed out after ${timeoutMs}ms: ${method} ${fullUrl.origin}${fullUrl.pathname}`),
        { code: 'ETIMEDOUT' }
      );
      timeoutErr.name = 'TimeoutError';
      fail(timeoutErr);
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    opts.signal?.addEventListener('abort', onSignalAbort, { once: true });

    const attachResponseHandlers = (res: http.IncomingMessage) => {
      const chunks: Buffer[] = [];
      let ended = false;

      res.on('data', (chunk: Buffer | string) => {
        chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
      });

      res.on('aborted', () => {
        const err = Object.assign(
          new Error(`Premature socket close (aborted) while reading response from ${fullUrl.host}`),
          { code: 'ECONNRESET' }
        );
        fail(err);
      });

      res.on('error', (err) => fail(err));

      res.on('end', () => {
        ended = true;
        if (res.complete === false) {
          const err = Object.assign(
            new Error(`Incomplete HTTP response body (premature close) from ${fullUrl.host}`),
            { code: 'ECONNRESET' }
          );
          fail(err);
          return;
        }
        succeed({
          status: res.statusCode ?? 0,
          headers: normalizeNodeHeaders(res.headers),
          text: Buffer.concat(chunks).toString('utf8'),
        });
      });

      res.on('close', () => {
        if (!ended && !settled) {
          const err = Object.assign(
            new Error(`Response stream closed prematurely before end from ${fullUrl.host}`),
            { code: 'ECONNRESET' }
          );
          fail(err);
        }
      });
    };

    const sendDirectRequest = () => {
      if (isHttps) {
        activeReq = https.request(
          fullUrl,
          {
            method,
            headers: reqHeaders,
            ca: effectiveCa,
            cert: opts.certPem,
            key: opts.keyPem,
            rejectUnauthorized,
            servername: sniServername,
            agent: false,
          },
          attachResponseHandlers
        );
      } else {
        activeReq = http.request(
          fullUrl,
          {
            method,
            headers: reqHeaders,
            agent: false,
          },
          attachResponseHandlers
        );
      }
      activeReq.on('error', fail);
      if (opts.body !== undefined) {
        activeReq.write(opts.body, 'utf8');
      }
      activeReq.end();
    };

    if (!resolvedProxyStr) {
      sendDirectRequest();
      return;
    }

    let proxyParsed: URL;
    try {
      proxyParsed = new URL(resolvedProxyStr);
    } catch {
      fail(new Error(`Invalid proxy URL: ${resolvedProxyStr}`));
      return;
    }

    const proxyAuth = buildProxyAuthHeader(proxyParsed);
    const proxyIsHttps = proxyParsed.protocol === 'https:';
    const proxyPort = Number(proxyParsed.port) || (proxyIsHttps ? 443 : 80);
    const proxyHost = proxyParsed.hostname.replace(/^\[|\]$/g, '');

    if (!isHttps) {
      // Plain HTTP target via forward proxy: send absolute-URI request directly to proxy
      const forwardHeaders: Record<string, string> = {
        Host: fullUrl.host,
        ...reqHeaders,
      };
      if (proxyAuth) {
        forwardHeaders['Proxy-Authorization'] = proxyAuth;
      }
      const proxyRequestFn = proxyIsHttps ? https.request : http.request;
      activeReq = proxyRequestFn(
        {
          hostname: proxyHost,
          port: proxyPort,
          method,
          path: fullUrl.toString(),
          headers: forwardHeaders,
          agent: false,
          ...(proxyIsHttps
            ? {
                ca: effectiveCa,
                rejectUnauthorized,
                servername: net.isIP(proxyHost) === 0 ? proxyHost : undefined,
              }
            : {}),
        },
        attachResponseHandlers
      );
      activeReq.on('error', fail);
      if (opts.body !== undefined) {
        activeReq.write(opts.body, 'utf8');
      }
      activeReq.end();
      return;
    }

    // HTTPS target via HTTP CONNECT tunnel
    const targetPort = Number(fullUrl.port) || 443;
    const connectHost = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost;
    const authority = `${connectHost}:${targetPort}`;
    const connectHeaders: Record<string, string> = {
      Host: authority,
      'Proxy-Connection': 'Keep-Alive',
    };
    if (proxyAuth) {
      connectHeaders['Proxy-Authorization'] = proxyAuth;
    }

    const connectReqFn = proxyIsHttps ? https.request : http.request;
    activeConnectReq = connectReqFn({
      hostname: proxyHost,
      port: proxyPort,
      method: 'CONNECT',
      path: authority,
      headers: connectHeaders,
      agent: false,
      ...(proxyIsHttps
        ? {
            ca: effectiveCa,
            rejectUnauthorized,
            servername: net.isIP(proxyHost) === 0 ? proxyHost : undefined,
          }
        : {}),
    });

    activeConnectReq.on('connect', (proxyRes, tunnelSocket) => {
      activeSocket = tunnelSocket;
      if (settled) {
        tunnelSocket.destroy();
        return;
      }
      if ((proxyRes.statusCode ?? 0) !== 200) {
        tunnelSocket.destroy();
        fail(
          new Error(
            `HTTP CONNECT proxy ${proxyParsed.host} rejected tunnel to ${authority} with status ${proxyRes.statusCode ?? 0}`
          )
        );
        return;
      }

      const tlsSocket = tls.connect({
        socket: tunnelSocket,
        ca: effectiveCa,
        cert: opts.certPem,
        key: opts.keyPem,
        rejectUnauthorized,
        ...(sniServername ? { servername: sniServername } : {}),
        ...(rejectUnauthorized
          ? {
              checkServerIdentity: (_host, cert) => tls.checkServerIdentity(cleanHost, cert),
            }
          : {}),
      });
      activeSocket = tlsSocket;
      tlsSocket.on('error', fail);

      tlsSocket.once('secureConnect', () => {
        if (settled) {
          tlsSocket.destroy();
          return;
        }
        const tunnelAgent = new http.Agent({ keepAlive: false });
        (tunnelAgent as unknown as { createConnection: () => tls.TLSSocket }).createConnection = () => tlsSocket;
        activeReq = http.request(
          {
            hostname: cleanHost,
            port: targetPort,
            method,
            path: `${fullUrl.pathname}${fullUrl.search}`,
            headers: {
              Host: fullUrl.host,
              ...reqHeaders,
            },
            agent: tunnelAgent,
          },
          attachResponseHandlers
        );
        activeReq.on('error', fail);
        if (opts.body !== undefined) {
          activeReq.write(opts.body, 'utf8');
        }
        activeReq.end();
      });
    });

    activeConnectReq.on('error', fail);
    activeConnectReq.end();
  });
}

/**
 * Performs an authenticated read-only HTTP(S) GET against a Kubernetes API server using
 * `node:https` with full CA verification + optional mTLS client certificate/key or Bearer token.
 */
export async function k8sHttpsGet(
  config: KubeClientConfig,
  apiPath: string,
  options?: {
    timeoutMs?: number;
    extraCaPems?: string[];
    proxyUrl?: string;
    noProxy?: string;
    signal?: AbortSignal;
  }
): Promise<K8sHttpResponse> {
  const fullUrl = new URL(apiPath.startsWith('/') ? apiPath : `/${apiPath}`, `${config.server}/`);
  const timeoutMs = options?.timeoutMs ?? 15_000;

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'shear-readonly-collector/3.1',
  };
  if (config.token) {
    headers.Authorization = `Bearer ${config.token}`;
  } else if (config.username !== undefined && config.password !== undefined) {
    headers.Authorization = `Basic ${Buffer.from(`${config.username}:${config.password}`, 'utf8').toString('base64')}`;
  }

  const combinedCa: string[] = [];
  if (config.caPem) combinedCa.push(config.caPem);
  if (options?.extraCaPems) combinedCa.push(...options.extraCaPems);

  const res = await nodeHttpRequest({
    url: fullUrl.toString(),
    method: 'GET',
    headers,
    timeoutMs,
    extraCaPems: combinedCa.length > 0 ? combinedCa : undefined,
    certPem: config.certPem,
    keyPem: config.keyPem,
    rejectUnauthorized: !config.insecureSkipTlsVerify,
    proxyUrl: options?.proxyUrl,
    noProxy: options?.noProxy,
    signal: options?.signal,
  });

  return {
    status: res.status,
    headers: res.headers,
    body: res.text,
  };
}

// ============================================================================
// Production HTTP Transport with Retries, Backoff, Jitter, Strict JSON & Pagination
// ============================================================================

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(createAbortErrorFromSignal(signal, 'Sleep aborted'));
  }
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortErrorFromSignal(signal!, 'Sleep aborted'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (typeof timer.unref === 'function') timer.unref();
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function tryParseJson(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return null;
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[') && !trimmed.startsWith('"')) {
    return null;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

const TLS_VERIFICATION_ERROR_CODES = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'CERT_SIGNATURE_FAILURE',
  'ERR_TLS_SELF_SIGNED_CERT',
]);

const RETRYABLE_NETWORK_ERROR_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'ECONNREFUSED',
  'EAI_AGAIN',
  'ENOTFOUND',
  'ECONNABORTED',
  'ERR_STREAM_PREMATURE_CLOSE',
  'HPE_INVALID_EOF_STATE',
  'UND_ERR_SOCKET',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'ABORT_ERR',
]);

function extractErrorCodeChain(err: unknown): string[] {
  const codes: string[] = [];
  let cur: unknown = err;
  for (let depth = 0; depth < 5 && cur && typeof cur === 'object'; depth++) {
    const rec = cur as { code?: unknown; cause?: unknown };
    if (typeof rec.code === 'string' && rec.code) {
      codes.push(rec.code.toUpperCase());
    }
    cur = rec.cause;
  }
  return codes;
}

export function isTlsVerificationError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const codes = extractErrorCodeChain(err);
  if (codes.some((c) => TLS_VERIFICATION_ERROR_CODES.has(c))) return true;
  const msg = err.message.toLowerCase();
  return (
    msg.includes('self-signed certificate') ||
    msg.includes('self signed certificate') ||
    msg.includes('unable to verify the first certificate') ||
    msg.includes('unable to get local issuer certificate') ||
    msg.includes('certificate has expired') ||
    msg.includes('hostname/ip does not match certificate') ||
    msg.includes('altnames')
  );
}

function isTimeoutError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const codes = extractErrorCodeChain(err);
  if (codes.includes('ETIMEDOUT') || codes.includes('ABORT_ERR')) return true;
  const msg = err.message.toLowerCase();
  return err.name === 'TimeoutError' || err.name === 'AbortError' || msg.includes('timed out') || msg.includes('timeout');
}

function isRetryableError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err instanceof CollectorTransportError) {
    return false;
  }
  if (isTlsVerificationError(err)) {
    return false;
  }
  const codes = extractErrorCodeChain(err);
  if (codes.some((c) => RETRYABLE_NETWORK_ERROR_CODES.has(c))) {
    return true;
  }
  const name = err.name;
  const msg = err.message.toLowerCase();
  return (
    name === 'AbortError' ||
    name === 'TimeoutError' ||
    msg.includes('timed out') ||
    msg.includes('timeout') ||
    msg.includes('econnreset') ||
    msg.includes('econnrefused') ||
    msg.includes('etimedout') ||
    msg.includes('epipe') ||
    msg.includes('eai_again') ||
    msg.includes('fetch failed') ||
    msg.includes('socket hang up') ||
    msg.includes('premature close') ||
    msg.includes('closed prematurely') ||
    msg.includes('other side closed') ||
    msg.includes('connection reset') ||
    msg.includes('aborted')
  );
}

function isHtmlPayload(trimmedText: string, contentType: string): boolean {
  if (contentType.includes('text/html') || contentType.includes('application/xhtml')) {
    return true;
  }
  return /^<(?:!doctype\s+html|html[\s>])/i.test(trimmedText);
}

function parseAndValidateSuccessBody(
  text: string,
  headers: Record<string, string>,
  status: number,
  responseFormat: ResponseFormatMode,
  meta: { provider: CollectorSourceKind; targetId: string; endpointKey: string; retries: number }
): unknown {
  const trimmed = text.trim();
  const contentType = (headers['content-type'] ?? '').toLowerCase();

  if (status === 204 && !trimmed) {
    return null;
  }

  // Reject HTML error pages (e.g. WAF / proxy login walls returned with HTTP 200)
  if (responseFormat !== 'text' && isHtmlPayload(trimmed, contentType)) {
    throw new CollectorTransportError(
      `Unexpected HTML response from ${meta.provider}/${meta.targetId}/${meta.endpointKey}: ${trimmed.slice(0, 160)}`,
      {
        ...meta,
        status,
        code: 'UNEXPECTED_HTML',
      }
    );
  }

  const expectsJson =
    responseFormat === 'json' ||
    contentType.includes('json') ||
    (responseFormat === 'auto' && (trimmed.startsWith('{') || trimmed.startsWith('[')));

  if (expectsJson) {
    if (!trimmed) {
      throw new CollectorTransportError(
        `Empty JSON payload from ${meta.provider}/${meta.targetId}/${meta.endpointKey}`,
        {
          ...meta,
          status,
          code: 'INVALID_JSON',
        }
      );
    }
    try {
      return JSON.parse(trimmed);
    } catch (err) {
      throw new CollectorTransportError(
        `Corrupt or truncated JSON payload from ${meta.provider}/${meta.targetId}/${meta.endpointKey}: ${err instanceof Error ? err.message : String(err)}`,
        {
          ...meta,
          status,
          code: 'INVALID_JSON',
          cause: err,
        }
      );
    }
  }

  return tryParseJson(trimmed);
}

/**
 * Mid-pagination safe retry & cursor-loop-guarded pagination driver.
 * Preserves all already-collected pages cleanly across transient 429/503/socket resets
 * handled per-page by `CollectorTransport`, aggregates exact retry counts, and prevents
 * infinite loops if an API repeats a pagination cursor.
 */
export async function paginateWithRetry<TItem, TCursor = string>(
  options: PaginateWithRetryOptions<TItem, TCursor>
): Promise<PaginateWithRetryResult<TItem>> {
  const maxPages = Math.max(1, Math.floor(options.maxPages ?? 50));
  const items: TItem[] = [];
  const seenCursors = new Set<string>();
  let cursor: TCursor | undefined = options.initialCursor;
  if (cursor !== undefined && cursor !== null && !(typeof cursor === 'string' && !cursor)) {
    const initialSig = options.cursorKey ? options.cursorKey(cursor) : String(cursor);
    seenCursors.add(initialSig);
  }
  let page = 0;
  let retries = 0;
  let truncated = false;
  let completionReason: PaginationCompletionReason = 'exhausted';

  while (page < maxPages) {
    if (options.signal?.aborted) {
      throw createAbortErrorFromSignal(
        options.signal,
        `Pagination aborted for ${options.baseEndpointKey}`
      );
    }
    const endpointKey = page === 0 ? options.baseEndpointKey : `${options.baseEndpointKey}-p${page}`;
    const pageRes = await options.fetchPage({ page, cursor, endpointKey });
    retries += pageRes.retries;

    if (pageRes.items.length > 0) {
      items.push(...pageRes.items);
    }
    options.onPage?.(page, pageRes.items, items.length);

    page++;
    const nextCursor = pageRes.nextCursor;
    if (nextCursor === undefined || nextCursor === null || (typeof nextCursor === 'string' && !nextCursor)) {
      break;
    }

    const cursorSig = options.cursorKey ? options.cursorKey(nextCursor) : String(nextCursor);
    if (seenCursors.has(cursorSig)) {
      truncated = true;
      completionReason = 'repeated-cursor';
      break;
    }
    seenCursors.add(cursorSig);

    if (page >= maxPages) {
      truncated = true;
      completionReason = 'page-cap';
      break;
    }
    cursor = nextCursor;
  }

  return {
    items,
    pagesFetched: page,
    retries,
    truncated,
    completionReason,
  };
}

export class CollectorTransport {
  readonly mode: 'live' | 'replay';
  readonly replayDir?: string;
  readonly recordDir?: string;
  readonly timeoutMs: number;
  readonly maxRetries: number;
  readonly baseBackoffMs: number;
  readonly maxBackoffMs: number;
  readonly maxRetryAfterMs: number;
  readonly rejectUnauthorized: boolean;
  readonly proxyUrl?: string;
  readonly noProxy?: string;

  private readonly customFetchFn?: typeof fetch;
  private readonly k8sGetFn: (
    config: KubeClientConfig,
    apiPath: string,
    options?: {
      timeoutMs?: number;
      extraCaPems?: string[];
      proxyUrl?: string;
      noProxy?: string;
      signal?: AbortSignal;
    }
  ) => Promise<K8sHttpResponse>;
  private readonly sleepFn: (ms: number, signal?: AbortSignal) => Promise<void>;
  private readonly jitterFn: () => number;
  private readonly explicitCaPem?: string | string[];
  private readonly explicitCaBundlePath?: string;
  private readonly baseUrlOverrides?: Record<string, string>;
  private readonly endpointOverride?: EndpointOverrideFn;
  private readonly replayAttemptCounter = new Map<string, number>();
  private _networkCallCount = 0;

  constructor(options: CollectorTransportOptions = {}) {
    this.replayDir = options.replayDir ? path.resolve(options.replayDir) : undefined;
    this.recordDir = options.recordDir ? path.resolve(options.recordDir) : undefined;
    this.mode = this.replayDir ? 'replay' : 'live';
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxRetries = options.maxRetries ?? 3;
    this.baseBackoffMs = options.baseBackoffMs ?? 200;
    this.maxBackoffMs = options.maxBackoffMs ?? 5_000;
    this.maxRetryAfterMs = options.maxRetryAfterMs ?? 30_000;
    this.rejectUnauthorized = options.rejectUnauthorized ?? true;
    this.proxyUrl = options.proxyUrl;
    this.noProxy = options.noProxy;
    this.explicitCaPem = options.caPem;
    this.explicitCaBundlePath = options.caBundlePath;
    this.baseUrlOverrides = options.baseUrlOverrides ? { ...options.baseUrlOverrides } : undefined;
    this.endpointOverride = options.endpointOverride;
    this.customFetchFn = options.fetchFn;
    this.k8sGetFn = options.k8sGetFn ?? k8sHttpsGet;
    this.sleepFn = options.sleepFn ?? defaultSleep;
    this.jitterFn = options.jitterFn ?? Math.random;

    // Validate explicit caBundlePath fail-closed at construction time
    if (this.explicitCaBundlePath) {
      resolveEnterpriseCaPems({
        caBundlePath: this.explicitCaBundlePath,
        includeEnv: false,
      });
    }
  }

  /** Total number of actual live network calls performed (guaranteed 0 in replay mode). */
  get networkCallCount(): number {
    return this._networkCallCount;
  }

  /** Resolves effective enterprise CA PEM certificates (options + NODE_EXTRA_CA_CERTS / SSL_CERT_FILE). */
  resolveCaPems(): string[] {
    return resolveEnterpriseCaPems({
      caPem: this.explicitCaPem,
      caBundlePath: this.explicitCaBundlePath,
      includeEnv: true,
    });
  }

  /**
   * Resolves the effective request URL after applying `endpointOverride` or `baseUrlOverrides`.
   */
  resolveUrl(
    url: string,
    meta: Pick<TransportRequest, 'provider' | 'targetId' | 'endpointKey'>
  ): string {
    if (this.endpointOverride) {
      return this.endpointOverride(url, meta);
    }
    if (!this.baseUrlOverrides) return url;

    // 1. Longest URL prefix match (e.g. 'https://iam.amazonaws.com' or 'https://api.github.com')
    const keys = Object.keys(this.baseUrlOverrides).sort((a, b) => b.length - a.length);
    for (const key of keys) {
      if ((key.startsWith('http://') || key.startsWith('https://')) && url.startsWith(key)) {
        const base = this.baseUrlOverrides[key].replace(/\/+$/, '');
        const rest = url.slice(key.length);
        return `${base}${rest.startsWith('/') || rest.startsWith('?') || !rest ? rest : `/${rest}`}`;
      }
    }

    // 2. Host, provider:endpointKey, or provider-level origin rewrite
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return url;
    }

    const overrideTarget =
      this.baseUrlOverrides[parsed.origin] ??
      this.baseUrlOverrides[parsed.host] ??
      this.baseUrlOverrides[parsed.hostname] ??
      this.baseUrlOverrides[`${meta.provider}:${meta.endpointKey}`] ??
      this.baseUrlOverrides[meta.provider];

    if (!overrideTarget) return url;
    const base = overrideTarget.replace(/\/+$/, '');
    return `${base}${parsed.pathname}${parsed.search}`;
  }

  private computeRetryDelayMs(attempt: number, retryAfterHeader?: string): number {
    const retryAfter = parseRetryAfterMs(retryAfterHeader, Date.now(), this.maxRetryAfterMs);
    if (retryAfter !== null) return retryAfter;
    const exp = Math.min(this.maxBackoffMs, this.baseBackoffMs * Math.pow(2, attempt));
    const jitterFactor = 0.5 + 0.5 * Math.max(0, Math.min(1, this.jitterFn()));
    return Math.round(exp * jitterFactor);
  }

  private async sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw createAbortErrorFromSignal(signal, 'Backoff sleep aborted');
    }
    if (!signal) {
      await this.sleepFn(ms);
      return;
    }
    let onAbort: (() => void) | null = null;
    try {
      await Promise.race([
        this.sleepFn(ms, signal),
        new Promise<never>((_resolve, reject) => {
          onAbort = () => reject(createAbortErrorFromSignal(signal, 'Backoff sleep aborted'));
          signal.addEventListener('abort', onAbort, { once: true });
        }),
      ]);
    } finally {
      if (onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
    }
  }

  private readReplayStep(
    provider: CollectorSourceKind,
    targetId: string,
    endpointKey: string
  ): { found: false; fixturePath: string } | { found: true; fixturePath: string; step: ReplayFixtureStep } {
    const fixturePath = resolveFixturePath(this.replayDir!, provider, targetId, endpointKey);
    if (!fs.existsSync(fixturePath)) {
      return { found: false, fixturePath };
    }
    const raw = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as unknown;
    if (raw && typeof raw === 'object' && !Array.isArray(raw) && (raw as ReplayFixtureEnvelope).__kubecutFixture === true) {
      const env = raw as ReplayFixtureEnvelope;
      if (Array.isArray(env.sequence) && env.sequence.length > 0) {
        const key = `${provider}|${targetId}|${endpointKey}`;
        const idx = this.replayAttemptCounter.get(key) ?? 0;
        this.replayAttemptCounter.set(key, idx + 1);
        const step = env.sequence[Math.min(idx, env.sequence.length - 1)];
        return { found: true, fixturePath, step };
      }
      return {
        found: true,
        fixturePath,
        step: {
          status: typeof env.status === 'number' ? env.status : 200,
          headers: env.headers ?? { 'content-type': 'application/json' },
          body: env.body ?? null,
        },
      };
    }

    // Bare JSON payload fixture
    return {
      found: true,
      fixturePath,
      step: {
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: raw,
      },
    };
  }

  private writeRecordFixture(
    provider: CollectorSourceKind,
    targetId: string,
    endpointKey: string,
    status: number,
    headers: Record<string, string>,
    body: unknown,
    endpointMeta?: SanitizeEndpointMeta
  ): void {
    if (!this.recordDir) return;
    const fixturePath = resolveFixturePath(this.recordDir, provider, targetId, endpointKey);
    fs.mkdirSync(path.dirname(fixturePath), { recursive: true });
    const safeHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      if (!SENSITIVE_RECORD_HEADERS.has(k.toLowerCase())) {
        safeHeaders[k.toLowerCase()] = scrubSensitiveText(v);
      }
    }
    const sanitizedBody = sanitizePayloadForPersistence(body, {
      provider,
      targetId,
      endpointKey,
      ...(endpointMeta ?? {}),
    });
    const envelope: ReplayFixtureEnvelope = {
      __kubecutFixture: true,
      provider,
      targetId,
      endpointKey,
      status,
      headers: safeHeaders,
      body: sanitizedBody,
    };
    fs.writeFileSync(fixturePath, JSON.stringify(envelope, null, 2), 'utf8');
  }

  private async executeWithRetry<T>(
    meta: {
      provider: CollectorSourceKind;
      targetId: string;
      endpointKey: string;
      url?: string;
      apiPath?: string;
      optional?: boolean;
      skipRecordReplay?: boolean;
      sensitiveMetadataOnly?: boolean;
      signal?: AbortSignal;
      responseFormat?: ResponseFormatMode;
      maxRetries?: number;
    },
    performLive: () => Promise<{ status: number; headers: Record<string, string>; text: string }>
  ): Promise<TransportResponse<T>> {
    const maxRetries = meta.maxRetries ?? this.maxRetries;
    const responseFormat: ResponseFormatMode = meta.responseFormat ?? 'auto';
    let retries = 0;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (meta.signal?.aborted) {
        const abortErr = createAbortErrorFromSignal(
          meta.signal,
          `Request cancelled for ${meta.provider}/${meta.targetId}/${meta.endpointKey}`
        );
        throw new CollectorTransportError(
          `Request cancelled during ${meta.provider}/${meta.targetId}/${meta.endpointKey}: ${abortErr.message}`,
          {
            provider: meta.provider,
            targetId: meta.targetId,
            endpointKey: meta.endpointKey,
            retries,
            code: isTimeoutError(abortErr) ? 'TIMEOUT' : 'NETWORK_ERROR',
            cause: abortErr,
          }
        );
      }

      let status = 0;
      let headers: Record<string, string> = {};
      let text = '';
      let data: unknown = null;
      let fromReplay = false;
      let preParsedReplayObject = false;

      try {
        if (this.mode === 'replay' && !meta.skipRecordReplay) {
          fromReplay = true;
          const replay = this.readReplayStep(meta.provider, meta.targetId, meta.endpointKey);
          if (!replay.found) {
            if (meta.optional) {
              return { status: 404, ok: false, headers: {}, text: '', data: null, retries, fromReplay: true };
            }
            throw new CollectorTransportError(
              `Replay fixture not found: ${replay.fixturePath}`,
              {
                provider: meta.provider,
                targetId: meta.targetId,
                endpointKey: meta.endpointKey,
                retries,
                status: 404,
                code: 'FIXTURE_NOT_FOUND',
              }
            );
          }
          status = replay.step.status;
          headers = {};
          for (const [k, v] of Object.entries(replay.step.headers ?? {})) {
            headers[k.toLowerCase()] = String(v);
          }
          if (typeof replay.step.body === 'string') {
            text = replay.step.body;
          } else {
            data = replay.step.body ?? null;
            text = data === null ? '' : JSON.stringify(data);
            preParsedReplayObject = true;
          }
        } else {
          this._networkCallCount++;
          const live = await performLive();
          status = live.status;
          headers = live.headers;
          text = live.text;
        }
      } catch (err) {
        if (err instanceof CollectorTransportError) {
          throw err;
        }
        if (meta.signal?.aborted) {
          const abortErr = createAbortErrorFromSignal(
            meta.signal,
            err instanceof Error ? err.message : String(err)
          );
          throw new CollectorTransportError(
            `Request cancelled during ${meta.provider}/${meta.targetId}/${meta.endpointKey}: ${abortErr.message}`,
            {
              provider: meta.provider,
              targetId: meta.targetId,
              endpointKey: meta.endpointKey,
              retries,
              code: isTimeoutError(abortErr) ? 'TIMEOUT' : 'NETWORK_ERROR',
              cause: abortErr,
            }
          );
        }
        if (attempt < maxRetries && isRetryableError(err)) {
          retries++;
          await this.sleepAbortable(this.computeRetryDelayMs(attempt), meta.signal);
          continue;
        }
        const errorCode: CollectorTransportErrorCode = isTlsVerificationError(err)
          ? 'TLS_ERROR'
          : isTimeoutError(err)
            ? 'TIMEOUT'
            : 'NETWORK_ERROR';
        throw new CollectorTransportError(
          `Network error during ${meta.provider}/${meta.targetId}/${meta.endpointKey}: ${scrubSensitiveText(err instanceof Error ? err.message : String(err))}`,
          {
            provider: meta.provider,
            targetId: meta.targetId,
            endpointKey: meta.endpointKey,
            retries,
            code: errorCode,
            cause: err,
          }
        );
      }

      if (RETRYABLE_HTTP_STATUS.has(status) && attempt < maxRetries && !meta.signal?.aborted) {
        retries++;
        await this.sleepAbortable(this.computeRetryDelayMs(attempt, headers['retry-after']), meta.signal);
        continue;
      }

      if (status >= 200 && status < 300) {
        if (!preParsedReplayObject) {
          data = parseAndValidateSuccessBody(text, headers, status, responseFormat, {
            provider: meta.provider,
            targetId: meta.targetId,
            endpointKey: meta.endpointKey,
            retries,
          });
        }

        if (this.recordDir && !fromReplay && !meta.skipRecordReplay) {
          this.writeRecordFixture(
            meta.provider,
            meta.targetId,
            meta.endpointKey,
            status,
            headers,
            data ?? text,
            {
              url: meta.url,
              apiPath: meta.apiPath,
              sensitiveMetadataOnly: meta.sensitiveMetadataOnly,
            }
          );
        }
        return {
          status,
          ok: true,
          headers,
          text,
          data: (data as T) ?? null,
          retries,
          fromReplay,
        };
      }

      if (!preParsedReplayObject) {
        data = tryParseJson(text);
      }

      if (meta.optional && (status === 404 || status === 403 || status === 405)) {
        return {
          status,
          ok: false,
          headers,
          text,
          data: (data as T) ?? null,
          retries,
          fromReplay,
        };
      }

      throw new CollectorTransportError(
        `HTTP ${status} from ${meta.provider}/${meta.targetId}/${meta.endpointKey}: ${scrubSensitiveText(text.slice(0, 240))}`,
        {
          provider: meta.provider,
          targetId: meta.targetId,
          endpointKey: meta.endpointKey,
          retries,
          status,
          code: 'HTTP_ERROR',
        }
      );
    }

    throw new CollectorTransportError(
      `Exhausted retries (${maxRetries}) for ${meta.provider}/${meta.targetId}/${meta.endpointKey}`,
      {
        provider: meta.provider,
        targetId: meta.targetId,
        endpointKey: meta.endpointKey,
        retries,
        code: 'RETRY_EXHAUSTED',
      }
    );
  }

  /**
   * Executes a read-only HTTP(S) request with enterprise CA bundle support, proxy/NO_PROXY routing,
   * strict JSON validation, per-request timeout, cooperative AbortSignal cancellation, retries,
   * backoff + Retry-After, and sanitized record/replay.
   */
  async request<T = unknown>(req: TransportRequest): Promise<TransportResponse<T>> {
    const timeoutMs = req.timeoutMs ?? this.timeoutMs;
    const effectiveUrl = this.resolveUrl(req.url, {
      provider: req.provider,
      targetId: req.targetId,
      endpointKey: req.endpointKey,
    });

    // If URL origin was rewritten (e.g. to a local chaos test server or custom VPC endpoint),
    // update Host to match the rewritten target so TLS SNI / certificate verification matches cleanly.
    let effectiveHeaders = req.headers;
    if (effectiveUrl !== req.url && req.headers) {
      try {
        const origUrl = new URL(req.url);
        const newUrl = new URL(effectiveUrl);
        if (origUrl.host !== newUrl.host) {
          const cloned: Record<string, string> = {};
          for (const [k, v] of Object.entries(req.headers)) {
            if (k.toLowerCase() === 'host') {
              cloned['X-Original-Host'] = v;
              cloned[k] = newUrl.host;
            } else {
              cloned[k] = v;
            }
          }
          effectiveHeaders = cloned;
        }
      } catch {
        // Keep original headers if URL parsing fails
      }
    }

    return this.executeWithRetry<T>(
      {
        provider: req.provider,
        targetId: req.targetId,
        endpointKey: req.endpointKey,
        url: req.url,
        optional: req.optional,
        skipRecordReplay: req.skipRecordReplay,
        sensitiveMetadataOnly: req.sensitiveMetadataOnly,
        signal: req.signal,
        responseFormat: req.responseFormat,
        maxRetries: req.maxRetries,
      },
      async () => {
        if (this.customFetchFn) {
          const controller = new AbortController();
          if (req.signal?.aborted) {
            controller.abort(req.signal.reason);
          }
          const onParentAbort = () => controller.abort(req.signal?.reason);
          req.signal?.addEventListener('abort', onParentAbort, { once: true });
          const timer = setTimeout(
            () => controller.abort(new Error(`Request timeout after ${timeoutMs}ms`)),
            timeoutMs
          );
          if (typeof timer.unref === 'function') timer.unref();
          try {
            const resp = await this.customFetchFn(effectiveUrl, {
              method: req.method ?? 'GET',
              headers: effectiveHeaders,
              body: req.body,
              signal: controller.signal,
            });
            const headers: Record<string, string> = {};
            resp.headers.forEach((v, k) => {
              headers[k.toLowerCase()] = v;
            });
            const text = await resp.text();
            return { status: resp.status, headers, text };
          } finally {
            clearTimeout(timer);
            req.signal?.removeEventListener('abort', onParentAbort);
          }
        }

        const extraCaPems = this.resolveCaPems();
        return nodeHttpRequest({
          url: effectiveUrl,
          method: req.method ?? 'GET',
          headers: effectiveHeaders,
          body: req.body,
          timeoutMs,
          extraCaPems,
          rejectUnauthorized: this.rejectUnauthorized,
          proxyUrl: this.proxyUrl,
          noProxy: this.noProxy,
          signal: req.signal,
        });
      }
    );
  }

  /**
   * Executes a read-only Kubernetes API GET using `node:https` mTLS/Bearer auth,
   * sharing enterprise CA bundles, proxy awareness, strict JSON validation, retry, backoff,
   * cooperative cancellation, and sanitized offline record/replay pipeline.
   */
  async requestK8s<T = unknown>(req: K8sTransportRequest): Promise<TransportResponse<T>> {
    const timeoutMs = req.timeoutMs ?? this.timeoutMs;
    return this.executeWithRetry<T>(
      {
        provider: 'k8s',
        targetId: req.targetId,
        endpointKey: req.endpointKey,
        apiPath: req.apiPath,
        optional: req.optional,
        sensitiveMetadataOnly: req.sensitiveMetadataOnly,
        signal: req.signal,
        responseFormat: req.responseFormat ?? 'json',
        maxRetries: req.maxRetries,
      },
      async () => {
        if (!req.kubeConfig) {
          throw new Error('Kubernetes live request requires a resolved KubeClientConfig.');
        }
        const effectiveServer = this.resolveUrl(req.kubeConfig.server, {
          provider: 'k8s',
          targetId: req.targetId,
          endpointKey: req.endpointKey,
        });
        const effectiveConfig: KubeClientConfig =
          effectiveServer === req.kubeConfig.server
            ? req.kubeConfig
            : { ...req.kubeConfig, server: effectiveServer.replace(/\/+$/, '') };

        const extraCaPems = this.resolveCaPems();
        const res = await this.k8sGetFn(effectiveConfig, req.apiPath, {
          timeoutMs,
          extraCaPems: extraCaPems.length > 0 ? extraCaPems : undefined,
          proxyUrl: this.proxyUrl,
          noProxy: this.noProxy,
          signal: req.signal,
        });
        return { status: res.status, headers: res.headers, text: res.body };
      }
    );
  }

  /**
   * Convenience method for mid-pagination safe collection backed by this transport.
   */
  paginate<TItem, TCursor = string>(
    options: PaginateWithRetryOptions<TItem, TCursor>
  ): Promise<PaginateWithRetryResult<TItem>> {
    return paginateWithRetry(options);
  }
}
