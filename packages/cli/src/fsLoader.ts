import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import type { SourceInput } from '@shear/core';

export interface LoadBudgetOptions {
  /** Max bytes per individual raw file on disk (default 50 MiB, env SHEAR_MAX_FILE_BYTES). */
  maxFileBytes?: number;
  /** Max bytes after decompressing a single `.gz` file (default 100 MiB, env SHEAR_MAX_EXPANDED_BYTES). */
  maxExpandedBytes?: number;
  /** Max bytes read from stdin (default 50 MiB, env SHEAR_MAX_STDIN_BYTES). */
  maxStdinBytes?: number;
  /** Max cumulative bytes across all loaded inputs in one call (default 256 MiB, env SHEAR_MAX_TOTAL_BYTES). */
  maxTotalBytes?: number;
}

export const DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024;
export const DEFAULT_MAX_EXPANDED_BYTES = 100 * 1024 * 1024;
export const DEFAULT_MAX_STDIN_BYTES = 50 * 1024 * 1024;
export const DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024;

function parseEnvPositiveInt(envName: string, fallback: number): number {
  const raw = process.env[envName];
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

interface ResolvedByteBudget {
  maxFileBytes: number;
  maxExpandedBytes: number;
  maxStdinBytes: number;
  maxTotalBytes: number;
}

function resolveByteBudget(options?: LoadBudgetOptions): ResolvedByteBudget {
  const maxFileBytes =
    options?.maxFileBytes !== undefined && Number.isFinite(options.maxFileBytes) && options.maxFileBytes > 0
      ? Math.floor(options.maxFileBytes)
      : parseEnvPositiveInt('SHEAR_MAX_FILE_BYTES', DEFAULT_MAX_FILE_BYTES);
  const maxExpandedBytes =
    options?.maxExpandedBytes !== undefined &&
    Number.isFinite(options.maxExpandedBytes) &&
    options.maxExpandedBytes > 0
      ? Math.floor(options.maxExpandedBytes)
      : parseEnvPositiveInt('SHEAR_MAX_EXPANDED_BYTES', DEFAULT_MAX_EXPANDED_BYTES);
  const maxStdinBytes =
    options?.maxStdinBytes !== undefined && Number.isFinite(options.maxStdinBytes) && options.maxStdinBytes > 0
      ? Math.floor(options.maxStdinBytes)
      : parseEnvPositiveInt('SHEAR_MAX_STDIN_BYTES', DEFAULT_MAX_STDIN_BYTES);
  const maxTotalBytes =
    options?.maxTotalBytes !== undefined && Number.isFinite(options.maxTotalBytes) && options.maxTotalBytes > 0
      ? Math.floor(options.maxTotalBytes)
      : parseEnvPositiveInt('SHEAR_MAX_TOTAL_BYTES', DEFAULT_MAX_TOTAL_BYTES);
  return { maxFileBytes, maxExpandedBytes, maxStdinBytes, maxTotalBytes };
}

const VALID_EXTS = new Set(['.yaml', '.yml', '.json', '.tf', '.tfvars', '.tfstate', '.scip', '.csv', '.jsonl', '.ndjson']);
const SOURCE_CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rs']);
const ALLOWED_DOT_DIRS = new Set(['.github']);
const IGNORED_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', 'vendor', '.git']);
const IGNORED_SOURCE_DIRS = new Set([
  'node_modules',
  'dist',
  'build',
  'coverage',
  'vendor',
  '.git',
  '__tests__',
  'test',
  'tests',
  'spec',
  'specs',
  'mocks',
  '__mocks__',
  'testdata',
  'fixtures',
]);
const IGNORED_FILES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'tsconfig.base.json',
  'pnpm-lock.yaml',
  'yarn.lock',
]);

function gunzipBounded(raw: Buffer, filePath: string, maxExpandedBytes: number): Buffer {
  try {
    return zlib.gunzipSync(raw, { maxOutputLength: maxExpandedBytes });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ERR_BUFFER_TOO_LARGE' || err instanceof RangeError) {
      throw new Error(
        `Decompressed gzip file "${filePath}" exceeds maxExpandedBytes budget (${maxExpandedBytes} bytes).`
      );
    }
    throw err;
  }
}

function readTextOrGzip(
  filePath: string,
  budget: ResolvedByteBudget,
  statSize?: number
): { content: string; strippedGz: boolean; expandedBytes: number } {
  const fileSize = statSize ?? fs.statSync(filePath).size;
  if (fileSize > budget.maxFileBytes) {
    throw new Error(
      `Input file "${filePath}" (${fileSize} bytes) exceeds maxFileBytes budget (${budget.maxFileBytes} bytes).`
    );
  }
  if (/\.scip\.gz$/i.test(filePath)) {
    const raw = fs.readFileSync(filePath);
    const expanded = gunzipBounded(raw, filePath, budget.maxExpandedBytes);
    return { content: `base64:${expanded.toString('base64')}`, strippedGz: true, expandedBytes: expanded.length };
  }
  if (/\.scip$/i.test(filePath)) {
    const raw = fs.readFileSync(filePath);
    if (raw.length > budget.maxExpandedBytes) {
      throw new Error(
        `Input file "${filePath}" (${raw.length} bytes) exceeds maxExpandedBytes budget (${budget.maxExpandedBytes} bytes).`
      );
    }
    return { content: `base64:${raw.toString('base64')}`, strippedGz: false, expandedBytes: raw.length };
  }
  if (/\.gz$/i.test(filePath)) {
    const raw = fs.readFileSync(filePath);
    const expanded = gunzipBounded(raw, filePath, budget.maxExpandedBytes);
    return { content: expanded.toString('utf-8'), strippedGz: true, expandedBytes: expanded.length };
  }
  if (fileSize > budget.maxExpandedBytes) {
    throw new Error(
      `Input file "${filePath}" (${fileSize} bytes) exceeds maxExpandedBytes budget (${budget.maxExpandedBytes} bytes).`
    );
  }
  const content = fs.readFileSync(filePath, 'utf-8');
  return { content, strippedGz: false, expandedBytes: Buffer.byteLength(content, 'utf-8') };
}

function isSupportedFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (
    lower.endsWith('.yaml.gz') ||
    lower.endsWith('.yml.gz') ||
    lower.endsWith('.json.gz') ||
    lower.endsWith('.scip.gz') ||
    lower.endsWith('.csv.gz') ||
    lower.endsWith('.jsonl.gz') ||
    lower.endsWith('.ndjson.gz')
  ) {
    return true;
  }
  const ext = path.extname(lower);
  return VALID_EXTS.has(ext);
}

/**
 * Loads application source files (`*.ts`, `*.js`, `*.mjs`, `*.cjs`, `*.py`, `*.go`, `*.java`)
 * for KubeCut v3 7-Layer Call-Graph CVE Reachability (`--source-dir`), skipping vendor/build/test dirs.
 */
export function loadSourceCodeInputs(targets: string[], options?: LoadBudgetOptions): SourceInput[] {
  const budget = resolveByteBudget(options);
  const inputs: SourceInput[] = [];
  const visitedDirs = new Set<string>();
  const seenNames = new Set<string>();
  let totalBytes = 0;

  const visit = (targetPath: string, rootBase: string) => {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(targetPath);
    } catch {
      return;
    }
    if (stat.isDirectory()) {
      let real: string;
      try {
        real = fs.realpathSync(targetPath);
      } catch {
        return;
      }
      if (visitedDirs.has(real)) return;
      visitedDirs.add(real);
      for (const entry of fs.readdirSync(targetPath).sort()) {
        if (entry.startsWith('.') || IGNORED_SOURCE_DIRS.has(entry.toLowerCase())) continue;
        visit(path.join(targetPath, entry), rootBase);
      }
      return;
    }
    const lower = targetPath.toLowerCase();
    if (lower.endsWith('.d.ts')) return;
    const ext = path.extname(lower);
    if (!SOURCE_CODE_EXTS.has(ext)) return;
    if (stat.size > budget.maxFileBytes) {
      throw new Error(
        `Source file "${targetPath}" (${stat.size} bytes) exceeds maxFileBytes budget (${budget.maxFileBytes} bytes).`
      );
    }
    totalBytes += stat.size;
    if (totalBytes > budget.maxTotalBytes) {
      throw new Error(
        `Cumulative loaded source files (${totalBytes} bytes) exceed maxTotalBytes budget (${budget.maxTotalBytes} bytes).`
      );
    }
    let rel = path.relative(rootBase, targetPath).replace(/\\/g, '/') || path.basename(targetPath);
    if (seenNames.has(rel)) {
      rel = path.relative(process.cwd(), targetPath).replace(/\\/g, '/') || targetPath.replace(/\\/g, '/');
    }
    seenNames.add(rel);
    inputs.push({ filename: rel, content: fs.readFileSync(targetPath, 'utf-8') });
  };

  for (const t of targets) {
    const abs = path.resolve(t);
    if (!fs.existsSync(abs)) {
      throw new Error(`Source path not found: ${t}`);
    }
    const rootBase = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
    visit(abs, rootBase);
  }

  return inputs;
}

export function loadManifestInputs(targets: string[], options?: LoadBudgetOptions): SourceInput[] {
  const budget = resolveByteBudget(options);
  const inputs: SourceInput[] = [];
  const visitedDirs = new Set<string>();
  const seenNames = new Set<string>();
  let totalBytes = 0;

  const visit = (targetPath: string, rootBase: string) => {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(targetPath);
    } catch {
      return; // Skip broken symlinks or inaccessible entries cleanly
    }
    if (stat.isDirectory()) {
      let real: string;
      try {
        real = fs.realpathSync(targetPath);
      } catch {
        return;
      }
      if (visitedDirs.has(real)) return; // symlink loop protection
      visitedDirs.add(real);
      const entries = fs.readdirSync(targetPath).sort();
      for (const entry of entries) {
        if (IGNORED_DIRS.has(entry)) continue;
        if (entry.startsWith('.') && !ALLOWED_DOT_DIRS.has(entry)) continue;
        visit(path.join(targetPath, entry), rootBase);
      }
      return;
    }
    const base = path.basename(targetPath).toLowerCase();
    if (IGNORED_FILES.has(base)) return;
    if (!isSupportedFile(targetPath)) return;
    let rel = path.relative(rootBase, targetPath).replace(/\\/g, '/') || path.basename(targetPath);
    const { content, strippedGz, expandedBytes } = readTextOrGzip(targetPath, budget, stat.size);
    totalBytes += expandedBytes;
    if (totalBytes > budget.maxTotalBytes) {
      throw new Error(
        `Cumulative loaded manifests (${totalBytes} bytes) exceed maxTotalBytes budget (${budget.maxTotalBytes} bytes).`
      );
    }
    if (strippedGz) {
      rel = rel.replace(/\.gz$/i, '');
    }
    if (seenNames.has(rel)) {
      rel = (path.relative(process.cwd(), targetPath).replace(/\\/g, '/') || targetPath.replace(/\\/g, '/')).replace(
        /\.gz$/i,
        ''
      );
    }
    seenNames.add(rel);
    inputs.push({
      filename: rel,
      content,
    });
  };

  for (const t of targets) {
    if (t === '-') continue;
    const abs = path.resolve(t);
    if (!fs.existsSync(abs)) {
      throw new Error(`Path not found: ${t}`);
    }
    const rootBase = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
    visit(abs, rootBase);
  }

  return inputs;
}

export async function readStdinUtf8Bounded(
  stream: AsyncIterable<string | Buffer> = process.stdin,
  maxStdinBytes = parseEnvPositiveInt('SHEAR_MAX_STDIN_BYTES', DEFAULT_MAX_STDIN_BYTES)
): Promise<string> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of stream) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf-8') : chunk;
    totalBytes += buf.length;
    if (totalBytes > maxStdinBytes) {
      throw new Error(
        `Stdin input exceeded maxStdinBytes budget (${maxStdinBytes} bytes).`
      );
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks, totalBytes).toString('utf-8');
}

export async function loadManifestInputsWithStdin(
  targets: string[],
  options?: LoadBudgetOptions
): Promise<SourceInput[]> {
  const budget = resolveByteBudget(options);
  const hasStdin = targets.includes('-');
  const fileTargets = targets.filter((t) => t !== '-');
  const inputs = loadManifestInputs(fileTargets, options);

  if (hasStdin) {
    const content = await readStdinUtf8Bounded(process.stdin, budget.maxStdinBytes);
    const trimmed = content.trim();
    if (trimmed.length > 0) {
      const isJson = trimmed.startsWith('{') || trimmed.startsWith('[');
      inputs.push({
        filename: isJson ? 'stdin.json' : 'stdin.yaml',
        content,
      });
    }
  }

  return inputs;
}
