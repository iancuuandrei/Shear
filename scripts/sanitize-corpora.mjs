#!/usr/bin/env node
/**
 * Shear Deterministic Corpus Secret Sanitizer & Secret Hygiene Scanner
 *
 * Ensures upstream security benchmark corpora (TerraGoat, Stratus Red Team, Checkov,
 * AzureGoat, GCPGoat, Juice Shop, Argo Workflows, Bank of Anthos, OTel Helm, etc.)
 * NEVER commit live-looking private keys, cloud access keys, API tokens, or hardcoded
 * DB credentials into the repository.
 *
 * Usage:
 *   node scripts/sanitize-corpora.mjs --scan [dir]       # Scan dir (default: benchmarks/corpora), exit 1 on hit
 *   node scripts/sanitize-corpora.mjs --sanitize [dir]   # Deterministically sanitize text + .gz files & verify 0 hits
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

// Construct patterns dynamically so this sanitizer script does not self-trigger secret scanners.
const PEM_BEGIN_RE = new RegExp(
  '-----' + 'BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY' + '-----[\\s\\S]*?-----' + 'END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY' + '-----',
  'g'
);
const PEM_HEADER_RE = new RegExp(
  '-----' + 'BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY' + '-----',
  'g'
);
const AWS_ACCESS_KEY_RE = new RegExp('\\b(?:' + 'AK' + 'IA|' + 'AS' + 'IA)[0-9A-Z]{16}\\b', 'g');
const GITHUB_TOKEN_RE = new RegExp('\\bgh' + '[pousr]_[A-Za-z0-9]{20,}\\b', 'g');
const STRIPE_LIVE_RE = new RegExp('\\bsk_' + 'live_[0-9A-Za-z]{16,}\\b', 'g');
const SLACK_TOKEN_RE = new RegExp('\\bxox' + '[baprs]-[0-9A-Za-z-]{10,}\\b', 'g');
const DB_URI_CRED_RE =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp):\/\/)([^:/@\s"'`]+):([^@\s"'`]+)@/gi;

export const SECRET_PATTERNS = [
  { id: 'pem-private-key', regex: PEM_HEADER_RE },
  { id: 'aws-access-key', regex: AWS_ACCESS_KEY_RE },
  { id: 'github-token', regex: GITHUB_TOKEN_RE },
  { id: 'stripe-live-key', regex: STRIPE_LIVE_RE },
  { id: 'slack-token', regex: SLACK_TOKEN_RE },
  {
    id: 'db-uri-credentials',
    regex: DB_URI_CRED_RE,
    filterMatch(match) {
      const password = match[3] ?? '';
      // Allow template/env interpolations and explicit placeholders
      if (
        /^\$\{[^}]+\}$/.test(password) ||
        /^\$[A-Z0-9_]+$/.test(password) ||
        /^\{\{[^}]+\}\}$/.test(password) ||
        /^(?:REDACTED_PLACEHOLDER|PLACEHOLDER|CHANGEME|<[^>]+>)$/i.test(password)
      ) {
        return false;
      }
      return true;
    },
  },
];

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.pdf',
  '.wasm',
  '.rl',
  '.woff',
  '.woff2',
  '.ttf',
  '.zip',
  '.tar',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
]);

/**
 * Deterministically scrubs high-risk secret literals from a fetched corpus file while preserving
 * all Kubernetes, Terraform, IAM, Mesh, and Call-Graph security structure needed for benchmarks.
 */
export function sanitizeCorpusContent(relPath, content) {
  if (typeof content !== 'string' || content.length === 0) return content;
  const norm = String(relPath ?? '').replace(/\\/g, '/').toLowerCase();
  let out = content;

  // 1. Scrub all PEM private key blocks everywhere
  out = out.replace(PEM_BEGIN_RE, 'REDACTED_BENCHMARK_PRIVATE_KEY_PLACEHOLDER');
  out = out.replace(PEM_HEADER_RE, 'REDACTED_BENCHMARK_PRIVATE_KEY_PLACEHOLDER');

  // 2. Scrub cloud/API token patterns everywhere
  out = out.replace(AWS_ACCESS_KEY_RE, 'REDACTED_AWS_KEY_ID');
  out = out.replace(GITHUB_TOKEN_RE, 'REDACTED_GITHUB_TOKEN');
  out = out.replace(STRIPE_LIVE_RE, 'REDACTED_STRIPE_KEY');
  out = out.replace(SLACK_TOKEN_RE, 'REDACTED_SLACK_TOKEN');

  // 3. Parameterize non-interpolated DB URI credentials (Bank of Anthos, TerraGoat, OTel Helm, etc.)
  out = out.replace(DB_URI_CRED_RE, (full, scheme, user, pass) => {
    if (
      /^\$\{[^}]+\}$/.test(pass) ||
      /^\$[A-Z0-9_]+$/.test(pass) ||
      /^\{\{[^}]+\}\}$/.test(pass) ||
      /^(?:REDACTED_PLACEHOLDER|PLACEHOLDER)$/i.test(pass)
    ) {
      return full;
    }
    return `${scheme}${user}:\${DB_PASSWORD}@`;
  });

  // 4. Corpus-specific deterministic redactions matching Shear's curated corpus conventions
  if (norm.endsWith('juice-shop/lib/insecurity.ts') || norm.endsWith('/insecurity.ts')) {
    out = out.replace(
      /(export\s+const\s+privateKey\s*=\s*)['"`][^'"`]+['"`]/g,
      "$1'REDACTED_BENCHMARK_PRIVATE_KEY_PLACEHOLDER'"
    );
  }

  if (norm.endsWith('argo-workflows.yaml')) {
    out = out.replace(/(\bclientSecret:\s*)([^\s#\n]+)/g, '$1REDACTED_PLACEHOLDER');
    out = out.replace(/(\bkey\.pem:\s*)([^\s#\n]+)/g, '$1REDACTED_BENCHMARK_KEY_PLACEHOLDER');
    out = out.replace(/(\bpass:\s*)([^\s#\n]+)/g, '$1REDACTED_PLACEHOLDER');
    out = out.replace(/(\bsecretkey:\s*)([^\s#\n]+)/g, '$1REDACTED_PLACEHOLDER');
    out = out.replace(/(http:\/\/httpbin:9100\/base64\/)([A-Za-z0-9+/=]+)/g, '$1REDACTED');
  }

  if (norm.endsWith('.tf') || norm.endsWith('.tfvars')) {
    out = out.replace(
      /(export\s+(?:DB_PASSWORD|API_TOKEN|SECRET_KEY|AWS_SECRET_ACCESS_KEY)=)([^\s\n"'`;]+)/g,
      '$1REDACTED_PLACEHOLDER'
    );
    out = out.replace(
      /(\b(?:aws_secret_access_key|secret_key|client_secret)\s*=\s*)"(?!REDACTED_|var\.)[^"\n]{16,}"/gi,
      '$1"REDACTED_PLACEHOLDER"'
    );
  }

  return out;
}

/**
 * Scans a single text string for secret patterns. Returns metadata-only matches
 * (relPath, rule, line, matchLength) and NEVER includes matched secret text.
 */
export function scanContentForSecrets(relPath, content) {
  if (typeof content !== 'string' || content.length === 0) return [];
  const findings = [];
  for (const pat of SECRET_PATTERNS) {
    const re = new RegExp(pat.regex.source, pat.regex.flags);
    let m;
    while ((m = re.exec(content)) !== null) {
      if (pat.filterMatch && !pat.filterMatch(m)) {
        continue;
      }
      const line = content.slice(0, m.index).split('\n').length;
      findings.push({
        relPath: String(relPath).replace(/\\/g, '/'),
        rule: pat.id,
        line,
        matchLength: m[0].length,
      });
      if (m.index === re.lastIndex) re.lastIndex++;
    }
  }
  return findings;
}

function isSkippableBinary(filePath) {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.gz')) return false;
  return BINARY_EXTENSIONS.has(path.extname(lower));
}

/**
 * Recursively scans a directory for any secret literals (including inside `.gz` text corpora).
 */
export function scanDirectoryForSecrets(rootDir, options = {}) {
  const includeGzip = options.includeGzip !== false;
  const absRoot = path.resolve(rootDir);
  const findings = [];
  if (!fs.existsSync(absRoot)) return findings;

  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (ent.name === '.git' || ent.name === 'node_modules') continue;
        walk(full);
        continue;
      }
      if (isSkippableBinary(full)) continue;
      const rel = path.relative(absRoot, full).replace(/\\/g, '/');
      if (full.toLowerCase().endsWith('.gz')) {
        if (!includeGzip) continue;
        try {
          const text = zlib.gunzipSync(fs.readFileSync(full)).toString('utf-8');
          findings.push(...scanContentForSecrets(rel, text));
        } catch {
          // ignore non-gzip files
        }
        continue;
      }
      const text = fs.readFileSync(full, 'utf-8');
      findings.push(...scanContentForSecrets(rel, text));
    }
  };
  walk(absRoot);
  return findings;
}

function replacePathAtomically(stagingPath, targetPath) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const existed = fs.existsSync(targetPath);
  if (!existed) {
    fs.renameSync(stagingPath, targetPath);
    return;
  }
  const backupPath = `${targetPath}.bak.${process.pid}.${Date.now()}.${crypto.randomBytes(3).toString('hex')}`;
  fs.renameSync(targetPath, backupPath);
  try {
    fs.renameSync(stagingPath, targetPath);
    fs.rmSync(backupPath, { recursive: true, force: true });
  } catch (err) {
    try {
      if (!fs.existsSync(targetPath) && fs.existsSync(backupPath)) {
        fs.renameSync(backupPath, targetPath);
      }
    } catch {
      // preserve original error
    }
    throw err;
  }
}

/**
 * Scans a staged corpus directory to guarantee ZERO secret hits before atomically swapping
 * every staged subdirectory and file into `targetRoot`.
 */
export function publishStagedCorpusDir(stagingRoot, targetRoot, options = {}) {
  const absStaging = path.resolve(stagingRoot);
  const absTarget = path.resolve(targetRoot);
  const findings = scanDirectoryForSecrets(absStaging, { includeGzip: true });
  if (findings.length > 0) {
    const preview = findings
      .slice(0, 10)
      .map((f) => `${f.relPath}:${f.line} [${f.rule}]`)
      .join(', ');
    throw new Error(
      `CORPUS SANITIZATION FAILED: Refusing to publish ${findings.length} secret hit(s) from staging directory: ${preview}`
    );
  }

  fs.mkdirSync(absTarget, { recursive: true });
  const subdirs = options.subdirs ?? [];
  const files = options.files ?? [];

  for (const relDir of subdirs) {
    const src = path.join(absStaging, relDir);
    if (!fs.existsSync(src)) continue;
    const dst = path.join(absTarget, relDir);
    replacePathAtomically(src, dst);
  }
  for (const relFile of files) {
    const src = path.join(absStaging, relFile);
    if (!fs.existsSync(src)) continue;
    const dst = path.join(absTarget, relFile);
    replacePathAtomically(src, dst);
  }
}

/**
 * Sanitizes all text and `.gz` text files in a directory in place using temp-file swaps,
 * then re-scans and throws if any secret pattern remains.
 */
export function sanitizeDirectoryInPlace(rootDir) {
  const absRoot = path.resolve(rootDir);
  let filesModified = 0;
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (ent.name === '.git' || ent.name === 'node_modules') continue;
        walk(full);
        continue;
      }
      if (isSkippableBinary(full)) continue;
      const rel = path.relative(absRoot, full).replace(/\\/g, '/');
      if (full.toLowerCase().endsWith('.gz')) {
        try {
          const orig = zlib.gunzipSync(fs.readFileSync(full)).toString('utf-8');
          const clean = sanitizeCorpusContent(rel, orig);
          if (clean !== orig) {
            const tmp = `${full}.tmp.${process.pid}.${crypto.randomBytes(3).toString('hex')}`;
            fs.writeFileSync(tmp, zlib.gzipSync(Buffer.from(clean, 'utf-8'), { level: 9 }));
            replacePathAtomically(tmp, full);
            filesModified++;
          }
        } catch {
          // ignore non-gzip
        }
        continue;
      }
      const orig = fs.readFileSync(full, 'utf-8');
      const clean = sanitizeCorpusContent(rel, orig);
      if (clean !== orig) {
        const tmp = `${full}.tmp.${process.pid}.${crypto.randomBytes(3).toString('hex')}`;
        fs.writeFileSync(tmp, clean, 'utf-8');
        replacePathAtomically(tmp, full);
        filesModified++;
      }
    }
  };
  walk(absRoot);
  const remaining = scanDirectoryForSecrets(absRoot, { includeGzip: true });
  return { filesModified, remaining };
}

// Standalone CLI execution
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const mode = args.includes('--sanitize') ? 'sanitize' : 'scan';
  const includeGzip = !args.includes('--no-gzip');
  const targetArg = args.find((a) => !a.startsWith('-')) ?? 'benchmarks/corpora';
  const targetDir = path.resolve(targetArg);

  if (mode === 'sanitize') {
    const { filesModified, remaining } = sanitizeDirectoryInPlace(targetDir);
    console.log(`Sanitized ${targetDir}: ${filesModified} file(s) modified, ${remaining.length} secret hit(s) remaining.`);
    if (remaining.length > 0) {
      for (const f of remaining.slice(0, 20)) {
        console.error(`  [SECRET] ${f.relPath}:${f.line} (${f.rule})`);
      }
      process.exit(1);
    }
  } else {
    const findings = scanDirectoryForSecrets(targetDir, { includeGzip });
    if (findings.length > 0) {
      console.error(`Secret hygiene scan FAILED on ${targetDir}: ${findings.length} hit(s):`);
      for (const f of findings.slice(0, 20)) {
        console.error(`  [SECRET] ${f.relPath}:${f.line} (${f.rule})`);
      }
      process.exit(1);
    }
    console.log(`Secret hygiene scan PASSED on ${targetDir}: 0 secret hits.`);
  }
}
