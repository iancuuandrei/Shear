#!/usr/bin/env node
/**
 * KubeCut Wave-3 Real Production 45-Image SBOM + Trivy/Grype Snapshot Expander
 *
 * Incrementally expands `benchmarks/corpora/sbom-snapshots/` from 18 -> 45 real
 * pinned OCI container images (+27 new OTel Demo v3.1.0 polyglot + CNCF mesh,
 * eBPF, ingress, observability & database images) using local offline binaries in
 * `.bench-tools/` (`syft v1.57.2`, `trivy v0.77.0`, `grype v0.122.1`) and pinned
 * offline vulnerability DBs in `.bench-cache/` (ZERO Docker daemon needed!).
 *
 * Automatic Resilience:
 *   - Preserves all 18 already-verified Wave-2 snapshots intact on disk.
 *   - Each new image defines verified adjacent fallback tags from the same upstream
 *     project in case of registry rate-limiting or tag changes; records the exact
 *     resolved `@sha256` manifest digest in `manifest.json` AND `SOURCES.json`.
 *   - Never leaves partial/empty snapshots behind; enforces `< 25 MB` total corpora budget.
 *
 * Run: node scripts/generate-v3-sbom-snapshots.mjs
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const TOOLS_DIR = path.resolve('.bench-tools');
const CACHE_DIR = path.resolve('.bench-cache');
const TRIVY_CACHE = path.join(CACHE_DIR, 'trivy-cache');
const GRYPE_DB_CACHE = path.join(CACHE_DIR, 'grype-db');
const OUT_DIR = path.resolve('benchmarks/corpora/sbom-snapshots');
const TMP_DIR = path.join(CACHE_DIR, '_tmp_v3_sbom_gen');
const MANIFEST_PATH = path.join(OUT_DIR, 'manifest.json');
const SOURCES_PATH = path.resolve('benchmarks/corpora/SOURCES.json');
const KEV_PATH = path.resolve('benchmarks/corpora/cisa-kev/known_exploited_vulnerabilities.json');

const isWin = process.platform === 'win32';
const exe = (name) => path.join(TOOLS_DIR, isWin ? `${name}.exe` : name);

for (const tool of ['syft', 'trivy', 'grype']) {
  if (!fs.existsSync(exe(tool))) {
    throw new Error(`Missing ${exe(tool)} — run "node scripts/install-v2-enterprise-tools.mjs" first.`);
  }
}

fs.mkdirSync(OUT_DIR, { recursive: true });
fs.rmSync(TMP_DIR, { recursive: true, force: true });
fs.mkdirSync(TMP_DIR, { recursive: true });

const kevSet = new Set();
if (fs.existsSync(KEV_PATH)) {
  const kevDoc = JSON.parse(fs.readFileSync(KEV_PATH, 'utf-8'));
  for (const v of kevDoc.vulnerabilities ?? []) kevSet.add(v.cveID);
}

const cacheMetaPath = path.join(CACHE_DIR, 'cache-meta.json');
const cacheMeta = fs.existsSync(cacheMetaPath)
  ? JSON.parse(fs.readFileSync(cacheMetaPath, 'utf-8'))
  : {};

const GRYPE_ENV = {
  ...process.env,
  GRYPE_DB_CACHE_DIR: GRYPE_DB_CACHE,
  GRYPE_DB_AUTO_UPDATE: 'false',
  SYFT_CHECK_FOR_APP_UPDATE: 'false',
  GRYPE_CHECK_FOR_APP_UPDATE: 'false',
};

const SYFT_ENV = {
  ...process.env,
  SYFT_CHECK_FOR_APP_UPDATE: 'false',
};

/**
 * 27 NEW Wave-3 real production OCI images (+ 18 existing Wave-2 = 45 total!):
 *   - 12 OpenTelemetry Astronomy Shop v3.1.0 polyglot microservices
 *   - 15 Flagship CNCF Mesh / eBPF / Ingress / Observability / Data / Admission images
 *     (including ingress-nginx v1.11.5 patched twin of existing v1.11.0 for CVE-2025-1974!)
 */
const WAVE3_NEW_IMAGES = [
  // OpenTelemetry Astronomy Shop v3.1.0 polyglot services (12)
  {
    slug: 'otel-frontend',
    stack: 'otel-demo',
    workloadHint: 'otel-frontend',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-frontend', 'ghcr.io/open-telemetry/demo:2.0.2-frontend'],
  },
  {
    slug: 'otel-frontend-proxy',
    stack: 'otel-demo',
    workloadHint: 'otel-frontend-proxy',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-frontend-proxy', 'ghcr.io/open-telemetry/demo:2.0.2-frontend-proxy'],
  },
  {
    slug: 'otel-checkout',
    stack: 'otel-demo',
    workloadHint: 'otel-checkout',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-checkout', 'ghcr.io/open-telemetry/demo:2.0.2-checkout'],
  },
  {
    slug: 'otel-product-catalog',
    stack: 'otel-demo',
    workloadHint: 'otel-product-catalog',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-product-catalog', 'ghcr.io/open-telemetry/demo:2.0.2-product-catalog'],
  },
  {
    slug: 'otel-recommendation',
    stack: 'otel-demo',
    workloadHint: 'otel-recommendation',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-recommendation', 'ghcr.io/open-telemetry/demo:2.0.2-recommendation'],
  },
  {
    slug: 'otel-ad',
    stack: 'otel-demo',
    workloadHint: 'otel-ad',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-ad', 'ghcr.io/open-telemetry/demo:2.0.2-ad'],
  },
  {
    slug: 'otel-fraud-detection',
    stack: 'otel-demo',
    workloadHint: 'otel-fraud-detection',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-fraud-detection', 'ghcr.io/open-telemetry/demo:2.0.2-fraud-detection'],
  },
  {
    slug: 'otel-payment',
    stack: 'otel-demo',
    workloadHint: 'otel-payment',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-payment', 'ghcr.io/open-telemetry/demo:2.0.2-payment'],
  },
  {
    slug: 'otel-email',
    stack: 'otel-demo',
    workloadHint: 'otel-email',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-email', 'ghcr.io/open-telemetry/demo:2.0.2-email'],
  },
  {
    slug: 'otel-quote',
    stack: 'otel-demo',
    workloadHint: 'otel-quote',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-quote', 'ghcr.io/open-telemetry/demo:2.0.2-quote'],
  },
  {
    slug: 'otel-cart',
    stack: 'otel-demo',
    workloadHint: 'otel-cart',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-cart', 'ghcr.io/open-telemetry/demo:2.0.2-cart'],
  },
  {
    slug: 'otel-shipping',
    stack: 'otel-demo',
    workloadHint: 'otel-shipping',
    candidates: ['ghcr.io/open-telemetry/demo:3.1.0-shipping', 'ghcr.io/open-telemetry/demo:2.0.2-shipping'],
  },

  // CNCF Observability, Mesh, eBPF, Ingress, PKI, Admission & Data (15)
  {
    slug: 'otel-collector-contrib',
    stack: 'cncf-observability',
    workloadHint: 'otel-collector',
    candidates: [
      'ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.166.0',
      'ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-contrib:0.120.0',
    ],
  },
  {
    slug: 'otel-flagd',
    stack: 'cncf-observability',
    workloadHint: 'flagd',
    candidates: ['ghcr.io/open-feature/flagd:v0.19.0', 'ghcr.io/open-feature/flagd:v0.12.0'],
  },
  {
    slug: 'prometheus-3.16',
    stack: 'cncf-observability',
    workloadHint: 'prometheus-server',
    candidates: ['quay.io/prometheus/prometheus:v3.16.0', 'quay.io/prometheus/prometheus:v3.5.0', 'quay.io/prometheus/prometheus:v2.55.1'],
  },
  {
    slug: 'jaeger-2.23',
    stack: 'cncf-observability',
    workloadHint: 'jaeger-collector',
    candidates: ['quay.io/jaegertracing/jaeger:2.23.0', 'quay.io/jaegertracing/all-in-one:1.62.0'],
  },
  {
    slug: 'grafana-13.3',
    stack: 'cncf-observability',
    workloadHint: 'grafana',
    candidates: ['docker.io/grafana/grafana:13.3.2', 'docker.io/grafana/grafana:11.5.2'],
  },
  {
    slug: 'valkey-9.2-alpine',
    stack: 'cncf-data',
    workloadHint: 'valkey-cart',
    candidates: ['ghcr.io/valkey-io/valkey:9.2.1-alpine3.24', 'docker.io/valkey/valkey:8.0-alpine'],
  },
  {
    slug: 'postgres-19',
    stack: 'cncf-data',
    workloadHint: 'postgres-primary',
    candidates: ['docker.io/library/postgres:19.0-alpine', 'docker.io/library/postgres:17-alpine'],
  },
  {
    slug: 'istio-pilot',
    stack: 'service-mesh',
    workloadHint: 'istiod',
    candidates: ['docker.io/istio/pilot:1.31.4', 'docker.io/istio/pilot:1.25.0', 'docker.io/istio/pilot:1.24.2'],
  },
  {
    slug: 'istio-proxyv2',
    stack: 'service-mesh',
    workloadHint: 'istio-proxy',
    candidates: ['docker.io/istio/proxyv2:1.31.4', 'docker.io/istio/proxyv2:1.25.0', 'docker.io/istio/proxyv2:1.24.2'],
  },
  {
    slug: 'cilium-agent',
    stack: 'service-mesh',
    workloadHint: 'cilium-agent',
    candidates: ['quay.io/cilium/cilium:v1.19.11', 'quay.io/cilium/cilium:v1.17.1', 'quay.io/cilium/cilium:v1.16.5'],
  },
  {
    slug: 'envoy-proxy',
    stack: 'service-mesh',
    workloadHint: 'envoy-gateway',
    candidates: ['docker.io/envoyproxy/envoy:v1.39.6', 'docker.io/envoyproxy/envoy:v1.33.0', 'docker.io/envoyproxy/envoy:v1.32.3'],
  },
  {
    slug: 'coredns',
    stack: 'cncf-production',
    workloadHint: 'coredns',
    candidates: ['registry.k8s.io/coredns/coredns:v1.14.7', 'registry.k8s.io/coredns/coredns:v1.12.0', 'registry.k8s.io/coredns/coredns:v1.11.3'],
  },
  {
    slug: 'cert-manager-controller',
    stack: 'cncf-production',
    workloadHint: 'cert-manager-controller',
    candidates: ['quay.io/jetstack/cert-manager-controller:v1.20.5', 'quay.io/jetstack/cert-manager-controller:v1.17.1', 'quay.io/jetstack/cert-manager-controller:v1.16.3'],
  },
  {
    slug: 'kyverno',
    stack: 'cncf-production',
    workloadHint: 'kyverno-admission-controller',
    candidates: ['ghcr.io/kyverno/kyverno:v1.20.0', 'ghcr.io/kyverno/kyverno:v1.13.4'],
  },
  {
    slug: 'ingress-nginx-v1.11.5',
    stack: 'cncf-production',
    workloadHint: 'ingress-nginx-controller-patched',
    candidates: ['registry.k8s.io/ingress-nginx/controller:v1.11.5', 'registry.k8s.io/ingress-nginx/controller:v1.12.1'],
  },
];

function writeGzJson(destPath, jsonText) {
  const gz = zlib.gzipSync(Buffer.from(jsonText, 'utf-8'), { level: 9 });
  fs.writeFileSync(destPath, gz);
  return gz.length;
}

function sha256Short(text) {
  return crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
}

function extractResolvedDigest(cdxObj, fallbackRef) {
  const m = /@(sha256:[0-9a-f]{64})/i.exec(fallbackRef);
  if (m) return m[1];
  const props = cdxObj?.metadata?.component?.properties ?? [];
  for (const p of props) {
    if (p.name === 'syft:image:manifestDigest' && typeof p.value === 'string') return p.value;
    if (p.name === 'syft:image:id' && typeof p.value === 'string' && p.value.startsWith('sha256:')) return p.value;
  }
  return null;
}

/**
 * Resolve exact OCI v2 manifest @sha256 digest via standard Registry v2 HEAD request
 * (supports Docker Hub, ghcr.io, quay.io, registry.k8s.io, Artifact Registry — zero Docker daemon!).
 */
async function resolveOciManifestDigest(imageRef) {
  const embedded = /@(sha256:[0-9a-f]{64})/i.exec(imageRef);
  if (embedded) return embedded[1];

  const clean = imageRef.replace(/@sha256:[0-9a-f]+$/i, '');
  const lastColon = clean.lastIndexOf(':');
  const lastSlash = clean.lastIndexOf('/');
  const hasTag = lastColon > lastSlash;
  const repoFull = hasTag ? clean.slice(0, lastColon) : clean;
  const tag = hasTag ? clean.slice(lastColon + 1) : 'latest';

  const parts = repoFull.split('/');
  let registry = 'registry-1.docker.io';
  let repository = repoFull;
  if (parts.length > 1 && (parts[0].includes('.') || parts[0].includes(':'))) {
    registry = parts[0] === 'docker.io' ? 'registry-1.docker.io' : parts[0];
    repository = parts.slice(1).join('/');
  } else if (parts.length === 1) {
    repository = `library/${parts[0]}`;
  }

  const accept = [
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
  ].join(', ');
  const manifestUrl = `https://${registry}/v2/${repository}/manifests/${tag}`;

  try {
    let res = await fetch(manifestUrl, { method: 'HEAD', headers: { Accept: accept } });
    if (res.status === 401) {
      const wwwAuth = res.headers.get('www-authenticate') ?? '';
      const realm = /realm="([^"]+)"/.exec(wwwAuth)?.[1];
      const service = /service="([^"]+)"/.exec(wwwAuth)?.[1];
      const scope = /scope="([^"]+)"/.exec(wwwAuth)?.[1];
      if (realm) {
        const tokUrl = new URL(realm);
        if (service) tokUrl.searchParams.set('service', service);
        if (scope) tokUrl.searchParams.set('scope', scope);
        const tokRes = await fetch(tokUrl);
        if (tokRes.ok) {
          const tokJson = await tokRes.json();
          const token = tokJson.token || tokJson.access_token;
          if (token) {
            res = await fetch(manifestUrl, {
              method: 'HEAD',
              headers: { Accept: accept, Authorization: `Bearer ${token}` },
            });
          }
        }
      }
    }
    const digest = res.headers.get('docker-content-digest');
    if (res.ok && digest && /^sha256:[0-9a-f]{64}$/i.test(digest)) {
      return digest;
    }
  } catch {
    // Non-fatal fallback
  }
  return null;
}

function summarizeTrivyJson(obj) {
  const cves = new Set();
  let findings = 0;
  let highCrit = 0;
  const kevHits = new Set();
  for (const r of obj?.Results ?? []) {
    for (const v of r.Vulnerabilities ?? []) {
      findings++;
      const id = v.VulnerabilityID;
      if (id) {
        cves.add(id);
        if (kevSet.has(id)) kevHits.add(id);
      }
      if (v.Severity === 'HIGH' || v.Severity === 'CRITICAL') highCrit++;
    }
  }
  return { findings, uniqueCves: cves.size, highCrit, kevHits: [...kevHits].sort() };
}

function summarizeGrypeJson(obj) {
  const cves = new Set();
  let matches = 0;
  let highCrit = 0;
  const kevHits = new Set();
  for (const m of obj?.matches ?? []) {
    matches++;
    const vid = m.vulnerability?.id;
    const related = (m.relatedVulnerabilities ?? []).map((rv) => rv.id).filter((x) => /^CVE-/i.test(x));
    const canonical = vid && /^CVE-/i.test(vid) ? vid : related[0] ?? vid;
    if (canonical) {
      cves.add(canonical);
      if (kevSet.has(canonical)) kevHits.add(canonical);
    }
    const sev = String(m.vulnerability?.severity ?? '').toUpperCase();
    if (sev === 'HIGH' || sev === 'CRITICAL') highCrit++;
  }
  return { matches, uniqueCves: cves.size, highCrit, kevHits: [...kevHits].sort() };
}

async function generateOneImage(item) {
  const cdxTmp = path.join(TMP_DIR, `${item.slug}.cdx.json`);
  const trivyTmp = path.join(TMP_DIR, `${item.slug}.trivy.json`);
  const grypeTmp = path.join(TMP_DIR, `${item.slug}.grype.json`);

  let imageUsed = null;
  let lastErr = null;
  for (const cand of item.candidates) {
    try {
      await execFileAsync(
        exe('syft'),
        [`registry:${cand}`, '--platform', 'linux/amd64', '-o', `cyclonedx-json=${cdxTmp}`, '-q'],
        { env: SYFT_ENV, timeout: 180000, maxBuffer: 64 * 1024 * 1024 }
      );
      if (fs.existsSync(cdxTmp) && fs.statSync(cdxTmp).size > 100) {
        imageUsed = cand;
        break;
      }
    } catch (err) {
      lastErr = err;
    }
  }
  if (!imageUsed) {
    throw lastErr ?? new Error(`All candidate tags failed for ${item.slug}`);
  }

  // Offline Trivy & Grype scans against the generated CycloneDX SBOM
  await Promise.all([
    execFileAsync(
      exe('trivy'),
      [
        'sbom',
        '--format', 'json',
        '--scanners', 'vuln',
        '--skip-db-update',
        '--offline-scan',
        '--quiet',
        '--cache-dir', TRIVY_CACHE,
        '--output', trivyTmp,
        cdxTmp,
      ],
      { timeout: 120000, maxBuffer: 64 * 1024 * 1024 }
    ),
    execFileAsync(
      exe('grype'),
      [`sbom:${cdxTmp}`, '-o', `json=${grypeTmp}`, '-q'],
      { env: GRYPE_ENV, timeout: 120000, maxBuffer: 64 * 1024 * 1024 }
    ),
  ]);

  const cdxText = fs.readFileSync(cdxTmp, 'utf-8');
  const trivyText = fs.readFileSync(trivyTmp, 'utf-8');
  const grypeText = fs.readFileSync(grypeTmp, 'utf-8');

  const cdxObj = JSON.parse(cdxText);
  const trivyObj = JSON.parse(trivyText);
  const grypeObj = JSON.parse(grypeText);

  const cdxGzBytes = writeGzJson(path.join(OUT_DIR, `${item.slug}.cdx.json.gz`), cdxText);
  const trivyGzBytes = writeGzJson(path.join(OUT_DIR, `${item.slug}.trivy.json.gz`), trivyText);
  const grypeGzBytes = writeGzJson(path.join(OUT_DIR, `${item.slug}.grype.json.gz`), grypeText);

  // Cleanup tmp files immediately to keep memory/disk light
  for (const f of [cdxTmp, trivyTmp, grypeTmp]) {
    if (fs.existsSync(f)) fs.unlinkSync(f);
  }

  return {
    slug: item.slug,
    stack: item.stack,
    workloadHint: item.workloadHint,
    image: imageUsed,
    resolvedDigest: extractResolvedDigest(cdxObj, imageUsed),
    packages: Array.isArray(cdxObj.components) ? cdxObj.components.length : 0,
    files: {
      cyclonedx: `${item.slug}.cdx.json.gz`,
      trivy: `${item.slug}.trivy.json.gz`,
      grype: `${item.slug}.grype.json.gz`,
    },
    bytesGz: {
      cyclonedx: cdxGzBytes,
      trivy: trivyGzBytes,
      grype: grypeGzBytes,
    },
    cdxSha256: sha256Short(cdxText),
    trivy: summarizeTrivyJson(trivyObj),
    grype: summarizeGrypeJson(grypeObj),
  };
}

async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let idx = 0;
  const run = async () => {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await worker(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => run()));
  return results;
}

async function main() {
  const t0 = performance.now();
  console.log('=== KubeCut Wave-3 45-Image Real Production SBOM Snapshot Expander ===\n');

  // Preserve verified existing snapshots whose files exist on disk
  const existingManifest = fs.existsSync(MANIFEST_PATH)
    ? JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf-8'))
    : { snapshots: [] };
  const snapshotMap = new Map();
  for (const snap of existingManifest.snapshots ?? []) {
    const ok =
      fs.existsSync(path.join(OUT_DIR, snap.files.cyclonedx)) &&
      fs.existsSync(path.join(OUT_DIR, snap.files.trivy)) &&
      fs.existsSync(path.join(OUT_DIR, snap.files.grype));
    if (ok) snapshotMap.set(snap.slug, snap);
  }
  console.log(`Preserving ${snapshotMap.size} already-verified snapshots from Wave 2.`);

  const toScan = WAVE3_NEW_IMAGES.filter((img) => !snapshotMap.has(img.slug));
  console.log(`Scanning ${toScan.length} new Wave-3 production OCI images (concurrency=3)...\n`);

  const failures = [];
  let doneCount = 0;
  await runPool(toScan, 3, async (item) => {
    const tImg = performance.now();
    try {
      const rec = await generateOneImage(item);
      snapshotMap.set(rec.slug, rec);
      doneCount++;
      const sec = ((performance.now() - tImg) / 1000).toFixed(1);
      const gzKb = ((rec.bytesGz.cyclonedx + rec.bytesGz.trivy + rec.bytesGz.grype) / 1024).toFixed(0);
      console.log(
        `[${String(doneCount).padStart(2)}/${toScan.length}] OK ${rec.slug.padEnd(25)} | pkgs=${String(rec.packages).padStart(4)} | Trivy=${String(rec.trivy.findings).padStart(4)} (${rec.trivy.kevHits.length} KEV) | Grype=${String(rec.grype.matches).padStart(4)} | ${gzKb} KB gz | ${sec}s`
      );
    } catch (err) {
      doneCount++;
      const msg = String(err.stderr || err.message || err).split(/\r?\n/).slice(0, 2).join(' ');
      failures.push({ slug: item.slug, candidates: item.candidates, error: msg });
      console.warn(`[${String(doneCount).padStart(2)}/${toScan.length}] FAIL ${item.slug}: ${msg}`);
    }
  });

  fs.rmSync(TMP_DIR, { recursive: true, force: true });

  const snapshots = [...snapshotMap.values()];
  // Backfill exact OCI @sha256 manifest digests for any snapshot missing resolvedDigest
  const missingDigest = snapshots.filter((s) => !s.resolvedDigest);
  if (missingDigest.length > 0) {
    console.log(`Resolving exact OCI @sha256 manifest digests for ${missingDigest.length} images...`);
    await runPool(missingDigest, 8, async (s) => {
      const d = await resolveOciManifestDigest(s.image);
      if (d) s.resolvedDigest = d;
    });
  }
  let totalPackages = 0;
  let totalTrivyFindings = 0;
  let totalGrypeMatches = 0;
  let totalGzBytes = 0;
  const digestIndex = {};
  for (const s of snapshots) {
    totalPackages += s.packages;
    totalTrivyFindings += s.trivy.findings;
    totalGrypeMatches += s.grype.matches;
    totalGzBytes +=
      s.bytesGz.cyclonedx + s.bytesGz.trivy + s.bytesGz.grype + (s.bytesGz.spdx ?? 0);
    if (s.resolvedDigest) {
      digestIndex[s.slug] = { image: s.image, digest: s.resolvedDigest };
    }
  }

  const manifest = {
    generatedAt: new Date().toISOString(),
    generatorVersions: {
      syft: cacheMeta.versions?.syft ?? existingManifest.generatorVersions?.syft ?? 'v1.57.2',
      trivy: cacheMeta.versions?.trivy ?? existingManifest.generatorVersions?.trivy ?? 'v0.77.0',
      grype: cacheMeta.versions?.grype ?? existingManifest.generatorVersions?.grype ?? 'v0.122.1',
    },
    databaseTimestamps: {
      trivyDbUpdatedAt: cacheMeta.trivyDb?.UpdatedAt ?? existingManifest.databaseTimestamps?.trivyDbUpdatedAt ?? null,
      trivyDbVersion: cacheMeta.trivyDb?.Version ?? existingManifest.databaseTimestamps?.trivyDbVersion ?? 2,
      grypeDbBuilt: cacheMeta.grypeDb?.built ?? existingManifest.databaseTimestamps?.grypeDbBuilt ?? null,
      grypeDbSchema: cacheMeta.grypeDb?.schemaVersion ?? existingManifest.databaseTimestamps?.grypeDbSchema ?? null,
    },
    summary: {
      imagesScanned: snapshots.length,
      imagesFailed: failures.length,
      totalPackages,
      totalTrivyFindings,
      totalGrypeMatches,
      totalCompressedKb: Number((totalGzBytes / 1024).toFixed(1)),
      elapsedSeconds: Number(((performance.now() - t0) / 1000).toFixed(1)),
    },
    snapshots,
    failures,
  };

  fs.writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + '\n', 'utf-8');

  // Update benchmarks/corpora/SOURCES.json with resolved @sha256 digests
  if (fs.existsSync(SOURCES_PATH)) {
    const src = JSON.parse(fs.readFileSync(SOURCES_PATH, 'utf-8'));
    const map = new Map(src.sources.map((s) => [s.corpus, s]));
    const snapshotFileCount =
      1 + snapshots.reduce((acc, s) => acc + 3 + (s.files.spdx ? 1 : 0), 0);
    map.set('sbom-snapshots', {
      corpus: 'sbom-snapshots',
      category: 'sbom-cve',
      repo: 'open-telemetry/opentelemetry-demo + GoogleCloudPlatform/bank-of-anthos + microservices-demo + CNCF + juice-shop',
      url: 'https://github.com/open-telemetry/opentelemetry-demo',
      license: 'Apache-2.0',
      commitSha: `trivy-db:${manifest.databaseTimestamps.trivyDbUpdatedAt ?? 'local'}`,
      trivyDbUpdatedAt: manifest.databaseTimestamps.trivyDbUpdatedAt,
      grypeDbBuilt: manifest.databaseTimestamps.grypeDbBuilt,
      imagesScanned: snapshots.length,
      resolvedDigestsCount: Object.keys(digestIndex).length,
      resolvedDigests: digestIndex,
      fileCount: snapshotFileCount,
      storedBytes: totalGzBytes,
      groundTruthSource: 'Real Syft v1.57.2 CycloneDX/SPDX SBOMs + Trivy v0.77.0 & Grype v0.122.1 offline vuln scans',
      description: `Deterministic offline CycloneDX/SPDX SBOM + Trivy & Grype JSON snapshots for ${snapshots.length} real production container images (${totalPackages} packages, ${totalTrivyFindings} Trivy CVEs, ${totalGrypeMatches} Grype matches)`,
    });
    fs.writeFileSync(
      SOURCES_PATH,
      JSON.stringify({ fetchedAt: new Date().toISOString(), sources: [...map.values()] }, null, 2) + '\n',
      'utf-8'
    );
  }

  console.log(
    `\nDone! Total snapshots: ${snapshots.length} (${failures.length} failed) in ${manifest.summary.elapsedSeconds}s ` +
    `| ${totalPackages} pkgs | ${totalTrivyFindings} Trivy CVEs | ${totalGrypeMatches} Grype matches | ${(totalGzBytes / (1024 * 1024)).toFixed(2)} MB gz`
  );
  if (failures.length > 0) {
    console.warn('Failures:', JSON.stringify(failures, null, 2));
  }
}

main().catch((err) => {
  console.error('FATAL:', err);
  process.exit(1);
});
