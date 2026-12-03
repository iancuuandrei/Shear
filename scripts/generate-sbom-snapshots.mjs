#!/usr/bin/env node
/**
 * KubeCut v2 Real Production SBOM + Trivy/Grype Snapshot Generator
 *
 * Uses pinned native binaries in `.bench-tools/` (`syft v1.57.2`, `trivy v0.77.0`,
 * `grype v0.122.1`) and pre-warmed offline vulnerability DBs in `.bench-cache/`
 * (ZERO Docker daemon required — `syft registry:<ref>` pulls OCI manifests/layers
 * directly over HTTPS!) to generate deterministic, gzip-compressed offline snapshots
 * into `benchmarks/corpora/sbom-snapshots/`:
 *   - `<slug>.cdx.json.gz`   (CycloneDX JSON SBOM from Syft)
 *   - `<slug>.trivy.json.gz` (Trivy v0.77.0 offline `trivy sbom` vulnerability report)
 *   - `<slug>.grype.json.gz` (Grype v0.122.1 offline `grype sbom:` vulnerability report)
 *   - `<slug>.spdx.json.gz`  (SPDX 2.3 JSON SBOM for select images — zero GPL-3.0 fixtures!)
 *   - `manifest.json`        (exact image refs, resolved @sha256 digests, package/CVE/KEV counts, DB timestamps)
 *
 * Updates `benchmarks/corpora/SOURCES.json` with full reproducibility metadata.
 *
 * Run: node scripts/generate-sbom-snapshots.mjs
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

const TOOLS_DIR = path.resolve('.bench-tools');
const CACHE_DIR = path.resolve('.bench-cache');
const TRIVY_CACHE = path.join(CACHE_DIR, 'trivy-cache');
const GRYPE_DB_CACHE = path.join(CACHE_DIR, 'grype-db');
const OUT_DIR = path.resolve('benchmarks/corpora/sbom-snapshots');
const TMP_DIR = path.join(CACHE_DIR, '_tmp_sbom_gen');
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

// Load CISA KEV set for reporting real KEV overlap
const kevSet = new Set();
if (fs.existsSync(KEV_PATH)) {
  const kevDoc = JSON.parse(fs.readFileSync(KEV_PATH, 'utf-8'));
  for (const v of kevDoc.vulnerabilities ?? []) kevSet.add(v.cveID);
}

// Load cache metadata (DB timestamps & tool versions)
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
 * Curated real production container images referenced directly by KubeCut corpora:
 * - Bank of Anthos (v0.6.11, @sha256 digest-pinned Java/Python/Postgres)
 * - Online Boutique (v0.10.7, Go/Java/Node/Python + Redis)
 * - OWASP Juice Shop (CVE-dense Node.js container)
 * - Flagship CNCF Controllers & Operators (incl. ingress-nginx v1.11.0 for CVE-2025-1974!)
 */
const TARGET_IMAGES = [
  // Bank of Anthos (immutably @sha256 digest-pinned!)
  {
    slug: 'boa-frontend',
    stack: 'bank-of-anthos',
    workloadHint: 'frontend',
    image: 'us-central1-docker.pkg.dev/bank-of-anthos-ci/bank-of-anthos/frontend:v0.6.11@sha256:5746f018f3d85475e25b8283bf8fb476e2501196bbe71e3ce144527e7280e7ae',
    alsoSpdx: true,
  },
  {
    slug: 'boa-userservice',
    stack: 'bank-of-anthos',
    workloadHint: 'userservice',
    image: 'us-central1-docker.pkg.dev/bank-of-anthos-ci/bank-of-anthos/userservice:v0.6.11@sha256:4fcd6638b5ba9ac29096e83ea04f4ff280d1c66874908c7e1156337cad459dc0',
  },
  {
    slug: 'boa-balancereader',
    stack: 'bank-of-anthos',
    workloadHint: 'balancereader',
    image: 'us-central1-docker.pkg.dev/bank-of-anthos-ci/bank-of-anthos/balancereader:v0.6.11@sha256:42a51d724d0537a5214b653d63c00fd60eb9d8ee0df3f396716c9e47262ae1ee',
  },
  {
    slug: 'boa-ledgerwriter',
    stack: 'bank-of-anthos',
    workloadHint: 'ledgerwriter',
    image: 'us-central1-docker.pkg.dev/bank-of-anthos-ci/bank-of-anthos/ledgerwriter:v0.6.11@sha256:b66efed587c295788369459898e7ae5a5e15150c3fcd782170c19a8c4b31059d',
  },
  {
    slug: 'boa-accounts-db',
    stack: 'bank-of-anthos',
    workloadHint: 'accounts-db',
    image: 'us-central1-docker.pkg.dev/bank-of-anthos-ci/bank-of-anthos/accounts-db:v0.6.11@sha256:e86d6533bcd05bf9e4d7d495bf03b0a5ca571f526f3a419572b6df2c7913d588',
  },
  // Online Boutique (v0.10.7)
  {
    slug: 'ob-frontend',
    stack: 'online-boutique',
    workloadHint: 'frontend',
    image: 'us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/frontend:v0.10.7',
    alsoSpdx: true,
  },
  {
    slug: 'ob-checkoutservice',
    stack: 'online-boutique',
    workloadHint: 'checkoutservice',
    image: 'us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/checkoutservice:v0.10.7',
  },
  {
    slug: 'ob-adservice',
    stack: 'online-boutique',
    workloadHint: 'adservice',
    image: 'us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/adservice:v0.10.7',
  },
  {
    slug: 'ob-currencyservice',
    stack: 'online-boutique',
    workloadHint: 'currencyservice',
    image: 'us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/currencyservice:v0.10.7',
  },
  {
    slug: 'ob-paymentservice',
    stack: 'online-boutique',
    workloadHint: 'paymentservice',
    image: 'us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/paymentservice:v0.10.7',
  },
  {
    slug: 'ob-redis-alpine',
    stack: 'online-boutique',
    workloadHint: 'redis-cart',
    image: 'redis:alpine',
  },
  // OWASP Juice Shop
  {
    slug: 'juice-shop',
    stack: 'juice-shop',
    workloadHint: 'juice-shop',
    image: 'bkimminich/juice-shop:v17.1.1',
    fallbackImage: 'bkimminich/juice-shop:latest',
  },
  // Flagship CNCF Controllers & Operators
  {
    slug: 'ingress-nginx-v1.11.0',
    stack: 'cncf-production',
    workloadHint: 'ingress-nginx-controller',
    image: 'registry.k8s.io/ingress-nginx/controller:v1.11.0',
  },
  {
    slug: 'argocd-v2.12.0',
    stack: 'cncf-production',
    workloadHint: 'argocd-application-controller',
    image: 'quay.io/argoproj/argocd:v2.12.0',
  },
  {
    slug: 'flux-helm-controller',
    stack: 'cncf-production',
    workloadHint: 'helm-controller',
    image: 'ghcr.io/fluxcd/helm-controller:v1.7.2',
  },
  {
    slug: 'istio-bookinfo-productpage',
    stack: 'cncf-production',
    workloadHint: 'productpage-v1',
    image: 'docker.io/istio/examples-bookinfo-productpage-v1:1.20.3',
  },
  {
    slug: 'fluent-bit-1.5',
    stack: 'cncf-production',
    workloadHint: 'fluent-bit',
    image: 'fluent/fluent-bit:1.5',
  },
  {
    slug: 'cloudnative-pg-1.27.4',
    stack: 'cncf-production',
    workloadHint: 'cnpg-controller-manager',
    image: 'ghcr.io/cloudnative-pg/cloudnative-pg:1.27.4',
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

function scanSbomOffline(slug, cdxPath) {
  const trivyOutPath = path.join(TMP_DIR, `${slug}.trivy.json`);
  const grypeOutPath = path.join(TMP_DIR, `${slug}.grype.json`);

  execFileSync(
    exe('trivy'),
    [
      'sbom',
      '--format', 'json',
      '--scanners', 'vuln',
      '--skip-db-update',
      '--offline-scan',
      '--quiet',
      '--cache-dir', TRIVY_CACHE,
      '--output', trivyOutPath,
      cdxPath,
    ],
    { timeout: 120000, stdio: ['ignore', 'pipe', 'pipe'] }
  );

  execFileSync(
    exe('grype'),
    [`sbom:${cdxPath}`, '-o', `json=${grypeOutPath}`, '-q'],
    { env: GRYPE_ENV, timeout: 120000, stdio: ['ignore', 'pipe', 'pipe'] }
  );

  const trivyText = fs.readFileSync(trivyOutPath, 'utf-8');
  const grypeText = fs.readFileSync(grypeOutPath, 'utf-8');
  return { trivyText, grypeText };
}

function generateImageSnapshot(item) {
  const cdxTmp = path.join(TMP_DIR, `${item.slug}.cdx.json`);
  let imageUsed = item.image;
  const runSyft = (imgRef, format, outFile) => {
    execFileSync(
      exe('syft'),
      [`registry:${imgRef}`, '--platform', 'linux/amd64', '-o', `${format}=${outFile}`, '-q'],
      { env: SYFT_ENV, timeout: 180000, stdio: ['ignore', 'pipe', 'pipe'] }
    );
  };

  try {
    runSyft(imageUsed, 'cyclonedx-json', cdxTmp);
  } catch (err) {
    if (item.fallbackImage) {
      imageUsed = item.fallbackImage;
      runSyft(imageUsed, 'cyclonedx-json', cdxTmp);
    } else {
      throw err;
    }
  }

  const cdxText = fs.readFileSync(cdxTmp, 'utf-8');
  const cdxObj = JSON.parse(cdxText);
  const resolvedDigest = extractResolvedDigest(cdxObj, imageUsed);
  const componentCount = Array.isArray(cdxObj.components) ? cdxObj.components.length : 0;

  let spdxFile = null;
  let spdxBytesGz = 0;
  if (item.alsoSpdx) {
    const spdxTmp = path.join(TMP_DIR, `${item.slug}.spdx.json`);
    runSyft(imageUsed, 'spdx-json', spdxTmp);
    const spdxText = fs.readFileSync(spdxTmp, 'utf-8');
    spdxFile = `${item.slug}.spdx.json.gz`;
    spdxBytesGz = writeGzJson(path.join(OUT_DIR, spdxFile), spdxText);
  }

  const { trivyText, grypeText } = scanSbomOffline(item.slug, cdxTmp);
  const trivyObj = JSON.parse(trivyText);
  const grypeObj = JSON.parse(grypeText);
  const trivySum = summarizeTrivyJson(trivyObj);
  const grypeSum = summarizeGrypeJson(grypeObj);

  const cdxFile = `${item.slug}.cdx.json.gz`;
  const trivyFile = `${item.slug}.trivy.json.gz`;
  const grypeFile = `${item.slug}.grype.json.gz`;

  const cdxBytesGz = writeGzJson(path.join(OUT_DIR, cdxFile), cdxText);
  const trivyBytesGz = writeGzJson(path.join(OUT_DIR, trivyFile), trivyText);
  const grypeBytesGz = writeGzJson(path.join(OUT_DIR, grypeFile), grypeText);

  return {
    slug: item.slug,
    stack: item.stack,
    workloadHint: item.workloadHint,
    image: imageUsed,
    resolvedDigest,
    packages: componentCount,
    files: {
      cyclonedx: cdxFile,
      trivy: trivyFile,
      grype: grypeFile,
      ...(spdxFile ? { spdx: spdxFile } : {}),
    },
    bytesGz: {
      cyclonedx: cdxBytesGz,
      trivy: trivyBytesGz,
      grype: grypeBytesGz,
      ...(spdxBytesGz ? { spdx: spdxBytesGz } : {}),
    },
    cdxSha256: sha256Short(cdxText),
    trivy: trivySum,
    grype: grypeSum,
  };
}

function main() {
  const t0 = performance.now();
  console.log(`=== Generating Real Offline SBOM + Trivy/Grype Snapshots (${TARGET_IMAGES.length} production images) ===\n`);

  const snapshots = [];
  const failures = [];
  let totalPackages = 0;
  let totalTrivyFindings = 0;
  let totalGrypeMatches = 0;
  let totalGzBytes = 0;

  for (let i = 0; i < TARGET_IMAGES.length; i++) {
    const item = TARGET_IMAGES[i];
    const tag = `[${String(i + 1).padStart(2)}/${TARGET_IMAGES.length}]`;
    try {
      const tImg = performance.now();
      const rec = generateImageSnapshot(item);
      const sec = ((performance.now() - tImg) / 1000).toFixed(1);
      snapshots.push(rec);
      totalPackages += rec.packages;
      totalTrivyFindings += rec.trivy.findings;
      totalGrypeMatches += rec.grype.matches;
      totalGzBytes +=
        rec.bytesGz.cyclonedx + rec.bytesGz.trivy + rec.bytesGz.grype + (rec.bytesGz.spdx ?? 0);
      console.log(
        `${tag} OK ${rec.slug.padEnd(28)} | pkgs=${String(rec.packages).padStart(4)} | Trivy=${String(rec.trivy.findings).padStart(4)} (${rec.trivy.highCrit} H/C, ${rec.trivy.kevHits.length} KEV) | Grype=${String(rec.grype.matches).padStart(4)} (${rec.grype.kevHits.length} KEV) | ${sec}s`
      );
    } catch (err) {
      const msg = String(err.stderr || err.message || err).split(/\r?\n/).slice(0, 2).join(' ');
      failures.push({ slug: item.slug, image: item.image, error: msg });
      console.warn(`${tag} SKIP ${item.slug}: ${msg}`);
    }
  }

  fs.rmSync(TMP_DIR, { recursive: true, force: true });

  const manifest = {
    generatedAt: new Date().toISOString(),
    generatorVersions: {
      syft: cacheMeta.versions?.syft ?? 'v1.57.2',
      trivy: cacheMeta.versions?.trivy ?? 'v0.77.0',
      grype: cacheMeta.versions?.grype ?? 'v0.122.1',
    },
    databaseTimestamps: {
      trivyDbUpdatedAt: cacheMeta.trivyDb?.UpdatedAt ?? null,
      trivyDbVersion: cacheMeta.trivyDb?.Version ?? null,
      grypeDbBuilt: cacheMeta.grypeDb?.built ?? null,
      grypeDbSchema: cacheMeta.grypeDb?.schemaVersion ?? null,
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

  fs.writeFileSync(path.join(OUT_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf-8');

  // Update benchmarks/corpora/SOURCES.json
  if (fs.existsSync(SOURCES_PATH)) {
    const src = JSON.parse(fs.readFileSync(SOURCES_PATH, 'utf-8'));
    const map = new Map(src.sources.map((s) => [s.corpus, s]));
    const snapshotFileCount =
      1 +
      snapshots.reduce(
        (acc, s) => acc + 3 + (s.files.spdx ? 1 : 0),
        0
      );
    map.set('sbom-snapshots', {
      corpus: 'sbom-snapshots',
      category: 'sbom-cve',
      repo: 'GoogleCloudPlatform/bank-of-anthos + microservices-demo + CNCF + juice-shop',
      url: 'https://github.com/GoogleCloudPlatform/bank-of-anthos',
      license: 'Apache-2.0',
      commitSha: `trivy-db:${manifest.databaseTimestamps.trivyDbUpdatedAt ?? 'local'}`,
      trivyDbUpdatedAt: manifest.databaseTimestamps.trivyDbUpdatedAt,
      grypeDbBuilt: manifest.databaseTimestamps.grypeDbBuilt,
      imagesScanned: snapshots.length,
      fileCount: snapshotFileCount,
      storedBytes: totalGzBytes,
      groundTruthSource: 'Real Syft CycloneDX/SPDX SBOMs + Trivy v0.77.0 & Grype v0.122.1 offline vuln scans',
      description: `Deterministic offline CycloneDX/SPDX SBOM + Trivy & Grype JSON snapshots for ${snapshots.length} real production container images (${totalPackages} packages, ${totalTrivyFindings} Trivy CVEs, ${totalGrypeMatches} Grype matches)`,
    });
    fs.writeFileSync(
      SOURCES_PATH,
      JSON.stringify({ fetchedAt: new Date().toISOString(), sources: [...map.values()] }, null, 2) + '\n',
      'utf-8'
    );
  }

  console.log(
    `\nDone! Scanned ${snapshots.length}/${TARGET_IMAGES.length} production images in ${manifest.summary.elapsedSeconds}s ` +
    `(${totalPackages} pkgs, ${totalTrivyFindings} Trivy CVEs, ${totalGrypeMatches} Grype matches, ${manifest.summary.totalCompressedKb} KB gzipped).`
  );
  console.log(`Manifest written to ${path.join(OUT_DIR, 'manifest.json')}`);

  if (snapshots.length < 10) {
    throw new Error(`Too few SBOM snapshots succeeded (${snapshots.length}/${TARGET_IMAGES.length}); inspect failures.`);
  }
}

main();
