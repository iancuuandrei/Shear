#!/usr/bin/env node
/**
 * KubeCut v2 Cross-Platform Enterprise Tool & Offline Cache Installer
 *
 * Installs pinned, permissively licensed (Apache-2.0 / MIT) prebuilt native binaries
 * into gitignored `.bench-tools/`:
 *   - Anchore Grype     v0.122.1 (Apache-2.0) — SBOM/container CVE scanner
 *   - Anchore Syft      v1.57.2  (Apache-2.0) — CycloneDX 1.6 / SPDX 2.3 SBOM generator
 *   - Google OSV-Scanner v2.7.1  (Apache-2.0) — OSV SBOM/lockfile vulnerability matcher
 *   - zizmor            v1.33.1  (MIT)        — GitHub Actions security static analyzer
 *   - actionlint        v1.7.12  (MIT)        — GitHub Actions linter
 *   + ensures v1 binaries exist (Trivy v0.77.0, Kubescape v4.0.21, KubeLinter v0.8.3, Polaris v10.2.7)
 *
 * Warms offline vulnerability DB caches & downloads date-pinned FIRST EPSS CSV into
 * gitignored `.bench-cache/` so timed benchmarks run with ZERO network I/O!
 *
 * Run: node scripts/install-v2-enterprise-tools.mjs
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TOOLS_DIR = path.resolve('.bench-tools');
const CACHE_DIR = path.resolve('.bench-cache');
const TRIVY_CACHE = path.join(CACHE_DIR, 'trivy-cache');
const GRYPE_DB_CACHE = path.join(CACHE_DIR, 'grype-db');
const EPSS_CACHE = path.join(CACHE_DIR, 'epss');

for (const d of [TOOLS_DIR, CACHE_DIR, TRIVY_CACHE, GRYPE_DB_CACHE, EPSS_CACHE]) {
  fs.mkdirSync(d, { recursive: true });
}

const isWin = process.platform === 'win32';
const isMac = process.platform === 'darwin';
const exe = (name) => path.join(TOOLS_DIR, isWin ? `${name}.exe` : name);

const V2_TOOLS = [
  {
    name: 'grype',
    version: 'v0.122.1',
    license: 'Apache-2.0',
    bin: exe('grype'),
    url: isWin
      ? 'https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_windows_amd64.zip'
      : isMac
        ? 'https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_darwin_amd64.tar.gz'
        : 'https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz',
    archiveType: isWin ? 'zip' : 'targz',
    innerName: isWin ? 'grype.exe' : 'grype',
    versionArgs: ['version'],
  },
  {
    name: 'syft',
    version: 'v1.57.2',
    license: 'Apache-2.0',
    bin: exe('syft'),
    url: isWin
      ? 'https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_windows_amd64.zip'
      : isMac
        ? 'https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_darwin_amd64.tar.gz'
        : 'https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz',
    archiveType: isWin ? 'zip' : 'targz',
    innerName: isWin ? 'syft.exe' : 'syft',
    versionArgs: ['version'],
  },
  {
    name: 'osv-scanner',
    version: 'v2.7.1',
    license: 'Apache-2.0',
    bin: exe('osv-scanner'),
    url: isWin
      ? 'https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe'
      : isMac
        ? 'https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_amd64'
        : 'https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64',
    archiveType: 'raw',
    innerName: isWin ? 'osv-scanner.exe' : 'osv-scanner',
    versionArgs: ['--version'],
  },
  {
    name: 'zizmor',
    version: 'v1.33.1',
    license: 'MIT',
    bin: exe('zizmor'),
    url: isWin
      ? 'https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-pc-windows-msvc.zip'
      : isMac
        ? 'https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-apple-darwin.tar.gz'
        : 'https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz',
    archiveType: isWin ? 'zip' : 'targz',
    innerName: isWin ? 'zizmor.exe' : 'zizmor',
    versionArgs: ['--version'],
  },
  {
    name: 'actionlint',
    version: 'v1.7.12',
    license: 'MIT',
    bin: exe('actionlint'),
    url: isWin
      ? 'https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_windows_amd64.zip'
      : isMac
        ? 'https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_amd64.tar.gz'
        : 'https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz',
    archiveType: isWin ? 'zip' : 'targz',
    innerName: isWin ? 'actionlint.exe' : 'actionlint',
    versionArgs: ['-version'],
  },
];

async function downloadFile(url, dest) {
  const res = await fetch(url, { headers: { 'User-Agent': 'kubecut-v2-tools' }, redirect: 'follow' });
  if (!res.ok) throw new Error(`HTTP ${res.status} downloading ${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(dest, buf);
  return buf;
}

function findBinaryRecursive(dir, targetName) {
  const lowerTarget = targetName.toLowerCase();
  const baseNoExt = lowerTarget.replace(/\.exe$/, '');
  for (const ent of fs.readdirSync(dir)) {
    const full = path.join(dir, ent);
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      const found = findBinaryRecursive(full, targetName);
      if (found) return found;
    } else {
      const le = ent.toLowerCase();
      if (le === lowerTarget || (isWin && le.startsWith(baseNoExt) && le.endsWith('.exe'))) {
        return full;
      }
    }
  }
  return null;
}

async function installTool(t) {
  if (fs.existsSync(t.bin)) {
    console.log(`[cached] ${t.name.padEnd(12)} ${t.version} -> ${t.bin}`);
    return;
  }
  console.log(`[fetch]  ${t.name.padEnd(12)} ${t.version} (${t.license})...`);
  if (t.archiveType === 'raw') {
    const buf = await downloadFile(t.url, t.bin);
    if (!isWin) fs.chmodSync(t.bin, 0o755);
    console.log(`         downloaded ${(buf.length / 1e6).toFixed(1)} MB -> ${t.bin}`);
    return;
  }

  const stageDir = path.join(TOOLS_DIR, `_stage_${t.name}`);
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true });

  const archivePath = path.join(stageDir, t.archiveType === 'zip' ? 'pkg.zip' : 'pkg.tar.gz');
  const buf = await downloadFile(t.url, archivePath);
  console.log(`         downloaded ${(buf.length / 1e6).toFixed(1)} MB, extracting...`);

  if (t.archiveType === 'zip') {
    execFileSync(
      'powershell',
      ['-NoProfile', '-Command', `Expand-Archive -Path '${archivePath}' -DestinationPath '${stageDir}' -Force`],
      { stdio: 'inherit' }
    );
  } else {
    execFileSync('tar', ['-xzf', archivePath, '-C', stageDir], { stdio: 'inherit' });
  }

  const found = findBinaryRecursive(stageDir, t.innerName);
  if (!found) {
    throw new Error(`Could not locate ${t.innerName} in extracted archive for ${t.name}`);
  }
  fs.copyFileSync(found, t.bin);
  if (!isWin) fs.chmodSync(t.bin, 0o755);
  fs.rmSync(stageDir, { recursive: true, force: true });
  console.log(`[ready]  ${t.name.padEnd(12)} ${t.version} -> ${t.bin}`);
}

function getVersionLine(bin, args) {
  try {
    const out = execFileSync(bin, args, { encoding: 'utf-8', timeout: 15000 }).trim();
    return out.split(/\r?\n/).slice(0, 2).join(' | ');
  } catch (err) {
    return `ERROR: ${err.message}`;
  }
}

async function main() {
  console.log('=== 1/4 Ensuring v1 enterprise scanners are installed ===');
  const v1Needed = ['trivy', 'kubescape', 'kube-linter', 'polaris'].some((n) => !fs.existsSync(exe(n)));
  if (v1Needed) {
    execFileSync('node', [path.resolve('scripts/install-enterprise-scanners.mjs')], { stdio: 'inherit' });
  } else {
    console.log('[cached] All 4 v1 scanners present (trivy, kubescape, kube-linter, polaris).');
  }

  console.log('\n=== 2/4 Installing pinned v2 enterprise tools into .bench-tools/ ===');
  for (const t of V2_TOOLS) {
    await installTool(t);
  }

  console.log('\n=== 3/4 Warming offline vulnerability DBs & FIRST EPSS into .bench-cache/ ===');
  // 3a. Trivy offline DB
  const trivyMetaPath = path.join(TRIVY_CACHE, 'db', 'metadata.json');
  if (fs.existsSync(trivyMetaPath)) {
    console.log(`[cached] Trivy vulnerability DB -> ${TRIVY_CACHE}`);
  } else {
    console.log(`[warm]   Trivy vulnerability DB -> ${TRIVY_CACHE} ...`);
    execFileSync(exe('trivy'), ['image', '--download-db-only', '--cache-dir', TRIVY_CACHE], {
      stdio: 'inherit',
      timeout: 300000,
    });
  }
  let trivyDbMeta = null;
  if (fs.existsSync(trivyMetaPath)) {
    trivyDbMeta = JSON.parse(fs.readFileSync(trivyMetaPath, 'utf-8'));
    console.log(`         Trivy DB UpdatedAt=${trivyDbMeta.UpdatedAt} Version=${trivyDbMeta.Version}`);
  }

  // 3b. Grype offline SQLite DB
  const grypeEnv = { ...process.env, GRYPE_DB_CACHE_DIR: GRYPE_DB_CACHE, GRYPE_DB_AUTO_UPDATE: 'false' };
  let grypeDbStatus = null;
  try {
    const st = execFileSync(exe('grype'), ['db', 'status', '-o', 'json'], {
      env: grypeEnv,
      encoding: 'utf-8',
      timeout: 30000,
    });
    grypeDbStatus = JSON.parse(st);
  } catch {
    grypeDbStatus = null;
  }
  if (grypeDbStatus?.status === 'valid') {
    console.log(`[cached] Grype vulnerability DB -> ${GRYPE_DB_CACHE} (built=${grypeDbStatus.built})`);
  } else {
    console.log(`[warm]   Grype vulnerability DB -> ${GRYPE_DB_CACHE} ...`);
    execFileSync(exe('grype'), ['db', 'update'], {
      env: grypeEnv,
      stdio: 'inherit',
      timeout: 300000,
    });
    const st = execFileSync(exe('grype'), ['db', 'status', '-o', 'json'], {
      env: grypeEnv,
      encoding: 'utf-8',
      timeout: 30000,
    });
    grypeDbStatus = JSON.parse(st);
    console.log(`         Grype DB built=${grypeDbStatus.built} schema=${grypeDbStatus.schemaVersion}`);
  }

  // 3c. Date-pinned FIRST EPSS CSV (gitignored — NEVER committed to repo!)
  const pinnedEpssDate = '2026-11-30';
  const epssDest = path.join(EPSS_CACHE, `epss_scores-${pinnedEpssDate}.csv.gz`);
  let epssUrlUsed = `https://epss.empiricalsecurity.com/epss_scores-${pinnedEpssDate}.csv.gz`;
  let epssSha256 = null;
  if (fs.existsSync(epssDest)) {
    epssSha256 = crypto.createHash('sha256').update(fs.readFileSync(epssDest)).digest('hex');
    console.log(`[cached] FIRST EPSS (${pinnedEpssDate}) -> ${epssDest} (sha256=${epssSha256.slice(0, 12)})`);
  } else {
    console.log(`[fetch]  FIRST EPSS (${pinnedEpssDate}) -> ${epssDest} ...`);
    let buf;
    try {
      buf = await downloadFile(epssUrlUsed, epssDest);
    } catch {
      epssUrlUsed = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
      console.log(`         falling back to ${epssUrlUsed}...`);
      buf = await downloadFile(epssUrlUsed, epssDest);
    }
    epssSha256 = crypto.createHash('sha256').update(buf).digest('hex');
    console.log(`         OK ${(buf.length / 1e6).toFixed(2)} MB (sha256=${epssSha256.slice(0, 12)})`);
  }

  // Record cache metadata
  const versions = {
    trivy: getVersionLine(exe('trivy'), ['--version']),
    kubescape: getVersionLine(exe('kubescape'), ['version']),
    kubeLinter: getVersionLine(exe('kube-linter'), ['version']),
    polaris: getVersionLine(exe('polaris'), ['version']),
    grype: getVersionLine(exe('grype'), ['version']),
    syft: getVersionLine(exe('syft'), ['version']),
    osvScanner: getVersionLine(exe('osv-scanner'), ['--version']),
    zizmor: getVersionLine(exe('zizmor'), ['--version']),
    actionlint: getVersionLine(exe('actionlint'), ['-version']),
  };

  const cacheMeta = {
    updatedAt: new Date().toISOString(),
    platform: `${process.platform}-${process.arch}`,
    versions,
    trivyDb: trivyDbMeta,
    grypeDb: grypeDbStatus,
    epss: {
      pinnedDate: pinnedEpssDate,
      url: epssUrlUsed,
      path: epssDest,
      sha256: epssSha256,
      bytes: fs.statSync(epssDest).size,
    },
  };
  fs.writeFileSync(path.join(CACHE_DIR, 'cache-meta.json'), JSON.stringify(cacheMeta, null, 2) + '\n', 'utf-8');

  console.log('\n=== 4/4 Verified Installed Tool Versions ===');
  for (const [k, v] of Object.entries(versions)) {
    console.log(`  ${k.padEnd(12)} : ${v}`);
  }
  console.log(`\nAll v1 + v2 tools and offline DB/EPSS caches ready!`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
