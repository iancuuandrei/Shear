#!/usr/bin/env node
/**
 * Downloads official, pinned Windows/Linux/macOS prebuilt binaries of real
 * enterprise Kubernetes security scanners into .bench-tools/ (gitignored)
 * for reproducible head-to-head benchmarking against KubeCut:
 *   1. Aqua Security Trivy      (v0.77.0, Apache-2.0)
 *   2. CNCF Kubescape           (v4.0.21, Apache-2.0)
 *   3. Red Hat KubeLinter       (v0.8.3,  Apache-2.0)
 *   4. Fairwinds Polaris        (v10.2.7, Apache-2.0)
 *
 * Run: node scripts/install-enterprise-scanners.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TOOLS_DIR = path.resolve('.bench-tools');
fs.mkdirSync(TOOLS_DIR, { recursive: true });

const isWin = process.platform === 'win32';
const exe = (name) => path.join(TOOLS_DIR, isWin ? `${name}.exe` : name);

const TOOLS = [
  {
    name: 'trivy',
    version: 'v0.77.0',
    bin: exe('trivy'),
    url: isWin
      ? 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip'
      : 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz',
    archiveType: isWin ? 'zip' : 'targz',
    innerName: isWin ? 'trivy.exe' : 'trivy',
  },
  {
    name: 'kube-linter',
    version: 'v0.8.3',
    bin: exe('kube-linter'),
    url: isWin
      ? 'https://github.com/stackrox/kube-linter/releases/download/v0.8.3/kube-linter-windows.tar.gz'
      : 'https://github.com/stackrox/kube-linter/releases/download/v0.8.3/kube-linter-linux.tar.gz',
    archiveType: 'targz',
    innerName: isWin ? 'kube-linter.exe' : 'kube-linter',
  },
  {
    name: 'polaris',
    version: 'v10.2.7',
    bin: exe('polaris'),
    url: isWin
      ? 'https://github.com/FairwindsOps/polaris/releases/download/v10.2.7/polaris_10.2.7_windows_amd64.tar.gz'
      : 'https://github.com/FairwindsOps/polaris/releases/download/v10.2.7/polaris_10.2.7_linux_amd64.tar.gz',
    archiveType: 'targz',
    innerName: isWin ? 'polaris.exe' : 'polaris',
  },
  {
    name: 'kubescape',
    version: 'v4.0.21',
    bin: exe('kubescape'),
    url: isWin
      ? 'https://github.com/kubescape/kubescape/releases/download/v4.0.21/kubescape_4.0.21_windows_amd64.tar.gz'
      : 'https://github.com/kubescape/kubescape/releases/download/v4.0.21/kubescape_4.0.21_linux_amd64.tar.gz',
    archiveType: 'targz',
    innerName: isWin ? 'kubescape.exe' : 'kubescape',
  },
];

async function downloadFile(url, dest) {
  const res = await fetch(url, { headers: { 'User-Agent': 'kubecut-bench' }, redirect: 'follow' });
  if (!res.ok) throw new Error(`HTTP ${res.status} downloading ${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(dest, buf);
  return buf.length;
}

function findBinaryRecursive(dir, targetName) {
  for (const ent of fs.readdirSync(dir)) {
    const full = path.join(dir, ent);
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      const found = findBinaryRecursive(full, targetName);
      if (found) return found;
    } else if (ent.toLowerCase() === targetName.toLowerCase() || ent.toLowerCase().startsWith(targetName.replace(/\.exe$/, '').toLowerCase()) && ent.endsWith('.exe')) {
      return full;
    }
  }
  return null;
}

async function installTool(t) {
  if (fs.existsSync(t.bin)) {
    console.log(`[cached] ${t.name} ${t.version} -> ${t.bin}`);
    return;
  }
  const stageDir = path.join(TOOLS_DIR, `_stage_${t.name}`);
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true });

  const archivePath = path.join(stageDir, t.archiveType === 'zip' ? 'pkg.zip' : 'pkg.tar.gz');
  console.log(`[fetch]  ${t.name} ${t.version} ...`);
  const bytes = await downloadFile(t.url, archivePath);
  console.log(`         downloaded ${(bytes / 1e6).toFixed(1)} MB, extracting...`);

  if (t.archiveType === 'zip') {
    execFileSync('powershell', [
      '-NoProfile',
      '-Command',
      `Expand-Archive -Path '${archivePath}' -DestinationPath '${stageDir}' -Force`,
    ], { stdio: 'inherit' });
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
  console.log(`[ready]  ${t.name} ${t.version} -> ${t.bin}`);
}

async function main() {
  for (const t of TOOLS) {
    await installTool(t);
  }
  console.log('\nAll 4 enterprise scanners ready in .bench-tools/!');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
