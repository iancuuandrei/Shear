#!/usr/bin/env node
/**
 * Fetches verbatim, permissively licensed (MIT / Apache-2.0) upstream Kubernetes
 * security benchmark corpora and production CNCF manifests, pinning exact
 * GitHub commit SHAs and recording attribution in benchmarks/corpora/SOURCES.json.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = path.resolve('benchmarks/corpora');
fs.mkdirSync(ROOT, { recursive: true });

function curl(url, headers = []) {
  const args = ['-sSL', '--fail'];
  for (const h of headers) args.push('-H', h);
  args.push(url);
  const bin = process.platform === 'win32' ? 'curl.exe' : 'curl';
  return execFileSync(bin, args, { maxBuffer: 32 * 1024 * 1024 }).toString('utf-8');
}

function ghJson(apiPath) {
  return JSON.parse(
    curl(`https://api.github.com/${apiPath}`, ['Accept: application/vnd.github+json', 'User-Agent: kubecut-bench'])
  );
}

function writeFile(relPath, content) {
  const full = path.join(ROOT, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');
}

const sources = [];

// 1. DataDog/KubeHound — 24 official attack test manifests (Apache-2.0)
{
  const repo = 'DataDog/KubeHound';
  const info = ghJson(`repos/${repo}`);
  const commit = ghJson(`repos/${repo}/commits/${info.default_branch}`);
  const sha = commit.sha;
  const tree = ghJson(`repos/${repo}/git/trees/${sha}?recursive=1`).tree;
  const attacks = tree
    .filter((x) => x.type === 'blob' && x.path.startsWith('test/setup/test-cluster/attacks/') && x.path.endsWith('.yaml'))
    .map((x) => x.path);

  console.log(`[1/4] Fetching ${attacks.length} manifests from ${repo}@${sha.slice(0, 7)}...`);
  for (const p of attacks) {
    const content = curl(`https://raw.githubusercontent.com/${repo}/${sha}/${p}`);
    writeFile(path.join('datadog-kubehound', path.basename(p)), content);
  }
  sources.push({
    corpus: 'datadog-kubehound',
    repo,
    url: `https://github.com/${repo}`,
    license: info.license?.spdx_id ?? 'Apache-2.0',
    commitSha: sha,
    fileCount: attacks.length,
    description: 'Official Datadog KubeHound system-test attack manifests',
  });
}

// 2. BishopFox/badPods — all 128 verbatim BadPods manifests across 8 categories x 8 workload kinds (MIT)
{
  const repo = 'BishopFox/badPods';
  const info = ghJson(`repos/${repo}`);
  const commit = ghJson(`repos/${repo}/commits/${info.default_branch}`);
  const sha = commit.sha;
  const tree = ghJson(`repos/${repo}/git/trees/${sha}?recursive=1`).tree;
  const manifests = tree
    .filter((x) => x.type === 'blob' && x.path.startsWith('manifests/') && x.path.endsWith('.yaml'))
    .map((x) => x.path);

  console.log(`[2/4] Fetching ${manifests.length} manifests from ${repo}@${sha.slice(0, 7)}...`);
  for (const p of manifests) {
    const content = curl(`https://raw.githubusercontent.com/${repo}/${sha}/${p}`);
    const rel = p.replace(/^manifests\//, '');
    writeFile(path.join('bishopfox-badpods', rel), content);
  }
  sources.push({
    corpus: 'bishopfox-badpods',
    repo,
    url: `https://github.com/${repo}`,
    license: info.license?.spdx_id ?? 'MIT',
    commitSha: sha,
    fileCount: manifests.length,
    description: 'All 128 Bishop Fox BadPods manifests (112 vulnerable across 7 attack categories + 16 nothing-allowed safe controls)',
  });
}

// 3. madhuakula/kubernetes-goat — official scenario manifests (MIT)
{
  const repo = 'madhuakula/kubernetes-goat';
  const info = ghJson(`repos/${repo}`);
  const commit = ghJson(`repos/${repo}/commits/${info.default_branch}`);
  const sha = commit.sha;
  const tree = ghJson(`repos/${repo}/git/trees/${sha}?recursive=1`).tree;
  const scenarioFiles = tree
    .filter(
      (x) =>
        x.type === 'blob' &&
        x.path.startsWith('scenarios/') &&
        x.path.endsWith('.yaml') &&
        !x.path.includes('Chart.yaml') &&
        !x.path.includes('values.yaml') &&
        !x.path.includes('/templates/')
    )
    .map((x) => x.path);

  console.log(`[3/4] Fetching ${scenarioFiles.length} scenario manifests from ${repo}@${sha.slice(0, 7)}...`);
  for (const p of scenarioFiles) {
    const content = curl(`https://raw.githubusercontent.com/${repo}/${sha}/${p}`);
    const rel = p.replace(/^scenarios\//, '');
    writeFile(path.join('kubernetes-goat', rel), content);
  }
  sources.push({
    corpus: 'kubernetes-goat',
    repo,
    url: `https://github.com/${repo}`,
    license: info.license?.spdx_id ?? 'MIT',
    commitSha: sha,
    fileCount: scenarioFiles.length,
    description: 'Official Kubernetes Goat vulnerable-by-design scenario manifests',
  });
}

// 4. Real Production CNCF Operator Manifests (Apache-2.0)
{
  const cncfTargets = [
    {
      name: 'ingress-nginx.yaml',
      repo: 'kubernetes/ingress-nginx',
      pathInRepo: 'deploy/static/provider/cloud/deploy.yaml',
      desc: 'Official Kubernetes Ingress-NGINX Cloud Controller deployment manifest',
    },
    {
      name: 'kubernetes-dashboard.yaml',
      repo: 'kubernetes/dashboard',
      ref: 'v2.7.0',
      pathInRepo: 'aio/deploy/recommended.yaml',
      desc: 'Official Kubernetes Dashboard v2.7.0 recommended deployment manifest',
    },
    {
      name: 'argocd-core-install.yaml',
      repo: 'argoproj/argo-cd',
      pathInRepo: 'manifests/core-install.yaml',
      desc: 'Official Argo CD core-install manifest (RBAC, ServiceAccounts, Deployments, StatefulSets)',
    },
  ];

  console.log(`[4/4] Fetching ${cncfTargets.length} production CNCF manifests...`);
  for (const t of cncfTargets) {
    const info = ghJson(`repos/${t.repo}`);
    const ref = t.ref ?? info.default_branch;
    const commit = ghJson(`repos/${t.repo}/commits/${ref}`);
    const sha = commit.sha;
    let content = curl(`https://raw.githubusercontent.com/${t.repo}/${sha}/${t.pathInRepo}`);
    // Strip multi-thousand-line OpenAPI CustomResourceDefinition docs ONLY if file > 400KB to keep git repo light while keeping 100% of RBAC/Workload/Service/Secret docs intact?
    // Wait: let's check size first! core-install.yaml is much smaller; keep verbatim if <= 600KB!
    if (content.length > 600_000) {
      const docs = content.split(/\r?\n---\r?\n/);
      const nonCrd = docs.filter((d) => !/^kind:\s*CustomResourceDefinition\b/m.test(d));
      content = `# Verbatim non-CRD resources from ${t.repo}@${sha} (${t.pathInRepo}); CRDs omitted for repo size\n` + nonCrd.join('\n---\n');
    }
    writeFile(path.join('cncf-production', t.name), content);
    sources.push({
      corpus: `cncf-production/${t.name}`,
      repo: t.repo,
      url: `https://github.com/${t.repo}`,
      license: info.license?.spdx_id ?? 'Apache-2.0',
      commitSha: sha,
      fileCount: 1,
      bytes: content.length,
      description: t.desc,
    });
  }
}

writeFile('SOURCES.json', JSON.stringify({ fetchedAt: new Date().toISOString(), sources }, null, 2));
console.log('Done! Recorded exact commit SHAs & licenses in benchmarks/corpora/SOURCES.json');
console.log(JSON.stringify(sources, null, 2));
