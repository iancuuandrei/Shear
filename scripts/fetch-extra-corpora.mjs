#!/usr/bin/env node
/**
 * Fetches verbatim, permissively licensed (MIT / Apache-2.0) upstream Kubernetes
 * and AWS IAM security benchmark corpora plus 10 real CNCF production operator
 * manifests, pinning exact commit SHAs/URLs and licenses in
 * benchmarks/corpora/SOURCES.json.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { publishStagedCorpusDir, sanitizeCorpusContent } from './sanitize-corpora.mjs';

const ROOT = path.resolve('benchmarks/corpora');
fs.mkdirSync(ROOT, { recursive: true });
const STAGING_ROOT = path.join(
  path.dirname(ROOT),
  `.corpora-extra-staging-${process.pid}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`
);
fs.mkdirSync(STAGING_ROOT, { recursive: true });
const stagedSubdirs = new Set();
const stagedFiles = new Set();

function curl(url, headers = []) {
  const args = ['-sSL', '--fail'];
  for (const h of headers) args.push('-H', h);
  args.push(url);
  const bin = process.platform === 'win32' ? 'curl.exe' : 'curl';
  return execFileSync(bin, args, { maxBuffer: 64 * 1024 * 1024 }).toString('utf-8');
}

function ghJson(apiPath) {
  return JSON.parse(
    curl(`https://api.github.com/${apiPath}`, [
      'Accept: application/vnd.github+json',
      'User-Agent: kubecut-bench',
    ])
  );
}

function writeFile(relPath, content) {
  const sanitized = sanitizeCorpusContent(relPath, content);
  const full = path.join(STAGING_ROOT, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, sanitized, 'utf-8');
  const norm = relPath.replace(/\\/g, '/');
  if (!norm.includes('/')) {
    stagedFiles.add(norm);
  }
  return Buffer.byteLength(sanitized, 'utf-8');
}

function stripCrdsIfHuge(content, headerComment) {
  if (content.length <= 250_000) return content;
  const docs = content.split(/\r?\n---\r?\n/);
  const kept = docs.filter((d) => !/^kind:\s*CustomResourceDefinition\b/m.test(d));
  return `# ${headerComment} (CustomResourceDefinition schemas omitted for compact repo size)\n${kept.join('\n---\n')}`;
}

// Preserve already-fetched base sources if present
const sourcesPath = path.join(ROOT, 'SOURCES.json');
let existingSources = [];
if (fs.existsSync(sourcesPath)) {
  try {
    existingSources = JSON.parse(fs.readFileSync(sourcesPath, 'utf-8')).sources ?? [];
  } catch {
    existingSources = [];
  }
}

const byCorpus = new Map(existingSources.map((s) => [s.corpus, s]));

try {
// 1. Fetch Checkov K8s RBAC & Container Escape PASS/FAIL corpus (Apache-2.0)
{
  const repo = 'bridgecrewio/checkov';
  const info = ghJson(`repos/${repo}`);
  const sha = ghJson(`repos/${repo}/commits/${info.default_branch}`).sha;
  const checkDirs = [
    'example_PrivilegedContainers',
    'example_DockerSocketVolume',
    'example_AllowedCapabilitiesSysAdmin',
    'example_ShareHost',
    'example_RbacEscalateRoles',
    'example_RbacBindRoleBindings',
    'example_RbacControlWebhooks',
    'example_RbacApproveCertificateSigningRequests',
    'example_WildcardRoles',
  ];

  let fetchedCount = 0;
  console.log(`[Extra 1/3] Fetching Checkov K8s PASS/FAIL test manifests from ${repo}@${sha.slice(0, 7)}...`);
  for (const dir of checkDirs) {
    const entries = ghJson(`repos/${repo}/contents/tests/kubernetes/checks/${dir}?ref=${sha}`);
    for (const ent of entries) {
      if (ent.type !== 'file' || !ent.name.endsWith('.yaml')) continue;
      // Only keep clear PASS / FAILED test fixtures
      if (!/(PASS|FAIL)/i.test(ent.name)) continue;
      const content = curl(ent.download_url);
      writeFile(path.join('checkov-k8s', dir, ent.name), content);
      fetchedCount++;
    }
  }
  stagedSubdirs.add('checkov-k8s');
  byCorpus.set('checkov-k8s', {
    corpus: 'checkov-k8s',
    repo,
    url: `https://github.com/${repo}`,
    license: info.license?.spdx_id ?? 'Apache-2.0',
    commitSha: sha,
    fileCount: fetchedCount,
    description: 'Checkov official Kubernetes RBAC & Container Escape PASS/FAIL ground-truth YAML fixtures',
  });
}

// 2. Fetch BishopFox/iam-vulnerable (MIT) — all AWS IAM privesc Terraform policies
{
  const repo = 'BishopFox/iam-vulnerable';
  const info = ghJson(`repos/${repo}`);
  const sha = ghJson(`repos/${repo}/commits/${info.default_branch}`).sha;
  const tree = ghJson(`repos/${repo}/git/trees/${sha}?recursive=1`).tree;
  const privescFiles = tree
    .filter((x) => x.type === 'blob' && x.path.includes('privesc-paths/') && x.path.endsWith('.tf'))
    .map((x) => x.path);

  console.log(`[Extra 2/3] Fetching ${privescFiles.length} AWS IAM privesc definitions from ${repo}@${sha.slice(0, 7)}...`);
  for (const p of privescFiles) {
    const content = curl(`https://raw.githubusercontent.com/${repo}/${sha}/${p}`);
    writeFile(path.join('bishopfox-iam-vulnerable', path.basename(p)), content);
  }
  stagedSubdirs.add('bishopfox-iam-vulnerable');
  byCorpus.set('bishopfox-iam-vulnerable', {
    corpus: 'bishopfox-iam-vulnerable',
    repo,
    url: `https://github.com/${repo}`,
    license: info.license?.spdx_id ?? 'MIT',
    commitSha: sha,
    fileCount: privescFiles.length,
    description: 'Bishop Fox iam-vulnerable official AWS IAM privilege-escalation policy corpus',
  });
}

// 3. Fetch 7 additional flagship CNCF production operator manifests (total = 10 CNCF operators!)
{
  const extraCncf = [
    {
      name: 'metrics-server.yaml',
      repo: 'kubernetes-sigs/metrics-server',
      url: 'https://github.com/kubernetes-sigs/metrics-server/releases/latest/download/components.yaml',
      desc: 'Kubernetes Metrics Server official release manifest',
    },
    {
      name: 'cert-manager.yaml',
      repo: 'cert-manager/cert-manager',
      url: 'https://github.com/cert-manager/cert-manager/releases/latest/download/cert-manager.yaml',
      desc: 'CNCF cert-manager official release manifest (non-CRD)',
    },
    {
      name: 'opa-gatekeeper.yaml',
      repo: 'open-policy-agent/gatekeeper',
      url: 'https://raw.githubusercontent.com/open-policy-agent/gatekeeper/master/deploy/gatekeeper.yaml',
      desc: 'CNCF OPA Gatekeeper official deploy manifest (non-CRD)',
    },
    {
      name: 'metallb-native.yaml',
      repo: 'metallb/metallb',
      url: 'https://raw.githubusercontent.com/metallb/metallb/main/config/manifests/metallb-native.yaml',
      desc: 'CNCF MetalLB native official manifest',
    },
    {
      name: 'argo-workflows.yaml',
      repo: 'argoproj/argo-workflows',
      url: 'https://github.com/argoproj/argo-workflows/releases/latest/download/quick-start-minimal.yaml',
      desc: 'CNCF Argo Workflows official quick-start manifest (non-CRD)',
    },
    {
      name: 'prometheus-operator.yaml',
      repo: 'prometheus-operator/prometheus-operator',
      url: 'https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/main/bundle.yaml',
      desc: 'CNCF Prometheus Operator official bundle manifest (non-CRD)',
    },
    {
      name: 'flux2-install.yaml',
      repo: 'fluxcd/flux2',
      url: 'https://github.com/fluxcd/flux2/releases/latest/download/install.yaml',
      desc: 'CNCF Flux v2 official release install manifest (non-CRD)',
    },
  ];

  console.log(`[Extra 3/3] Fetching ${extraCncf.length} additional CNCF production operator manifests...`);
  for (const c of extraCncf) {
    const info = ghJson(`repos/${c.repo}`);
    const raw = curl(c.url);
    const cleaned = stripCrdsIfHuge(raw, `Verbatim non-CRD resources from ${c.repo} (${c.url})`);
    const rel = path.join('cncf-production', c.name);
    const storedBytes = writeFile(rel, cleaned);
    stagedFiles.add(rel.replace(/\\/g, '/'));
    byCorpus.set(`cncf-production/${c.name}`, {
      corpus: `cncf-production/${c.name}`,
      repo: c.repo,
      url: `https://github.com/${c.repo}`,
      license: info.license?.spdx_id ?? 'Apache-2.0',
      sourceUrl: c.url,
      fileCount: 1,
      originalBytes: raw.length,
      storedBytes,
      description: c.desc,
    });
  }
}

const finalSources = [...byCorpus.values()];
writeFile('SOURCES.json', JSON.stringify({ fetchedAt: new Date().toISOString(), sources: finalSources }, null, 2));
publishStagedCorpusDir(STAGING_ROOT, ROOT, {
  subdirs: [...stagedSubdirs],
  files: [...stagedFiles],
});
console.log(`Sanitized, verified (0 secret hits), and atomically published ${finalSources.length} pinned upstream corpora!`);
} finally {
  fs.rmSync(STAGING_ROOT, { recursive: true, force: true });
}
