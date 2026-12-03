#!/usr/bin/env node
/**
 * Fetches pinned, open-source third-party conformance & messy-production corpora into
 * `benchmarks/corpora/external-conformance/`, sanitizes every text file via `sanitize-corpora.mjs`
 * (zero secret leaks), and records exact repo, license, commit SHA, and file count in
 * `benchmarks/corpora/SOURCES.json`.
 *
 * Corpora fetched:
 * 1. mattfenwick/cyclonus (MIT) — official K8s SIG-Network NetworkPolicy policies + analyze-probe truth matrix
 * 2. DataDog/pathfinding.cloud (Apache-2.0) — structured AWS & GCP IAM privilege-escalation paths
 * 3. kubernetes/k8s.io (Apache-2.0) — real production AWS/GCP Terraform & K8s app manifests
 * 4. cilium/cilium (Apache-2.0) — official upstream CiliumNetworkPolicy & CiliumClusterwideNetworkPolicy manifests
 * 5. istio/istio (Apache-2.0) — official upstream Istio AuthorizationPolicy test manifests
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sanitizeCorpusContent, scanDirectoryForSecrets } from './sanitize-corpora.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const OUT_ROOT = path.join(REPO_ROOT, 'benchmarks', 'corpora', 'external-conformance');
const SOURCES_PATH = path.join(REPO_ROOT, 'benchmarks', 'corpora', 'SOURCES.json');

const PINNED = {
  cyclonus: {
    repo: 'mattfenwick/cyclonus',
    sha: '12f646fbd7d35c4e2444d9d549d806438b47350e',
    license: 'MIT',
    description:
      'Kubernetes SIG-Network Cyclonus NetworkPolicy conformance policies and official 9x9 ingress/egress/combined truth-table probe output',
  },
  pathfinding: {
    repo: 'DataDog/pathfinding.cloud',
    sha: 'b3f449e50cb7e5f7c25847607b295e0b8b06a997',
    license: 'Apache-2.0',
    description:
      'Datadog pathfinding.cloud structured AWS (IAM/STS/Lambda/EC2/ECS/CloudFormation/SSM) and GCP (IAM/CloudFunctions/CloudRun) privilege-escalation catalog',
  },
  k8sIo: {
    repo: 'kubernetes/k8s.io',
    sha: '050adcd7cf57f1b61d14a09cb548c55065cc75b9',
    license: 'Apache-2.0',
    description:
      'Real production Kubernetes infrastructure manifests (apps/codesearch, gcsweb, k8s-io, cert-manager) and AWS/GCP Terraform (artifacts.k8s.io, audit-account, boskos, gcve)',
  },
  cilium: {
    repo: 'cilium/cilium',
    sha: '28a6f5a5f41a2b1ef2b83e9f9d601e0f90de2e80',
    license: 'Apache-2.0',
    description:
      'Official upstream Cilium L3/L4/L7 CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy example manifests',
  },
  istio: {
    repo: 'istio/istio',
    sha: '2131a0a6725e00a6173c85fd0af46727d079e6fe',
    license: 'Apache-2.0',
    description:
      'Official upstream Istio pilot/pkg/security/authz AuthorizationPolicy test manifests',
  },
};

function ghJson(endpoint) {
  return JSON.parse(
    execFileSync('gh', ['api', endpoint], {
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    })
  );
}

function resolveFullSha(repo, shortOrBranch) {
  const info = ghJson(`repos/${repo}/commits/${shortOrBranch}`);
  return info.sha;
}

function fetchRaw(repo, sha, remotePath) {
  const url = `https://raw.githubusercontent.com/${repo}/${sha}/${remotePath}`;
  return execFileSync('curl', ['-fsSL', url], {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
}

function writeSanitized(destPath, content, relLabel) {
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  const finalContent = sanitizeCorpusContent(relLabel, content);
  fs.writeFileSync(destPath, finalContent, 'utf8');
  return Buffer.byteLength(finalContent, 'utf8');
}

async function main() {
  fs.mkdirSync(OUT_ROOT, { recursive: true });
  const sourceEntries = [];

  // Resolve exact full SHAs from GitHub
  const shas = {
    cyclonus: resolveFullSha(PINNED.cyclonus.repo, '12f646fbd7d3'),
    pathfinding: resolveFullSha(PINNED.pathfinding.repo, 'b3f449e50cb7'),
    k8sIo: resolveFullSha(PINNED.k8sIo.repo, '050adcd7cf57'),
    cilium: resolveFullSha(PINNED.cilium.repo, '28a6f5a5f41a'),
    istio: resolveFullSha(PINNED.istio.repo, '2131a0a6725e'),
  };

  // 1. mattfenwick/cyclonus
  {
    const sha = shas.cyclonus;
    const tree = ghJson(`repos/${PINNED.cyclonus.repo}/git/trees/${sha}?recursive=1`).tree.map((x) => x.path);
    const files = [
      ...tree.filter((p) => p.startsWith('networkpolicies/') && p.endsWith('.yaml')),
      'examples/probe.json',
      'examples/targets.json',
      'examples/traffic.json',
      'examples/cyclonus-output/analyze-probe.txt',
      'examples/cyclonus-output/analyze-query-traffic.txt',
    ].filter((p) => tree.includes(p));
    let bytes = 0;
    for (const rel of files) {
      const raw = fetchRaw(PINNED.cyclonus.repo, sha, rel);
      bytes += writeSanitized(path.join(OUT_ROOT, 'cyclonus', rel), raw, `external-conformance/cyclonus/${rel}`);
    }
    console.log(`[cyclonus] fetched ${files.length} files (${bytes} bytes) @ ${sha.slice(0, 12)}`);
    sourceEntries.push({
      corpus: 'external-conformance/cyclonus',
      repo: PINNED.cyclonus.repo,
      url: `https://github.com/${PINNED.cyclonus.repo}`,
      license: PINNED.cyclonus.license,
      commitSha: sha,
      fileCount: files.length,
      storedBytes: bytes,
      description: PINNED.cyclonus.description,
    });
  }

  // 2. DataDog/pathfinding.cloud (curated core IAM/STS/Lambda/EC2/ECS/CFN/SSM AWS + all GCP paths)
  {
    const sha = shas.pathfinding;
    const tree = ghJson(`repos/${PINNED.pathfinding.repo}/git/trees/${sha}?recursive=1`).tree.map((x) => x.path);
    const prefixes = [
      'data/paths/aws/iam/',
      'data/paths/aws/sts/',
      'data/paths/aws/lambda/',
      'data/paths/aws/ec2/',
      'data/paths/aws/ecs/',
      'data/paths/aws/cloudformation/',
      'data/paths/aws/ssm/',
      'data/paths/gcp/',
    ];
    const files = tree.filter(
      (p) => p.endsWith('.yaml') && prefixes.some((pref) => p.startsWith(pref))
    );
    let bytes = 0;
    for (const rel of files) {
      const raw = fetchRaw(PINNED.pathfinding.repo, sha, rel);
      bytes += writeSanitized(
        path.join(OUT_ROOT, 'datadog-pathfinding-cloud', rel.replace(/^data\/paths\//, '')),
        raw,
        `external-conformance/datadog-pathfinding-cloud/${rel}`
      );
    }
    console.log(`[pathfinding.cloud] fetched ${files.length} files (${bytes} bytes) @ ${sha.slice(0, 12)}`);
    sourceEntries.push({
      corpus: 'external-conformance/datadog-pathfinding-cloud',
      repo: PINNED.pathfinding.repo,
      url: `https://github.com/${PINNED.pathfinding.repo}`,
      license: PINNED.pathfinding.license,
      commitSha: sha,
      fileCount: files.length,
      storedBytes: bytes,
      description: PINNED.pathfinding.description,
    });
  }

  // 3. kubernetes/k8s.io (real messy production AWS/GCP Terraform + K8s apps)
  {
    const sha = shas.k8sIo;
    const tree = ghJson(`repos/${PINNED.k8sIo.repo}/git/trees/${sha}?recursive=1`).tree.map((x) => x.path);
    const wantedPrefixes = [
      'infra/aws/terraform/artifacts.k8s.io/',
      'infra/aws/terraform/audit-account/',
      'infra/gcp/terraform/boskos/',
      'infra/gcp/terraform/k8s-infra-gcp-gcve/',
      'apps/codesearch/',
      'apps/gcsweb/',
      'apps/k8s-io/',
    ];
    const files = tree.filter(
      (p) =>
        (p.endsWith('.tf') || p.endsWith('.yaml') || p.endsWith('.yml')) &&
        wantedPrefixes.some((pref) => p.startsWith(pref))
    );
    let bytes = 0;
    for (const rel of files) {
      const raw = fetchRaw(PINNED.k8sIo.repo, sha, rel);
      bytes += writeSanitized(
        path.join(OUT_ROOT, 'kubernetes-k8s-io', rel),
        raw,
        `external-conformance/kubernetes-k8s-io/${rel}`
      );
    }
    console.log(`[kubernetes/k8s.io] fetched ${files.length} files (${bytes} bytes) @ ${sha.slice(0, 12)}`);
    sourceEntries.push({
      corpus: 'external-conformance/kubernetes-k8s-io',
      repo: PINNED.k8sIo.repo,
      url: `https://github.com/${PINNED.k8sIo.repo}`,
      license: PINNED.k8sIo.license,
      commitSha: sha,
      fileCount: files.length,
      storedBytes: bytes,
      description: PINNED.k8sIo.description,
    });
  }

  // 4. cilium/cilium upstream example policies
  {
    const sha = shas.cilium;
    const files = [
      'examples/policies/l7/http/http.yaml',
      'examples/policies/l7/http/l7_multi.yaml',
      'examples/policies/l3/cidr/cidr.yaml',
      'examples/policies/l3/egress-default-deny/egress-default-deny.yaml',
      'examples/policies/l3/ingress-allow-all/ingress-allow-all.yaml',
      'examples/policies/kubernetes/clusterwide/clusterscope-policy.yaml',
      'examples/policies/kubernetes/clusterwide/health.yaml',
      'examples/policies/kubernetes/namespace/isolate-namespaces.yaml',
      'examples/policies/kubernetes/namespace/namespace-policy.yaml',
      'examples/policies/kubernetes/serviceaccount/serviceaccount-policy.yaml',
    ];
    let bytes = 0;
    for (const rel of files) {
      const raw = fetchRaw(PINNED.cilium.repo, sha, rel);
      const shortName = rel.replace(/^examples\/policies\//, '');
      bytes += writeSanitized(
        path.join(OUT_ROOT, 'cilium-policies', shortName),
        raw,
        `external-conformance/cilium-policies/${shortName}`
      );
    }
    console.log(`[cilium/cilium] fetched ${files.length} files (${bytes} bytes) @ ${sha.slice(0, 12)}`);
    sourceEntries.push({
      corpus: 'external-conformance/cilium-policies',
      repo: PINNED.cilium.repo,
      url: `https://github.com/${PINNED.cilium.repo}`,
      license: PINNED.cilium.license,
      commitSha: sha,
      fileCount: files.length,
      storedBytes: bytes,
      description: PINNED.cilium.description,
    });
  }

  // 5. istio/istio upstream AuthorizationPolicy test manifests
  {
    const sha = shas.istio;
    const httpDir = ghJson(`repos/${PINNED.istio.repo}/contents/pilot/pkg/security/authz/builder/testdata/http?ref=${sha}`);
    const files = (Array.isArray(httpDir) ? httpDir : [])
      .map((x) => x.path)
      .filter((p) => p.endsWith('-in.yaml'))
      .slice(0, 16);
    let bytes = 0;
    for (const rel of files) {
      const raw = fetchRaw(PINNED.istio.repo, sha, rel);
      const name = path.basename(rel);
      bytes += writeSanitized(
        path.join(OUT_ROOT, 'istio-authz', name),
        raw,
        `external-conformance/istio-authz/${name}`
      );
    }
    console.log(`[istio/istio] fetched ${files.length} files (${bytes} bytes) @ ${sha.slice(0, 12)}`);
    sourceEntries.push({
      corpus: 'external-conformance/istio-authz',
      repo: PINNED.istio.repo,
      url: `https://github.com/${PINNED.istio.repo}`,
      license: PINNED.istio.license,
      commitSha: sha,
      fileCount: files.length,
      storedBytes: bytes,
      description: PINNED.istio.description,
    });
  }

  // Verify zero secret hits across all newly fetched conformance corpora
  const secretHits = scanDirectoryForSecrets(OUT_ROOT, { includeGzip: true });
  if (secretHits.length > 0) {
    throw new Error(
      `Secret hygiene check failed on fetched conformance corpora: ${secretHits
        .slice(0, 10)
        .map((h) => `${h.relPath}:${h.line} [${h.rule}]`)
        .join(', ')}`
    );
  }

  // Merge cleanly into benchmarks/corpora/SOURCES.json (replacing any prior external-conformance/* entries)
  const sourcesDoc = JSON.parse(fs.readFileSync(SOURCES_PATH, 'utf8'));
  const kept = (sourcesDoc.sources ?? []).filter(
    (s) => !String(s.corpus ?? '').startsWith('external-conformance/')
  );
  sourcesDoc.sources = [...kept, ...sourceEntries];
  fs.writeFileSync(SOURCES_PATH, JSON.stringify(sourcesDoc, null, 2) + '\n', 'utf8');
  console.log(`Updated SOURCES.json -> total ${sourcesDoc.sources.length} pinned corpora.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
