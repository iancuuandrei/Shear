#!/usr/bin/env node
/**
 * Fetches 10 additional flagship enterprise-production Kubernetes & Multi-Cloud IAM
 * corpora (Apache-2.0 / MIT / BSD-3-Clause) and updates benchmarks/corpora/SOURCES.json:
 *  - CNCF Envoy Gateway, OpenTelemetry Operator, CloudNativePG, KubeVirt, SPIFFE/SPIRE,
 *    Fluent Bit, kube-state-metrics, Strimzi Kafka Operator
 *  - AWS EKS Load Balancer Controller (manifest + real iam_policy.json) & Cluster Autoscaler
 *  - Azure AKS Workload Identity webhook (MIT)
 *  - Salesforce Cloudsplaining real AWS get-account-authorization-details JSON (BSD-3-Clause)
 *  - Google Cloud Bank of Anthos multi-service reference app
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = path.resolve('benchmarks/corpora');
const CURL_BIN = process.platform === 'win32' ? 'curl.exe' : 'curl';

function curl(url) {
  return execFileSync(CURL_BIN, ['-sSL', '--fail', url], {
    maxBuffer: 64 * 1024 * 1024,
  }).toString('utf-8');
}

function writeFile(relPath, content) {
  const full = path.join(ROOT, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');
}

function stripCrdsIfLarge(content, headerComment) {
  if (content.length <= 200_000) return content;
  const docs = content.split(/\r?\n---\r?\n/);
  const kept = docs.filter((d) => !/^kind:\s*CustomResourceDefinition\b/m.test(d));
  return `${headerComment}\n${kept.join('\n---\n')}`;
}

const sourcesPath = path.join(ROOT, 'SOURCES.json');
const existing = JSON.parse(fs.readFileSync(sourcesPath, 'utf-8'));
const map = new Map(existing.sources.map((s) => [s.corpus, s]));
const upsert = (e) => map.set(e.corpus, e);

const SINGLE_MANIFESTS = [
  {
    file: 'envoy-gateway.yaml',
    repo: 'envoyproxy/gateway',
    license: 'Apache-2.0',
    url: 'https://github.com/envoyproxy/gateway/releases/latest/download/install.yaml',
    desc: 'CNCF Envoy Gateway API control plane manifest (non-CRD)',
  },
  {
    file: 'opentelemetry-operator.yaml',
    repo: 'open-telemetry/opentelemetry-operator',
    license: 'Apache-2.0',
    url: 'https://github.com/open-telemetry/opentelemetry-operator/releases/latest/download/opentelemetry-operator.yaml',
    desc: 'CNCF OpenTelemetry Operator auto-instrumentation & webhook manifest (non-CRD)',
  },
  {
    file: 'cloudnative-pg.yaml',
    repo: 'cloudnative-pg/cloudnative-pg',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/release-1.27/releases/cnpg-1.27.4.yaml',
    desc: 'CNCF CloudNativePG stateful PostgreSQL operator manifest (non-CRD)',
  },
  {
    file: 'kubevirt-operator.yaml',
    repo: 'kubevirt/kubevirt',
    license: 'Apache-2.0',
    url: 'https://github.com/kubevirt/kubevirt/releases/latest/download/kubevirt-operator.yaml',
    desc: 'CNCF KubeVirt VM/hypervisor operator manifest (non-CRD)',
  },
  {
    file: 'aws-load-balancer-controller.yaml',
    repo: 'kubernetes-sigs/aws-load-balancer-controller',
    license: 'Apache-2.0',
    url: 'https://github.com/kubernetes-sigs/aws-load-balancer-controller/releases/download/v2.14.1/v2_14_1_full.yaml',
    desc: 'AWS EKS Load Balancer Controller official manifest (non-CRD)',
  },
  {
    file: 'aws-cluster-autoscaler.yaml',
    repo: 'kubernetes/autoscaler',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/kubernetes/autoscaler/master/cluster-autoscaler/cloudprovider/aws/examples/cluster-autoscaler-autodiscover.yaml',
    desc: 'Kubernetes Cluster Autoscaler for AWS EKS official autodiscover manifest',
  },
  {
    file: 'azure-workload-identity.yaml',
    repo: 'Azure/azure-workload-identity',
    license: 'MIT',
    url: 'https://raw.githubusercontent.com/Azure/azure-workload-identity/main/deploy/azure-wi-webhook.yaml',
    desc: 'Microsoft Azure AKS Workload Identity mutating webhook manifest',
  },
  {
    file: 'strimzi-kafka-operator.yaml',
    repo: 'strimzi/strimzi-kafka-operator',
    license: 'Apache-2.0',
    url: 'https://github.com/strimzi/strimzi-kafka-operator/releases/latest/download/strimzi-cluster-operator-0.45.0.yaml',
    fallbackUrl: 'https://github.com/strimzi/strimzi-kafka-operator/releases/download/0.45.0/strimzi-cluster-operator-0.45.0.yaml',
    desc: 'CNCF Strimzi Kafka Operator production manifest (non-CRD)',
  },
];

console.log('1) Fetching 8 additional single-file production CNCF / Cloud manifests...');
for (const m of SINGLE_MANIFESTS) {
  try {
    let raw;
    try {
      raw = curl(m.url);
    } catch {
      if (m.fallbackUrl) raw = curl(m.fallbackUrl);
      else throw new Error('download failed');
    }
    const body = stripCrdsIfLarge(raw, `# Source: ${m.url} (CRDs omitted for compact repo)`);
    writeFile(`cncf-production/${m.file}`, body);
    upsert({
      corpus: `cncf-production/${m.file}`,
      repo: m.repo,
      url: `https://github.com/${m.repo}`,
      license: m.license,
      sourceUrl: m.url,
      fileCount: 1,
      storedBytes: body.length,
      description: m.desc,
    });
    console.log(`   OK ${m.file} (${(body.length / 1024).toFixed(1)} KB)`);
  } catch (e) {
    console.warn(`   SKIP ${m.file}: ${e.message}`);
  }
}

// Multi-file bundles concatenated cleanly into single YAML per system
const MULTI_BUNDLES = [
  {
    file: 'spiffe-spire.yaml',
    repo: 'spiffe/spire-tutorials',
    license: 'Apache-2.0',
    desc: 'CNCF SPIFFE/SPIRE zero-trust workload identity server + DaemonSet agent',
    urls: [
      'spire-namespace.yaml',
      'server-account.yaml',
      'server-cluster-role.yaml',
      'server-service.yaml',
      'server-statefulset.yaml',
      'agent-account.yaml',
      'agent-cluster-role.yaml',
      'agent-daemonset.yaml',
    ].map((f) => `https://raw.githubusercontent.com/spiffe/spire-tutorials/main/k8s/quickstart/${f}`),
  },
  {
    file: 'fluent-bit-logging.yaml',
    repo: 'fluent/fluent-bit-kubernetes-logging',
    license: 'Apache-2.0',
    desc: 'CNCF Fluent Bit Kubernetes node logging DaemonSet & RBAC',
    urls: [
      'fluent-bit-service-account.yaml',
      'fluent-bit-role-1.22.yaml',
      'fluent-bit-role-binding-1.22.yaml',
      'output/elasticsearch/fluent-bit-ds.yaml',
    ].map((f) => `https://raw.githubusercontent.com/fluent/fluent-bit-kubernetes-logging/master/${f}`),
  },
  {
    file: 'kube-state-metrics.yaml',
    repo: 'kubernetes/kube-state-metrics',
    license: 'Apache-2.0',
    desc: 'Kubernetes kube-state-metrics gold-standard read-only hardened control',
    urls: [
      'service-account.yaml',
      'cluster-role.yaml',
      'cluster-role-binding.yaml',
      'deployment.yaml',
      'service.yaml',
    ].map((f) => `https://raw.githubusercontent.com/kubernetes/kube-state-metrics/main/examples/standard/${f}`),
  },
  {
    file: 'gcp-bank-of-anthos.yaml',
    repo: 'GoogleCloudPlatform/bank-of-anthos',
    license: 'Apache-2.0',
    desc: 'Google Cloud Bank of Anthos 9-service production fintech microservices app',
    urls: [
      'frontend.yaml',
      'userservice.yaml',
      'contacts.yaml',
      'ledger-writer.yaml',
      'balance-reader.yaml',
      'transaction-history.yaml',
      'accounts-db.yaml',
      'ledger-db.yaml',
      'loadgenerator.yaml',
    ].map((f) => `https://raw.githubusercontent.com/GoogleCloudPlatform/bank-of-anthos/main/kubernetes-manifests/${f}`),
  },
];

console.log('\n2) Fetching 4 multi-file CNCF / Multi-Cloud production bundles...');
for (const b of MULTI_BUNDLES) {
  try {
    const parts = b.urls.map((u) => `# Source: ${u}\n${curl(u).trim()}`);
    const body = parts.join('\n---\n');
    writeFile(`cncf-production/${b.file}`, body);
    upsert({
      corpus: `cncf-production/${b.file}`,
      repo: b.repo,
      url: `https://github.com/${b.repo}`,
      license: b.license,
      sourceUrl: b.urls[0],
      fileCount: b.urls.length,
      storedBytes: body.length,
      description: b.desc,
    });
    console.log(`   OK ${b.file} (${(body.length / 1024).toFixed(1)} KB, ${b.urls.length} files)`);
  } catch (e) {
    console.warn(`   SKIP ${b.file}: ${e.message}`);
  }
}

// Real Cloud IAM JSON corpora
console.log('\n3) Fetching real production AWS IAM JSON corpora...');
try {
  const csUrl = 'https://raw.githubusercontent.com/salesforce/cloudsplaining/master/examples/files/example.json';
  const csRaw = curl(csUrl);
  writeFile('cloud-iam-production/salesforce-cloudsplaining-authz.json', csRaw);
  upsert({
    corpus: 'cloud-iam-production/salesforce-cloudsplaining-authz.json',
    repo: 'salesforce/cloudsplaining',
    url: 'https://github.com/salesforce/cloudsplaining',
    license: 'BSD-3-Clause',
    sourceUrl: csUrl,
    fileCount: 1,
    storedBytes: csRaw.length,
    description: 'Real multi-role AWS get-account-authorization-details JSON benchmark from Salesforce Cloudsplaining',
  });
  console.log(`   OK salesforce-cloudsplaining-authz.json (${(csRaw.length / 1024).toFixed(1)} KB)`);
} catch (e) {
  console.warn(`   SKIP cloudsplaining: ${e.message}`);
}

try {
  const albIamUrl = 'https://raw.githubusercontent.com/kubernetes-sigs/aws-load-balancer-controller/main/docs/install/iam_policy.json';
  const albIamRaw = curl(albIamUrl);
  writeFile('cloud-iam-production/aws-alb-controller-iam-policy.json', albIamRaw);
  upsert({
    corpus: 'cloud-iam-production/aws-alb-controller-iam-policy.json',
    repo: 'kubernetes-sigs/aws-load-balancer-controller',
    url: 'https://github.com/kubernetes-sigs/aws-load-balancer-controller',
    license: 'Apache-2.0',
    sourceUrl: albIamUrl,
    fileCount: 1,
    storedBytes: albIamRaw.length,
    description: 'Official AWS Load Balancer Controller production IRSA IAM policy (real non-admin control)',
  });
  console.log(`   OK aws-alb-controller-iam-policy.json (${(albIamRaw.length / 1024).toFixed(1)} KB)`);
} catch (e) {
  console.warn(`   SKIP aws-alb iam_policy: ${e.message}`);
}

fs.writeFileSync(
  sourcesPath,
  JSON.stringify({ fetchedAt: new Date().toISOString(), sources: [...map.values()] }, null, 2)
);
console.log(`\nDone! Updated SOURCES.json (${map.size} total pinned production & security sources).`);
