#!/usr/bin/env node
/**
 * Fetches additional verbatim, permissively licensed (Apache-2.0 / MIT / BSD-3-Clause)
 * production CNCF operators, microservices applications, and industry-standard
 * Kubernetes & AWS IAM security benchmark suites:
 *
 *  1. 14 additional flagship CNCF & Microservices production manifests (24 total)
 *  2. aquasecurity/trivy-checks (Apache-2.0) — official good/bad K8s YAML ground truth
 *  3. kubescape/regolibrary (Apache-2.0) — official CNCF NSA-CISA/MITRE rule tests
 *  4. RhinoSecurityLabs/cloudgoat (BSD-3-Clause) — real multi-role AWS IAM privesc scenarios
 *
 * Appends exact commit SHAs, URLs, and licenses to benchmarks/corpora/SOURCES.json.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = path.resolve('benchmarks/corpora');
fs.mkdirSync(ROOT, { recursive: true });

const CURL_BIN = process.platform === 'win32' ? 'curl.exe' : 'curl';

function curl(url) {
  return execFileSync(CURL_BIN, ['-sSL', '--fail', url], {
    maxBuffer: 64 * 1024 * 1024,
  }).toString('utf-8');
}

function gh(apiPath) {
  return JSON.parse(
    execFileSync('gh', ['api', apiPath], { maxBuffer: 64 * 1024 * 1024 }).toString('utf-8')
  );
}

function writeFile(relPath, content) {
  const full = path.join(ROOT, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');
}

function stripCrdsIfLarge(content, headerComment) {
  if (content.length <= 220_000) return content;
  const docs = content.split(/\r?\n---\r?\n/);
  const kept = docs.filter((d) => !/^kind:\s*CustomResourceDefinition\b/m.test(d));
  const out = `${headerComment}\n${kept.join('\n---\n')}`;
  return out;
}

const sourcesPath = path.join(ROOT, 'SOURCES.json');
const existingData = fs.existsSync(sourcesPath)
  ? JSON.parse(fs.readFileSync(sourcesPath, 'utf-8'))
  : { fetchedAt: new Date().toISOString(), sources: [] };
const sourcesMap = new Map(existingData.sources.map((s) => [s.corpus, s]));

function upsertSource(entry) {
  sourcesMap.set(entry.corpus, entry);
}

// -----------------------------------------------------------------------------
// 1. 14 Additional Flagship Production CNCF & Microservices Manifests (24 total)
// -----------------------------------------------------------------------------
const NEW_PROD_MANIFESTS = [
  {
    file: 'online-boutique.yaml',
    repo: 'GoogleCloudPlatform/microservices-demo',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/GoogleCloudPlatform/microservices-demo/main/release/kubernetes-manifests.yaml',
    desc: 'Google Cloud Online Boutique (12-microservice reference production app)',
  },
  {
    file: 'sock-shop.yaml',
    repo: 'microservices-demo/microservices-demo',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/microservices-demo/microservices-demo/master/deploy/kubernetes/complete-demo.yaml',
    desc: 'Weaveworks Sock Shop (13-microservice production cluster)',
  },
  {
    file: 'istio-bookinfo.yaml',
    repo: 'istio/istio',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/istio/istio/master/samples/bookinfo/platform/kube/bookinfo.yaml',
    desc: 'Istio Bookinfo reference production microservices application',
  },
  {
    file: 'calico-cni.yaml',
    repo: 'projectcalico/calico',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/projectcalico/calico/master/manifests/calico.yaml',
    desc: 'Project Calico CNI DaemonSet & kube-controllers production manifest',
  },
  {
    file: 'flannel-cni.yaml',
    repo: 'flannel-io/flannel',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/flannel-io/flannel/master/Documentation/kube-flannel.yml',
    desc: 'Flannel CNI DaemonSet & RBAC official manifest',
  },
  {
    file: 'kyverno.yaml',
    repo: 'kyverno/kyverno',
    license: 'Apache-2.0',
    url: 'https://github.com/kyverno/kyverno/releases/latest/download/install.yaml',
    desc: 'CNCF Kyverno Policy Engine official release manifest (non-CRD)',
  },
  {
    file: 'tekton-pipelines.yaml',
    repo: 'tektoncd/pipeline',
    license: 'Apache-2.0',
    url: 'https://storage.googleapis.com/tekton-releases/pipeline/latest/release.yaml',
    desc: 'CDF Tekton Pipelines CI/CD official release manifest (non-CRD)',
  },
  {
    file: 'sealed-secrets.yaml',
    repo: 'bitnami-labs/sealed-secrets',
    license: 'Apache-2.0',
    url: 'https://github.com/bitnami-labs/sealed-secrets/releases/latest/download/controller.yaml',
    desc: 'Bitnami Sealed Secrets official controller manifest',
  },
  {
    file: 'argo-rollouts.yaml',
    repo: 'argoproj/argo-rollouts',
    license: 'Apache-2.0',
    url: 'https://github.com/argoproj/argo-rollouts/releases/latest/download/install.yaml',
    desc: 'CNCF Argo Rollouts progressive delivery operator (non-CRD)',
  },
  {
    file: 'keda-core.yaml',
    repo: 'kedacore/keda',
    license: 'Apache-2.0',
    url: 'https://github.com/kedacore/keda/releases/download/v2.21.1/keda-2.21.1-core.yaml',
    desc: 'CNCF KEDA v2.21.1 event-driven autoscaler core manifest',
  },
  {
    file: 'knative-serving.yaml',
    repo: 'knative/serving',
    license: 'Apache-2.0',
    url: 'https://github.com/knative/serving/releases/latest/download/serving-core.yaml',
    desc: 'CNCF Knative Serving serverless platform core manifest',
  },
  {
    file: 'longhorn.yaml',
    repo: 'longhorn/longhorn',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/longhorn/longhorn/master/deploy/longhorn.yaml',
    desc: 'CNCF Longhorn distributed block storage CSI operator (non-CRD)',
  },
  {
    file: 'contour.yaml',
    repo: 'projectcontour/contour',
    license: 'Apache-2.0',
    url: 'https://projectcontour.io/quickstart/contour.yaml',
    desc: 'CNCF Contour Envoy Ingress controller official quickstart manifest (non-CRD)',
  },
  {
    file: 'local-path-provisioner.yaml',
    repo: 'rancher/local-path-provisioner',
    license: 'Apache-2.0',
    url: 'https://raw.githubusercontent.com/rancher/local-path-provisioner/master/deploy/local-path-storage.yaml',
    desc: 'Rancher Local Path Provisioner CSI official manifest',
  },
];

console.log('1) Fetching 14 additional flagship production CNCF & microservices manifests...');
for (const item of NEW_PROD_MANIFESTS) {
  try {
    const raw = curl(item.url);
    const body = stripCrdsIfLarge(raw, `# Source: ${item.url} (CRDs omitted for compact repo)`);
    writeFile(`cncf-production/${item.file}`, body);
    upsertSource({
      corpus: `cncf-production/${item.file}`,
      repo: item.repo,
      url: `https://github.com/${item.repo}`,
      license: item.license,
      sourceUrl: item.url,
      fileCount: 1,
      storedBytes: body.length,
      description: item.desc,
    });
    console.log(`   OK ${item.file} (${(body.length / 1024).toFixed(1)} KB)`);
  } catch (err) {
    console.warn(`   SKIP ${item.file}: ${err.message}`);
  }
}

// -----------------------------------------------------------------------------
// 2. aquasecurity/trivy-checks (Apache-2.0) — official good/bad K8s YAML pairs
// -----------------------------------------------------------------------------
console.log('\n2) Fetching aquasecurity/trivy-checks official Kubernetes good/bad fixtures...');
const trivyHead = gh('repos/aquasecurity/trivy-checks/commits/main').sha;
const TRIVY_FILES = [
  'privileged.yaml',
  'host_pid.yaml',
  'host_ipc.yaml',
  'host_network.yaml',
  'hostpath_volumes_mounted.yaml',
  'mounts_docker_socket.yaml',
  'SYS_ADMIN_capability.yaml',
  'specific_capabilities_added.yaml',
];
let trivyCount = 0;
for (const fname of TRIVY_FILES) {
  const url = `https://raw.githubusercontent.com/aquasecurity/trivy-checks/${trivyHead}/checks/kubernetes/${fname}`;
  const raw = curl(url);
  writeFile(`trivy-k8s/${fname}`, raw);
  trivyCount++;
}
upsertSource({
  corpus: 'trivy-k8s',
  repo: 'aquasecurity/trivy-checks',
  url: 'https://github.com/aquasecurity/trivy-checks',
  license: 'Apache-2.0',
  commitSha: trivyHead.slice(0, 12),
  fileCount: trivyCount,
  description: 'Aqua Security Trivy official Kubernetes good/bad YAML misconfiguration fixtures',
});
console.log(`   OK ${trivyCount} Trivy YAML suites @ ${trivyHead.slice(0, 10)}`);

// -----------------------------------------------------------------------------
// 3. kubescape/regolibrary (Apache-2.0) — official CNCF NSA-CISA/MITRE rule tests
// -----------------------------------------------------------------------------
console.log('\n3) Fetching kubescape/regolibrary official NSA-CISA & MITRE rule test fixtures...');
const ksHead = gh('repos/kubescape/regolibrary/commits/master').sha;
const ksTree = gh(`repos/kubescape/regolibrary/git/trees/${ksHead}?recursive=1`).tree;

const KS_RULES = [
  'rule-privileged-container',
  'containers-mounting-docker-socket',
  'host-pid-privileges',
  'host-ipc-privileges',
  'host-network-access',
  'insecure-capabilities',
  'cluster-admin-role',
  'exec-into-container-v1',
  'rule-can-bind-escalate',
  'rule-can-create-service-account-token',
  'rule-can-impersonate-users-groups-v1',
  'rule-can-modify-admission-webhooks',
  'system-authenticated-allowed-to-take-over-cluster',
  'workload-with-cluster-takeover-roles',
];

const ksTestFiles = ksTree.filter((t) => {
  if (t.type !== 'blob') return false;
  const m = /^rules\/([^/]+)\/test\/([^/]+)\/(expected\.json|input\/.+\.(?:yaml|yml|json))$/.exec(t.path);
  return m && KS_RULES.includes(m[1]);
});

let ksCount = 0;
for (const f of ksTestFiles) {
  const url = `https://raw.githubusercontent.com/kubescape/regolibrary/${ksHead}/${f.path}`;
  const raw = curl(url);
  const rel = f.path.replace(/^rules\//, '');
  writeFile(`kubescape-regolibrary/${rel}`, raw);
  ksCount++;
}
upsertSource({
  corpus: 'kubescape-regolibrary',
  repo: 'kubescape/regolibrary',
  url: 'https://github.com/kubescape/regolibrary',
  license: 'Apache-2.0',
  commitSha: ksHead.slice(0, 12),
  fileCount: ksCount,
  description: 'CNCF Kubescape official NSA-CISA & MITRE ATT&CK Kubernetes rule test fixtures (input + expected.json)',
});
console.log(`   OK ${ksCount} Kubescape fixture files across ${KS_RULES.length} rules @ ${ksHead.slice(0, 10)}`);

// -----------------------------------------------------------------------------
// 4. RhinoSecurityLabs/cloudgoat (BSD-3-Clause) — real AWS IAM privesc scenarios
// -----------------------------------------------------------------------------
console.log('\n4) Fetching RhinoSecurityLabs/cloudgoat AWS IAM privilege-escalation Terraform scenarios...');
const cgHead = gh('repos/RhinoSecurityLabs/cloudgoat/commits/master').sha;
const cgTree = gh(`repos/RhinoSecurityLabs/cloudgoat/git/trees/${cgHead}?recursive=1`).tree;

const CG_SCENARIOS = [
  'iam_privesc_by_attachment',
  'iam_privesc_by_ec2',
  'iam_privesc_by_key_rotation',
  'iam_privesc_by_rollback',
  'lambda_privesc',
  'glue_privesc',
  'ecs_takeover',
  'federated_console_takeover',
  'ecs_privesc_evade_protection',
];

const cgFiles = cgTree.filter((t) => {
  if (t.type !== 'blob') return false;
  const m = /^cloudgoat\/scenarios\/aws\/([^/]+)\/terraform\/(.+\.(?:tf|json))$/.exec(t.path);
  return m && CG_SCENARIOS.includes(m[1]) && /(?:iam|role|policy|lambda|glue|ec2|ecs|main)/i.test(m[2]);
});

let cgCount = 0;
for (const f of cgFiles) {
  const url = `https://raw.githubusercontent.com/RhinoSecurityLabs/cloudgoat/${cgHead}/${f.path}`;
  const raw = curl(url);
  const rel = f.path.replace(/^cloudgoat\/scenarios\/aws\//, '');
  writeFile(`cloudgoat-aws/${rel}`, raw);
  cgCount++;
}
upsertSource({
  corpus: 'cloudgoat-aws',
  repo: 'RhinoSecurityLabs/cloudgoat',
  url: 'https://github.com/RhinoSecurityLabs/cloudgoat',
  license: 'BSD-3-Clause',
  commitSha: cgHead.slice(0, 12),
  fileCount: cgCount,
  description: 'Rhino Security Labs CloudGoat official AWS IAM privilege escalation scenario Terraform definitions',
});
console.log(`   OK ${cgCount} CloudGoat scenario Terraform files across ${CG_SCENARIOS.length} scenarios @ ${cgHead.slice(0, 10)}`);

// Write updated SOURCES.json
fs.writeFileSync(
  sourcesPath,
  JSON.stringify(
    {
      fetchedAt: new Date().toISOString(),
      sources: [...sourcesMap.values()],
    },
    null,
    2
  )
);
console.log(`\nDone! Updated benchmarks/corpora/SOURCES.json (${sourcesMap.size} total pinned sources).`);
