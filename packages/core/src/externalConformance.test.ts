import { fileURLToPath } from 'node:url';
import { summarizeOutcomes, type Outcome, type Label } from './benchmarks/metrics.js';
import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import {
  compileClusterGraph,
  parseManifests,
  verifyCounterfactualAvailability,
  solveCertifyingOptimalCut,
  verifySecurityCertificate,
  getProviderCapabilities,
  type CompiledGraph,
  type GraphNode,
  type RuntimeTelemetrySummary,
} from './index.js';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const CONF_ROOT = path.join(REPO_ROOT, 'benchmarks', 'corpora', 'external-conformance');

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out.sort();
}

describe('External Third-Party Conformance & Real Messy Production Corpora', () => {
  // =========================================================================
  // 1. Kubernetes SIG-Network Cyclonus (MIT @ 12f646fbd7d3) — 9x9 truth tables, 243 cells.
  //    Audited contract (docs/conformance.md): zero wrong decisions; the verifier decides 163 cells
  //    and fails closed with UNVERIFIED on 80 allow cells because the single-flow test telemetry
  //    does not cover every required direction. Abstention is never allowed to hide a deny cell.
  // =========================================================================
  it('makes no wrong decision on the mattfenwick/cyclonus 9x9 Ingress, Egress and Combined truth tables (163 decided, 80 fail-closed UNVERIFIED)', () => {
    const cycDir = path.join(CONF_ROOT, 'cyclonus');
    const probeJson = JSON.parse(
      fs.readFileSync(path.join(cycDir, 'examples', 'probe.json'), 'utf8')
    ) as {
      Resources: {
        Namespaces: Record<string, Record<string, string>>;
        Pods: Array<{ Namespace: string; Name: string; Labels: Record<string, string>; IP: string }>;
      };
    };
    const probeTxt = fs.readFileSync(
      path.join(cycDir, 'examples', 'cyclonus-output', 'analyze-probe.txt'),
      'utf8'
    );
    const polDir = path.join(cycDir, 'networkpolicies', 'simple-example');
    const polFiles = fs.readdirSync(polDir).filter((f) => f.endsWith('.yaml')).sort();
    expect(polFiles.length).toBe(7);

    const allPoliciesYaml = polFiles
      .map((f) => fs.readFileSync(path.join(polDir, f), 'utf8'))
      .join('\n---\n');
    const ingressOnlyYaml = polFiles
      .filter((f) => !f.includes('egress'))
      .map((f) => fs.readFileSync(path.join(polDir, f), 'utf8'))
      .join('\n---\n');
    const egressOnlyYaml = polFiles
      .filter((f) => f.includes('egress'))
      .map((f) => fs.readFileSync(path.join(polDir, f), 'utf8'))
      .join('\n---\n');

    // Parse all 12 upstream Cyclonus NetworkPolicy manifests with 0 crashes
    const allCycNetpolFiles = walkFiles(path.join(cycDir, 'networkpolicies'))
      .filter((f) => f.endsWith('.yaml'))
      .map((f) => ({ filename: path.relative(cycDir, f).replace(/\\/g, '/'), content: fs.readFileSync(f, 'utf8') }));
    expect(allCycNetpolFiles.length).toBe(12);
    const parsedAllCyc = parseManifests(allCycNetpolFiles);
    expect(parsedAllCyc.coverage.malformedDocuments).toBe(0);
    expect(parsedAllCyc.documents.length).toBeGreaterThanOrEqual(12);

    const parseMatrix = (sectionLabel: 'Ingress' | 'Egress' | 'Combined'): Record<string, Record<string, string>> => {
      const idx = probeTxt.indexOf(`${sectionLabel}:`);
      expect(idx).toBeGreaterThanOrEqual(0);
      const lines = probeTxt.slice(idx).split(/\r?\n/).slice(1, 14);
      const header = lines[1].split('|').map((s) => s.trim()).filter(Boolean);
      expect(new Set(header).size).toBe(9);
      const grid: Record<string, Record<string, string>> = {};
      for (const line of lines.slice(3, 12)) {
        const cols = line.split('|').map((s) => s.trim()).filter(Boolean);
        const src = cols[0].toLowerCase();
        expect(cols.length).toBe(10);
        expect(grid[src]).toBeUndefined();
        grid[src] = {};
        for (let j = 0; j < header.length; j++) {
          grid[src][header[j].toLowerCase()] = cols[j + 1];
        }
      }
      return grid;
    };

    const podId = (ns: string, name: string) => `wl:${ns}/pod/${name}`;
    const nodes: GraphNode[] = [
      ...Object.entries(probeJson.Resources.Namespaces).map(([ns, labels]) => ({
        id: `ns:${ns}`,
        label: 'Workload' as const,
        kind: 'Namespace',
        name: ns,
        namespace: ns,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 0,
        summary: ns,
        sourceFile: 'probe.json',
        sourceLine: 1,
        metadata: { labels: Object.entries(labels).map(([k, v]) => `${k}=${v}`).join(',') },
      })),
      ...probeJson.Resources.Pods.map((p) => ({
        id: podId(p.Namespace, p.Name),
        label: 'Workload' as const,
        kind: 'Pod',
        name: p.Name,
        namespace: p.Namespace,
        tierZero: false,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 10,
        summary: `${p.Namespace}/${p.Name}`,
        sourceFile: 'probe.json',
        sourceLine: 1,
        metadata: {
          ip: p.IP,
          podIp: p.IP,
          labels: Object.entries(p.Labels).map(([k, v]) => `${k}=${v}`).join(','),
        },
      })),
    ];

    const observations: { id: string; label: Label; outcome: Outcome; status: string; reason: string }[] = [];
    const verifyMatrix = (section: 'Ingress' | 'Egress' | 'Combined', policyYaml: string) => {
      const expectedGrid = parseMatrix(section);
      for (const srcP of probeJson.Resources.Pods) {
        for (const dstP of probeJson.Resources.Pods) {
          const srcKey = `${srcP.Namespace}/${srcP.Name}`;
          const dstKey = `${dstP.Namespace}/${dstP.Name}`;
          const sId = podId(srcP.Namespace, srcP.Name);
          const dId = podId(dstP.Namespace, dstP.Name);
          const graph: CompiledGraph = {
            name: 'cyclonus-conformance',
            nodes,
            edges: [
              {
                id: 'e-pol',
                from: sId,
                to: dId,
                kind: 'CVE_CLUSTER_NETWORK_RCE',
                layer: 'vulnerability',
                technique: 'conformance',
                mitreId: 'T1190',
                severity: 'HIGH',
                weight: 1,
                remediable: true,
                cutId: 'apply-cyclonus',
                remediationKind: 'apply-network-policy',
                remediationTitle: 'cyclonus',
                remediationSummary: 'cyclonus',
                remediationPatch: policyYaml,
                reason: 'cyclonus',
                sourceFile: 'cyclonus',
                sourceLine: 1,
                resourceRef: dId,
                evidenceState: 'PROVEN',
              },
            ],
            stats: {
              resourcesParsed: nodes.length,
              namespaces: 3,
              workloads: 9,
              principals: 0,
              roles: 0,
              secrets: 0,
              cloudRoles: 0,
              tierZeroCount: 0,
              internetExposedCount: 0,
              parseMs: 0,
              compileMs: 0,
            },
            warnings: [],
          };
          const prof = (id: string, inbound: number) => ({
            workloadId: id,
            externalIngressRps: 0,
            internalInboundRps: inbound,
            kubeApiRps: 0,
            saTokenReadObserved: false,
            executedBinaries: [],
            accessedSensitiveFiles: [],
            runtimeLoadedLibraryHints: [],
            activeAlertCount: 0,
            maxAlertPriority: 'NONE' as const,
            falcoRulesTriggered: [],
            policyDroppedInboundCount: 0,
          });
          const telemetry: RuntimeTelemetrySummary = {
            windowSeconds: 60,
            hubbleEventsParsed: 600,
            tetragonEventsParsed: 0,
            falcoAlertsParsed: 0,
            flows: [
              {
                srcWorkloadId: sId,
                dstWorkloadId: dId,
                dstPort: 80,
                protocol: 'TCP',
                direction: 'INGRESS',
                forwardedCount: 600,
                droppedCount: 0,
                observedRps: 10,
                httpMethodsPaths: [],
              },
            ],
            byWorkload:
              sId === dId
                ? { [sId]: prof(sId, 10) }
                : { [sId]: prof(sId, 0), [dId]: prof(dId, 10) },
          };
          const verdict = verifyCounterfactualAvailability(graph, ['apply-cyclonus'], telemetry);
          const cell = expectedGrid[srcKey][dstKey];
          expect(['.', 'X']).toContain(cell);
          const outcome: Outcome = verdict.status === 'DISRUPTIVE' ? 'negative'
            : ['VERIFIED', 'OBSERVED_SAFE'].includes(verdict.status) ? 'positive' : 'unverified';
          observations.push({ id: [section, srcKey, dstKey].join('/'), label: cell === '.' ? 'positive' : 'negative',
            status: verdict.status, outcome, reason: String(verdict.reason ?? '') });
        }
      }
    };
    verifyMatrix('Ingress', ingressOnlyYaml);
    verifyMatrix('Egress', egressOnlyYaml);
    verifyMatrix('Combined', allPoliciesYaml);
    const summary = summarizeOutcomes(observations.map(row => [row.label, row.outcome] as const));
    if (process.env.SHEAR_CONFORMANCE_REPORT) {
      fs.writeFileSync(process.env.SHEAR_CONFORMANCE_REPORT, JSON.stringify({ observations, summary }, null, 2), { flag: 'wx' });
    }
    expect(new Set(observations.map(row => row.id)).size).toBe(243);
    // No decided cell may disagree with the upstream truth table.
    expect(summary.counts.fp).toBe(0);
    expect(summary.counts.fn).toBe(0);
    expect(summary.counts.correct).toBe(summary.counts.covered);
    // Every deny cell must be decided: fail-closed abstention may only withhold a certificate.
    const unverified = observations.filter(row => row.outcome === 'unverified');
    expect(unverified.filter(row => row.label === 'negative')).toEqual([]);
    for (const row of unverified) {
      expect(row.status, row.id).toBe('UNVERIFIED');
      expect(row.reason, row.id).toMatch(/lack complete .*Hubble coverage; NetworkPolicy availability is unverified/);
    }
    // Pinned to the published ledger; a change in either direction must update docs/conformance.md.
    expect(summary.counts.covered).toBe(163);
    expect(unverified.length).toBe(80);
  });

  // =========================================================================
  // 2. Datadog pathfinding.cloud (Apache-2.0 @ b3f449e50cb7) — 55/55 AWS + GCP!
  // =========================================================================
  it('checks constructed AWS and GCP edge presence and two read-only controls', () => {
    const pfDir = path.join(CONF_ROOT, 'datadog-pathfinding-cloud');
    const files = walkFiles(pfDir).filter((f) => f.endsWith('.yaml'));
    expect(files.length).toBe(55);

    let awsCount = 0;
    let gcpCount = 0;

    for (const filePath of files) {
      const doc = YAML.parse(fs.readFileSync(filePath, 'utf8')) as {
        id: string;
        name: string;
        permissions?: { required?: Array<string | { permission?: string }> };
      };
      const perms = (doc.permissions?.required ?? [])
        .map((p) => (typeof p === 'string' ? p : p.permission ?? ''))
        .filter(Boolean);
      expect(perms.length, `Expected required permissions in ${doc.id}`).toBeGreaterThan(0);

      if (filePath.includes(`${path.sep}aws${path.sep}`)) {
        awsCount++;
        const tf = `
resource "aws_iam_role" "actor" {
  name = "pf-${doc.id}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:root" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "p" {
  name = "pf-pol"
  role = aws_iam_role.actor.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ${JSON.stringify(perms)}, Resource = "*" }]
  })
}
`;
        const g = compileClusterGraph(`pf-${doc.id}`, [{ filename: `${doc.id}.tf`, content: tf }]);
        const detected = g.edges.some(
          (e) =>
            e.kind === 'CLOUD_IAM_ESCALATE' ||
            e.kind === 'CLOUD_ADMIN_TAKEOVER' ||
            e.kind === 'CLOUD_IAM_ASSUME_ROLE' ||
            e.to === 'tz:cloud-admin'
        );
        expect(detected, `Missed AWS pathfinding.cloud vector ${doc.id} (${doc.name})`).toBe(true);
      } else {
        gcpCount++;
        const roleId = `pf_${doc.id.replace(/[^a-z0-9_]/gi, '_')}`;
        const tf = `
resource "google_project_iam_custom_role" "r" {
  role_id     = "${roleId}"
  project     = "acme-prod"
  title       = "${doc.id}"
  permissions = ${JSON.stringify(perms)}
}
resource "google_project_iam_member" "m" {
  project = "acme-prod"
  role    = "projects/acme-prod/roles/${roleId}"
  member  = "serviceAccount:actor@acme-prod.iam.gserviceaccount.com"
}
`;
        const g = compileClusterGraph(`pf-${doc.id}`, [{ filename: `${doc.id}.tf`, content: tf }]);
        const detected = g.edges.some(
          (e) =>
            e.kind === 'CLOUD_IAM_ESCALATE' ||
            e.kind === 'CLOUD_ADMIN_TAKEOVER' ||
            e.kind === 'GCP_SA_KEY_CREATE' ||
            e.to === 'tz:cloud-admin'
        );
        expect(detected, `Missed GCP pathfinding.cloud vector ${doc.id} (${doc.name})`).toBe(true);
      }
    }

    expect(awsCount).toBe(49);
    expect(gcpCount).toBe(6);

    // Negative controls: read-only AWS & GCP roles MUST produce 0 cloud escalation edges!
    const readonlyAwsTf = `
resource "aws_iam_role" "ro" {
  name = "readonly-observer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:root" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "ro_pol" {
  name = "ro-pol"
  role = aws_iam_role.ro.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["ec2:DescribeInstances", "iam:ListRoles", "cloudformation:DescribeStacks", "ecs:DescribeTasks"], Resource = "*" }]
  })
}
`;
    const gAwsRo = compileClusterGraph('aws-ro-control', [{ filename: 'ro.tf', content: readonlyAwsTf }]);
    expect(gAwsRo.edges.some((e) => e.to === 'tz:cloud-admin' || e.kind === 'CLOUD_IAM_ESCALATE')).toBe(false);

    const readonlyGcpTf = `
resource "google_project_iam_custom_role" "ro" {
  role_id     = "ro_viewer"
  project     = "acme-prod"
  title       = "Readonly Viewer"
  permissions = ["iam.serviceAccounts.get", "iam.serviceAccounts.list", "resourcemanager.projects.get"]
}
resource "google_project_iam_member" "m" {
  project = "acme-prod"
  role    = "projects/acme-prod/roles/ro_viewer"
  member  = "serviceAccount:viewer@acme-prod.iam.gserviceaccount.com"
}
`;
    const gGcpRo = compileClusterGraph('gcp-ro-control', [{ filename: 'gcp-ro.tf', content: readonlyGcpTf }]);
    expect(gGcpRo.edges.some((e) => e.to === 'tz:cloud-admin' || e.kind === 'CLOUD_IAM_ESCALATE' || e.kind === 'GCP_SA_KEY_CREATE')).toBe(false);
  });

  // =========================================================================
  // 3. Real Messy Production Infra (kubernetes/k8s.io @ 050adcd7cf57)
  // =========================================================================
  it('compiles all 57 real production AWS/GCP Terraform & K8s manifests from kubernetes/k8s.io with honest CRD coverage gating', () => {
    const kDir = path.join(CONF_ROOT, 'kubernetes-k8s-io');
    const files = walkFiles(kDir).map((f) => ({
      filename: path.relative(kDir, f).replace(/\\/g, '/'),
      content: fs.readFileSync(f, 'utf8'),
    }));
    expect(files.length).toBe(57);

    const graph = compileClusterGraph('kubernetes-k8s-io-prod', files);
    expect(graph.nodes.length).toBeGreaterThan(0);
    // Real production repo includes cert-manager Certificate / ManagedCertificate CRDs -> MUST honestly report complete=false!
    expect(graph.parseCoverage?.complete).toBe(false);
    expect(graph.parseCoverage?.unsupportedDocuments).toBeGreaterThan(0);
    expect(graph.parseCoverage?.unsupportedKinds).toContain('Certificate');

    // Strict verification MUST refuse CERTIFIED_SAFE_UPPER on incomplete CRD coverage!
    const opt = solveCertifyingOptimalCut(graph);
    const certCheck = verifySecurityCertificate(graph, opt.certificate, { requireCompleteCoverage: true });
    expect(certCheck.valid).toBe(false);
    expect(certCheck.epistemicVerdict).not.toBe('CERTIFIED_SAFE_UPPER');
  });

  // =========================================================================
  // 4. Official Upstream Cilium & Istio Policy Fixtures
  // =========================================================================
  it('parses all upstream cilium/cilium (10) & istio/istio (16) policy manifests with 0 malformed docs', () => {
    const cilFiles = walkFiles(path.join(CONF_ROOT, 'cilium-policies')).map((f) => ({
      filename: path.relative(path.join(CONF_ROOT, 'cilium-policies'), f).replace(/\\/g, '/'),
      content: fs.readFileSync(f, 'utf8'),
    }));
    expect(cilFiles.length).toBe(10);
    const parsedCil = parseManifests(cilFiles);
    expect(parsedCil.documents.length).toBe(11);
    expect(parsedCil.coverage.malformedDocuments).toBe(0);
    expect(parsedCil.coverage.unsupportedDocuments).toBe(0);

    const istioFiles = walkFiles(path.join(CONF_ROOT, 'istio-authz')).map((f) => ({
      filename: path.relative(path.join(CONF_ROOT, 'istio-authz'), f).replace(/\\/g, '/'),
      content: fs.readFileSync(f, 'utf8'),
    }));
    expect(istioFiles.length).toBe(16);
    const parsedIstio = parseManifests(istioFiles);
    expect(parsedIstio.documents.length).toBe(29);
    expect(parsedIstio.coverage.malformedDocuments).toBe(0);
    expect(parsedIstio.coverage.unsupportedDocuments).toBe(0);

    // Parser smoke checks only.
    const cilDefaultDeny = fs.readFileSync(
      path.join(CONF_ROOT, 'cilium-policies', 'l3', 'egress-default-deny', 'egress-default-deny.yaml'),
      'utf8'
    );
    expect(cilDefaultDeny).toContain('CiliumNetworkPolicy');
    for (const input of [...cilFiles, ...istioFiles]) {
      const parsed = parseManifests([input]);
      expect(parsed.documents.length).toBeGreaterThan(0);
      expect(parsed.coverage.complete).toBe(true);
    }
  });

  // =========================================================================
  // 5. Machine-Readable Capability & Conformance Contract
  // =========================================================================
  it('publishes a complete machine-readable capability manifest covering all 8 domains with explicit unmodeled gaps', () => {
    const manifest = getProviderCapabilities();
    expect(manifest.engineVersion).toBe('1.0.0');
    expect(manifest.epistemicModel.missingEdgeEvidenceDefault).toBe('UNKNOWN');
    expect(manifest.providers.map((p) => p.id)).toEqual([
      'kubernetes',
      'aws',
      'gcp',
      'azure',
      'okta-entra',
      'github-actions',
      'mesh-ebpf',
      'supply-chain-vex',
    ]);
    for (const p of manifest.providers) {
      expect(p.supportedInputs.length).toBeGreaterThan(0);
      expect(p.supportedSemantics.length).toBeGreaterThan(0);
      expect(p.explicitUnmodeledGaps.length).toBeGreaterThan(0);
      expect(p.failClosedBehavior.length).toBeGreaterThan(10);
      expect(p.externalConformance.length).toBeGreaterThan(0);
    }
  });
});
