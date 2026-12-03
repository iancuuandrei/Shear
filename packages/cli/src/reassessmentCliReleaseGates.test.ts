import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  parseSupplyChainInputs,
  enrichAndClassifyVulnerabilities,
  isVulnerabilitySuppressedOrNonRuntime,
  ingestGraphToRelate,
  type CompiledGraph,
  type GraphNode,
  type GraphEdge,
} from '@shear/core';
import { NativeRelateDriver } from './driver.js';
import { createShearMcpServer } from './mcpServer.js';
import { collectAwsAccount, collectAwsIdentityCenter } from './collectors/providers.js';
import type { CollectorTransport } from './collectors/transport.js';

const tmpDirs: string[] = [];
function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `shear-reassess-${prefix}-`));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors on Windows
    }
  }
});

describe('Shear Reassessment 9d8194e — CLI, MCP, Collector & Secret Scanner Release Gates', () => {
  // =========================================================================
  // GATE 6 (Page 2): ACTUAL CLI binary two-product OpenVEX export/import round-trip!
  // =========================================================================
  it('Gate 6 (p.2): ACTUAL CLI callgraph-audit --vex-out preserves product+subcomponent IDs and suppresses ONLY target product on re-import', () => {
    const tmp = mkTmp('cli-vex-rt');
    const cliDist = path.resolve(process.cwd(), 'dist', 'index.js');

    const k8sA = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: svc-a-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: svc-a-admin }
subjects: [{ kind: ServiceAccount, name: svc-a-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: svc-a, namespace: prod }
spec:
  template:
    metadata: { labels: { app: svc-a } }
    spec:
      serviceAccountName: svc-a-sa
      containers: [{ name: app, image: ghcr.io/acme/svc-a:1.0.0 }]
---
apiVersion: v1
kind: Service
metadata: { name: svc-a, namespace: prod }
spec:
  selector: { app: svc-a }
  ports: [{ port: 80 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: ing-a, namespace: prod }
spec:
  rules:
    - host: a.acme.io
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: svc-a, port: { number: 80 } } } }] }
`;
    const trivyA = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/svc-a:1.0.0',
      ArtifactType: 'container_image',
      Results: [
        {
          Target: 'package-lock.json',
          Class: 'lang-pkgs',
          Type: 'npm',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2019-10744',
              PkgName: 'lodash',
              InstalledVersion: '4.17.11',
              FixedVersion: '4.17.12',
              Severity: 'CRITICAL',
              PkgIdentifier: { PURL: 'pkg:npm/lodash@4.17.11' },
              CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
            },
          ],
        },
      ],
    });
    const trivyB = trivyA.replace('ghcr.io/acme/svc-a:1.0.0', 'ghcr.io/acme/svc-b:1.0.0');
    const healthSrc = `
import express from 'express';
const app = express();
app.get('/health', (req, res) => res.json({ ok: true }));
`;

    const k8sPath = path.join(tmp, 'k8s-a.yaml');
    const trivyAPath = path.join(tmp, 'trivy-a.json');
    const srcDir = path.join(tmp, 'src');
    fs.mkdirSync(srcDir, { recursive: true });
    fs.writeFileSync(k8sPath, k8sA, 'utf8');
    fs.writeFileSync(trivyAPath, trivyA, 'utf8');
    fs.writeFileSync(path.join(srcDir, 'health.js'), healthSrc, 'utf8');

    // 6A. WITHOUT --source-inventory-complete -> CLI MUST emit 0 not_affected statements!
    const partialVexOut = path.join(tmp, 'partial.openvex.json');
    execFileSync(
      process.execPath,
      [cliDist, 'callgraph-audit', k8sPath, '--sbom', trivyAPath, '--source-dir', srcDir, '--vex-out', partialVexOut, '--format', 'json'],
      { encoding: 'utf8' }
    );
    const partialDoc = JSON.parse(fs.readFileSync(partialVexOut, 'utf8'));
    expect(partialDoc.statements.filter((s: { status: string }) => s.status === 'not_affected')).toHaveLength(0);

    // 6B. WITH --source-inventory-complete -> CLI MUST export product-scoped OpenVEX v0.2.0 statement!
    const completeVexOut = path.join(tmp, 'complete.openvex.json');
    execFileSync(
      process.execPath,
      [
        cliDist,
        'callgraph-audit',
        k8sPath,
        '--sbom',
        trivyAPath,
        '--source-dir',
        srcDir,
        '--source-inventory-complete',
        '--vex-out',
        completeVexOut,
        '--format',
        'json',
      ],
      { encoding: 'utf8' }
    );
    const exportedRaw = fs.readFileSync(completeVexOut, 'utf8');
    const exportedDoc = JSON.parse(exportedRaw);
    expect(exportedDoc.statements).toHaveLength(1);
    const stmt = exportedDoc.statements[0];
    expect(stmt.status).toBe('not_affected');
    expect(Array.isArray(stmt.products)).toBe(true);
    expect(stmt.products.length).toBeGreaterThanOrEqual(1);
    expect(stmt.products[0]['@id']).toContain('svc-a');
    expect(stmt.products[0].subcomponents?.[0]?.['@id']).toContain('lodash@4.17.11');

    // 6C. Re-import the ACTUAL CLI-written OpenVEX file into a two-product scan (svc-a + svc-b):
    // MUST suppress ONLY svc-a and NEVER suppress svc-b!
    const reimportBundle = parseSupplyChainInputs([
      { filename: 'svc-a.trivy.json', content: trivyA },
      { filename: 'svc-b.trivy.json', content: trivyB },
      { filename: 'cli-exported.openvex.json', content: exportedRaw },
    ]);
    enrichAndClassifyVulnerabilities(reimportBundle);
    expect(reimportBundle.scans[0].vulnerabilities[0].vexStatus).toBe('not_affected');
    expect(isVulnerabilitySuppressedOrNonRuntime(reimportBundle.scans[0].vulnerabilities[0])).toBe(true);
    expect(reimportBundle.scans[1].vulnerabilities[0].vexStatus).not.toBe('not_affected');
    expect(isVulnerabilitySuppressedOrNonRuntime(reimportBundle.scans[1].vulnerabilities[0])).toBe(false);
  });

  // =========================================================================
  // GATE 7 (Page 8): MCP generate_remediation_plan MUST NOT set targetExposurePct=0 on unremediable empty plan
  // =========================================================================
  it('Gate 7 (p.8): MCP generate_remediation_plan reports true residual targetExposurePct (>0) and kernel verification on unremediable empty plan', async () => {
    const tmp = mkTmp('mcp-unrem');
    const storePath = path.join(tmp, 'unremediable.rl');

    const nodes: GraphNode[] = [
      {
        id: 'entry:internet',
        label: 'EntryPoint',
        kind: 'Internet',
        name: 'internet',
        namespace: 'cluster',
        tierZero: false,
        isEntryPoint: true,
        internetExposed: true,
        riskScore: 100,
        summary: 'internet',
        sourceFile: 'unrem.yaml',
        sourceLine: 1,
        metadata: {},
      },
      {
        id: 'tz:cluster-admin',
        label: 'CrownJewel',
        kind: 'TierZero',
        name: 'cluster-admin',
        namespace: 'cluster',
        tierZero: true,
        isEntryPoint: false,
        internetExposed: false,
        riskScore: 100,
        summary: 'cluster-admin',
        sourceFile: 'unrem.yaml',
        sourceLine: 2,
        metadata: {},
      },
    ];
    const edges: GraphEdge[] = [
      {
        id: 'e-perm-only',
        from: 'entry:internet',
        to: 'tz:cluster-admin',
        kind: 'DIRECT_CLUSTER_ADMIN',
        layer: 'rbac',
        technique: 'permanent-admin',
        mitreId: 'T1078',
        severity: 'CRITICAL',
        weight: 1,
        remediable: false,
        cutId: 'none',
        remediationKind: 'none',
        remediationTitle: 'Manual review',
        remediationSummary: 'Unremediable permanent edge',
        remediationPatch: '# manual',
        reason: 'permanent edge',
        sourceFile: 'unrem.yaml',
        sourceLine: 2,
        resourceRef: 'ClusterRoleBinding/perm',
        evidenceState: 'PROVEN',
      },
    ];
    const unremGraph: CompiledGraph = {
      name: 'unrem-cluster',
      nodes,
      edges,
      stats: { resourcesParsed: 2, namespaces: 1, workloads: 0, principals: 0, roles: 0, secrets: 0, cloudRoles: 0, tierZeroCount: 1, internetExposedCount: 1, parseMs: 0, compileMs: 0 },
      warnings: [],
      parseCoverage: { totalDocumentsSeen: 2, acceptedDocuments: 2, malformedDocuments: 0, unsupportedDocuments: 0, complete: true, warnings: [] },
    };

    const drv = new NativeRelateDriver(storePath);
    try {
      await ingestGraphToRelate(drv, unremGraph, { includeFulltext: false });
    } finally {
      await drv.close();
    }

    const { server, close } = await createShearMcpServer(storePath);
    try {
      // Invoke registered MCP tool handler directly to verify exact structured JSON output
      const registeredTools = (server as unknown as { _registeredTools?: Record<string, { handler: (args: Record<string, unknown>, extra: Record<string, unknown>) => Promise<{ content: Array<{ text: string }> }> }> })._registeredTools;
      expect(registeredTools?.generate_remediation_plan).toBeDefined();
      const resp = await registeredTools!.generate_remediation_plan.handler({ format: 'json' }, {});
      const parsed = JSON.parse(resp.content[0].text);
      expect(parsed.steps).toHaveLength(0);
      expect(parsed.beforeExposurePct).toBe(100);
      expect(parsed.targetExposurePct).toBe(100); // NEVER 0 on an unremediable graph!
      expect(parsed.residualPairs).toEqual(['entry:internet=>tz:cluster-admin']);
      expect(parsed.totalEntryPairs).toBe(1);
      expect(parsed.planFeasibility?.feasible).toBe(false);
      expect(parsed.kernelVerified).toBe(true);
    } finally {
      await close();
    }
  });

  // =========================================================================
  // GATE 8 (Page 5): AWS Identity Center 403 AccessDenied vs Genuine Empty 200 OK
  // =========================================================================
  it('Gate 8 (p.5): AWS collector distinguishes 403 AccessDenied from genuinely empty 200 OK on Identity Center & Organizations', async () => {
    const deniedTransport = {
      isReplayMode: () => false,
      async request(req: { url: string; headers?: Record<string, string> }) {
        const amzTarget = req.headers?.['x-amz-target'] ?? req.headers?.['X-Amz-Target'] ?? '';
        if (amzTarget.includes('SWBExternalService.ListInstances') || amzTarget.includes('AWSOrganizationsV20161128.ListPolicies')) {
          return {
            status: 403,
            ok: false,
            headers: {},
            text: '{"__type":"AccessDeniedException","Message":"User is not authorized to perform: sso:ListInstances"}',
            data: { __type: 'AccessDeniedException', Message: 'User is not authorized' },
            retries: 0,
            fromReplay: false,
          };
        }
        if (req.url.includes('iam.amazonaws.com')) {
          return {
            status: 200,
            ok: true,
            headers: {},
            text: '{"RoleDetailList":[],"Policies":[],"IsTruncated":false}',
            data: { RoleDetailList: [], Policies: [], IsTruncated: false },
            retries: 0,
            fromReplay: false,
          };
        }
        if (req.url.includes('eks.')) {
          return {
            status: 200,
            ok: true,
            headers: {},
            text: '{"clusters":[]}',
            data: { clusters: [] },
            retries: 0,
            fromReplay: false,
          };
        }
        if (req.url.includes('s3.')) {
          return {
            status: 200,
            ok: true,
            headers: {},
            text: '<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>',
            data: {},
            retries: 0,
            fromReplay: false,
          };
        }
        return { status: 200, ok: true, headers: {}, text: '{}', data: {}, retries: 0, fromReplay: false };
      },
    } as unknown as CollectorTransport;

    const emptyTransport = {
      isReplayMode: () => false,
      async request() {
        return {
          status: 200,
          ok: true,
          headers: {},
          text: '{"Instances":[]}',
          data: { Instances: [] },
          retries: 0,
          fromReplay: false,
        };
      },
    } as unknown as CollectorTransport;

    const creds = {
      accessKeyId: 'MOCK_TEST_KEY_ID',
      secretAccessKey: 'MOCK_TEST_SECRET_VALUE',
      region: 'us-east-1',
    };

    const ssoDenied = await collectAwsIdentityCenter(deniedTransport, {
      accountId: '123456789012',
      region: 'us-east-1',
      credentials: creds,
    });
    expect(ssoDenied.coverageStatus).toBe('partial-denied');
    expect(ssoDenied.deniedEndpoints).toContain('sso:ListInstances');
    expect(ssoDenied.warnings.some((w) => /sso:ListInstances/i.test(w))).toBe(true);

    const ssoEmpty = await collectAwsIdentityCenter(emptyTransport, {
      accountId: '123456789012',
      region: 'us-east-1',
      credentials: creds,
    });
    expect(ssoEmpty.coverageStatus).toBe('complete-empty');
    expect(ssoEmpty.deniedEndpoints).toHaveLength(0);
    expect(ssoEmpty.warnings).toHaveLength(0);

    // Full collectAwsAccount propagates deniedEndpoints & completionReason='denied'!
    const acctDenied = await collectAwsAccount(
      deniedTransport,
      { accountId: '123456789012', region: 'us-east-1' },
      { credentials: creds, includeIdentityCenter: true }
    );
    expect(acctDenied.deniedEndpoints?.length).toBeGreaterThanOrEqual(1);
    expect(acctDenied.completionReason).toBe('denied');
    expect(acctDenied.truncated).toBe(true);
  });

  // =========================================================================
  // GATE 9 (Page 9): Secret Scanner Zero-Leak Inert Canary
  // =========================================================================
  it('Gate 9 (p.9): sanitize-corpora secret scanner detects inert canary while emitting ZERO secret characters', async () => {
    const scannerMod = (await import(
      'file:///' + path.resolve(process.cwd(), '..', '..', 'scripts', 'sanitize-corpora.mjs').replace(/\\/g, '/')
    )) as {
      scanContentForSecrets: (relPath: string, content: string) => Array<Record<string, unknown>>;
    };
    const canaryToken = ['ghp', '_', 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8'].join('');
    const hits = scannerMod.scanContentForSecrets('canary-fixture.txt', `token = "${canaryToken}"\n`);
    expect(hits.length).toBeGreaterThanOrEqual(1);
    expect(hits[0].rule).toBeTruthy();
    expect(hits[0].line).toBe(1);
    expect('snippet' in hits[0]).toBe(false);
    const serialized = JSON.stringify(hits);
    expect(serialized).not.toContain(canaryToken.slice(0, 12));
    expect(serialized).not.toContain(canaryToken.slice(-12));
  });

  // =========================================================================
  // GATE 10: CLI `shear capabilities --format json` Contract Gate
  // =========================================================================
  it('Gate 10: CLI capabilities --format json outputs complete provider capability & third-party conformance contract', () => {
    const cliDist = path.resolve(process.cwd(), 'dist', 'index.js');
    const stdout = execFileSync(process.execPath, [cliDist, 'capabilities', '--format', 'json'], {
      encoding: 'utf8',
    });
    const parsed = JSON.parse(stdout) as {
      engineVersion: string;
      ruleVersion: string;
      schemaVersion: string;
      epistemicModel: { missingEdgeEvidenceDefault: string };
      providers: Array<{
        id: string;
        explicitUnmodeledGaps: string[];
        externalConformance: Array<{ repo: string; commitSha: string }>;
      }>;
    };
    expect(parsed.engineVersion).toBe('1.0.0');
    expect(parsed.ruleVersion).toBeTruthy();
    expect(parsed.schemaVersion).toBeTruthy();
    expect(parsed.epistemicModel.missingEdgeEvidenceDefault).toBe('UNKNOWN');
    expect(parsed.providers.map((p) => p.id)).toEqual(
      expect.arrayContaining([
        'kubernetes',
        'aws',
        'gcp',
        'azure',
        'okta-entra',
        'github-actions',
        'mesh-ebpf',
        'supply-chain-vex',
      ])
    );
    const repos = parsed.providers.flatMap((p) => p.externalConformance.map((c) => c.repo));
    expect(repos).toEqual(
      expect.arrayContaining([
        'mattfenwick/cyclonus',
        'DataDog/pathfinding.cloud',
        'kubernetes/k8s.io',
        'cilium/cilium',
        'istio/istio',
      ])
    );
    for (const p of parsed.providers) {
      expect(p.explicitUnmodeledGaps.length).toBeGreaterThanOrEqual(2);
    }
  });
});
