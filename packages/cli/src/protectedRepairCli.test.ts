import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { compileCollectedSnapshot } from './collectors/orchestrator.js';
import type { CollectorRunReport } from '@shear/core';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const cli = join(root, 'packages/cli/dist/index.js');

describe('protected repair through the CLI', () => {
  it('discovers a verb edit, writes the real candidate, and verifies its bytes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'shear-source-repair-'));
    try {
      const source = join(dir, 'source.yaml'),
        contract = join(dir, 'contract.json');
      const manifest = readFileSync(join(root, 'examples/rbac-repair/access.yaml'), 'utf8');
      const start = manifest.indexOf('  - apiGroups');
      const end = manifest.indexOf('---', start);
      writeFileSync(
        source,
        manifest.slice(0, start) +
          '  - apiGroups: [""]\n    resources: [configmaps]\n    verbs: [get, update, patch]\n    resourceNames: [release-info]\n' +
          manifest.slice(end)
      );
      const intent = JSON.parse(readFileSync(join(root, 'examples/rbac-repair/contract.json'), 'utf8'));
      delete intent.edits;
      intent.forbidden.push({ ...intent.forbidden[0], verb: 'patch' });
      writeFileSync(contract, JSON.stringify(intent));
      const receipt = join(dir, 'receipt.json'),
        candidate = join(dir, 'review.yaml');
      execFileSync(process.execPath, [
        cli,
        'rbac-repair',
        source,
        contract,
        '--out',
        receipt,
        '--patched-out',
        candidate,
      ]);
      const result = JSON.parse(readFileSync(receipt, 'utf8'));
      expect(result.plan.status).toBe('optimal');
      expect(result.plan.cost).toBe(2);
      expect(result.plan.selectedCutIds.map((id: string) => JSON.parse(id)[0])).toEqual(['verb', 'verb']);
      const verify = [cli, 'verify-rbac-repair', source, contract, receipt, candidate];
      expect(JSON.parse(execFileSync(process.execPath, verify, { encoding: 'utf8' })).valid).toBe(true);
      writeFileSync(candidate, readFileSync(candidate, 'utf8') + '# new candidate\n');
      expect(spawnSync(process.execPath, verify).status).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it('repairs a real mixed CNCF bundle via CLI with preserveOtherSupportedAccess while leaving non-RBAC YAML byte-identical', () => {
    const dir = mkdtempSync(join(tmpdir(), 'shear-cncf-repair-'));
    try {
      const source = join(root, 'benchmarks/corpora/cncf-production/ingress-nginx.yaml');
      const contract = join(dir, 'contract.json');
      const receipt = join(dir, 'receipt.json');
      const candidate = join(dir, 'candidate.yaml');
      writeFileSync(
        contract,
        JSON.stringify({
          version: 1,
          scope: 'supplied-kubernetes-rbac',
          forbidden: [
            {
              serviceAccount: { namespace: 'ingress-nginx', name: 'ingress-nginx' },
              namespace: 'ingress-nginx',
              apiGroup: 'coordination.k8s.io',
              resource: 'leases',
              verb: 'update',
              name: 'ingress-nginx-leader',
            },
          ],
          required: [
            {
              serviceAccount: { namespace: 'ingress-nginx', name: 'ingress-nginx' },
              namespace: 'ingress-nginx',
              apiGroup: 'coordination.k8s.io',
              resource: 'leases',
              verb: 'get',
              name: 'ingress-nginx-leader',
            },
          ],
          preserveOtherSupportedAccess: true,
        })
      );
      execFileSync(process.execPath, [
        cli,
        'rbac-repair',
        source,
        contract,
        '--out',
        receipt,
        '--patched-out',
        candidate,
      ]);
      const result = JSON.parse(readFileSync(receipt, 'utf8'));
      expect(result.scope).toBe('supplied-kubernetes-rbac');
      expect(result.plan.status).toBe('optimal');
      expect(result.plan.cost).toBe(1);
      expect(readFileSync(candidate, 'utf8')).toContain('kind: Deployment');
      const verify = JSON.parse(
        execFileSync(process.execPath, [cli, 'verify-rbac-repair', source, contract, receipt, candidate], {
          encoding: 'utf8',
        })
      );
      expect(verify.valid).toBe(true);
      expect(verify.hasCandidate).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it('propagates incomplete collector status through the graph', () => {
    const name = 'example';
    const input = [
      { filename: 'ns.yaml', content: 'apiVersion: v1\nkind: Namespace\nmetadata: {name: example}\n' },
    ];
    const report: CollectorRunReport = {
      mode: 'replay',
      startedAt: '',
      completedAt: '',
      providers: ['k8s'],
      totalDocuments: 1,
      totalFilesEmitted: 1,
      accountsOk: 0,
      accountsFailed: 1,
      accountsDegradedCached: 0,
      elapsedMs: 0,
      statuses: [
        {
          provider: 'k8s',
          targetId: name,
          status: 'partial-truncated',
          documentsCollected: 1,
          durationMs: 0,
          retries: 0,
          completionReason: 'page-cap',
        },
      ],
    };
    const graph = compileCollectedSnapshot(name, input, report);
    expect(graph.parseCoverage?.complete).toBe(false);
    expect(graph.parseCoverage?.warnings).toContain('Inventory k8s/example: partial-truncated (page-cap).');
  });
});
