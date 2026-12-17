import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parseAllDocuments } from 'yaml';
import {
  renderKustomize,
  runKustomizeSourceRepair,
  verifyKustomizeSourceRepair,
} from './sourceRepair.js';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const cli = join(root, 'packages/cli/dist/index.js');
const exampleRoot = join(root, 'examples/kustomize-repair');

// Each integration case may launch kubectl several times for independent renders.
describe('Kustomize authored-source protected RBAC repair & MCP tools', { timeout: 30_000 }, () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'shear-kustomize-test-'));
  });

  afterEach(async () => {
    rmSync(tmpDir, { recursive: true, force: true });
    // Let Vitest process worker messages between synchronous CLI invocations.
    await setImmediate();
  });

  it('repairs a real Kustomize base+prod overlay via RFC 6902 patches without mutating base/ and verifies re-rendered bytes', () => {
    const overlayDir = join(exampleRoot, 'overlays/prod');
    const contractFile = join(exampleRoot, 'contract.json');
    const patchedWorkspace = join(tmpDir, 'patched-workspace');

    const receipt = runKustomizeSourceRepair(overlayDir, contractFile, {
      patchedOverlayOut: patchedWorkspace,
    });

    expect(receipt.format).toBe('shear-source-repair-v1');
    expect(receipt.tool).toBe('kustomize');
    expect(receipt.rbacRepair.plan.status).toBe('optimal');
    expect(receipt.rbacRepair.plan.cost).toBe(2);
    expect(receipt.provenance.map((p) => `${p.kind}:${p.name}:${p.authoredFiles.join(',')}`).sort()).toEqual([
      'ClusterRole:platform:billing-runner:base/rbac.yaml',
      'Role:billing-local-secrets:base/rbac.yaml',
    ]);
    expect(receipt.patches.length).toBe(2);
    expect(receipt.patches.every((p) => p.operations.every((op) => op.op === 'remove'))).toBe(true);
    expect(receipt.verification).toEqual({
      rbacExactMatch: true,
      nonRbacUnchangedCount: 4,
      renderedAfterSatisfiesContract: true,
    });
    // Shared base/ must remain byte-for-byte untouched in the materialized workspace!
    expect(readFileSync(join(patchedWorkspace, 'base/rbac.yaml'), 'utf8')).toBe(
      readFileSync(join(exampleRoot, 'base/rbac.yaml'), 'utf8')
    );

    // Independent verification passes on both receipt-only and materialized workspace.
    const serialized = JSON.parse(JSON.stringify(receipt));
    expect(verifyKustomizeSourceRepair(overlayDir, contractFile, serialized).valid).toBe(true);
    expect(verifyKustomizeSourceRepair(overlayDir, contractFile, serialized, patchedWorkspace).valid).toBe(true);

    // Re-rendering the materialized patched overlay directly works and keeps replicas: 3.
    const rendered = renderKustomize(join(patchedWorkspace, receipt.overlayRelativePath));
    expect(rendered).toContain('replicas: 3');
    expect(rendered).toContain('kind: Deployment');

    // Tamper checks: modifying an untouched base file in patchedWorkspace must fail verification.
    writeFileSync(
      join(patchedWorkspace, 'base/rbac.yaml'),
      readFileSync(join(patchedWorkspace, 'base/rbac.yaml'), 'utf8') + '\n# tampered\n'
    );
    expect(verifyKustomizeSourceRepair(overlayDir, contractFile, serialized, patchedWorkspace).valid).toBe(false);

    // Tamper check: path traversal in untrusted overlayEdits must be rejected.
    const traversal = {
      ...serialized,
      overlayEdits: { ...serialized.overlayEdits, '../../base/rbac.yaml': '# pwned\n' },
    };
    expect(verifyKustomizeSourceRepair(overlayDir, contractFile, traversal).valid).toBe(false);
  });

  it('splits a shared ClusterRole once for two cells and rejects altered patch records or files', () => {
    const source = join(tmpDir, 'source');
    cpSync(exampleRoot, source, { recursive: true });
    const overlay = join(source, 'overlays/prod');
    const base = join(source, 'base/rbac.yaml');
    const original = readFileSync(base, 'utf8').replace(
      'resources: [configmaps, secrets]',
      'resources: [configmaps, secrets, services]\n    resourceNames: [release-info, stripe-api-key]'
    );
    writeFileSync(base, original);
    const contract = join(source, 'contract.json');
    const spec = JSON.parse(readFileSync(contract, 'utf8'));
    const secret = spec.forbidden[0];
    spec.forbidden.push({ ...secret, resource: 'services' });
    // Outside payments, only the shared ClusterRole grants the required reads.
    for (const resource of ['secrets', 'services']) {
      spec.required.push({ ...secret, namespace: 'staging', resource, verb: 'get' });
    }
    spec.editCosts = { 'remove-rule-cell': 1 };
    writeFileSync(contract, JSON.stringify(spec));

    const workspace = join(tmpDir, 'candidate');
    const receipt = runKustomizeSourceRepair(overlay, contract, { patchedOverlayOut: workspace });
    expect(receipt.rbacRepair.plan).toMatchObject({ status: 'optimal', cost: 3 });
    const patch = receipt.patches.find((p) => p.target.kind === 'ClusterRole')!;
    const common = { apiGroups: [''], resourceNames: ['release-info', 'stripe-api-key'] };
    const rules = [
      { ...common, resources: ['configmaps'], verbs: ['get', 'update'] },
      { ...common, resources: ['secrets', 'services'], verbs: ['get'] },
      { apiGroups: [''], resources: ['pods/exec'], verbs: ['create'] },
      { nonResourceURLs: ['/metrics'], verbs: ['get'] },
    ];
    expect(patch.operations).toEqual([{ op: 'replace', path: '/rules', value: rules }]);
    expect(readFileSync(join(workspace, 'base/rbac.yaml'), 'utf8')).toBe(original);
    expect(readFileSync(base, 'utf8')).toBe(original);
    const rendered = renderKustomize(join(workspace, receipt.overlayRelativePath));
    const objects = parseAllDocuments(rendered).map((doc) => doc.toJS());
    expect(objects.find((obj) => obj.kind === 'ClusterRole').rules).toEqual(rules);
    expect(receipt.verification?.nonRbacUnchangedCount).toBe(4);
    const serialized = JSON.parse(JSON.stringify(receipt));
    expect(verifyKustomizeSourceRepair(overlay, contract, serialized, workspace)).toEqual({ valid: true, errors: [] });

    const altered = structuredClone(serialized);
    altered.patches.find((p: typeof patch) => p.patchPath === patch.patchPath).operations[0].value[1].verbs.push('update');
    expect(verifyKustomizeSourceRepair(overlay, contract, altered).valid).toBe(false);
    serialized.overlayEdits[patch.patchPath] += '\n# changed without changing the rendered output\n';
    expect(verifyKustomizeSourceRepair(overlay, contract, serialized).valid).toBe(false);
  });

  it('handles Kustomize overlays with namespace overrides, remove-binding-subject, and infeasible contracts', () => {
    const workCopy = join(tmpDir, 'kustomize-copy');
    cpSync(exampleRoot, workCopy, { recursive: true });
    const overlayDir = join(workCopy, 'overlays/prod');
    const contractFile = join(workCopy, 'contract.json');

    // Infeasible contract (forbid and require the exact same operation) -> overlayEdits: null, still verifiable!
    const infeasibleSpec = JSON.parse(readFileSync(contractFile, 'utf8'));
    infeasibleSpec.required.push(infeasibleSpec.forbidden[0]);
    const infeasibleFile = join(tmpDir, 'infeasible.json');
    writeFileSync(infeasibleFile, JSON.stringify(infeasibleSpec));
    const infReceipt = runKustomizeSourceRepair(overlayDir, infeasibleFile);
    expect(infReceipt.rbacRepair.plan.status).toBe('infeasible');
    expect(infReceipt.overlayEdits).toBeNull();
    expect(infReceipt.renderedAfterDigest).toBeNull();
    expect(verifyKustomizeSourceRepair(overlayDir, infeasibleFile, infReceipt).valid).toBe(true);

    // Subject removal via editCosts preferring remove-binding-subject (cost 1 vs verb/resource/rule 10).
    const unbindSpec = {
      version: 1,
      scope: 'supplied-kubernetes-rbac',
      forbidden: infeasibleSpec.forbidden,
      required: [],
      editCosts: {
        'remove-binding-subject': 1,
        'remove-role-rule': 10,
        'remove-rule-verb': 10,
        'remove-rule-resource': 10,
      },
    };
    const unbindFile = join(tmpDir, 'unbind.json');
    writeFileSync(unbindFile, JSON.stringify(unbindSpec));
    const unbindReceipt = runKustomizeSourceRepair(overlayDir, unbindFile);
    expect(unbindReceipt.rbacRepair.plan.status).toBe('optimal');
    expect(unbindReceipt.rbacRepair.plan.cost).toBe(2);
    expect(unbindReceipt.patches.every((p) => p.operations.every((op) => op.path.startsWith('/subjects/')))).toBe(true);
    expect(verifyKustomizeSourceRepair(overlayDir, unbindFile, unbindReceipt).valid).toBe(true);

    // Modifying authored base source invalidates the previously computed receipt!
    writeFileSync(
      join(workCopy, 'base/rbac.yaml'),
      readFileSync(join(workCopy, 'base/rbac.yaml'), 'utf8') + '\n# new commit\n'
    );
    expect(verifyKustomizeSourceRepair(overlayDir, unbindFile, unbindReceipt).valid).toBe(false);
  });

  it('resolves Kustomize overlay namespace and namePrefix transformers back to pre-transform patch targets', () => {
    const baseDir = join(tmpDir, 'transformed/base');
    const stgDir = join(tmpDir, 'transformed/overlays/staging');
    cpSync(join(exampleRoot, 'base'), baseDir, { recursive: true });
    writeFileSync(
      join(baseDir, 'kustomization.yaml'),
      'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - rbac.yaml\n'
    );
    writeFileSync(
      join(baseDir, 'rbac.yaml'),
      `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-cfg
rules:
  - apiGroups: [""]
    resources: [configmaps]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-cfg
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: app-cfg
subjects:
  - kind: ServiceAccount
    name: app
`
    );
    cpSync(join(exampleRoot, 'overlays/prod'), stgDir, { recursive: true });
    writeFileSync(
      join(stgDir, 'kustomization.yaml'),
      'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: staging-pay\nnamePrefix: stg-\nresources:\n  - ../../base\n'
    );
    const contractFile = join(tmpDir, 'transformed/contract.json');
    writeFileSync(
      contractFile,
      JSON.stringify({
        version: 1,
        scope: 'supplied-kubernetes-rbac',
        forbidden: [
          {
            serviceAccount: { namespace: 'staging-pay', name: 'app' },
            namespace: 'staging-pay',
            apiGroup: '',
            resource: 'configmaps',
            verb: 'update',
            name: 'cfg',
          },
        ],
        required: [
          {
            serviceAccount: { namespace: 'staging-pay', name: 'app' },
            namespace: 'staging-pay',
            apiGroup: '',
            resource: 'configmaps',
            verb: 'get',
            name: 'cfg',
          },
        ],
      })
    );
    const receipt = runKustomizeSourceRepair(stgDir, contractFile);
    expect(receipt.rbacRepair.plan).toMatchObject({ status: 'optimal', cost: 1 });
    expect(receipt.patches[0].target).toEqual({
      group: 'rbac.authorization.k8s.io',
      version: 'v1',
      kind: 'Role',
      name: 'app-cfg',
    });
    expect(receipt.provenance[0].authoredFiles).toEqual(['base/rbac.yaml']);
    expect(verifyKustomizeSourceRepair(stgDir, contractFile, receipt).valid).toBe(true);
  });

  it('runs shear source-repair and verify-source-repair end-to-end through the CLI', () => {
    const overlayDir = join(exampleRoot, 'overlays/prod');
    const contractFile = join(exampleRoot, 'contract.json');
    const receiptFile = join(tmpDir, 'source-receipt.json');
    const patchedWorkspace = join(tmpDir, 'cli-patched');

    execFileSync(process.execPath, [
      cli,
      'source-repair',
      overlayDir,
      contractFile,
      '--out',
      receiptFile,
      '--patched-overlay-out',
      patchedWorkspace,
    ]);
    const verdict = JSON.parse(
      execFileSync(
        process.execPath,
        [cli, 'verify-source-repair', overlayDir, contractFile, receiptFile, patchedWorkspace, '--require-optimal'],
        { encoding: 'utf8' }
      )
    );
    expect(verdict).toMatchObject({ valid: true, status: 'optimal', hasCandidate: true, optimalCandidate: true });

    // Tamper with a generated patch file -> CLI verification must exit with code 2!
    const receipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    const firstPatch = join(patchedWorkspace, receipt.overlayRelativePath, receipt.patches[0].patchPath);
    writeFileSync(firstPatch, readFileSync(firstPatch, 'utf8') + '# modified\n');
    const failed = spawnSync(process.execPath, [
      cli,
      'verify-source-repair',
      overlayDir,
      contractFile,
      receiptFile,
      patchedWorkspace,
    ]);
    expect(failed.status).toBe(2);
  });

  it('exposes rbac_repair and verify_rbac_repair as tools #28 and #29 over live MCP stdio with zero disk writes', () => {
    const manifest = readFileSync(join(root, 'examples/rbac-repair/access.yaml'), 'utf8');
    const contract = JSON.parse(readFileSync(join(root, 'examples/rbac-repair/contract.json'), 'utf8'));

    const payload =
      [
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2024-11-05',
            capabilities: {},
            clientInfo: { name: 'shear-test', version: '1.0.0' },
          },
        }),
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'rbac_repair',
            arguments: { yaml: manifest, contract },
          },
        }),
      ].join('\n') + '\n';

    const res = spawnSync(process.execPath, [cli, 'mcp'], {
      input: payload,
      encoding: 'utf8',
      timeout: 15000,
    });
    expect(res.error).toBeUndefined();
    const msgs = res.stdout
      .trim()
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line));

    const tools = msgs.find((m) => m.id === 2)?.result?.tools ?? [];
    expect(tools.length).toBe(32);
    const names = new Set(tools.map((t: { name: string }) => t.name));
    expect(names.has('rbac_repair')).toBe(true);
    expect(names.has('verify_rbac_repair')).toBe(true);

    const repairResp = JSON.parse(msgs.find((m) => m.id === 3).result.content[0].text);
    expect(repairResp.status).toBe('optimal');
    expect(repairResp.hasCandidate).toBe(true);
    expect(repairResp.bundle.plan.cost).toBe(3);

    // Now verify the returned bundle + candidate bytes AND tampered bytes via verify_rbac_repair!
    const verifyPayload =
      [
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2024-11-05',
            capabilities: {},
            clientInfo: { name: 'shear-test', version: '1.0.0' },
          },
        }),
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'verify_rbac_repair',
            arguments: {
              yaml: manifest,
              contract,
              bundle: repairResp.bundle,
              candidateYaml: repairResp.bundle.patchedSource,
            },
          },
        }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'verify_rbac_repair',
            arguments: {
              yaml: manifest,
              contract,
              bundle: repairResp.bundle,
              candidateYaml: repairResp.bundle.patchedSource + '\n# tampered\n',
            },
          },
        }),
      ].join('\n') + '\n';

    const vRes = spawnSync(process.execPath, [cli, 'mcp'], {
      input: verifyPayload,
      encoding: 'utf8',
      timeout: 15000,
    });
    const vMsgs = vRes.stdout
      .trim()
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line));
    const okVerdict = JSON.parse(vMsgs.find((m) => m.id === 2).result.content[0].text);
    const badVerdict = JSON.parse(vMsgs.find((m) => m.id === 3).result.content[0].text);
    expect(okVerdict).toMatchObject({ valid: true, status: 'optimal', hasCandidate: true });
    expect(badVerdict.valid).toBe(false);
  });
});
