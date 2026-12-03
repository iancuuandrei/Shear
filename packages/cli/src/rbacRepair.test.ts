import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runRbacRepair, verifyRbacRepair } from './rbacRepair.js';

const root = fileURLToPath(new URL('../../../examples/rbac-repair/', import.meta.url));
const original = readFileSync(join(root, 'access.yaml'), 'utf8');
const contract = readFileSync(join(root, 'contract.json'), 'utf8');

describe('RBAC repair of authored, namespaced manifests', () => {
  let dir: string, source: string, policy: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'shear-rbac-'));
    source = join(dir, 'source.yaml');
    policy = join(dir, 'contract.json');
    writeFileSync(source, original);
    writeFileSync(policy, contract);
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('preserves the required read, edits owning source, and verifies on a second invocation', () => {
    const b = runRbacRepair(source, policy);
    expect(b.plan).toMatchObject({ status: 'optimal', cost: 3, selectedCutIds: ['remove-update-grant'] });
    expect(b.patchedSource?.match(/# Role owned/g)).toHaveLength(1);
    expect(b.patchedSource?.split('---')[1]).toBe(original.split('---')[1]);
    expect(b.patchedSource).not.toContain('update');
    expect(readFileSync(source, 'utf8')).toBe(original);
    expect(verifyRbacRepair(source, policy, JSON.parse(JSON.stringify(b))).valid).toBe(true);
    expect(verifyRbacRepair(source, policy, { ...b, patchedSource: original }).valid).toBe(false);
    writeFileSync(policy, contract + '\n');
    expect(verifyRbacRepair(source, policy, b).valid).toBe(false);
    writeFileSync(policy, contract);
    writeFileSync(source, original + '# a new revision\n');
    expect(verifyRbacRepair(source, policy, b).valid).toBe(false);
  });

  it('picks the less expensive binding deletion when the protected request is removed', () => {
    const spec = JSON.parse(contract);
    spec.required = [];
    writeFileSync(policy, JSON.stringify(spec));
    const b = runRbacRepair(source, policy);
    expect(b.plan).toMatchObject({ status: 'optimal', cost: 1, selectedCutIds: ['unbind-release-bot'] });
    expect(b.patchedSource?.split('---')[0]).toBe(original.split('---')[0]);
    expect(b.patchedSource).not.toContain('name: release-bot');
    expect(verifyRbacRepair(source, policy, b).valid).toBe(true);
  });

  it('rejects unmodeled role references, group subjects, duplicate objects and scope expansion', () => {
    for (const invalid of [
      original.replace(/  kind: Role(\r?\n)/, '  kind: ClusterRole$1'),
      original.replace('kind: ServiceAccount', 'kind: Group'),
      original.replace(/  name: release-config(\r?\n)subjects:/, '  name: missing-role$1subjects:'),
      original + '---\n' + original,
    ]) {
      writeFileSync(source, invalid);
      expect(() => runRbacRepair(source, policy)).toThrow();
    }
    writeFileSync(source, original);
    const spec = JSON.parse(contract);
    spec.scope = 'entire-cluster';
    writeFileSync(policy, JSON.stringify(spec));
    expect(() => runRbacRepair(source, policy)).toThrow();
  });

  it('recognizes immutable parallel grants and a required request absent in the original', () => {
    const immutable = original
      .replaceAll('release-config', 'uneditable')
      .replaceAll('release-operators', 'uneditable-binding');
    writeFileSync(source, original + '---\n' + immutable);
    const noPlan = runRbacRepair(source, policy);
    expect(noPlan.plan.status).toBe('infeasible');
    expect(noPlan.patchedSource).toBeNull();
    expect(verifyRbacRepair(source, policy, noPlan).valid).toBe(true);
    writeFileSync(source, original);
    const spec = JSON.parse(contract);
    spec.required[0].name = 'another-configmap';
    writeFileSync(policy, JSON.stringify(spec));
    expect(runRbacRepair(source, policy).plan.status).toBe('infeasible');
  });

  it('returns a replayable budget exit and preserves byte-identical source for an already satisfied contract', () => {
    const bounded = runRbacRepair(source, policy, { timeBudgetMs: 0 });
    expect(bounded.plan.status).toBe('budget');
    expect(bounded.patchedSource).toBeNull();
    expect(verifyRbacRepair(source, policy, bounded).valid).toBe(true);
    const spec = JSON.parse(contract);
    spec.forbidden[0].name = 'other';
    writeFileSync(policy, JSON.stringify(spec));
    const empty = runRbacRepair(source, policy);
    expect(empty.plan).toMatchObject({ status: 'optimal', cost: 0, selectedCutIds: [] });
    expect(empty.patchedSource).toBe(original);
  });

  it('protects wildcard-covered names including a fresh OTHER even when one sentinel-like name survives an edit', () => {
    const [role, binding] = parseAllDocuments(original).map((doc) => doc.toJS());
    delete role.rules[1].resourceNames;
    role.rules.push({ ...role.rules[1], resourceNames: ['shear-other', 'shear-other-1'] });
    writeFileSync(source, [role, binding].map((d) => JSON.stringify(d)).join('\n---\n'));
    const spec = JSON.parse(contract);
    expect(runRbacRepair(source, policy).plan.status).toBe('optimal');
    spec.preserveOtherSupportedAccess = true;
    writeFileSync(policy, JSON.stringify(spec));
    const result = runRbacRepair(source, policy);
    expect(result.plan.status).toBe('infeasible');
    expect(verifyRbacRepair(source, policy, result).valid).toBe(true);
  });

  it('selects the higher-cost subject edit to preserve another identity sharing the same role', () => {
    const [role, binding] = parseAllDocuments(original).map((doc) => doc.toJS());
    const readRole = { ...role, metadata: { ...role.metadata, name: 'read-only' }, rules: [role.rules[0]] };
    const readBinding = {
      ...binding,
      metadata: { ...binding.metadata, name: 'independent-read' },
      roleRef: { ...binding.roleRef, name: 'read-only' },
    };
    binding.subjects = [...binding.subjects, { ...binding.subjects[0], name: 'restore-bot' }];
    writeFileSync(
      source,
      [role, binding, readRole, readBinding].map((d) => JSON.stringify(d)).join('\n---\n')
    );
    const spec = JSON.parse(contract);
    spec.required = [];
    spec.edits[0].cost = 7;
    spec.edits[1].cost = 1;
    writeFileSync(policy, JSON.stringify(spec));
    expect(runRbacRepair(source, policy).plan.selectedCutIds).toEqual(['remove-update-grant']);
    spec.preserveOtherSupportedAccess = true;
    writeFileSync(policy, JSON.stringify(spec));
    const protectedResult = runRbacRepair(source, policy);
    expect(protectedResult.plan).toMatchObject({
      status: 'optimal',
      cost: 7,
      selectedCutIds: ['unbind-release-bot'],
    });
    expect(verifyRbacRepair(source, policy, protectedResult).valid).toBe(true);
  });
});
