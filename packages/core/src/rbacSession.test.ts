import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  createRbacReviewSession, reviewRbacRepairFromStrings, verifyRbacReviewFromStrings,
  compareRbacChangeFromStrings, verifyRbacRepairFromStrings,
} from './engine/rbacRepair.js';

const file = (name: string) => readFileSync(new URL('../../../examples/rbac-split/' + name, import.meta.url), 'utf8')
  .replaceAll('\r\n', '\n');
const source = file('access.yaml');
const contract = file('contract.json');
const original = JSON.parse(contract);
const stable = (value: unknown) => JSON.parse(JSON.stringify(value, (k,v) => k === 'elapsedMs' ? undefined : v));

describe('isolated policy sessions and immutable YAML', () => {
  it('only reuses validated inputs, re-evaluating the contract and budgets', () => {
    const s = createRbacReviewSession();
    const first = s.review(source, contract);
    expect(s.stats()).toMatchObject({hits: 0, misses: 2, entries: 2});
    const expensive = JSON.stringify({ ...original, editCosts: {'remove-rule-cell': 17} });
    expect(s.review(source, expensive).bundle.plan.cost).toBe(17);
    expect(s.stats()).toMatchObject({hits: 2, misses: 2, entries: 2});
    expect(s.review(source, contract, {timeBudgetMs: 0}).bundle.plan.status).toBe('budget');
    expect(s.review(source, contract, {maxStates: 0}).choices.status).toBe('budget');
    expect(s.compare(source, contract, first.bundle.patchedSource!).status).toBe('pass');
    expect(() => s.compare(source, contract, first.bundle.patchedSource!, {maxRepresentatives: 1})).toThrow(/limit/);
    s.clear();
    expect(s.stats()).toEqual({ hits:0, misses:0, entries:0, retainedChars:0 });
    expect(verifyRbacReviewFromStrings(source, contract, first).valid).toBe(true);
  });

  it('distinguishes namespace, scope, changed bytes, and discarded oversized inputs', () => {
    const s = createRbacReviewSession();
    const implicit = source.replaceAll('  namespace: payments\n', '');
    const scoped = (ns: string) => JSON.stringify({...original, defaultNamespace: ns});
    expect(s.review(implicit, scoped('payments')).bundle.plan.status).toBe('optimal');
    expect(s.review(implicit, scoped('new-team')).bundle.plan.status).toBe('infeasible');
    expect(() => s.review(implicit, contract)).toThrow(/Missing namespace/);
    expect(s.stats().entries).toBe(0);
    const legacy = JSON.stringify({...original, scope:'supplied-namespaced-rbac', editCosts: {}});
    expect(() => s.review(source, legacy)).toThrow();
    const a = s.review(source, contract);
    const altered = source.replaceAll('release-bot', 'release-cat');
    const b = s.review(altered, contract);
    expect(b.bundle.sourceDigest).not.toBe(a.bundle.sourceDigest);
    expect(b.bundle.plan.status).toBe('infeasible');
    expect(verifyRbacRepairFromStrings(altered, contract, a.bundle).valid).toBe(false);
    const tiny = createRbacReviewSession({maxRetainedChars: 20});
    expect(tiny.review(source, contract).bundle.plan.status).toBe('optimal');
    expect(tiny.stats().entries).toBe(0);
    expect(() => createRbacReviewSession({maxRetainedChars:-1})).toThrow();
  });

  it('keeps normalized subjects and syntax independent of mutable returned reports', () => {
    const s = createRbacReviewSession();
    const spec = JSON.stringify({...original, required:[], preserveOtherSupportedAccess:true});
    const result = s.review(source, spec);
    const loss = result.catalog.find(e => e.breaks.length)!.breaks[0];
    loss.request.subject.name = 'mutated-subject';
    result.bundle.plan.selectedCutIds!.length = 0;
    result.bundle.patchedSource = 'changed';
    const ok = s.review(source, spec);
    expect(stable(ok)).toEqual(stable(reviewRbacRepairFromStrings(source, spec)));
    const without = source.replace('verbs: [get, update]', 'verbs: [get]');
    const change = s.compare(source, spec, without);
    change.lost[0].subject.name = 'mutated-subject';
    expect(s.compare(source,spec,without)).toEqual(compareRbacChangeFromStrings(source,spec,without));
    expect(createRbacReviewSession().stats().entries).toBe(0);
  });

  it('preserves explicit document end markers on both candidates and unchanged empty documents', () => {
    const s = createRbacReviewSession();
    const spec = JSON.stringify({...original, required: [original.required[0]]});
    for (const eol of ['\n','\r\n']) {
      const prefix = '---' + eol + '---' + eol;
      const yaml = prefix + (source.replace('---\n', '...\n---\n') + '...\n').replaceAll('\n',eol);
      for (let i=0;i<2;i++) {
        const report = s.review(yaml,spec);
        for (const b of [report.bundle,report.alternative!]) {
          expect(b.patchedSource!.startsWith('---' + eol + '---\n')).toBe(true);
          expect(b.patchedSource!.match(/^\.\.\./gm)).toHaveLength(2);
          expect(verifyRbacRepairFromStrings(yaml,spec,b).valid).toBe(true);
        }
      }
    }
  });

  it('preserves alternative grants and original order across direct, user and implicit bindings', () => {
    const withGroups = source + `  - kind: Group
    name: system:serviceaccounts:operations
    apiGroup: rbac.authorization.k8s.io
  - kind: User
    name: system:serviceaccount:operations:release-bot
    apiGroup: rbac.authorization.k8s.io
`;
    const result = createRbacReviewSession().review(withGroups, contract);
    expect(result.bundle.plan.status).toBe('optimal');
    expect(result.catalog.filter(e => e.op === 'remove-binding-subject').map(e => e.index)).toEqual([0,1,2]);
    expect(verifyRbacReviewFromStrings(withGroups,contract,result).valid).toBe(true);
  });
});
