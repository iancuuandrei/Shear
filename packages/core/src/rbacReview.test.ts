import { describe, expect, it } from 'vitest';
import { parseAllDocuments } from 'yaml';
import {
  reviewRbacRepairFromStrings as review,
  verifyRbacRepairFromStrings as verifyReceipt,
  verifyRbacReviewFromStrings as verify,
} from './engine/rbacRepair.js';

const prefix = `# preserve exact formatting
apiVersion: v1
kind: ConfigMap
metadata: { name: defaults }
data: { mode: "quiet" }
`;
const suffix = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: editors, namespace: lab }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: editor }
subjects: [ { kind: User, name: pat } ] # unchanged
`;
const rule = {
  apiGroups: [''], resources: ['configmaps', 'pods'], verbs: ['get', 'update'], resourceNames: ['demo'],
};
const manifest = (...rules: object[]) => prefix + `---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: editor, namespace: lab }
rules:
` + rules.map(r => '  - ' + JSON.stringify(r) + '\n').join('') + suffix;

const source = manifest(rule);
const request = (verb: string, resource: string, name = 'demo') => ({
  subject: { kind: 'User', name: 'pat' }, namespace: 'lab', apiGroup: '', resource, verb, name,
});
const base = {
  version: 1, scope: 'supplied-kubernetes-rbac',
  forbidden: [request('update', 'pods')], required: [] as ReturnType<typeof request>[],
};
const target = { namespace: 'lab', name: 'editor', ruleIndex: 0, cost: 1 };
const row = { ...target, id: 'row', op: 'remove-rule-verb', verb: 'update' };
const column = { ...target, id: 'column', op: 'remove-rule-resource', resource: 'pods' };
const cell = { ...target, id: 'cell', op: 'remove-rule-cell', verb: 'update', resource: 'pods' };
const contract = (fields: object) => JSON.stringify({ ...base, ...fields });
const rulesOf = (yaml: string) => parseAllDocuments(yaml)[1].toJS().rules as (typeof rule)[];

describe('RBAC review of local policies', () => {
  it('combines cell splits with row, column and whole-rule removals at original indices', () => {
    const input = manifest(
      { ...rule, resources: ['events'], verbs: ['watch'] },
      { ...rule, apiGroups: ['', 'example.org'], resourceNames: ['demo', 'sample'],
        resources: [...rule.resources, 'services', 'endpoints'], verbs: [...rule.verbs, 'patch'] },
      { ...rule, resources: ['jobs', 'leases'], verbs: ['list', 'watch'] },
    );
    const spec = contract({
      forbidden: [request('watch', 'events'), request('update', 'pods'), request('patch', 'services'),
        request('get', 'endpoints'), request('watch', 'leases'), request('get', 'services')],
      required: [request('get', 'pods', 'sample'), request('update', 'services'), request('watch', 'jobs')],
      edits: [
        { ...target, op: 'remove-role-rule', id: 'drop' },
        { ...row, ruleIndex: 1, verb: 'patch' },
        { ...column, ruleIndex: 1, resource: 'endpoints' },
        { ...cell, ruleIndex: 1 },
        { ...cell, ruleIndex: 1, id: 'second', verb: 'get', resource: 'services' },
        { ...cell, ruleIndex: 2, id: 'last', verb: 'watch', resource: 'leases' },
      ],
    });
    const report = review(input, spec);
    expect(report.choices).toMatchObject({ status: 'optimal', count: '1', cost: 6, witness: null });
    const yaml = report.bundle.patchedSource!;
    expect(yaml.startsWith(prefix)).toBe(true);
    expect(yaml.endsWith(suffix)).toBe(true);
    const rules = rulesOf(yaml);
    const restricted = { apiGroups: ['', 'example.org'], resourceNames: ['demo', 'sample'] };
    expect(rules).toEqual([
      { ...restricted, resources: ['configmaps'], verbs: ['get', 'update'] },
      { ...restricted, resources: ['pods'], verbs: ['get'] },
      { ...restricted, resources: ['services'], verbs: ['update'] },
      { ...rule, resources: ['jobs'], verbs: ['list', 'watch'] },
      { ...rule, resources: ['leases'], verbs: ['list'] },
    ]);
    expect(verify(input, spec, report)).toEqual({ valid: true, errors: [] });
  });

  it.each([
    { apiGroups: ['*'] }, { verbs: ['update', '*'] },
    { resources: ['pods', '*'] }, { resources: ['pods', '*/status'] },
  ])('rejects explicit cells on wildcard rules and omits them from discovery %j', fields => {
    const input = manifest({ ...rule, ...fields });
    expect(() => review(input, contract({ edits: [cell] }))).toThrow(/wildcard-free/);
    const report = review(input, contract({ editCosts: { 'remove-rule-cell': 1 } }));
    expect(report.catalog.some(e => e.op === cell.op)).toBe(false);
  });

  it('preserves all other supported access with opt-in cells while respecting name restrictions', () => {
    const preserve = { preserveOtherSupportedAccess: true };
    expect(review(source, contract(preserve)).choices.status).toBe('infeasible');
    const spec = contract({ ...preserve, editCosts: { 'remove-rule-cell': 7 } });
    const report = review(source, spec);
    expect(report.choices).toMatchObject({ status: 'optimal', count: '1', cost: 7 });
    expect(report.protectedRequests).toBe(3);
    expect(report.catalog.find(e => e.op === cell.op)).toMatchObject({
      index: 0, verb: 'update', resource: 'pods', cost: 7,
    });
    expect(verify(source, spec, report).valid).toBe(true);
    const twoNames = manifest({ ...rule, resourceNames: ['demo', 'sample'] });
    const conflict = review(twoNames, spec);
    expect(conflict.choices.status).toBe('infeasible');
    expect(conflict.conflict).toMatchObject({
      minimal: true, requirements: [{ request: { name: 'sample', resource: 'pods', verb: 'update' } }],
    });
  });

  it('finds an inclusion-minimal protected set even with duplicate and irrelevant requests', () => {
    const required = [request('get', 'pods'), request('get', 'configmaps'),
      request('update', 'configmaps'), request('get', 'pods')];
    const edits = [row, column];
    const spec = contract({ edits, required });
    const report = review(source, spec);
    expect(report.conflict?.minimal).toBe(true);
    const core = report.conflict!.requirements.map(r => required[r.index]);
    expect(core).toHaveLength(2);
    expect(review(source, contract({ edits, required: core })).choices.status).toBe('infeasible');
    for (const q of core) {
      expect(review(source, contract({ edits, required: [q] })).choices.status).toBe('optimal');
    }
    expect(verify(source, spec, report).valid).toBe(true);
    const partial = review(source, spec, { maxStates: report.choices.stats.states });
    expect(partial.choices.status).toBe('infeasible');
    expect(partial.conflict?.minimal).toBe(false);
    expect(verify(source, spec, partial).valid).toBe(false);
    expect(review(source, contract({ edits: [], required })).conflict)
      .toEqual({ minimal: true, requirements: [] });
  });

  it('rebinds each independent component of a tied plan in the alternative receipt', () => {
    const input = manifest(rule, { ...rule, resources: ['services', 'endpoints'] });
    const spec = contract({
      forbidden: [...base.forbidden, request('update', 'services')],
      edits: [row, column, { ...row, id: 'row-2', ruleIndex: 1 },
        { ...column, id: 'column-2', ruleIndex: 1, resource: 'services' }],
    });
    const report = review(input, spec);
    expect(report.choices).toMatchObject({
      status: 'optimal', count: '4', cost: 2, stats: { components: 2 },
    });
    expect(report.alternative?.plan.selectedCutIds).not.toEqual(report.bundle.plan.selectedCutIds);
    expect(verifyReceipt(input, spec, report.alternative)).toEqual({ valid: true, errors: [] });
    expect(verify(input, spec, report)).toEqual({ valid: true, errors: [] });
  });

  it('replays both receipts independently and checks counts, stats and alternative bytes', () => {
    const spec = contract({ edits: [row, column] });
    const report = review(source, spec);
    expect(report.choices).toMatchObject({ status: 'optimal', count: '2', cost: 1 });
    expect(report.alternative?.patchedSource).not.toBe(report.bundle.patchedSource);
    for (const receipt of [report.bundle, report.alternative]) {
      expect(verifyReceipt(source, spec, receipt)).toEqual({ valid: true, errors: [] });
    }
    const replay = JSON.parse(JSON.stringify(report));
    expect(verify(source, spec, replay).valid).toBe(true);
    for (const change of [
      { choices: { ...replay.choices, count: '3' } },
      { choices: { ...replay.choices, stats: { ...replay.choices.stats, states: 0 } } },
      { alternative: { ...replay.alternative, patchedSource: source } },
      { alternative: null },
    ]) expect(verify(source, spec, { ...replay, ...change }).valid).toBe(false);
    expect(verify(source, spec, replay, { maxStates: 0 }).valid).toBe(false);
    const incomplete = review(source, spec, { maxStates: 0 });
    expect(incomplete).toMatchObject({ choices: { status: 'budget' }, alternative: null, conflict: null });
    expect(verify(source, spec, incomplete).valid).toBe(false);
    expect(verifyReceipt(source, spec, incomplete.bundle).valid).toBe(true);
  });

  it('distinguishes a lost permission from one retained through a second rule', () => {
    const spec = contract({ edits: [column], required: [request('get', 'pods')] });
    const single = review(source, spec);
    expect(single.catalog[0].breaks).toHaveLength(1);
    const duplicate = manifest(rule, { ...rule, resources: ['pods'], verbs: ['get'] });
    const backedUp = review(duplicate, spec);
    expect(backedUp.catalog[0].breaks).toEqual([]);
    backedUp.catalog[0].breaks.push(single.catalog[0].breaks[0]);
    expect(verify(duplicate, spec, backedUp).valid).toBe(false);
  });

  it('retains the conditional costs of edits outside all forbidden grants', () => {
    const spec = contract({
      edits: [cell, { ...row, id: 'required-only', verb: 'get' },
        { ...column, id: 'unrelated', resource: 'configmaps', cost: 4 }],
      required: [request('get', 'pods')],
    });
    const report = review(source, spec);
    expect(report.choices).toMatchObject({
      status: 'optimal', cost: 1, count: '1', choices: [
        { id: 'cell', frequency: 'always', forcedCost: 1, excludedCost: null },
        { id: 'required-only', frequency: 'never', forcedCost: null, excludedCost: 1 },
        { id: 'unrelated', frequency: 'never', forcedCost: 5, excludedCost: 1 },
      ],
    });
    expect(verify(source, spec, report).valid).toBe(true);
  });
});
