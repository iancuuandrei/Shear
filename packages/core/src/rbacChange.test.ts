import { describe, expect, it } from 'vitest';
import { compareRbacChangeFromStrings as compare, type RbacChangeReview } from './engine/rbacRepair.js';

const apiVersion = 'rbac.authorization.k8s.io/v1';
const user = { kind: 'User', name: 'reviewer' };
const sa = {kind: 'ServiceAccount', namespace: 'ops', name: 'publisher'};
const access = (resource: string, subject = user, verb = 'get') =>
  ({ apiGroup: '', resource, verb, subject, name: 'demo', namespace: 'review' });
const contract = (fields: object = {}) => JSON.stringify({
  version: 1, scope: 'supplied-kubernetes-rbac', required: [], preserveOtherSupportedAccess: true,
  forbidden: [access('unrelated')], ...fields,
});
const rule = (resources: string[], verbs = ['get']) =>
  ({ apiGroups: [''], resources, verbs, resourceNames: ['demo'] });
const policy = (rules: object[], subjects: object[] = [user], cluster = false) => {
  const role = cluster ? 'ClusterRole' : 'Role';
  const metadata = { name: 'reader', ...(cluster ? {} : {namespace: 'review'}) };
  return [ { apiVersion, kind: role, metadata, rules }, {
    apiVersion, kind: role + 'Binding', metadata, subjects,
    roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: role, name: 'reader' },
  } ].map(x => JSON.stringify(x)).join('\n---\n');
};

describe('reviewing independently authored RBAC changes', () => {
  it('distinguishes explicit removals, unrelated losses and additions on either policy', () => {
    const source = policy([rule(['configmaps', 'services'], ['get','update'])]);
    const intent = { forbidden: [access('configmaps', user, 'update')], required: [access('configmaps')] };
    const manual = policy([rule(['configmaps']), rule(['services'], ['get','update'])]);
    const verdict = compare(source, contract(intent), manual);
    expect(verdict).toMatchObject({status: 'pass', lost: [], added: [], missingRequired: [], stillForbidden: []});
    expect(verdict.decisions).toMatchObject([{before:true, after:true}, {before:true, after:false}]);
    expect(verdict.removedForbidden).toHaveLength(1);
    expect(compare(source, contract(intent), source).stillForbidden).toHaveLength(1);
    const narrowed = policy([rule(['configmaps'])]);
    const closed = compare(source, contract(intent), narrowed);
    expect(closed.status).toBe('fail');
    expect(closed.lost).toHaveLength(2);
    expect(compare(source, contract({...intent, preserveOtherSupportedAccess:false}), narrowed).status).toBe('pass');
    const changed = compare(source, contract(intent), policy([rule(['services'])], [sa]));
    expect(changed.missingRequired).toHaveLength(1);
    expect(changed.added).toMatchObject([{subject:sa,resource:'services'}]);
  });

  it('never counts a new binding against a role that existed only on the other side', () => {
    const before = policy([rule(['configmaps'])]);
    const after = policy([rule(['services'])], [sa]);
    const r = compare(before, contract(), after);
    expect(r.added).toMatchObject([{subject:sa,resource:'services'}]);
    expect(r.lost).toMatchObject([{subject:user,resource:'configmaps'}]);
  });

  it('represents the complement of longer URL prefixes even when the first token is literal', () => {
    const urls = (...nonResourceURLs: string[]) => policy([{verbs:['get'],nonResourceURLs}], [user], true);
    const broad = urls('/docs/*');
    const narrow = urls('/docs/shear-other-url', '/docs/shear-other-url-*');
    const inbound = compare(narrow, contract(), broad);
    expect(inbound.status).toBe('fail');
    expect(inbound.added.some(q => q.kind === 'nonResource' && q.nonResourceURL.startsWith('/docs/'))).toBe(true);
    expect(compare(broad, contract(), narrow).lost).toEqual(inbound.added);
  });

  it('uses a fresh parent resource for wildcard subresources and a fresh name for unrestricted grants', () => {
    const narrow = policy([rule(['shear-other-res/status'])]);
    const broad = policy([rule(['*/status'])]);
    const r = compare(narrow, contract(), broad);
    expect(r.added.some(q => q.kind === 'resource' && q.resource.endsWith('/status') &&
      q.resource !== 'shear-other-res/status')).toBe(true);
    const unrestricted = policy([{...rule(['shear-other-res/status']), resourceNames: []}]);
    expect(compare(narrow, contract(), unrestricted).added.some(q => q.kind === 'resource' && q.name !== 'demo')).toBe(true);
  });

  it('tracks anonymous requests implied by group membership', () => {
    const group = { kind:'Group', name:'system:unauthenticated' };
    const before = policy([{verbs:['get'],nonResourceURLs:['/docs']}], [group], true);
    const after = policy([], [group], true);
    const spec = contract({ forbidden: [{ subject:group, verb:'get', nonResourceURL:'/docs' }] });
    expect(compare(before, spec, after)).toMatchObject({status:'fail',lost:[{subject:{kind:'User',name:'system:anonymous'}}]});
  });

  it('resolves equivalent subject spellings consistently in the review and the grant model', () => {
    const identity = { kind: 'User', name: 'system:serviceaccount:ops:publisher' };
    const left = policy([rule(['configmaps'])], [identity]);
    const right = policy([rule(['configmaps'])], [sa]);
    expect(compare(left, contract(), right)).toMatchObject({status:'pass', added:[], lost:[]});
    const result = compare(left, contract({ forbidden:[access('configmaps', sa)] }), policy([], [identity]));
    expect(result).toMatchObject({status:'pass',lost:[]});
    expect(result.removedForbidden).toHaveLength(1);
  });

  it('refuses partial comparisons and malformed proposals', () => {
    const both = policy([rule(['services','configmaps'])]);
    expect(() => compare(both, contract(), both, {maxRepresentatives: 1})).toThrow(/limit/);
    expect(() => compare(both, contract(), both, {maxRepresentatives: 0})).toThrow(/positive/);
    expect(() => compare(both, contract(), 'kind: [')).toThrow();
  });

  it('agrees with a finite truth table across 64 pairs of independently authored rules', () => {
    const resources = ['configmaps','services','pods'];
    const set = (mask: number) => resources.filter((_, i) => mask & (1 << i));
    const fixture = (mask: number) => policy(mask ? [rule(set(mask))] : []);
    const values = (rows: RbacChangeReview['added']) =>
      rows.map(r => r.kind === 'resource' && r.resource).sort();
    for (let a = 0; a < 8; a++) for (let b = 0; b < 8; b++) {
      const review = compare(fixture(a), contract(), fixture(b));
      expect(values(review.added)).toEqual(set(b & ~a).sort());
      expect(values(review.lost)).toEqual(set(a & ~b).sort());
      expect(review.status).toBe(a === b ? 'pass' : 'fail');
    }
  });
});
