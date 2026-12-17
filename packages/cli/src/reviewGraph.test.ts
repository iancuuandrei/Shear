import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ReviewHistory, reviewRbacRepairFromStrings } from '@shear/core';
import { NativeRelateDriver } from './driver.js';

const file = (name: string) => readFileSync(new URL('../../../examples/rbac-split/' + name, import.meta.url), 'utf8');
const source = '# unrelated document annotation 073215\n' + file('access.yaml');
const contract = file('contract.json');
const spec = JSON.parse(contract);
let db: NativeRelateDriver;
let history: ReviewHistory;
beforeEach(async () => {
  db = new NativeRelateDriver(':memory:');
  history = new ReviewHistory(db);
  await history.initialize();
});
afterEach(() => db.close());
const save = (c: string, s = source) => history.record(s, c, reviewRbacRepairFromStrings(s, c));

describe('Relate policy decision graph', () => {
  it('orders concurrent writes and replays even an already recorded review', async () => {
    const [a, b, same] = await Promise.all([save(contract), save(contract + '\n'), save(contract)]);
    expect(same).toEqual({ inserted: false, review: a.review });
    expect((await history.list()).map(r => r.seq)).toEqual([2, 1]);
    expect(await history.compare(a.review.id, b.review.id)).toMatchObject({
      costDelta: 0, sameSource: true, sameContract: false, changes: [], operations: [],
    });
    const tampered = reviewRbacRepairFromStrings(source, contract);
    tampered.catalog[0].cost += 1;
    await expect(history.record(source, contract, tampered)).rejects.toThrow('replay');
    expect((await db.query('MATCH (e:ShearEdit) RETURN count(e) AS n')).rows[0].n).toBe(a.review.edits);
    expect((await db.query('MATCH (m:ReviewManifest) RETURN count(m) AS n')).rows[0].n).toBe(2);
    // No original YAML, proof, or serialized contract in the graph projection.
    const all = JSON.stringify((await db.query('MATCH (n) RETURN n')).rows);
    expect(all).not.toContain('073215');
    expect(all).not.toContain('patchedSource');
    expect(all).not.toContain('editCosts');
  });

  it('keeps contradictory declarations visible and does not invent an infeasible output', async () => {
    const a = await save(contract);
    const b = await save(JSON.stringify({ ...spec, required: [...spec.required, ...spec.forbidden] }));
    const delta = await history.compare(a.review.id, b.review.id);
    expect(delta.right).toMatchObject({ status: 'infeasible', candidateDigest: null, cost: null, optimalSets: null });
    expect(delta.costDelta).toBeNull();
    expect(delta.operations).toEqual([expect.objectContaining({ before: 'forbidden', after: 'conflict' })]);
    expect(delta.changes.every(c => c.after?.frequency === 'infeasible')).toBe(true);
    expect((await history.trace(b.review.id)).children).toEqual([]);
    // Removing the binding or whole rule loses all three reads/updates. Two narrower edits each lose one.
    expect((await history.trace(a.review.id)).impacts).toHaveLength(3 + 3 + 1 + 1);
    await expect(history.trace('absent')).rejects.toThrow('Unknown review');
  });

  it('separates positional edits across byte changes, coalesces equivalent subject encodings', async () => {
    const normalized = spec.required.map(({ serviceAccount, ...rest }: {serviceAccount: object}) =>
      ({ ...rest, subject: { kind: 'ServiceAccount', ...serviceAccount } }));
    const a = await save(contract);
    const b = await save(JSON.stringify({ ...spec, required: normalized }), source + '\n');
    const diff = await history.compare(a.review.id, b.review.id);
    expect(diff.operations).toEqual([]);
    expect(diff.changes).toHaveLength(a.review.edits + b.review.edits);
    expect(diff.changes.every(c => c.before === null || c.after === null)).toBe(true);
    const reverse = await history.compare(b.review.id, a.review.id);
    expect(reverse.changes).toEqual(diff.changes.map(c => ({ ...c, before: c.after, after: c.before })));
  });

  it('retains every obligation and impact across UNWIND chunk boundaries', async () => {
    const yaml = source.replace('    resourceNames: [release-info]', '');
    const required = Array.from({ length: 270 }, (_, i) => ({ ...spec.required[2], name: 'release-' + i }));
    const a = await save(JSON.stringify({ ...spec, required }), yaml);
    const b = await save(JSON.stringify({ ...spec, required: required.slice(0, 1) }), yaml);
    expect((await history.compare(a.review.id, b.review.id)).operations).toHaveLength(269);
    const impacts = await history.trace(a.review.id);
    expect(new Set(impacts.impacts.map(i => i.operation)).size).toBe(270);
    expect(impacts.impacts).toHaveLength(810);
    expect((await history.trace(b.review.id)).impacts).toHaveLength(3);
  });

  it('never serves a partially committed non-transactional batch', async () => {
    const partial = new ReviewHistory({
      query: (sql, params) => db.query(sql, params),
      async executeBatch(batch) {
        await db.executeBatch(batch.slice(0, 1));
        throw new Error('simulated worker failure');
      },
    });
    await partial.assertStore();
    await expect(partial.record(source, contract, reviewRbacRepairFromStrings(source, contract))).rejects.toThrow('simulated');
    await expect(partial.list()).rejects.toThrow('discard');
  });
});
