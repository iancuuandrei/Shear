import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { reviewRbacRepairFromStrings } from '@shear/core/repair';
import { NativeRelateDriver } from './driver.js';
import { readReviewHistory, recordReview } from './reviewHistory.js';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const cli = join(root, 'packages/cli/dist/index.js');
const source = join(root, 'examples/rbac-split/access.yaml');
const yaml = readFileSync(source, 'utf8');
const contract = readFileSync(join(root, 'examples/rbac-split/contract.json'), 'utf8');
let dir: string;
let store: string;

function fixture(name: string, text = contract) {
  const spec = join(dir, name + '-contract.json');
  const report = join(dir, name + '-review.json');
  writeFileSync(spec, text);
  writeFileSync(report, JSON.stringify(reviewRbacRepairFromStrings(yaml, text)));
  return [source, spec, report] as const;
}

function run(code: number, ...args: string[]) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: dir, encoding: 'utf8', windowsHide: true, timeout: 30_000,
  });
  if (result.error) throw result.error;
  expect(result.status, result.stderr + result.stdout).toBe(code);
  return code ? result.stderr : JSON.parse(result.stdout);
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'shear review history-'));
  store = join(dir, 'review history.rl');
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('native Relate review history', { timeout: 60_000 }, () => {
  it('replays, deduplicates, reopens and compares reviews across CLI processes', () => {
    const first = fixture('first');
    const saved = run(0, 'review-record', store, ...first);
    expect(saved).toMatchObject({ inserted: true, review: { seq: 1, status: 'optimal', cost: 1, selected: 1 } });
    const initial = readFileSync(store);
    expect(run(0, 'review-record', store, ...first)).toEqual({ inserted: false, review: saved.review });
    expect(readFileSync(store).equals(initial)).toBe(true);

    const changed = JSON.parse(contract);
    changed.editCosts['remove-rule-cell'] = 4;
    const second = run(0, 'review-record', store, ...fixture('second', JSON.stringify(changed)));
    expect(second.review.cost).toBe(4);
    expect(second.review.seq).toBeGreaterThan(saved.review.seq);
    const snapshot = readFileSync(store);
    expect(run(0, 'review-history', store)).toEqual([second.review, saved.review]);
    const delta = run(0, 'review-history', store, '--left', saved.review.id, '--right', second.review.id);
    expect(delta).toMatchObject({
      left: saved.review, right: second.review, sameSource: true, sameContract: false, costDelta: 3,
    });
    expect(delta.changes).toEqual(expect.arrayContaining([
      expect.objectContaining({ before: expect.objectContaining({ cost: 1 }), after: expect.objectContaining({ cost: 4 }) }),
    ]));
    expect(run(1, 'review-history', store, '--left', saved.review.id)).toContain('Usage');
    run(1, 'review-history', store, '--left', saved.review.id, '--right', 'missing');
    run(1, 'review-history', store, '--trace', saved.review.id, '--left', saved.review.id, '--right', second.review.id);
    expect(readFileSync(store).equals(snapshot)).toBe(true);

    const candidate = JSON.parse(readFileSync(first[2], 'utf8')).bundle.patchedSource;
    const next = join(dir, 'next.yaml');
    const nextReview = join(dir, 'next-review.json');
    writeFileSync(next, candidate);
    writeFileSync(nextReview, JSON.stringify(reviewRbacRepairFromStrings(candidate, contract)));
    const child = run(0, 'review-record', store, next, first[1], nextReview);
    const trace = run(0, 'review-history', store, '--trace', saved.review.id);
    expect(trace.children).toContain(child.review.id);
    expect(trace.impacts).toEqual(expect.arrayContaining([
      expect.objectContaining({ edit: expect.any(String), operation: expect.any(String) }),
    ]));
    expect(run(0, 'review-history', store, '--trace', child.review.id).parents).toContain(saved.review.id);
  });

  it('rejects altered, incomplete and malformed reports without publishing partial data', async () => {
    const inputs = fixture('test');
    const report = JSON.parse(readFileSync(inputs[2], 'utf8'));
    writeFileSync(inputs[2], '{');
    await expect(recordReview(store, ...inputs)).rejects.toThrow();
    await expect(readReviewHistory(store)).rejects.toThrow();
    expect(readdirSync(dir).sort()).toEqual(['test-contract.json', 'test-review.json']);
    writeFileSync(inputs[2], JSON.stringify(report));
    const saved = await recordReview(store, ...inputs);
    const previous = readFileSync(store);
    for (const invalid of [
      { ...report, protectedRequests: 99 },
      reviewRbacRepairFromStrings(yaml, contract, { maxStates: 0 }),
    ]) {
      writeFileSync(inputs[2], JSON.stringify(invalid));
      await expect(recordReview(store, ...inputs)).rejects.toThrow();
      expect(readFileSync(store).equals(previous)).toBe(true);
    }
    expect(await readReviewHistory(store)).toEqual([saved.review]);
    expect(readdirSync(dir)).not.toContain('review history.rl.write-lock');
  });

  it('refuses other Relate stores, empty files and competing writer locks', async () => {
    const inputs = fixture('test');
    const db = new NativeRelateDriver(store);
    try {
      await db.executeBatch([{ cypher: 'CREATE (:Project {name: $name})', params: { name: 'quarterly' } }]);
    } finally {
      await db.close();
    }
    const original = readFileSync(store);
    await expect(readReviewHistory(store)).rejects.toThrow();
    await expect(recordReview(store, ...inputs)).rejects.toThrow();
    expect(readFileSync(store).equals(original)).toBe(true);
    const empty = join(dir, 'empty.rl');
    writeFileSync(empty, '');
    await expect(recordReview(empty, ...inputs)).rejects.toThrow();
    expect(readFileSync(empty)).toHaveLength(0);
    const other = join(dir, 'other.rl');
    mkdirSync(other + '.write-lock');
    await expect(recordReview(other, ...inputs)).rejects.toThrow();
    expect(readdirSync(other + '.write-lock')).toEqual([]);
    expect(readdirSync(dir)).not.toContain('other.rl');
  });
});
