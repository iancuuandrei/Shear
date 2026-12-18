import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
const example = fileURLToPath(new URL('../../../examples/rbac-repair/', import.meta.url));
const source = join(example, 'access.yaml');
const contract = join(example, 'contract.json');
const report = 'review report.json';
const candidate = 'candidate manifest.yaml';
let dir: string;

function run(exit: number, ...args: string[]) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: dir, encoding: 'utf8', windowsHide: true, shell: false, timeout: 30_000,
  });
  if (result.error) throw result.error;
  expect(result.status, [args.join(' '), result.stderr, result.stdout].join('\n')).toBe(exit);
  return result;
}

const read = (file: string) => readFileSync(join(dir, file), 'utf8');
const save = (file: string, value: string) => writeFileSync(join(dir, file), value);

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'shear review-'));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('RBAC review CLI', () => {
  it('evaluates a hand-edited proposal independently of proof receipt generation', () => {
    const before = readFileSync(source, 'utf8');
    const proposed = before.replace(/  - apiGroups: \[""\]\r?\n    resources: \[configmaps\]\r?\n    verbs: \[update\]\r?\n    resourceNames: \[release-info\]\r?\n/, '');
    expect(proposed).not.toBe(before);
    save(candidate, '# proposed by reviewer\n' + proposed);
    const args = ['compare-rbac-change', source, contract, candidate];
    expect(JSON.parse(run(0, ...args).stdout)).toMatchObject({
      status: 'pass', missingRequired: [], stillForbidden: [], added: [], lost: [],
    });
    save(candidate, proposed.replace('verbs: [get]', 'verbs: [get, delete]'));
    const failed = JSON.parse(run(2, ...args).stdout);
    expect(failed.status).toBe('fail');
    expect(failed.added[0].verb).toBe('delete');
    run(1, ...args, '--max-representatives', '1');
    run(1, ...args, '--out', candidate);
    expect(read(candidate)).toContain('[get, delete]');
  }, 60_000);
  it.each(['rbac-review', 'rbac-repair'])('%s gates optimality on the supplied bytes', command => {
    const write = run(0, command, source, contract, '--out', report, '--patched-out', candidate);
    expect(write.stdout).toBe('');
    const data = JSON.parse(read(report));
    const bundle = command === 'rbac-review' ? data.bundle : data;
    expect(bundle.plan).toMatchObject({ status: 'optimal', cost: 3 });
    expect(read(candidate)).toBe(bundle.patchedSource);
    const verify = ['verify-' + command, source, contract, report];
    expect(run(1, ...verify, '--require-optimal').stderr).toContain('candidate');
    const args = [...verify, candidate, '--require-optimal'];
    const verdict = JSON.parse(run(0, ...args).stdout);
    expect(verdict).toMatchObject({
      valid: true, status: 'optimal', hasCandidate: true, candidateCompared: true, optimalCandidate: true,
    });
    if (command === 'rbac-review') expect(verdict.optimalSets).toBe('1');

    const original = read(report);
    run(1, ...args, '--out', report);
    expect(read(report)).toBe(original);
    save(candidate, read(candidate) + '# same permissions, different bytes\n');
    const rejected = JSON.parse(run(2, ...args).stdout);
    expect(rejected).toMatchObject({ valid: false, candidateCompared: true, optimalCandidate: false });
    expect(rejected.errors.join(' ')).toMatch(/candidate.*bytes/i);
  }, 60_000);

  it('recomputes choice counts and fails closed on insufficient replay budget', () => {
    const review = JSON.parse(run(0, 'rbac-review', source, contract).stdout);
    expect(review.choices).toMatchObject({ status: 'optimal', count: '1', cost: 3 });
    save(report, JSON.stringify(review));
    const verify = ['verify-rbac-review', source, contract, report];
    expect(JSON.parse(run(2, ...verify, '--timeout-ms', '0').stdout).valid).toBe(false);
    review.choices.count = '2';
    save(report, JSON.stringify(review));
    expect(JSON.parse(run(2, ...verify).stdout).valid).toBe(false);
  }, 60_000);

  it('distinguishes a valid infeasibility proof from an optimal candidate', () => {
    const intent = JSON.parse(readFileSync(contract, 'utf8'));
    intent.edits = [];
    save('fixed.json', JSON.stringify(intent));
    run(2, 'rbac-review', source, 'fixed.json', '--out', report, '--patched-out', candidate);
    expect(existsSync(join(dir, candidate))).toBe(false);
    const review = JSON.parse(read(report));
    expect(review.choices.status).toBe('infeasible');
    expect(review.bundle.patchedSource).toBeNull();
    save('receipt.json', JSON.stringify(review.bundle));
    save(candidate, readFileSync(source, 'utf8'));
    for (const [command, file] of [['verify-rbac-review', report], ['verify-rbac-repair', 'receipt.json']]) {
      const args = [command, source, 'fixed.json', file];
      expect(JSON.parse(run(0, ...args).stdout)).toMatchObject({
        valid: true, status: 'infeasible', hasCandidate: false, candidateCompared: false, optimalCandidate: false,
      });
      expect(JSON.parse(run(2, ...args, candidate, '--require-optimal').stdout).valid).toBe(false);
    }
  }, 60_000);

  it('reports timeout without a patch and rejects an incomplete review', () => {
    run(2, 'rbac-review', source, contract, '--timeout-ms', '0', '--patched-out', candidate, '--out', report);
    expect(existsSync(join(dir, candidate))).toBe(false);
    expect(JSON.parse(read(report))).toMatchObject({
      bundle: { patchedSource: null, plan: { status: 'budget' } }, choices: { status: 'budget' },
    });
    expect(JSON.parse(run(2, 'verify-rbac-review', source, contract, report).stdout).valid).toBe(false);
  }, 60_000);

  it('keeps the proof independently usable when only the choice search runs out of states', () => {
    run(2, 'rbac-review', source, contract, '--max-states', '0', '--out', report, '--patched-out', candidate);
    const review = JSON.parse(read(report));
    expect(review.choices.status).toBe('budget');
    expect(review.bundle.plan.status).toBe('optimal');
    save('receipt.json', JSON.stringify(review.bundle));
    expect(JSON.parse(run(2, 'verify-rbac-review', source, contract, report, candidate).stdout).valid).toBe(false);
    const proof = run(0, 'verify-rbac-repair', source, contract, 'receipt.json', candidate, '--require-optimal');
    expect(JSON.parse(proof.stdout).optimalCandidate).toBe(true);
  }, 60_000);

  it('rejects invalid arguments before producing output', () => {
    for (const args of [
      ['rbac-review', source],
      ['rbac-review', source, contract, '--timeout-ms=-1'],
      ['rbac-review', source, contract, '--max-states', '0.5'],
      ['verify-rbac-review', source, contract, report, '--patched-out', candidate],
    ]) {
      const result = run(1, ...args, '--out', 'unused.json');
      expect(result.stderr).toMatch(/usage|budget|invalid|integer/i);
      expect(existsSync(join(dir, 'unused.json'))).toBe(false);
    }
  }, 60_000);

  it('rejects colliding outputs before either file is written', () => {
    save('existing', 'keep');
    for (const [out, patch] of [['existing', candidate], [report, 'existing'], [report, './' + report]]) {
      run(1, 'rbac-review', source, contract, '--out', out, '--patched-out', patch);
      expect(read('existing')).toBe('keep');
      expect(existsSync(join(dir, report))).toBe(false);
      expect(existsSync(join(dir, candidate))).toBe(false);
    }
  }, 60_000);
});
