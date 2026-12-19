import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inventory, run } from './check-release-readiness.mjs';

const root = new URL('../', import.meta.url);

function fixture(t, omit) {
  const dir = mkdtempSync(join(tmpdir(), 'shear-readiness-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const base = pathToFileURL(dir + sep);
  mkdirSync(new URL('benchmarks/results/', base), { recursive: true });
  for (const [k, g] of Object.entries(inventory().groups)) {
    if (g.required && k !== omit) copyFileSync(new URL(g.file, root), new URL(g.file, base));
  }
  return base;
}

test('CLI emits a full inventory and fails closed under strict qualification', () => {
  const script = fileURLToPath(new URL('scripts/check-release-readiness.mjs', root));
  for (const args of [[], ['--strict']]) {
    const child = spawnSync(process.execPath, [script, ...args], { cwd: tmpdir(), encoding: 'utf8' });
    assert.equal(child.status, args.length ? 1 : 0, child.stderr);
    const r = JSON.parse(child.stdout);
    assert.equal(r.mode, 'recorded-only');
    assert(r.consistent && !r.ready);
    assert(r.unversioned.includes('latest'));
    assert.equal(r.groups['v3-latest'].status, 'failed');
    assert.equal(r.groups['v3-wasm-parity'].status, 'partial');
    assert.equal(r.groups['rbac-kubernetes-oracle'].metrics.decisions, 1608);
    assert.equal(r.groups['rbac-split-oracle'].metrics.decisions, 204);
    assert.equal(r.groups['rbac-applicability'].metrics.fullBundleTasks, 59);
  }
});

test('missing optional evidence stays visible and never qualifies', t => {
  const base = fixture(t);
  const { result, exitCode } = run([], base);
  assert.equal(exitCode, 0);
  assert.equal(result.groups['rbac-proposal-oracle'].status, 'missing');
  assert.equal(result.groups['coupled-choices'].required, false);
  assert.equal(result.ready, false);
});

test('new evidence retains coverage, budget stops and expected rejections', () => {
  const { groups } = inventory();
  const c = groups['coupled-choices'].metrics;
  const p = groups['rbac-proposals'].metrics;
  const k = groups['rbac-proposal-oracle'].metrics;
  if (c) assert.deepEqual([c.cases, c.distinctFixtures, c.budget, c.noBaseline], [13, 12, 1, 4]);
  if (p) assert.deepEqual([p.files, p.abstentions, p.checks, p.matched, p.fail], [36, 6, 359, 359, 219]);
  if (k) assert.deepEqual([k.decisions, k.mismatches, k.accepted, k.rejected], [972, 0, 2, 6]);
});

for (const [name, issue, mutate, status = 'invalid'] of [
  ['rbac-proposals', 'wrong source digest', r => { r.rows[0].sha256 = 'a'.repeat(64); }],
  ['rbac-proposals', 'omitted abstention', r => { r.coverage.abstentions--; }],
  ['rbac-proposals', 'overstated group matches', r => { r.byGroup.appended.matched++; }],
  ['rbac-proposals', 'duplicate proposal', r => { r.decisions[0] = r.decisions[1]; }],
  ['rbac-proposals', 'hidden failed prediction', r => { r.decisions.find(d => d.group === 'identity').observed = 'fail'; }],
  ['rbac-proposals', 'unmatched prediction', r => {
    r.decisions.find(d => d.group === 'identity').observed = 'fail';
    r.byGroup.identity.matched--; r.checks.matched--;
  }, 'failed'],
  ['rbac-proposal-oracle', 'incomplete stage', r => { r.result[0].queries--; r.result[0].denied--; }],
  ['rbac-proposal-oracle', 'incorrect verdict', r => { r.result[1].status = 'fail'; }],
  ['rbac-proposal-oracle', 'disagreement', r => { r.result[1].mismatches++; }, 'failed'],
  ['coupled-choices', 'duplicate trial', r => { r.cases[0] = r.cases[1]; }],
  ['coupled-choices', 'false budget stop', r => { r.cases[0].current.status = 'budget'; }],
  ['coupled-choices', 'different repeated oracle', r => {
    r.cases.find(x => x.name === 'grid-9x96').oracle.cost++;
  }]
]) {
  test('detects ' + name + ' ' + issue, t => {
    const path = 'benchmarks/results/' + name + '.json';
    if (inventory().groups[name].status === 'missing') return t.skip('Optional report absent');
    const base = fixture(t);
    const r = JSON.parse(readFileSync(new URL(path, root), 'utf8'));
    mutate(r);
    writeFileSync(new URL(path, base), JSON.stringify(r));
    const { result, exitCode } = run([], base);
    assert.equal(result.groups[name].status, status);
    assert.equal(exitCode, status === 'invalid' ? 1 : 0);
    assert.equal(result.ready, false);
  });
}

test('revision matching rejects missing revisions even if the v3 SHA matches', () => {
  const { result, exitCode } = run(['--source-sha', inventory().groups['v3-latest'].sourceSha]);
  assert.equal(exitCode, 1);
  assert(result.revisionMismatch.includes('latest'));
  assert(!result.revisionMismatch.includes('v3-latest'));
  assert.throws(() => run(['--source-sha', 'short']));
  assert.throws(() => run(['--strct']));
});

test('missing report prevents v3 qualification without hiding unrelated metrics', t => {
  const { result, exitCode } = run([], fixture(t, 'v3-wasm-parity'));
  assert.equal(exitCode, 1);
  assert.equal(result.groups['v3-wasm-parity'].status, 'missing');
  assert.equal(result.groups['v3-latest'].status, 'invalid');
  assert.equal(result.groups['v2-latest'].status, 'recorded');
});

test('invalid JSON is reported alongside independent records', t => {
  const base = fixture(t);
  writeFileSync(new URL('benchmarks/results/latest.json', base), '{');
  const { result, exitCode } = run([], base);
  assert.equal(exitCode, 1);
  assert.deepEqual(result.missingOrInvalid, ['latest']);
  assert(result.groups['v3-latest'].metrics.failures.length > 0);
});

for (const [name, mutate] of [
  ['latest', r => { delete r.suites.accuracy30Native.results; }],
  ['enterprise-head-to-head', r => { r.benchmarks.combined206StandardK8s.kubecut.correct++; }],
  ['v2-head-to-head', r => { Object.assign(r.protocols.f2ZeroDayVirtualPatching.tools.kubecutV2MvccVirtualPatch,
    { solvedToZero: 0, successPct: 0 }); }],
  ['protected-repair-reuse', r => { r.results[0].samplesMs.cold.pop(); }],
  ['rbac-kubernetes-oracle', r => { r.result[0].queries++; }],
  ['rbac-split-oracle', r => { r.result[1].stage = r.result[0].stage; }],
  ['rbac-applicability', r => { r.summary.fullBundleOptimal++; }],
  ['repair-choices', r => { r.syntheticAndExample.verifiedPrimaryReceipts--; }],
    ['repair-choices', r => { r.decisions.at(-1).count = '1'; }],
  ['rule-splitting', r => { r.summary.expandedOptimal++; }]
]) {
  test('detects inconsistent ' + name, t => {
    const base = fixture(t);
    const file = new URL('benchmarks/results/' + name + '.json', base);
    const r = JSON.parse(readFileSync(file, 'utf8'));
    mutate(r);
    writeFileSync(file, JSON.stringify(r));
    const { result, exitCode } = run([], base);
    assert.equal(exitCode, 1);
    assert.equal(result.groups[name].status, 'invalid');
  });
}
