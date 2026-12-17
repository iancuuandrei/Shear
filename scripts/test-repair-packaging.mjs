#!/usr/bin/env node
// Run after npm ci and the core and CLI builds. Uses the local npm cache only.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const staging = path.join(root, '.npm-stage');
fs.mkdirSync(staging, { recursive: true });
const temp = fs.mkdtempSync(path.join(staging, 'repair-test-'));
const consumer = path.join(temp, 'consumer');
const read = file => fs.readFileSync(path.join(consumer, file), 'utf8');
const json = file => JSON.parse(read(file));

function run(exe, args, cwd = consumer, expected = 0) {
  const result = spawnSync(exe, args, {
    cwd, encoding: 'utf8', windowsHide: true,
    env: { ...process.env, NODE_PATH: '', npm_config_offline: 'true', npm_config_update_notifier: 'false' },
  });
  if (result.error) throw result.error;
  assert.equal(result.status, expected, [exe, ...args, result.stderr, result.stdout].join(' '));
  return result.stdout;
}

function npm(args, cwd = consumer) {
  // On Windows invoke npm's JS entry point directly, avoiding a command shell.
  const cli = process.env.npm_execpath || (process.platform === 'win32'
    ? path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js') : undefined);
  const flags = ['--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--workspaces=false'];
  return cli ? run(process.execPath, [cli, ...flags, ...args], cwd) : run('npm', [...flags, ...args], cwd);
}

function install() {
  run(process.execPath, [path.join(root, 'scripts/stage-npm.mjs'), '--isolated'], temp);
  fs.mkdirSync(consumer);
  const dependencies = {};
  for (const name of ['shear-core', 'shear-cli']) {
    const [packed] = JSON.parse(npm(['pack', '--json', '--pack-destination', consumer], path.join(temp, name)));
    assert.equal(packed.name, name);
    dependencies[name] = 'file:./' + packed.filename;
  }
  const manifest = { name: 'repair-consumer', private: true, type: 'module', dependencies };
  fs.writeFileSync(path.join(consumer, 'package.json'), JSON.stringify(manifest));
  // npm ci warms the tarball cache, but need not fetch registry metadata.
  // Seed the resolver with locked versions and integrity hashes for third parties only.
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  const packages = Object.fromEntries(Object.entries(lock.packages)
    .filter(([key, pkg]) => key.startsWith('node_modules/') && !pkg.link && !pkg.dev));
  packages[''] = manifest;
  fs.writeFileSync(path.join(consumer, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages }));
  npm(['install']);
  npm(['ls', '--all', '--omit=dev']);
  for (const name of Object.keys(dependencies)) {
    const dir = 'node_modules/' + name;
    assert.ok(!fs.lstatSync(path.join(consumer, dir)).isSymbolicLink());
    assert.equal(json(dir + '/package.json').name, name);
    assert.ok(Object.keys(json(dir + '/package.json').dependencies).every(dep => !dep.startsWith('@shear/')));
    for (const file of fs.readdirSync(path.join(consumer, dir, 'dist'), { recursive: true })) {
      if (/\.(js|d\.ts)$/.test(file))
        assert.doesNotMatch(read(dir + '/dist/' + file), /['"]@shear\//, file);
    }
  }
  assert.equal(json('node_modules/shear-cli/package.json').dependencies['shear-core'],
    '^' + json('node_modules/shear-core/package.json').version);
  const bundle = read('node_modules/shear-cli/dist/repairCli.js');
  for (const dep of ['yaml', 'zod']) {
    assert.ok(bundle.includes(read('node_modules/' + dep + '/LICENSE').trim()), 'Missing ' + dep + ' license');
  }
}

// Consumer sits below the workspace. Prevent ESM resolution from silently
// falling through to an undeclared package in the repository's node_modules.
function node(args, status = 0) {
  return run(process.execPath, ['--experimental-loader', './local-only.mjs', ...args], consumer, status);
}

function testCore() {
  fs.writeFileSync(path.join(consumer, 'local-only.mjs'), `
const local = new URL('.', import.meta.url).href;
export async function resolve(specifier, context, next) {
  const resolved = await next(specifier, context);
  if (resolved.url.startsWith('file:') && !resolved.url.startsWith(local))
    throw new Error('Import resolved outside the consumer: ' + resolved.url);
  if (context.conditions.includes('repair-cli-test') && (
      resolved.url.includes('/shear-core/dist/') ||
      resolved.url.includes('/node_modules/yaml/') ||
      resolved.url.includes('/node_modules/zod/') ||
      resolved.url.includes('/shear-cli/dist/collectors/') ||
      resolved.url.endsWith('/shear-cli/dist/driver.js') ||
      resolved.url.includes('/@relate/relate/')))
    throw new Error('Unexpected dependency during offline repair: ' + resolved.url);
  return resolved;
}
`);
  // Compile a real TypeScript consumer without skipLibCheck or workspace path aliases.
  fs.writeFileSync(path.join(consumer, 'check.mts'), `
import {
  type RepairBundle, type RbacReview, type ReviewSummary, ReviewHistory, runRbacRepairFromStrings,
} from 'shear-core';
export const historyList = (history: ReviewHistory): Promise<ReviewSummary[]> => history.list();
import {
  verifyRbacRepairFromStrings, reviewRbacRepairFromStrings,
  verifyRbacReviewFromStrings, compareRbacChangeFromStrings,
} from 'shear-core/repair';
export function check(source: string, contract: string) {
  const bundle: RepairBundle = runRbacRepairFromStrings(source, contract);
  const review: RbacReview = reviewRbacRepairFromStrings(source, contract);
  const candidate = bundle.patchedSource;
  if (!candidate) throw new Error('Missing candidate');
  return {
    bundle, review,
    replay: verifyRbacRepairFromStrings(source, contract, bundle),
    reviewReplay: verifyRbacReviewFromStrings(source, contract, review),
    changed: verifyRbacRepairFromStrings(source, contract, { ...bundle, patchedSource: candidate + ' ' }),
    comparison: compareRbacChangeFromStrings(source, contract, candidate),
  };
}
`);
  run(process.execPath, [path.join(root, 'node_modules/typescript/bin/tsc'), '--strict', '--module',
    'NodeNext', '--target', 'ES2022', '--typeRoots', './node_modules/@types', 'check.mts']);
  fs.writeFileSync(path.join(consumer, 'run.mjs'), `
import { readFileSync } from 'node:fs';
import { check } from './check.mjs';
console.log(JSON.stringify(check(readFileSync('access.yaml', 'utf8'), readFileSync('contract.json', 'utf8'))));
`);
  const result = JSON.parse(node(['run.mjs']));
  assert.equal(result.bundle.plan.status, 'optimal');
  assert.equal(result.bundle.plan.cost, 1);
  assert.equal(result.review.choices.count, '1');
  assert.equal(result.review.bundle.patchedSource, result.bundle.patchedSource);
  assert.equal(result.replay.valid, true);
  assert.equal(result.reviewReplay.valid, true);
  assert.equal(result.changed.valid, false);
  assert.equal(result.comparison.status, 'pass');
  const [role, binding] = parseAllDocuments(result.bundle.patchedSource).map(d => d.toJS());
  const [original, originalBinding] = parseAllDocuments(read('access.yaml')).map(d => d.toJS());
  assert.deepEqual(binding, originalBinding);
  assert.deepEqual({ ...role, rules: original.rules }, original);
  const cells = role.rules.flatMap(({ verbs, resources, ...scope }) => {
    assert.deepEqual(scope, { apiGroups: [''], resourceNames: ['release-info'] });
    return verbs.flatMap(v => resources.map(r => v + ':' + r));
  });
  assert.deepEqual(cells.sort(), ['get:configmaps', 'get:services', 'update:services']);
  return result.bundle.patchedSource;
}

function testCli(candidate) {
  const cli = path.join('node_modules/shear-cli', json('node_modules/shear-cli/package.json').bin.shear);
  assert.ok(fs.existsSync(path.join(consumer, 'node_modules/.bin', process.platform === 'win32' ? 'shear.cmd' : 'shear')));
  for (const command of ['rbac-repair', 'rbac-review']) {
    const args = ['access.yaml', 'contract.json'];
    const report = command + '.json';
    const file = command + '.yaml';
    node(['--conditions=repair-cli-test', cli, command, ...args, '--out', report, '--patched-out', file]);
    assert.equal(read(file), candidate);
    const verify = ['--conditions=repair-cli-test', cli, 'verify-' + command, ...args, report, file, '--require-optimal'];
    const verdict = JSON.parse(node(verify));
    assert.equal(verdict.status, 'optimal');
    assert.equal(verdict.optimalCandidate, true);
    assert.equal(verdict.candidateCompared, true);
    if (command === 'rbac-review') assert.equal(verdict.optimalSets, '1');
    if (command === 'rbac-review') {
      assert.equal(json('node_modules/@relate/relate/package.json').name, '@relate/relate');
      const store = 'sample.rl';
      const record = () => JSON.parse(node([cli, 'review-record', store, ...args, report]));
      const first = record();
      assert.equal(first.inserted, true);
      assert.equal(first.review.seq, 1);
      assert.deepEqual(record(), { inserted: false, review: first.review });
      assert.deepEqual(JSON.parse(node([cli, 'review-history', store])), [first.review]);
      const trace = JSON.parse(node([cli, 'review-history', store, '--trace', first.review.id]));
      assert.equal(trace.impacts.length, 8);
      assert.deepEqual(trace.parents, []);
      assert.deepEqual(trace.children, []);
    }
    const change = JSON.parse(node(['--conditions=repair-cli-test', cli, 'compare-rbac-change', ...args, file]));
    assert.equal(change.status, 'pass');
    assert.equal(change.removedForbidden.length, 1);
    assert.equal(change.added.length + change.lost.length, 0);
    fs.appendFileSync(path.join(consumer, file), ' ');
    const changed = JSON.parse(node(verify, 2));
    assert.equal(changed.valid, false);
    assert.ok(changed.errors.some(e => e.includes('verified bytes')));
  }
}

try {
  install();
  for (const file of ['access.yaml', 'contract.json'])
    fs.copyFileSync(path.join(root, 'examples/rbac-split', file), path.join(consumer, file));
  testCli(testCore());
  console.log('Offline shear-core and shear-cli tarballs passed TypeScript, repair, review, Relate history and byte replay checks.');
} finally {
  fs.rmSync(temp, { recursive: true, force: true, maxRetries: 3 });
}
