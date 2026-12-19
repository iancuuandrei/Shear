#!/usr/bin/env node
// Compare two already-built CLIs. No build, cluster, package installation or network.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { arch, cpus, platform, release, tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const options = process.argv.slice(2);
assert.ok(options.every(v => ['--quick', '--write'].includes(v)), 'Expected --quick or --write');
const quick = options.includes('--quick');
const write = options.includes('--write');
assert.ok(!(quick && write), 'Refusing to overwrite results with a smoke run');
const repetitions = { cold: quick ? 2 : 20, profiled: quick ? 1 : 4, largeCold: quick ? 2 : 4 };
const variants = {
  baseline: ['dist/latency-before/cli/dist/index.js', 'dist/latency-before/node_modules/@shear/core/dist/index.js'],
  candidate: ['packages/cli/dist/index.js', 'packages/core/dist/index.js'],
};
const sha256 = value => createHash('sha256').update(value).digest('hex');
function treeDigest(dir) {
  function walk(folder) {
    return readdirSync(folder, { withFileTypes: true }).flatMap(entry => {
      const file = join(folder, entry.name);
      if (entry.isDirectory()) return walk(file);
      if (!entry.name.endsWith('.js') || entry.name.endsWith('.test.js')) return [];
      return [[relative(dir, file).replaceAll('\\', '/'), sha256(readFileSync(file))]];
    });
  }
  return sha256(JSON.stringify(walk(dir).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)));
}
function fingerprints() {
  const result = {};
  for (const [variant, [cli, core]] of Object.entries(variants)) {
    const entry = resolve(root, cli);
    const pkg = createRequire(entry).resolve.paths('@shear/core')
      .map(dir => join(dir, '@shear/core/package.json')).find(existsSync);
    const target = JSON.parse(readFileSync(pkg, 'utf8')).exports['.'].import;
    assert.equal(realpathSync(resolve(dirname(pkg), target)), realpathSync(resolve(root, core)));
    result[variant] = { cli, core, cliSha256: treeDigest(dirname(entry)), coreSha256: treeDigest(resolve(root, dirname(core))) };
  }
  return result;
}

// Exit hook writes only to the parent's dedicated telemetry pipe. Plain cold
// runs never load it. maxRSS is a process-lifetime high-water mark.
const hook = 'data:text/javascript,' + encodeURIComponent(`
  import { writeSync } from 'node:fs';
  process.once('exit', () => {
    const { user, system } = process.cpuUsage();
    writeSync(3, JSON.stringify({ userUs: user, systemUs: system, peakRssKiB: process.resourceUsage().maxRSS }));
  });
`);
const env = { ...process.env };
for (const key of ['NODE_OPTIONS', 'NODE_PATH', 'NODE_COMPILE_CACHE', 'NODE_V8_COVERAGE']) delete env[key];
const spawn = { env, windowsHide: true, timeout: 30000, maxBuffer: 8 * 1024 * 1024 };

function sample(workload, variant, profiled) {
  const args = workload.command
    ? [resolve(root, variants[variant][0]), workload.command, ...workload.args]
    : ['-e', 'void 0'];
  if (profiled) args.unshift('--import', hook);
  const config = { ...spawn, cwd: workload.cwd, stdio: profiled ? ['ignore', 'pipe', 'pipe', 'pipe'] : ['ignore', 'pipe', 'pipe'] };
  const start = process.hrtime.bigint();
  const child = spawnSync(process.execPath, args, config);
  const wallMs = Number(process.hrtime.bigint() - start) / 1e6;
  if (child.error) throw child.error;
  assert.equal(child.status, 0, workload.name + ' ' + variant + ': ' + child.stderr.toString());
  const row = { wallMs, stdoutBytes: child.stdout.length, stderrBytes: child.stderr.length };
  if (profiled) {
    const { userUs, systemUs, peakRssKiB } = JSON.parse(child.output[3].toString());
    assert.ok([userUs, systemUs, peakRssKiB].every(v => Number.isSafeInteger(v) && v >= 0) && peakRssKiB > 0);
    Object.assign(row, { userUs, systemUs, cpuMs: (userUs + systemUs) / 1000, peakRssKiB });
  }
  if (!workload.command) {
    assert.equal(row.stdoutBytes, 0);
  } else {
    const output = JSON.parse(child.stdout.toString(), (key, value) => {
      if (key !== 'elapsedMs') return value;
      assert.ok(Number.isFinite(value) && value >= 0);
      return 0;
    });
    if (workload.command === 'rbac-review') {
      assert.equal(output.bundle.plan.status, 'optimal');
      assert.equal(output.bundle.plan.cost, 1);
      assert.equal(output.choices.count, '1');
      assert.equal(output.bundle.patchedSource, workload.expected);
    } else if (workload.command === 'verify-rbac-review') {
      assert.equal(output.optimalCandidate, true);
      assert.equal(output.candidateCompared, true);
      assert.equal(output.optimalSets, '1');
    } else {
      assert.equal(output.status, 'pass');
      assert.equal(output.representatives, 4);
    }
    workload.reference ??= output;
    assert.deepEqual(output, workload.reference, workload.name + ' output changed');
  }
  return row;
}

function fixtures(cwd) {
  const example = name => readFileSync(join(root, 'examples/rbac-split', name), 'utf8');
  const source = example('access.yaml');
  const contract = example('contract.json');
  writeFileSync(join(cwd, 'access.yaml'), source);
  writeFileSync(join(cwd, 'contract.json'), contract);
  const args = ['access.yaml', 'contract.json'];
  const review = { name: 'review', command: 'rbac-review', args, cwd };
  const repeated = Array.from({ length: 64 }, (_, i) =>
    source.replaceAll('payments', 'extra-' + i).replaceAll('release-bot', 'other-' + i)).join('---\n');
  const suffix = '---\n' + repeated;
  assert.ok(source.endsWith('\n'));
  writeFileSync(join(cwd, 'large.yaml'), source + suffix);
  // One common receipt outside the timed loop so both builds replay identical bytes.
  const cli = resolve(root, variants.baseline[0]);
  const seed = spawnSync(process.execPath, [cli, 'rbac-review', ...args], { ...spawn, cwd });
  if (seed.error) throw seed.error;
  assert.equal(seed.status, 0, seed.stderr.toString());
  const patched = JSON.parse(seed.stdout.toString()).bundle.patchedSource;
  assert.ok(patched && patched !== source);
  writeFileSync(join(cwd, 'review.json'), seed.stdout);
  writeFileSync(join(cwd, 'candidate.yaml'), patched);
  return [
    { name: 'bootstrap', cwd, args: [] },
    { ...review, expected: patched },
    { name: 'verify', command: 'verify-rbac-review', cwd, args: [...args, 'review.json', 'candidate.yaml', '--require-optimal'] },
    { name: 'compare', command: 'compare-rbac-change', cwd, args: [...args, 'candidate.yaml'] },
    { ...review, name: 'review-130-documents', args: ['large.yaml', 'contract.json'], expected: patched + suffix },
  ];
}

function stats(xs) {
  const sorted = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const p50 = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return { p50, p95: sorted.length >= 20 ? sorted[Math.ceil(sorted.length * 0.95) - 1] : null };
}
function summarize(rows) {
  const result = {};
  for (const key of Object.keys(rows[0].baseline)) {
    const numbers = variant => rows.map(r => r[variant][key]);
    const deltas = rows.map(r => r.candidate[key] - r.baseline[key]);
    result[key] = { baseline: stats(numbers('baseline')), candidate: stats(numbers('candidate')), pairedDelta: stats(deltas) };
  }
  return result;
}

const builds = fingerprints();
const cwd = mkdtempSync(join(tmpdir(), 'shear-process-'));
try {
  const workloads = fixtures(cwd);
  const results = workloads.map(({ name, command, args }) => ({
    name, command: command ?? 'node -e "void 0"', args,
    inputs: args.filter(a => !a.startsWith('--')).map(file => {
      const data = readFileSync(join(cwd, file));
      return { file, bytes: data.length, sha256: sha256(data) };
    }),
    cold: [], profiled: [],
  }));
  let sequence = 0;
  for (const mode of ['cold', 'profiled']) {
    const n = repetitions[mode];
    for (let i = 0; i < n; i++) {
      for (let j = 0; j < workloads.length; j++) {
        const index = (i + j) % workloads.length;
        if (mode === 'cold' && workloads[index].name === 'review-130-documents' && i >= repetitions.largeCold) continue;
        const order = (i + index) % 2 ? ['candidate', 'baseline'] : ['baseline', 'candidate'];
        const pair = { sequence: ++sequence, order };
        for (const variant of order) pair[variant] = sample(workloads[index], variant, mode === 'profiled');
        results[index][mode].push(pair);
      }
    }
  }
  assert.deepEqual(fingerprints(), builds, 'Build changed during measurement');
  for (const [i, result] of results.entries()) {
    result.normalizedOutputSha256 = sha256(JSON.stringify(workloads[i].reference ?? null));
    result.summary = { cold: summarize(result.cold), profiled: summarize(result.profiled) };
    const { baseline, candidate } = result.summary.cold.wallMs;
    console.log(result.name, 'wall ms p50/p95', baseline, '->', candidate);
  }
  const output = {
    version: 1, node: process.version, v8: process.versions.v8, platform: platform(), release: release(),
    arch: arch(), cpu: cpus()[0]?.model, repetitions, builds, results,
  };
  if (write) writeFileSync(join(root, 'benchmarks/results/repair-process.json'), JSON.stringify(output, null, 2) + '\n');
} finally {
  rmSync(cwd, { recursive: true, force: true, maxRetries: 3 });
}
