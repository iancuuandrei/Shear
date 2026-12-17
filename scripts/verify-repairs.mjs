// Build and test the working tree. Never turn archived suite scores into a
// green product release claim. Separate optional live-oracle runs are documented.
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { inventory } from './check-release-readiness.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const npm = process.env.npm_execpath;
if (!npm) throw new Error('Use npm run verify:repairs from this checkout');
const git = args => execFileSync('git', args, {cwd: root, encoding:'utf8', maxBuffer:16*1024*1024});
const hash = data => createHash('sha256').update(data).digest('hex');
const hashFile = file => hash(readFileSync(join(root, file)));
function sourceSnapshot() {
  const inputs = git(['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--',
    'package.json', 'package-lock.json', 'tsconfig.base.json', 'packages', 'scripts',
    'examples/rbac-repair', 'examples/rbac-split', 'examples/kustomize-repair',
    'benchmarks/independent', 'benchmarks/review.json', 'benchmarks/results', 'benchmarks/corpora/cncf-production', 'benchmarks/corpora/SOURCES.json',
    'docs/benchmark-evidence.md', 'docs/performance-results.md']).split('\0').filter(Boolean).sort();
  const files = inputs.map(file => [file, hashFile(file)]);
  return { baseCommit: git(['rev-parse', 'HEAD']).trim(), files: files.length, sha256: hash(JSON.stringify(files)) };
}
const target = join(root, 'dist', 'repair-verification.json');
const record = {
  format: 'shear-local-repair-checks-v1', started: new Date().toISOString(),
  environment: {node:process.version,platform:process.platform,arch:process.arch},
  source: sourceSnapshot(), passed: false, checks: [],
  scope: 'Local policy repair and proposal workflows. No live API checks or full product release qualification.',
};
function save() {
  mkdirSync(join(root, 'dist'), {recursive:true});
  writeFileSync(target, JSON.stringify(record, null, 2) + '\n');
}
function check(name, ...args) {
  const start = performance.now();
  const result = spawnSync(process.execPath, [npm, 'run', ...args], {
    cwd: root, stdio: 'inherit', windowsHide: true,
  });
  const ok = result.status === 0;
  record.checks.push({ name, args, passed: ok, seconds: +((performance.now()-start)/1000).toFixed(2) });
  save();
  if (!ok) throw result.error || new Error(name + ' failed, exit ' + String(result.status));
}
const tests = (workspace, files) => check(workspace, 'test', '-w', '@shear/' + workspace, '--',
  ...files.map(f => 'src/' + f + '.test.ts'), '--maxWorkers=2', '--minWorkers=1', '--testTimeout=60000');
save();
check('build', 'build');
check('standalone build', 'offline', '-w', '@shear/web');
tests('core', ['protectedRepair','protectedRepairReuse','repairChoices','rbacReview','rbacChange','rbacSession']);
tests('cli', ['protectedRepairCli','rbacRepair','rbacReviewCli','rbacMcpReview','sourceRepair','reviewHistory','reviewGraph']);
check('evidence tests', 'test:evidence');
check('readiness tests', 'test:readiness');
check('record consistency', 'evidence:check');
check('performance report tests', 'test:performance');
check('performance records', 'performance:check');
check('native and WASM graph parity', 'benchmark:history', '--', '--quick');
check('Relate release manifests', 'test:history-corpus');
check('policy parity', 'test:policy-parity', '--', '--quick');
check('session isolation', 'benchmark:endurance', '--', '--quick');
for (const name of ['repairs','splits','coupled','proposals']) {
  check('oracle ' + name, 'benchmark:' + name, '--', '--check');
}
check('browser web', 'test:repair-browser');
check('browser file', 'test:repair-browser', '--', '--offline');
check('browser Relate graph', 'test:review-history');
check('isolated npm consumer', 'test:packaging');
const archive = inventory();
record.archivedEvidence = {
  consistent: archive.consistent, ready: archive.ready,
  missingOrInvalid: archive.missingOrInvalid, unqualified: archive.unqualified,
};
const artifact = 'packages/web/dist/Shear-repair.html';
if (!existsSync(join(root, artifact))) throw new Error('Standalone artifact missing');
record.artifact = { file: artifact, sha256: hashFile(artifact) };
record.finished = new Date().toISOString();
record.stableInputs = JSON.stringify(sourceSnapshot()) === JSON.stringify(record.source);
record.passed = record.stableInputs && archive.consistent;
save();
if (!record.passed) throw new Error('Inputs changed or recorded evidence is inconsistent. See ' + target);
console.log('Verified local repair workflows. Archived release readiness:', archive.ready, '\n' + target);
