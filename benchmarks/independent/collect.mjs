import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { csv } from './report.mjs';
import { sha256 } from './score.mjs';
import { parseCorpus, nativeWasmDecisions, timelines } from './fixtures.mjs';
import { containment, traffic, ablation } from './model-checks.mjs';
import { measureMath } from './math.mjs';
import { measureWave } from './measure-wave.mjs';
import * as core from '../../packages/core/dist/index.js';
import { runMultiCloudCollection } from '../../packages/cli/dist/collectors/orchestrator.js';

const groups = {
  full: ['S01','S02','S03','S04','S05','S06','S07','S08','S09','S10'],
  v2: ['S13','S15'],
  v3: ['S18','S19'],
};

async function replayProviders() {
  const { inputs, report } = await runMultiCloudCollection({ replayDir: 'examples/live-collector-fixtures/default' });
  return { mode: 'fixture replay', files: inputs.map(f => ({ name: f.filename, digest: sha256(f.content) })), report };
}

export async function collect(scope, output, includeScale = true) {
  mkdirSync(output);
  const manifest = [];
  const jobs = groups[scope].map(id => [id, 'parser', () => parseCorpus(id)]);
  if (scope === 'full') {
    jobs.push(['S11','decisions', nativeWasmDecisions],
      ['S11','traps', () => core.runChokePointBenchmark(async () =>
        new (await import('../../packages/cli/dist/driver.js')).NativeRelateDriver(':memory:'))]);
  }
  if (scope === 'v2') jobs.push(['S14','modeled-residuals',containment]);
  if (scope === 'v3') {
    jobs.push(['S20','modeled-traffic',traffic], ['S20','math',async () => {
      const dir = join(output, 'math');
      await measureMath(dir);
      return JSON.parse(readFileSync(join(dir,'math.json')));
    }], ['S21','timelines',timelines], ['S22a','ablation',ablation], ['S23','provider-replay',replayProviders]);
  }
  for (const [suite, endpoint, execute] of jobs) {
    const file = suite + '-' + endpoint + '.json';
    const start = performance.now();
    const row = { suite, endpoint, file };
    try {
      const result = await execute();
      const bytes = JSON.stringify(result, null, 2);
      writeFileSync(join(output,file), bytes, { flag: 'wx' });
      row.sha256 = sha256(bytes);
      row.status = 'recorded';
      if (endpoint === 'parser' && result.complete !== result.rows.length) row.status = 'incomplete';
      if (Array.isArray(result) && result.some(item => item.status !== 'match')) row.status = 'unqualified';
      if (endpoint === 'math' && result.metrics.some(m => m.correct !== m.total)) row.status = 'unqualified';
      if (endpoint === 'decisions' && result.matched !== result.pairs.length) row.status = 'incomplete';
      if (endpoint === 'provider-replay' && result.report.accountsFailed !== 0) row.status = 'incomplete';
    } catch (error) {
      row.status = 'error';
      row.error = error.message;
    }
    row.wallMs = performance.now() - start;
    if (row.status !== 'recorded') process.exitCode = 1;
    manifest.push(row);
    console.log(suite, endpoint, row.status, row.error ?? '');
    writeFileSync(join(output,'manifest.json'), JSON.stringify(manifest,null,2));
  }
  writeFileSync(join(output,'manifest.csv'), csv(manifest, ['suite','endpoint','file','status','wallMs','sha256','error']));
  if (includeScale) measureWave(scope, join(output, 'scale'));
}
