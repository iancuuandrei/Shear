import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateF8TemporalTimelines } from '../../packages/core/dist/index.js';
import { csv } from './report.mjs';
import { sha256 } from './score.mjs';

export function historyPairs(output) {
  mkdirSync(output);
  const scope = 'First revision of the uninterrupted exposure interval ending at HEAD';
  const worker = fileURLToPath(new URL('./history-worker.mjs', import.meta.url));
  const rows = [];
  for (const [index, fixture] of generateF8TemporalTimelines().entries()) {
    const file = join(output, 'timeline-' + index + '.json');
    const bytes = JSON.stringify(fixture.snapshots);
    const inputSha256 = sha256(bytes);
    writeFileSync(file, bytes);
    for (let repeat = 0; repeat < 4; repeat++) {
      const order = (repeat + index) % 2 ? ['linear','indexed'] : ['indexed','linear'];
      for (const algorithm of order) {
        const start = performance.now();
        const run = spawnSync(process.execPath, [worker, algorithm, file], { encoding: 'utf8', timeout: 60000 });
        const row = { index, repeat, position: order.indexOf(algorithm), algorithm, inputSha256,
          exit: run.status, expected: fixture.expectedGuiltySeq, stderr: run.stderr };
        try {
          if (run.error) throw run.error;
          if (run.status !== 0) throw new Error('Failed worker');
          const result = JSON.parse(run.stdout);
          if (result.inputSha256 !== inputSha256 || result.commits !== fixture.snapshots.length ||
              !Number.isInteger(result.actual) || result.actual < 1 || result.actual > result.commits) {
            throw new Error('Input or output validation failed');
          }
          row.actual = result.actual;
          row.status = row.actual === row.expected ? 'match' : 'mismatch';
        } catch (error) {
          row.status = error.code === 'ETIMEDOUT' ? 'timeout' : 'error';
          row.error = error.message;
        }
        row.wallMs = performance.now() - start;
        rows.push(row);
        writeFileSync(join(output,'pairs.json'), JSON.stringify({ scope, rows },null,2));
        if (row.status !== 'match') process.exitCode = 1;
      }
    }
  }
  writeFileSync(join(output,'pairs.csv'), csv(rows,['index','repeat','position','algorithm','inputSha256',
    'exit','expected','actual','status','wallMs','error']));
}
