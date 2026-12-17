import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { csv } from './report.mjs';
import { sha256 } from './score.mjs';

const workloads = {
  full: { S12: Array.from({length: 7}, (_, i) => 'scale-' + i) },
  v2: { S16: ['15k','50k','105k'], S17: ['fleet-10','fleet-25','fleet-50','fleet-100'] },
  v3: { S22b: ['250k'], S22c: ['flat','folded'],
    S22d: ['classic','enterprise','pivot','call','mesh','15k','50k','105k','folded'] },
};

export function measureWave(scope, dir) {
  mkdirSync(dir);
  const rows = [];
  for (const [suite, names] of Object.entries(workloads[scope])) {
    for (const name of names) {
      const file = suite + '-' + name + '.json';
      const path = join(dir, file);
      const start = performance.now();
      const child = spawnSync(process.execPath, ['--max-old-space-size=6144',
        fileURLToPath(new URL('./measure-worker.mjs', import.meta.url)),
        name, suite === 'S22d' ? 'parity' : 'timing', path],
      { timeout: 180000, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
      const row = { suite, name, file, exit: child.status, signal: child.signal, status: 'error' };
      try {
        if (child.error) throw child.error;
        if (child.status !== 0) throw new Error(child.stderr || 'Worker failed');
        const bytes = readFileSync(path);
        const result = JSON.parse(bytes);
        if (result.name !== name || !result.status) throw new Error('Invalid worker output');
        Object.assign(row, { status: result.status, sha256: sha256(bytes), assetNodes: result.nodes, storedNodes: result.native?.storedNodes,
          edges: result.edges, nativeMedianMs: result.native?.medianMs, wasmMedianMs: result.wasm?.medianMs,
          ...result.dimensions });
      } catch (error) {
        row.status = error.code === 'ETIMEDOUT' ? 'timeout' : 'error';
        row.error = error.message;
      }
      row.wallMs = performance.now() - start;
      rows.push(row);
      writeFileSync(join(dir, 'runs.json'), JSON.stringify(rows, null, 2));
      console.log(suite, name, row.status, Math.round(row.wallMs), 'ms');
    }
  }
  writeFileSync(join(dir, 'runs.csv'), csv(rows, ['suite','name','status','wallMs','nativeMedianMs',
    'wasmMedianMs','assetNodes','storedNodes','edges','bfs','cut','cve','exit','signal','error','file','sha256']));
  if (rows.some(row => row.status !== 'completed')) process.exitCode = 1;
}
