import { readFileSync } from 'node:fs';
import { NativeRelateDriver } from '../../packages/cli/dist/driver.js';
import { buildTemporalLedger, ingestTemporalLedger, bisectTemporalAttackPath,
  queryPathsAtCommit } from '../../packages/core/dist/index.js';
import { sha256 } from './score.mjs';

const [algorithm, file] = process.argv.slice(2);
const bytes = readFileSync(file);
const snapshots = JSON.parse(bytes);
const db = new NativeRelateDriver(':memory:');
try {
  const ledger = buildTemporalLedger(snapshots, { clusterName: 'fixture' });
  await ingestTemporalLedger(db, ledger);
  let actual = null;
  if (algorithm === 'indexed') {
    const report = await bisectTemporalAttackPath(db, { mode: 'exposure' });
    actual = report.guiltyCommit?.seq ?? null;
  } else if (algorithm === 'linear') {
    for (let seq = 1; seq <= snapshots.length; seq++) {
      const result = await queryPathsAtCommit(db, seq);
      if (!Array.isArray(result.paths)) throw new Error('Invalid timeline observation');
      if (!result.paths.length) actual = null;
      else actual ??= seq;
    }
  } else throw new Error('Invalid algorithm');
  console.log(JSON.stringify({ actual, inputSha256: sha256(bytes), commits: snapshots.length }));
} finally {
  await db.close();
}
