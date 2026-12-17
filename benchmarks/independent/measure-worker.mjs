import { writeFileSync } from 'node:fs';
import { graphRun } from './graph-runs.mjs';
const [name, mode, file] = process.argv.slice(2);
const result = await graphRun(name, mode === 'parity');
writeFileSync(file, JSON.stringify(result, null, 2), { flag: 'wx' });
