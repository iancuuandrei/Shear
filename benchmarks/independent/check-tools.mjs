import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { sha256 } from './score.mjs';
import { writeReports, csv } from './report.mjs';

const installed = JSON.parse(readFileSync('.bench-tools/versions.json', 'utf8'));
const targets = [{name:'shear',tag:'1.0.0',args:['packages/cli/dist/index.js','--version']}, ...installed];
const samples = [];
for (const target of targets) {
  const {name, tag, args} = target;
  const file = name === 'shear' ? args[0] : '.bench-tools/' + name + '.exe';
  const digest = sha256(readFileSync(file));
  const command = name === 'shear' ? process.execPath : file;
  const result = spawnSync(command, args, { encoding: 'utf8', timeout: 30000 });
  const status = result.error?.code === 'ETIMEDOUT' ? 'timeout' :
    result.status === 0 && result.stdout.includes(tag.replace(/^v/, '')) &&
      (!target.sha256 || target.sha256 === digest) ? 'verified' : 'error';
  samples.push({ name, tag, args: args.join(' '), digest, status, exitCode: result.status,
    stdout: result.stdout, stderr: result.stderr, error: result.error?.message });
}
writeReports(process.argv[2], {
  'versions.json': JSON.stringify(samples,null,2),
  'versions.csv': csv(samples, Object.keys(samples[0])),
});
console.table(samples.map(({ name, tag, status }) => ({ name, tag, status })));
if (samples.some(row => row.status !== 'verified')) process.exitCode = 1;
