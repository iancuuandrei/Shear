// Run on a built checkout before changing the implementation. Leaf packages
// resolve the same locked third-party dependencies from the workspace.
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const dest = resolve(root, process.argv[2] ?? 'dist/latency-before');
if (existsSync(dest)) throw new Error('Choose a new snapshot directory');
const copies = [
  ['packages/core', 'node_modules/@shear/core'],
  ['packages/cli', 'cli'],
  ['packages/web/dist', 'web'],
];
const hash = name => createHash('sha256').update(readFileSync(name)).digest('hex');
const fingerprint = {};
for (const [source, target] of copies) {
  const from = join(root, source);
  const to = join(dest, target);
  mkdirSync(to, { recursive: true });
  if (target === 'web') cpSync(from, to, {recursive:true});
  else {
    cpSync(join(from, 'package.json'), join(to, 'package.json'));
    cpSync(join(from, 'dist'), join(to, 'dist'), {recursive:true});
  }
}
for (const file of ['cli/dist/index.js','node_modules/@shear/core/dist/engine/rbacRepair.js',
  'node_modules/@shear/core/dist/engine/repairChoices.js','web/Shear-repair.html']) {
  fingerprint[file] = hash(join(dest,file));
}
const manifest = { node: process.version, lock: hash(join(root,'package-lock.json')), fingerprint };
writeFileSync(join(dest, 'baseline.json'), JSON.stringify(manifest,null,2) + '\n');
console.log(dest, manifest);
