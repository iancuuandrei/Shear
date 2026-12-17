// Reduce Node's per-file startup work for the five inline policy commands.
// Keep the CLI dispatcher, core package exports and tsc declarations intact.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = dirname(fileURLToPath(import.meta.url));
const fromCore = createRequire(new URL('../core/package.json', import.meta.url));
const licenses = ['yaml', 'zod'].map(name => {
  const dir = dirname(fromCore.resolve(name + '/package.json'));
  const text = readFileSync(join(dir, 'LICENSE'), 'utf8');
  return `/*! ${name}\n${text}\n*/`;
});

await build({
  absWorkingDir: root,
  entryPoints: ['src/repairCli.ts'],
  outfile: 'dist/repairCli.js',
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  sourcemap: true,
  // YAML uses require() for Node builtins. The published CLI is ESM.
  banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" },
  footer: { js: licenses.join('\n') },
});
