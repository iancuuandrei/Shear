// Bundle once, then write stills: node scripts/stills.mjs <outDir> scene:frame [scene:frame ...]
import path from 'node:path';
import fs from 'node:fs';
import { bundle } from '@remotion/bundler';
import { renderStill, selectComposition } from '@remotion/renderer';

const [outDir, ...specs] = process.argv.slice(2);
fs.mkdirSync(outDir, { recursive: true });
const serveUrl = await bundle({ entryPoint: path.resolve('src/index.ts') });
for (const spec of specs) {
  const [id, frame] = spec.split(':');
  const composition = await selectComposition({ serveUrl, id });
  const output = path.join(outDir, `${id}-${frame}.png`);
  await renderStill({ serveUrl, composition, frame: Number(frame), output, scale: 0.5 });
  console.log(output);
}
