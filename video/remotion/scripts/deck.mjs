// README slide deck: the final state of each story beat, rendered at full size from the same
// scenes as the demo video, so the README, the video and the site tell one story.
//   node scripts/deck.mjs            -> ../../docs/assets/deck/NN-name.png
import path from 'node:path';
import fs from 'node:fs';
import { bundle } from '@remotion/bundler';
import { renderStill, selectComposition } from '@remotion/renderer';

export const SLIDES = [
  ['01-cover', 'deck-cover', 205],
  ['02-noise', 'scene-noise', 282],
  ['03-path', 'scene-hook', 240],
  ['04-three-things', 'scene-pillars', 208],
  ['05-obvious-fix', 'scene-graph', 430],
  ['06-four-changes', 'scene-graph', 1025],
  ['07-relate', 'scene-relate', 372],
  ['08-gate', 'scene-gate', 386],
  ['09-try', 'scene-try', 280],
  ['10-proof', 'scene-proof', 298],
];

const out = path.resolve(process.argv[2] ?? '../../docs/assets/deck');
fs.mkdirSync(out, { recursive: true });
const serveUrl = await bundle({ entryPoint: path.resolve('src/index.ts') });
for (const [name, id, frame] of SLIDES) {
  const composition = await selectComposition({ serveUrl, id, inputProps: { deck: true } });
  const output = path.join(out, `${name}.png`);
  await renderStill({ serveUrl, composition, frame, output, scale: 1, inputProps: { deck: true } });
  console.log(output);
}
// The Devpost thumbnail (3:2), from the same mark and palette.
{
  const composition = await selectComposition({ serveUrl, id: 'devpost-thumbnail' });
  const output = path.join(out, '..', 'devpost-thumbnail.png');
  await renderStill({ serveUrl, composition, frame: 0, output, scale: 1 });
  console.log(output);
}
