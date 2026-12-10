import React from 'react';
import { AbsoluteFill, Composition, Sequence } from 'remotion';
import { C, FPS, H, W } from './theme';
import { Hook } from './scenes/Hook';
import { Noise } from './scenes/Noise';
import { Graph } from './scenes/Graph';
import { End } from './scenes/Closing';
import { THUMB, Thumbnail } from './scenes/Thumbnail';
import { Gate, Pillars, Proof, Relate, Try } from './scenes/Story';

// One story, in the README's order: the hook, the noise, the three things, the graph (chapters 1 and 2),
// how Relate makes it possible, the gate (chapter 3), try it, the proof, the end card.
export const SCENES: { id: string; sec: number; C: React.FC }[] = [
  { id: 'hook', sec: 8.5, C: Hook },
  { id: 'noise', sec: 10, C: Noise },
  { id: 'pillars', sec: 7.5, C: Pillars },
  { id: 'graph', sec: 35, C: Graph },
  { id: 'relate', sec: 13, C: Relate },
  { id: 'gate', sec: 13.5, C: Gate },
  { id: 'try', sec: 10, C: Try },
  { id: 'proof', sec: 10.5, C: Proof },
  { id: 'end', sec: 7, C: End },
];
const OVERLAP = 8; // frames of cross-fade between beats

const starts = (() => {
  const s: number[] = [];
  let t = 0;
  for (const sc of SCENES) {
    s.push(t);
    t += Math.round(sc.sec * FPS) - OVERLAP;
  }
  return { s, total: t + OVERLAP };
})();

export const ShearDemo: React.FC = () => (
  <AbsoluteFill style={{ background: C.canvas }}>
    {SCENES.map((sc, i) => (
      <Sequence key={sc.id} from={starts.s[i]} durationInFrames={Math.round(sc.sec * FPS)} name={sc.id}>
        <sc.C />
      </Sequence>
    ))}
  </AbsoluteFill>
);

export const Root: React.FC = () => (
  <>
    <Composition id="ShearDemo" component={ShearDemo} durationInFrames={starts.total} fps={FPS} width={W} height={H} />
    <Composition id="devpost-thumbnail" component={Thumbnail} durationInFrames={1} fps={FPS} width={THUMB.w} height={THUMB.h} />
    <Composition id="deck-cover" component={End} durationInFrames={Math.round(7 * FPS)} fps={FPS} width={W} height={760} />
    {SCENES.map((sc) => (
      <Composition key={sc.id} id={`scene-${sc.id}`} component={sc.C} durationInFrames={Math.round(sc.sec * FPS)} fps={FPS} width={W} height={H} defaultProps={{}}
      />
    ))}
  </>
);
