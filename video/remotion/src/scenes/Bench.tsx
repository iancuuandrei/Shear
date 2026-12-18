import React from 'react';
import { Abs, Headline, In, Label } from '../components';
import { C } from '../theme';

export const Title: React.FC<{ title: string; note: string; noteAt?: number }> = ({ title, note, noteAt = 24 }) => (
  <>
    <Abs x={120} y={128} w={1560}>
      <In at={0}>
        <Headline size={76}>{title}</Headline>
      </In>
    </Abs>
    <Abs x={120} y={236} w={1400}>
      <In at={noteAt}>
        <Label size={27} color={C.ink2}>
          {note}
        </Label>
      </In>
    </Abs>
  </>
);


export const Accuracy = () => <Title title="Historical scanner scores" note="Different evaluation criteria prevent a valid ranking." />;
export const Speed = () => <Title title="Timing evidence" note="Equivalent completed operations need new measurements." />;
export const ZeroDay = () => <Title title="Modeled remediation" note="The archive lacks comparable scanner remediation runs." />;
export const Protocols = () => <Title title="Benchmark scope" note="The evidence report identifies missing cases and incomplete parity." />;
