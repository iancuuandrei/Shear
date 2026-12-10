import React from 'react';
import { Abs, Corner, Headline, Icon, In, Label, Scene, Source, ToolBadge, useF } from '../components';
import { C, display, fmt, p } from '../theme';
import n from '../data/numbers.json';

// Benchmark beats: one plain claim, one sentence of context, one chart anyone can read.
// They run at 1/TEMPO speed so every figure has time to land.
const TEMPO = 1.3;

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

const Who: React.FC<{ tool: string; name: string; shear?: boolean }> = ({ tool, name, shear }) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: 18, width: 300, flexShrink: 0 }}>
    <div style={{ width: 48, display: 'flex', justifyContent: 'center' }}>
      <ToolBadge tool={tool} size={42} />
    </div>
    <span style={{ fontFamily: display, fontWeight: shear ? 700 : 500, fontSize: 32, color: shear ? C.ink : C.ink2, letterSpacing: '-0.02em' }}>{name}</span>
  </div>
);

const Bar: React.FC<{ w: number; shear?: boolean; h?: number }> = ({ w, shear, h = 26 }) => (
  <div style={{ width: w, height: h, borderRadius: 5, background: shear ? C.accent : C.strong, flexShrink: 0 }} />
);

const Big: React.FC<{ children: React.ReactNode; shear?: boolean; size?: number }> = ({ children, shear, size = 44 }) => (
  <span style={{ fontFamily: display, fontWeight: 700, fontSize: size, color: shear ? C.ink : C.ink2, letterSpacing: '-0.03em', fontVariantNumeric: 'tabular-nums' }}>
    {children}
  </span>
);

// ---------------------------------------------------------------- mistakes
export const Accuracy: React.FC = () => {
  const f = useF();
  const tools = n.k8s206.tools.map((t) => ({ ...t, err: t.fp + t.fn }));
  const max = Math.max(...tools.map((t) => t.err));
  const shear = tools[0];
  const trivy = tools.find((t) => t.key === 'trivy')!;
  const BAR = 980;
  return (
    <Scene tempo={TEMPO}>
      <Corner />
      <Title
        title={`Shear makes ${shear.err} mistakes. Trivy makes ${trivy.err}.`}
        note={`${n.k8s206.total} test cases with known answers. A mistake is a false alarm or a missed attack. Fewer is better.`}
      />
      <Abs x={120} y={410} w={1680}>
        {tools.map((t, i) => {
          const g = p(f, 30 + i * 10, 46);
          const isS = t.key === 'shear';
          return (
            <div key={t.key} style={{ display: 'flex', alignItems: 'center', height: 104, opacity: p(f, 24 + i * 10, 20) }}>
              <Who tool={t.key} name={t.name} shear={isS} />
              <div style={{ display: 'flex', alignItems: 'center', gap: 22 }}>
                <Bar w={Math.max(8, ((BAR * t.err) / max) * g)} shear={isS} />
                <Big shear={isS}>{Math.round(t.err * g)}</Big>
              </div>
            </div>
          );
        })}
      </Abs>
      <Source>Source: benchmarks/results/enterprise-head-to-head.json · Trivy v0.77.0, Kubescape v4.0.21, KubeLinter v0.8.3, Polaris v10.2.7, all offline</Source>
    </Scene>
  );
};

// ---------------------------------------------------------------- speed
export const Speed: React.FC = () => {
  const f = useF();
  const h = n.hyperscale;
  const rows = [
    { key: 'shear', name: 'Shear', ms: h.shearMs },
    { key: 'kubescape', name: 'Kubescape', ms: h.kubescapeMs },
    { key: 'trivy', name: 'Trivy', ms: h.trivyMs },
  ];
  const maxMs = Math.max(...rows.map((r) => r.ms));
  const clock = p(f, 34, 120, 'linear') * maxMs;
  const BAR = 1000;
  return (
    <Scene tempo={TEMPO}>
      <Corner />
      <Title
        title={`${fmt(h.trivyMs / h.shearMs, 0)}× faster than Trivy.`}
        note={`Checking ${fmt(h.manifests)} files of one large cluster, each tool started from scratch. Real timings, sped up.`}
      />
      <Abs x={120} y={450} w={1680}>
        {rows.map((r, i) => {
          const t = Math.min(clock, r.ms);
          const isS = r.key === 'shear';
          return (
            <div key={r.key} style={{ display: 'flex', alignItems: 'center', height: 124, opacity: p(f, 20 + i * 8, 20) }}>
              <Who tool={r.key} name={r.name} shear={isS} />
              <div style={{ display: 'flex', alignItems: 'center', gap: 22 }}>
                <Bar w={Math.max(8, (BAR * t) / maxMs)} shear={isS} />
                <Big shear={isS}>{fmt(t / 1000, 1)} s</Big>
              </div>
            </div>
          );
        })}
      </Abs>
      <Source>Source: enterprise-head-to-head.json, 5,479-file tier · KubeLinter and Polaris check single pods without permissions, so they are not in this race</Source>
    </Scene>
  );
};

// ---------------------------------------------------------------- zero-days
export const ZeroDay: React.FC = () => {
  const f = useF();
  const z = n.zeroDay;
  const rows = [
    { key: 'shear', name: 'Shear', v: z.shear },
    { key: 'trivy', name: 'Trivy', v: z.trivy },
    { key: 'grype', name: 'Grype', v: z.grype },
    { key: 'kubescape', name: 'Kubescape', v: z.kubescape },
  ];
  return (
    <Scene tempo={TEMPO}>
      <Corner />
      <Title
        title={`${z.total} attacks with no patch yet. Shear blocks all ${z.shear}.`}
        note="When no fix exists, a scanner can only wait. Shear finds a settings change that cuts the attacker's route."
      />
      <Abs x={120} y={420} w={1680}>
        {rows.map((r, i) => {
          const isS = r.key === 'shear';
          const shown = isS ? Math.round(r.v * p(f, 40, 6 * z.total + 6, 'linear')) : r.v;
          return (
            <div key={r.key} style={{ display: 'flex', alignItems: 'center', height: 108, opacity: p(f, 24 + i * 8, 20) }}>
              <Who tool={r.key} name={r.name} shear={isS} />
              <div style={{ display: 'flex', gap: 16, width: 920 }}>
                {Array.from({ length: z.total }).map((_, k) => {
                  const fill = k < r.v ? p(f, 40 + k * 6, 12) : 0;
                  return (
                    <div
                      key={k}
                      style={{
                        width: 56,
                        height: 56,
                        borderRadius: 28,
                        border: `2px solid ${fill > 0 ? C.accent : C.strong}`,
                        background: fill > 0 ? C.accent : 'transparent',
                        opacity: fill > 0 ? 0.25 + 0.75 * fill : 1,
                      }}
                    />
                  );
                })}
              </div>
              <Big shear={isS}>
                {shown} of {z.total}
              </Big>
            </div>
          );
        })}
      </Abs>
      <Source>Source: benchmarks/results/v2-head-to-head.json · includes IngressNightmare, runc, Log4Shell, Spring4Shell</Source>
    </Scene>
  );
};

// ---------------------------------------------------------------- areas
const AREAS: Record<string, { name: string; icon: string; rival: string }> = {
  f4a: { name: 'Cloud setup files', icon: 'terraform', rival: 'Trivy' },
  f7a: { name: 'Service-to-service rules', icon: 'istio', rival: 'Trivy' },
  f3a: { name: 'Build pipelines', icon: 'github', rival: 'zizmor' },
  f9: { name: 'Logins and cloud guardrails', icon: 'okta', rival: 'Plain permission check' },
};
export const Protocols: React.FC = () => {
  const f = useF();
  const BAR = 760;
  return (
    <Scene tempo={TEMPO}>
      <Corner />
      <Title title="Ahead in every other area we tested." note="Share of test cases answered correctly, on the same files, against the best tool for each area." />
      <Abs x={120} y={392} w={1680}>
        {n.protocols.map((r, i) => {
          const a = AREAS[r.key];
          const sv = (r.shear / r.cases) * 100;
          const rv = (r.rival / r.cases) * 100;
          const g = p(f, 34 + i * 12, 44);
          return (
            <div key={r.key} style={{ display: 'flex', alignItems: 'center', height: 132, opacity: p(f, 26 + i * 12, 20) }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 20, width: 560 }}>
                <Icon name={a.icon} size={46} />
                <span style={{ fontFamily: display, fontWeight: 600, fontSize: 32, color: C.ink, letterSpacing: '-0.02em' }}>{a.name}</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 18 }}>
                  <Bar w={(BAR * sv * g) / 100} shear h={22} />
                  <span style={{ fontFamily: display, fontWeight: 700, fontSize: 28, color: C.ink }}>Shear {fmt(sv * g)}%</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 18 }}>
                  <Bar w={(BAR * rv * g) / 100} h={22} />
                  <span style={{ fontFamily: display, fontWeight: 500, fontSize: 28, color: C.ink2 }}>
                    {a.rival} {fmt(rv * g)}%
                  </span>
                </div>
              </div>
            </div>
          );
        })}
      </Abs>
      <Source>Source: v3-head-to-head.json and v2-head-to-head.json · Terraform on AWS, GCP and Azure; Istio and Cilium; GitHub Actions; Okta, Entra and AWS guardrails</Source>
    </Scene>
  );
};
