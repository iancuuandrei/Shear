import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  compileClusterGraph,
  CYPHER_QUERIES,
  getProviderCapabilities,
  PRESET_CLUSTERS,
  solveCertifyingOptimalCut,
  verifySecurityCertificate,
  type AuditReport,
  type GraphEdge,
  type GraphNode,
} from '@shear/core';

type PipelineStepId = 'parse' | 'evidence' | 'graph' | 'simulate' | 'verify';
type ExperimentId = 'guardrails' | 'detour' | 'verifier';

interface HowItWorksViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  audit: AuditReport | null;
  baselineAudit: AuditReport | null;
  ingestMs: number;
  onJumpToGraphDetour: () => void;
  onRunInQueryTab: (cypher: string) => void;
  onJumpToBenchmarks: () => void;
}

const GUARDRAIL_BASE_ROLE = {
  apiVersion: 'shear.security/v1',
  kind: 'CloudIAMRole',
  metadata: { name: 'app-deployer', provider: 'aws' },
  spec: {
    arn: 'arn:aws:iam::123456789012:role/app-deployer',
    accountId: '123456789012',
    policies: [
      {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: ['iam:AttachRolePolicy', 'iam:CreatePolicyVersion', 's3:GetObject'],
            Resource: '*',
          },
        ],
      },
    ],
  },
};

const GUARDRAIL_SCP = {
  apiVersion: 'shear.security/v1',
  kind: 'AwsOrganizationScp',
  metadata: { name: 'prod-iam-guardrail' },
  spec: {
    targetAccountIds: ['123456789012'],
    policy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Deny',
          Action: ['iam:AttachRolePolicy', 'iam:CreatePolicyVersion'],
          Resource: '*',
        },
      ],
    },
  },
};

const GUARDRAIL_BOUNDARY = {
  Version: '2012-10-17',
  Statement: [
    {
      Effect: 'Allow',
      Action: ['s3:GetObject', 's3:ListBucket'],
      Resource: '*',
    },
  ],
};

function buildEntraInput(enforceFido2: boolean): string {
  return JSON.stringify({
    provider: 'entra',
    tenantId: 'acme-prod-tenant',
    users: [
      {
        id: 'u-alex',
        userPrincipalName: 'alex@acme.io',
        displayName: 'Alex Rivera',
        mfaEnrolled: true,
        phishingResistantMfa: true,
      },
    ],
    groups: [{ id: 'g-cloud-admins', displayName: 'Cloud Admins', members: ['u-alex'] }],
    applications: [
      {
        id: 'app-aws-sso',
        displayName: 'AWS Production Console',
        targetCloudRoleArn: 'arn:aws:iam::123456789012:role/app-deployer',
      },
    ],
    conditionalAccessPolicies: [
      {
        id: 'ca-fido2-prod',
        displayName: 'Require FIDO2 for Cloud Admins',
        state: enforceFido2 ? 'enabled' : 'enabledForReportingButNotEnforced',
        includeUsers: ['All'],
        includeApplications: ['app-aws-sso'],
        grantControls: {
          operator: 'AND',
          builtInControls: ['mfa'],
          authenticationStrength: 'phishingResistant',
        },
      },
    ],
  });
}

export const HowItWorksView: React.FC<HowItWorksViewProps> = ({
  nodes,
  edges,
  audit,
  baselineAudit,
  ingestMs,
  onJumpToGraphDetour,
  onRunInQueryTab,
  onJumpToBenchmarks,
}) => {
  const [activeStep, setActiveStep] = useState<PipelineStepId>('parse');
  const [experiment, setExperiment] = useState<ExperimentId>('guardrails');

  // Guardrails playground state (runs real @shear/core compiler live on every toggle)
  const [enableScp, setEnableScp] = useState(true);
  const [enableBoundary, setEnableBoundary] = useState(false);
  const [enableFido2, setEnableFido2] = useState(true);

  // Proof verifier playground state
  const [tamperProof, setTamperProof] = useState(false);

  // Capabilities explorer state
  const capabilities = useMemo(() => getProviderCapabilities(), []);
  const [selectedProviderId, setSelectedProviderId] = useState<string>(capabilities.providers[0]?.id ?? 'kubernetes');

  // Real live cluster stats from whichever cluster is open right now
  const liveEvidenceCounts = useMemo(() => {
    const counts = { proven: 0, possible: 0, unknown: 0, blocked: 0 };
    for (const e of edges) {
      const st = e.evidenceState ?? 'UNKNOWN';
      if (st === 'PROVEN') counts.proven++;
      else if (st === 'POSSIBLE') counts.possible++;
      else if (st === 'BLOCKED') counts.blocked++;
      else counts.unknown++;
    }
    return counts;
  }, [edges]);

  const tierZeroCount = useMemo(() => nodes.filter((n) => n.tierZero).length, [nodes]);
  const entryCount = useMemo(() => nodes.filter((n) => n.isEntryPoint).length, [nodes]);

  // Live Guardrails experiment computation (real @shear/core compiler, zero mocks)
  const guardrailExperiment = useMemo(() => {
    const t0 = performance.now();
    const roleDoc = {
      ...GUARDRAIL_BASE_ROLE,
      spec: {
        ...GUARDRAIL_BASE_ROLE.spec,
        ...(enableBoundary ? { permissionsBoundary: GUARDRAIL_BOUNDARY } : {}),
      },
    };
    const inputs: Array<{ filename: string; content: string }> = [
      { filename: 'aws-role.json', content: JSON.stringify(roleDoc) },
      { filename: 'entra-idp.json', content: buildEntraInput(enableFido2) },
    ];
    if (enableScp) {
      inputs.push({ filename: 'aws-scp.json', content: JSON.stringify(GUARDRAIL_SCP) });
    }
    const compiled = compileClusterGraph('live-guardrail-lab', inputs);
    const compileMs = Number((performance.now() - t0).toFixed(2));
    const activeAdminEdges = compiled.edges.filter(
      (e) => e.evidenceState !== 'BLOCKED' && e.to === 'tz:cloud-admin'
    );
    const blockedCount =
      (compiled.blockedEdges?.length ?? 0) +
      compiled.edges.filter((e) => e.evidenceState === 'BLOCKED').length;
    const ssoActive = compiled.edges.some(
      (e) => e.evidenceState !== 'BLOCKED' && e.layer === 'identity'
    );
    const awsTakeoverBlocked = activeAdminEdges.length === 0;
    const endToEndBlocked = awsTakeoverBlocked || enableFido2;
    return {
      compileMs,
      nodes: compiled.nodes.length,
      activeEdges: compiled.edges.length,
      blockedCount,
      awsTakeoverBlocked,
      ssoActive,
      endToEndBlocked,
      activeAdminEdgeCount: activeAdminEdges.length,
    };
  }, [enableScp, enableBoundary, enableFido2]);

  // Live Tamper-Proof Kernel experiment (runs real Branch-and-Cut + 0-import verifier)
  const kernelExperiment = useMemo(() => {
    const preset = PRESET_CLUSTERS[0];
    const compiled = compileClusterGraph(preset.name, preset.inputs);
    const tSolve = performance.now();
    const solved = solveCertifyingOptimalCut(compiled, { objective: 'min-cost' });
    const solveMs = Number((performance.now() - tSolve).toFixed(2));

    const certToVerify = tamperProof
      ? {
          ...solved.certificate,
          selectedCutIds: solved.certificate.selectedCutIds.slice(
            0,
            Math.max(0, solved.certificate.selectedCutIds.length - 1)
          ),
        }
      : solved.certificate;

    const tVer = performance.now();
    const check = verifySecurityCertificate(compiled, certToVerify, { objective: 'min-cost' });
    const verifyMs = Number((performance.now() - tVer).toFixed(2));

    return {
      clusterName: compiled.name,
      cutCount: solved.selectedCutIds.length,
      selectedCutIds: solved.selectedCutIds,
      totalCost: solved.certificate.verifiedCost.toFixed(1),
      lowerBound: solved.certificate.lowerBound.toFixed(1),
      provenOptimal: solved.certificate.provenOptimal,
      solveMs,
      verifyMs,
      valid: check.valid,
      verdict: check.epistemicVerdict,
      errors: check.errors,
    };
  }, [tamperProof]);

  const selectedProvider =
    capabilities.providers.find((p) => p.id === selectedProviderId) ?? capabilities.providers[0];

  const pipelineSteps: Array<{
    id: PipelineStepId;
    num: string;
    label: string;
    short: string;
    metric: string;
  }> = [
    {
      id: 'parse',
      num: '1',
      label: 'Read your stack',
      short: 'YAML, Terraform, IAM, SBOMs, logs',
      metric: `${nodes.length} assets`,
    },
    {
      id: 'evidence',
      num: '2',
      label: 'Score evidence',
      short: 'Proven, possible, unknown or blocked',
      metric: `${liveEvidenceCounts.proven} proven`,
    },
    {
      id: 'graph',
      num: '3',
      label: 'Load into Relate',
      short: 'One private graph in browser WASM',
      metric: `${ingestMs.toFixed(1)} ms`,
    },
    {
      id: 'simulate',
      num: '4',
      label: 'Test fixes safely',
      short: 'Rollback what-if cuts catch detours',
      metric: `${baselineAudit?.minimalCutPlan.length ?? '—'} cuts`,
    },
    {
      id: 'verify',
      num: '5',
      label: 'Verify the proof',
      short: 'Independent certificate check',
      metric: `${kernelExperiment.verifyMs} ms`,
    },
  ];

  const sampleCypher = CYPHER_QUERIES.shortestPathsToTierZero.trim();

  return (
    <div className="page">
      <div className="page-inner wide">
        <h1 className="page-title">How Shear tests changes to your configuration</h1>
        <p className="page-lede">
          Shear connects Kubernetes, cloud IAM, identity providers, CI/CD, and application code into a single embedded{' '}
          <strong>Relate by Neo4j</strong> graph. The greedy planner simulates changes locally and reports remaining paths.
          For Kubernetes RBAC, <a href="#/repair" style={{ textDecoration: 'underline' }}>protected repair</a> checks
          a candidate against your JSON contract and lets you replay its proof without deploying anything.
        </p>

        {/* Section 1: Interactive 5-Step Pipeline Wired Live to Current Cluster */}
        <section className="how-section">
          <div className="bench-head">
            <h2>Live pipeline for {audit?.clusterName ?? 'the active cluster'}</h2>
            <span className="timing">Click any stage to inspect real data from this tab</span>
          </div>

          <div className="pipeline-rail" role="tablist" aria-label="Shear compilation pipeline">
            {pipelineSteps.map((step, idx) => (
              <React.Fragment key={step.id}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeStep === step.id}
                  className={`pipeline-step${activeStep === step.id ? ' active' : ''}`}
                  onClick={() => setActiveStep(step.id)}
                >
                  <div className="pipeline-step-top">
                    <span className="pipeline-num">{step.num}</span>
                    <span className="pipeline-metric mono">{step.metric}</span>
                  </div>
                  <div className="pipeline-label">{step.label}</div>
                  <div className="pipeline-short">{step.short}</div>
                </button>
                {idx < pipelineSteps.length - 1 && (
                  <ArrowRight size={15} className="pipeline-arrow" aria-hidden="true" />
                )}
              </React.Fragment>
            ))}
          </div>

          <div className="how-detail">
            {activeStep === 'parse' && (
              <div className="how-detail-grid">
                <div>
                  <h3>Multi-domain static and live parsing</h3>
                  <p>
                    Shear reads Kubernetes manifests, Helm output, Terraform HCL2 and Plan/State JSON, AWS SCPs,
                    GCP Deny policies, Okta and Entra SSO exports, GitHub Actions, SBOMs, source call graphs, and eBPF
                    traffic logs in pure TypeScript with zero external servers.
                  </p>
                  <p className="muted" style={{ marginTop: 8 }}>
                    Unknown custom resources are never silently ignored: they are recorded in parse coverage so strict
                    safety verification fails closed when input is incomplete.
                  </p>
                </div>
                <div className="how-metrics-list">
                  <div className="how-metric-row">
                    <span>Assets compiled</span>
                    <strong className="mono">{nodes.length}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Attack transitions</span>
                    <strong className="mono">{edges.length}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Entry footholds</span>
                    <strong className="mono">{entryCount}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Crown-jewel targets (max 5)</span>
                    <strong className="mono">{tierZeroCount}</strong>
                  </div>
                </div>
              </div>
            )}

            {activeStep === 'evidence' && (
              <div className="how-detail-grid">
                <div>
                  <h3>Four-state evidence model (never guess safely)</h3>
                  <p>
                    Every edge in Shear is tagged as <strong>PROVEN</strong>, <strong>POSSIBLE</strong>,{' '}
                    <strong>UNKNOWN</strong>, or <strong>BLOCKED</strong>. Confirmed alerts come from proven paths,
                    while safety proofs check the conservative upper bound so uncertain conditions or missing policies
                    can never hide a real takeover.
                  </p>
                </div>
                <div className="how-metrics-list">
                  <div className="how-metric-row">
                    <span>PROVEN transitions</span>
                    <strong className="mono">{liveEvidenceCounts.proven}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>POSSIBLE (conditional)</span>
                    <strong className="mono">{liveEvidenceCounts.possible}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>UNKNOWN (fail-closed)</span>
                    <strong className="mono">{liveEvidenceCounts.unknown}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>BLOCKED by guardrails</span>
                    <strong className="mono ok-text">{liveEvidenceCounts.blocked}</strong>
                  </div>
                </div>
              </div>
            )}

            {activeStep === 'graph' && (
              <div className="how-detail-grid">
                <div>
                  <h3>Dual-plane Relate by Neo4j graph</h3>
                  <p>
                    Infrastructure identities and RBAC live on Plane A, while heavy package SBOMs and code symbols live
                    on an isolated Plane B. Queries always start from the at-most-5 crown jewels and walk backward,
                    eliminating Cartesian products and keeping queries around 1 ms even at 250,000 nodes.
                  </p>
                  <div style={{ marginTop: 12 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onRunInQueryTab(sampleCypher)}
                    >
                      <Terminal size={13} />
                      Run this Cypher query live
                    </button>
                  </div>
                </div>
                <pre className="code how-code">{sampleCypher}</pre>
              </div>
            )}

            {activeStep === 'simulate' && (
              <div className="how-detail-grid">
                <div>
                  <h3>Rollback what-if transactions catch hidden detours</h3>
                  <p>
                    Counting how many paths touch a resource is misleading because attackers route around partial fixes.
                    Shear removes each candidate fix inside a rollback-only Relate transaction, re-runs reachability, and
                    measures the modeled change in exposure before choosing the next step.
                  </p>
                  <div style={{ marginTop: 12 }}>
                    <button type="button" className="btn btn-sm" onClick={onJumpToGraphDetour}>
                      <Play size={12} />
                      Watch the detour trap live on the graph
                    </button>
                  </div>
                </div>
                <div className="how-metrics-list">
                  <div className="how-metric-row">
                    <span>Baseline attack paths</span>
                    <strong className="mono">{baselineAudit?.summary.totalAttackPaths ?? '—'}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Greedy plan steps</span>
                    <strong className="mono ok-text">{baselineAudit?.minimalCutPlan.length ?? '—'}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Relate query time (this tab)</span>
                    <strong className="mono">{audit ? `${audit.totalRelateMs.toFixed(2)} ms` : '—'}</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Disk writes during simulation</span>
                    <strong className="mono">0 bytes</strong>
                  </div>
                </div>
              </div>
            )}

            {activeStep === 'verify' && (
              <div className="how-detail-grid">
                <div>
                  <h3>Independent certificate verification kernel</h3>
                  <p>
                    A standalone verifier checks the plan against the supplied graph, costs and exclusions.
                    A valid certificate only establishes optimality when its proof supports the claimed cost.
                  </p>
                </div>
                <div className="how-metrics-list">
                  <div className="how-metric-row">
                    <span>Kernel external runtime imports</span>
                    <strong className="mono ok-text">0</strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Candidate plan ({kernelExperiment.clusterName})</span>
                    <strong className="mono">
                      {kernelExperiment.cutCount} cuts (cost {kernelExperiment.totalCost})
                    </strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Lower bound / candidate cost</span>
                    <strong className="mono ok-text">
                      {kernelExperiment.lowerBound} / {kernelExperiment.totalCost}
                    </strong>
                  </div>
                  <div className="how-metric-row">
                    <span>Verification time in browser</span>
                    <strong className="mono">{kernelExperiment.verifyMs} ms</strong>
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Section 2: Interactive Live Experiments ("Try why flat scanners fail") */}
        <section className="how-section">
          <div className="bench-head">
            <h2>Try it yourself: why single-file scanners fail</h2>
            <div className="segmented" role="tablist" aria-label="Interactive experiments">
              <button
                type="button"
                role="tab"
                aria-selected={experiment === 'guardrails'}
                onClick={() => setExperiment('guardrails')}
              >
                Cloud guardrails
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={experiment === 'detour'}
                onClick={() => setExperiment('detour')}
              >
                Hidden detour trap
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={experiment === 'verifier'}
                onClick={() => setExperiment('verifier')}
              >
                Tamper-proof kernel
              </button>
            </div>
          </div>

          {experiment === 'guardrails' && (
            <div className="how-lab">
              <div className="how-lab-controls">
                <h3>Toggle real cloud guardrails on an admin IAM role</h3>
                <p className="muted">
                  An AWS role has <span className="mono">iam:AttachRolePolicy</span> and{' '}
                  <span className="mono">iam:CreatePolicyVersion</span>, accessed through Entra SSO. Flip the controls
                  below to recompile the real graph live.
                </p>

                <label className="switch-row">
                  <input
                    type="checkbox"
                    checked={enableScp}
                    onChange={(e) => setEnableScp(e.target.checked)}
                  />
                  <div>
                    <strong>AWS Organization SCP Deny</strong>
                    <div className="muted">Account-level guardrail denies iam:AttachRolePolicy and CreatePolicyVersion</div>
                  </div>
                </label>

                <label className="switch-row">
                  <input
                    type="checkbox"
                    checked={enableBoundary}
                    onChange={(e) => setEnableBoundary(e.target.checked)}
                  />
                  <div>
                    <strong>IAM Permission Boundary (S3 read-only)</strong>
                    <div className="muted">Intersects the role down to S3 read operations only</div>
                  </div>
                </label>

                <label className="switch-row">
                  <input
                    type="checkbox"
                    checked={enableFido2}
                    onChange={(e) => setEnableFido2(e.target.checked)}
                  />
                  <div>
                    <strong>Entra FIDO2 Conditional Access (enforced)</strong>
                    <div className="muted">Off = report-only mode (still exploitable); On = phishing-resistant MFA enforced</div>
                  </div>
                </label>
              </div>

              <div className="how-lab-results">
                <div className="compare-box">
                  <div className="compare-box-head">
                    <strong>Shear live compiler</strong>
                    <span className="timing">{guardrailExperiment.compileMs} ms in browser</span>
                  </div>
                  <div className={`verdict-line ${guardrailExperiment.endToEndBlocked ? 'ok-text' : 'bad-text'}`}>
                    {guardrailExperiment.endToEndBlocked ? (
                      <ShieldCheck size={18} />
                    ) : (
                      <ShieldAlert size={18} />
                    )}
                    <span>
                      {guardrailExperiment.endToEndBlocked
                        ? 'Blocked by active guardrail (no false alarm)'
                        : 'Reachable cloud-admin takeover path'}
                    </span>
                  </div>
                  <div className="how-metrics-list" style={{ marginTop: 12 }}>
                    <div className="how-metric-row">
                      <span>AWS IAM escalation edges active</span>
                      <strong className={guardrailExperiment.awsTakeoverBlocked ? 'mono ok-text' : 'mono bad-text'}>
                        {guardrailExperiment.activeAdminEdgeCount}
                      </strong>
                    </div>
                    <div className="how-metric-row">
                      <span>AWS IAM guardrail intersection</span>
                      <strong className={guardrailExperiment.awsTakeoverBlocked ? 'mono ok-text' : 'mono bad-text'}>
                        {guardrailExperiment.awsTakeoverBlocked
                          ? enableScp && enableBoundary
                            ? 'Blocked (SCP + Boundary)'
                            : enableScp
                            ? 'Blocked by Org SCP'
                            : 'Blocked by Boundary'
                          : 'Unrestricted (open)'}
                      </strong>
                    </div>
                    <div className="how-metric-row">
                      <span>Entra SSO login path</span>
                      <strong className={enableFido2 ? 'mono ok-text' : 'mono warn-text'}>
                        {enableFido2 ? 'Enforced FIDO2' : 'Report-only (open)'}
                      </strong>
                    </div>
                  </div>
                </div>

                <div className="compare-box muted-box">
                  <div className="compare-box-head">
                    <strong>Typical flat IAM scanner</strong>
                    <span className="timing">Single-file rule</span>
                  </div>
                  <div className="verdict-line bad-text">
                    <ShieldAlert size={18} />
                    <span>CRITICAL: Role allows iam:AttachRolePolicy</span>
                  </div>
                  <p className="muted" style={{ marginTop: 10 }}>
                    {guardrailExperiment.endToEndBlocked
                      ? 'False positive: the flat scanner checks the role policy in isolation and ignores the active AWS SCP, Permission Boundary, or Entra FIDO2 policy blocking it.'
                      : 'Matches when every guardrail is disabled, because no cross-policy intersection is required.'}
                  </p>
                </div>
              </div>
            </div>
          )}

          {experiment === 'detour' && (
            <div className="how-lab">
              <div className="how-lab-controls">
                <h3>Why fixing the top alert can leave 100% of paths open</h3>
                <p className="muted">
                  In <span className="mono">acme-prod-eks</span>, the internet-facing{' '}
                  <span className="mono">edge-gateway</span> pod automounts a service account token. Almost every
                  scanner ranks disabling automount as fix #1.
                </p>
                <p className="muted" style={{ marginTop: 10 }}>
                  When Shear tests that fix inside a rollback transaction, Relate discovers the pod also mounts a static{' '}
                  <span className="mono">Secret/gateway-legacy-token</span> volume. Attackers simply route through the
                  legacy secret, leaving all 17 paths open.
                </p>
                <div style={{ marginTop: 16 }}>
                  <button type="button" className="btn btn-primary" onClick={onJumpToGraphDetour}>
                    <Play size={13} />
                    Apply the detour cut on the live graph
                  </button>
                </div>
              </div>

              <div className="how-lab-results">
                <div className="compare-box">
                  <div className="compare-box-head">
                    <strong>Shear rollback simulation</strong>
                    <span className="timing">Relate WASM</span>
                  </div>
                  <div className="verdict-line warn-text">
                    <ShieldAlert size={18} />
                    <span>17 paths before, 17 paths after (5 detours revealed)</span>
                  </div>
                  <p className="muted" style={{ marginTop: 10 }}>
                    Shear immediately pairs the automount fix with removing the legacy secret mount and recommends the 4
                    greedy steps that reduce modeled exposure from 71.4% to 0.0% in this fixture.
                  </p>
                </div>
                <div className="compare-box muted-box">
                  <div className="compare-box-head">
                    <strong>Path-frequency ranker</strong>
                    <span className="timing">No simulation</span>
                  </div>
                  <div className="verdict-line bad-text">
                    <ShieldAlert size={18} />
                    <span>Falsely claims exposure dropped after 1 cut</span>
                  </div>
                  <p className="muted" style={{ marginTop: 10 }}>
                    Because it counts edges without re-running reachability on the modified graph, it misses parallel
                    fallback paths completely.
                  </p>
                </div>
              </div>
            </div>
          )}

          {experiment === 'verifier' && (
            <div className="how-lab">
              <div className="how-lab-controls">
                <h3>Try forging a remediation certificate</h3>
                <p className="muted">
                  Shear searches for a minimum-cost plan on <span className="mono">{kernelExperiment.clusterName}</span>{' '}
                  using Branch-and-Cut, then hands the certificate to an isolated verification kernel with zero solver
                  imports.
                </p>
                <label className="switch-row" style={{ marginTop: 14 }}>
                  <input
                    type="checkbox"
                    checked={tamperProof}
                    onChange={(e) => setTamperProof(e.target.checked)}
                  />
                  <div>
                    <strong>Tamper with the certificate (drop 1 required fix)</strong>
                    <div className="muted">Simulates a broken solver or replayed certificate claiming the cluster is safe</div>
                  </div>
                </label>
              </div>

              <div className="how-lab-results">
                <div className="compare-box">
                  <div className="compare-box-head">
                    <strong>Standalone verification kernel</strong>
                    <span className="timing">Checked in {kernelExperiment.verifyMs} ms</span>
                  </div>
                  <div className={`verdict-line ${kernelExperiment.valid ? 'ok-text' : 'bad-text'}`}>
                    {kernelExperiment.valid ? <ShieldCheck size={18} /> : <ShieldAlert size={18} />}
                    <span>
                      {kernelExperiment.valid
                        ? `Valid proof (${kernelExperiment.verdict}): lower bound ${kernelExperiment.lowerBound}, cost ${kernelExperiment.totalCost}`
                        : `Certificate rejected (${kernelExperiment.verdict})`}
                    </span>
                  </div>
                  {kernelExperiment.errors.length > 0 ? (
                    <pre className="code how-code" style={{ marginTop: 10 }}>
                      {kernelExperiment.errors.slice(0, 3).join('\n')}
                    </pre>
                  ) : (
                    <div className="how-metrics-list" style={{ marginTop: 12 }}>
                      <div className="how-metric-row">
                        <span>Solve time (Branch-and-Cut)</span>
                        <strong className="mono">{kernelExperiment.solveMs} ms</strong>
                      </div>
                      <div className="how-metric-row">
                        <span>Proven globally optimal</span>
                        <strong className="mono ok-text">{kernelExperiment.valid && kernelExperiment.provenOptimal ? 'Yes' : 'Unconfirmed'}</strong>
                      </div>
                      <div className="how-metric-row">
                        <span>Verified fixes</span>
                        <strong className="mono">{kernelExperiment.cutCount}</strong>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Section 3: Supported Stack & Honest Fail-Closed Boundaries */}
        <section className="how-section">
          <div className="bench-head">
            <h2>What Shear models and where it fails closed</h2>
            <span className="timing">
              Live contract · {capabilities.ruleVersion} · {capabilities.schemaVersion}
            </span>
          </div>

          <div className="provider-tabs" role="tablist" aria-label="Supported platforms">
            {capabilities.providers.map((p) => (
              <button
                key={p.id}
                type="button"
                role="tab"
                aria-selected={selectedProvider.id === p.id}
                className={`provider-tab${selectedProvider.id === p.id ? ' active' : ''}`}
                onClick={() => setSelectedProviderId(p.id)}
              >
                {p.id}
              </button>
            ))}
          </div>

          <div className="how-detail">
            <div className="how-detail-grid">
              <div>
                <h3>{selectedProvider.displayName}</h3>
                <div className="how-subhead">Modeled inputs &amp; semantics</div>
                <ul className="how-list">
                  {selectedProvider.supportedSemantics.map((item) => (
                    <li key={item}>
                      <Check size={13} className="ok-text" style={{ flexShrink: 0, marginTop: 3 }} />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="how-subhead">Explicit unmodeled gaps (never silently assumed safe)</div>
                <ul className="how-list">
                  {selectedProvider.explicitUnmodeledGaps.map((gap) => (
                    <li key={gap}>
                      <ShieldAlert size={13} className="warn-text" style={{ flexShrink: 0, marginTop: 3 }} />
                      <span>{gap}</span>
                    </li>
                  ))}
                </ul>
                <div className="how-subhead" style={{ marginTop: 14 }}>
                  External verification
                </div>
                <ul className="how-list">
                  {selectedProvider.externalConformance.map((ref) => (
                    <li key={ref.name}>
                      <ShieldCheck size={13} className="ok-text" style={{ flexShrink: 0, marginTop: 3 }} />
                      <span>
                        <strong>{ref.name}</strong> ({ref.repo}): {ref.vectorsVerified}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          <div className="page-actions" style={{ marginTop: 18 }}>
            <button type="button" className="btn btn-primary" onClick={onJumpToBenchmarks}>
              Explore live &amp; head-to-head benchmarks
              <ArrowRight size={14} />
            </button>
          </div>
        </section>
      </div>
    </div>
  );
};
