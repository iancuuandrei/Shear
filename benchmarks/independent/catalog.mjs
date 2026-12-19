// Registry for the existing npm benchmark entry points.
const scopes = {
  full: {
    S01: { classification: 'BadPods reachability' },
    S02: { exact: 'KubeHound reference outcomes' },
    S03: { inventory: 'Kubernetes Goat graph', remediation: 'Kubernetes Goat residual exposure' },
    S04: { classification: 'Checkov scoped policy outcomes' },
    S05: { classification: 'Trivy scoped policy outcomes' },
    S06: { classification: 'Kubescape scoped policy outcomes' },
    S07: { classification: 'IAM reference decisions' },
    S08: { classification: 'CloudGoat and IAM decisions', inventory: 'Cloudsplaining graph' },
    S09: { inventory: 'CNCF input and graph observations' },
    S10: { inventory: 'Combined CNCF graph', remediation: 'Combined CNCF residual exposure' },
    S11: { classification: 'Scoped reachability', exact: 'Reference cut outcome', parity: 'Native/WASM decisions' },
    S12: { timing: 'Scaling and query timings' },
  },
  v2: {
    S13: { exact: 'Parser and VEX propagation', classification: 'Blind reachability', inventory: 'SBOM inventory and finding volumes' },
    S14: { remediation: 'Modeled containment and residual exposure' },
    S15: { classification: 'Cross-plane decision', inventory: 'Upstream smoke checks' },
    S16: { timing: 'Scale and completed-operation throughput', exact: 'Sequential/concurrent outcomes and rollback state' },
    S17: { inventory: 'Folded federation inventory', timing: 'Folded federation query' },
  },
  v3: {
    S18: { classification: 'Cross-cloud decisions', inventory: 'Upstream IaC parse observations' },
    S19: { classification: 'Call-graph decisions', inventory: 'Polyglot parse observations' },
    S20: { classification: 'Mesh policy decisions', remediation: 'Verified residual exposure and preserved dependencies', exact: 'Bridge sets and margins' },
    S21: { exact: 'Root cause and precursor attribution', timing: 'Temporal attribution timing' },
    S22: { exact: 'Ablation equivalence and rollback state', timing: 'Ablation, ceiling and federation timings', inventory: 'Folded fleet inventory', parity: 'Native/WASM BFS, cut and CVE equality' },
    S23: { classification: 'Guardrail decisions', exact: 'Margin bounds and collector/drift replay' },
  },
  enterprise: {
    'K8S-206': { classification: 'Equivalent scoped Kubernetes decisions' },
    'K8S-scale': { timing: 'Equivalent completed Kubernetes operations', inventory: 'Separate tool finding units' },
  },
  'enterprise-v2': {
    F1: { classification: 'Common reachability criterion', inventory: 'Finding volume by unit' },
    F2: { remediation: 'Equivalent containment task' },
    F3: { classification: 'Common workflow and cross-plane criteria' },
    F5: { timing: 'Equivalent completed pipeline operations' },
  },
  'enterprise-v3': {
    F4: { classification: 'Common IaC and pivot criteria', timing: 'Equivalent IaC operations' },
    F6: { classification: 'Common call-graph criterion', inventory: 'Disjoint alert funnel denominators' },
    F7: { classification: 'Common mesh criterion', remediation: 'Verified plan and dependencies', exact: 'Bridge and margin references' },
    F8: { exact: 'Root cause attribution', timing: 'Equivalent temporal attribution operations' },
    F9: { classification: 'Common identity and guardrail criterion', exact: 'Collector replay and margin references' },
  },
  conformance: {
    Cyclonus: { classification: 'Known allow and deny decisions' },
    Datadog: { exact: 'Specific reference outcomes' },
    'k8s.io': { inventory: 'Per-file parser status' },
    'Cilium-Istio': { exact: 'Pinned policy oracle outcomes' },
    'live-AWS': { classification: 'Matched simulator decisions' },
    'live-Kubernetes': { classification: 'Matched authorization decisions' },
    'live-Istio': { exact: 'Matched analyzer outcomes' },
    'live-Cilium': { exact: 'Matched datapath outcomes' },
  },
};

export function tasksFor(scope) {
  if (!Object.hasOwn(scopes, scope)) throw new Error(`Unknown benchmark scope: ${scope}`);
  return Object.entries(scopes[scope]).flatMap(([group, tasks]) =>
    Object.entries(tasks).map(([type, name]) => ({ id: group + '.' + type, group, type, name })));
}

export const benchmarkScopes = Object.keys(scopes);
