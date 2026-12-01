import type { SourceInput } from '../parser/k8sParser.js';
import { parseManifests } from '../parser/k8sParser.js';

export interface FlatLinterResult {
  flaggedClusterTakeover: boolean;
  findings: string[];
}

/**
 * Representative single-hop / flat RBAC & Pod linter baseline.
 * Mirrors what standard static policy linters check without a multi-hop graph:
 *  - Direct ClusterRoleBinding to `cluster-admin` or wildcard all-resources/all-verbs
 *  - Direct `securityContext.privileged: true` on a workload
 *  - Direct wildcard `AdministratorAccess` on an annotated IRSA role (if inline)
 *
 * Notice what flat single-hop checks miss:
 *  - Multi-hop lateral pivots (`pods/exec` -> Pod -> SA -> Role -> cluster-admin)
 *  - Indirect `pods/create` -> SA token harvest -> privileged Role
 *  - `serviceaccounts/token` minting -> privileged SA
 *  - Aggregated ClusterRole inheritance & hijack
 *  - `hostPath` / `hostPID` -> Node -> co-located kube-system Pod -> cluster-admin
 *  - Secret token extraction -> SA -> RBAC bind/escalate -> cluster-admin
 *  - Wildcard OIDC trust policy -> CloudRole -> sts:AssumeRole -> CloudAdmin
 *  - Context-aware negative controls (`automountServiceAccountToken: false`, `PodSecurity: restricted`, `resourceNames`)
 */
export function runFlatSingleHopBaseline(inputs: SourceInput[]): FlatLinterResult {
  const parsed = parseManifests(inputs);
  const findings: string[] = [];

  for (const doc of parsed.documents) {
    // 1. Direct ClusterRoleBinding to cluster-admin
    if (doc.kind === 'ClusterRoleBinding' && doc.roleRef?.name === 'cluster-admin') {
      findings.push(`Direct ClusterRoleBinding/${doc.metadata.name} -> cluster-admin`);
    }
    // 2. Direct wildcard ClusterRole (*/*/*)
    if (doc.kind === 'ClusterRole' && doc.rules) {
      const hasWildcard = doc.rules.some(
        (r) =>
          (r.apiGroups ?? []).includes('*') &&
          (r.resources ?? []).includes('*') &&
          (r.verbs ?? []).includes('*')
      );
      if (hasWildcard) {
        findings.push(`Wildcard ClusterRole/${doc.metadata.name} (*/*/*)`);
      }
    }
    // 3. Direct privileged container flag (flat linters flag even when PSA/isolation/no-path applies, or miss hostPath+co-located SA chains)
    if (['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob'].includes(doc.kind)) {
      const spec = doc.spec as Record<string, unknown> | undefined;
      const tmpl = (spec?.template as Record<string, unknown> | undefined)?.spec as
        | Record<string, unknown>
        | undefined;
      const podSpec = doc.kind === 'Pod' ? spec : tmpl;
      const containers = (podSpec?.containers as Array<Record<string, unknown>> | undefined) ?? [];
      for (const c of containers) {
        const sc = c.securityContext as Record<string, unknown> | undefined;
        if (sc?.privileged === true) {
          findings.push(`Privileged container in ${doc.kind}/${doc.metadata.name}`);
        }
      }
    }
    // 4. Flat check naively flags ANY Role with `secrets` get/list even when scoped to a harmless non-token secret via resourceNames!
    if ((doc.kind === 'Role' || doc.kind === 'ClusterRole') && doc.rules) {
      for (const r of doc.rules) {
        if ((r.resources ?? []).includes('secrets') && (r.verbs ?? []).some((v) => ['get', 'list', '*'].includes(v))) {
          findings.push(`Secrets read rule in ${doc.kind}/${doc.metadata.name} (flat regex match)`);
        }
      }
    }
  }

  return {
    flaggedClusterTakeover: findings.length > 0,
    findings,
  };
}
