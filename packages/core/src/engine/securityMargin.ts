import { CYPHER_QUERIES } from '../cypher/queries.js';
import type {
  AttackPath,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  LatentGuardEdge,
  LatentGuardKind,
  RelateDriver,
  SecurityMarginReport,
} from '../model/types.js';
import type { ParsedDocument } from '../parser/k8sParser.js';

const INF = 0x3fffffff;

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function selectorMatchesLabels(
  selector: Record<string, unknown> | undefined,
  labels: Record<string, string>
): boolean {
  if (!selector) return true;
  const matchLabels = asRec(selector.matchLabels);
  if (matchLabels) {
    for (const [k, v] of Object.entries(matchLabels)) {
      if (labels[k] !== String(v)) return false;
    }
  }
  const matchExprs = asArr(selector.matchExpressions);
  for (const raw of matchExprs) {
    const expr = asRec(raw);
    if (!expr || !expr.key) continue;
    const key = String(expr.key);
    const op = String(expr.operator ?? 'In');
    const vals = asArr(expr.values).map(String);
    const actual = labels[key];
    if (op === 'In' && (!actual || !vals.includes(actual))) return false;
    if (op === 'NotIn' && actual && vals.includes(actual)) return false;
    if (op === 'Exists' && actual === undefined) return false;
    if (op === 'DoesNotExist' && actual !== undefined) return false;
  }
  return true;
}

function extractDocPodSpec(doc: ParsedDocument): {
  podSpec?: Record<string, unknown>;
  podLabels: Record<string, string>;
} {
  const spec = asRec(doc.spec);
  if (!spec) return { podLabels: doc.metadata.labels ?? {} };
  if (doc.kind === 'Pod') {
    return { podSpec: spec, podLabels: doc.metadata.labels ?? {} };
  }
  if (doc.kind === 'CronJob') {
    const jt = asRec(spec.jobTemplate);
    const jSpec = asRec(jt?.spec);
    const tmpl = asRec(jSpec?.template);
    const tmplMeta = asRec(tmpl?.metadata);
    return {
      podSpec: asRec(tmpl?.spec),
      podLabels: {
        ...(doc.metadata.labels ?? {}),
        ...((asRec(tmplMeta?.labels) as Record<string, string>) ?? {}),
      },
    };
  }
  const tmpl = asRec(spec.template);
  const tmplMeta = asRec(tmpl?.metadata);
  return {
    podSpec: asRec(tmpl?.spec),
    podLabels: {
      ...(doc.metadata.labels ?? {}),
      ...((asRec(tmplMeta?.labels) as Record<string, string>) ?? {}),
    },
  };
}

/**
 * Extracts active defense-in-depth controls ("latent guards") across all 10
 * canonical `LatentGuardKind` controls from a `CompiledGraph` and optional
 * parsed Kubernetes/Cloud manifests.
 *
 * Each emitted `LatentGuardEdge(u -> v)` represents a security boundary that is
 * CURRENTLY blocking an escalation edge `u -> v` (weight = 1 in the augmented
 * Security Margin graph). Removing or weakening that single guard flips its
 * weight from `1 -> 0`.
 */
export function extractLatentGuards(
  compiled: CompiledGraph,
  parsedDocs?: ParsedDocument[]
): LatentGuardEdge[] {
  const nodeMap = new Map<string, GraphNode>();
  const workloads: GraphNode[] = [];
  const serviceAccounts: GraphNode[] = [];
  const roles: GraphNode[] = [];
  const cloudRoles: GraphNode[] = [];
  const workerNodes: GraphNode[] = [];
  const tierZeroIds = new Set<string>();

  for (const n of compiled.nodes) {
    nodeMap.set(n.id, n);
    if (n.label === 'Workload') workloads.push(n);
    else if (n.label === 'Principal' && n.kind === 'ServiceAccount') serviceAccounts.push(n);
    else if (n.label === 'Role') roles.push(n);
    else if (n.label === 'CloudRole') cloudRoles.push(n);
    else if (n.label === 'Node') workerNodes.push(n);
    if (n.tierZero) tierZeroIds.add(n.id);
  }

  const liveEdgePairs = new Set<string>();
  const liveEdgeKindsByPair = new Map<string, Set<string>>();
  for (const e of compiled.edges) {
    const pairKey = `${e.from}=>${e.to}`;
    liveEdgePairs.add(pairKey);
    let set = liveEdgeKindsByPair.get(pairKey);
    if (!set) {
      set = new Set<string>();
      liveEdgeKindsByPair.set(pairKey, set);
    }
    set.add(e.kind);
  }

  const defaultNodeId =
    workerNodes[0]?.id ?? (tierZeroIds.has('tz:node-root') ? 'tz:node-root' : undefined);
  const secretsTzId = nodeMap.has('tz:cluster-secrets')
    ? 'tz:cluster-secrets'
    : nodeMap.has('tz:cluster-admin')
      ? 'tz:cluster-admin'
      : undefined;

  const guards: LatentGuardEdge[] = [];
  const seenGuardKeys = new Set<string>();
  const seenGuardIds = new Set<string>();

  const emitGuard = (g: Omit<LatentGuardEdge, 'id'> & { id?: string }): void => {
    if (!g.from || !g.to || g.from === g.to) return;
    // Skip guards where a live 0-weight edge already bridges the exact same (from -> to)
    if (liveEdgePairs.has(`${g.from}=>${g.to}`)) return;
    if (g.id && seenGuardIds.has(g.id)) return;
    const dedupKey = `${g.guardKind}|${g.from}|${g.to}|${g.resourceRef}`;
    if (seenGuardKeys.has(dedupKey)) return;
    seenGuardKeys.add(dedupKey);
    const finalId = g.id ?? `guard:${g.guardKind.toLowerCase()}:${guards.length + 1}`;
    seenGuardIds.add(finalId);
    guards.push({
      id: finalId,
      from: g.from,
      to: g.to,
      guardKind: g.guardKind,
      resourceRef: g.resourceRef,
      description: g.description,
      sourceFile: g.sourceFile,
      sourceLine: g.sourceLine,
    });
  };

  // Index optional ParsedDocuments for deeper manifest-level guard extraction
  const psaRestrictedNamespaces = new Map<string, ParsedDocument>();
  const netpolDocsByNs = new Map<string, ParsedDocument[]>();
  const workloadLabelsById = new Map<string, Record<string, string>>();
  const workloadDocsById = new Map<string, ParsedDocument>();
  const publicExposedWorkloads = new Set<string>();
  const scopedSecretRoles = new Map<string, ParsedDocument>();
  const pinnedIrsaCloudRoles = new Map<string, ParsedDocument>();
  const pinnedWifCloudRoles = new Map<string, ParsedDocument>();
  const istioStrictNamespaces = new Set<string>();
  const ciliumDenyNamespaces = new Set<string>();

  if (parsedDocs && parsedDocs.length > 0) {
    const servicesByNs = new Map<string, ParsedDocument[]>();
    const ingressesByNs = new Map<string, ParsedDocument[]>();

    for (const doc of parsedDocs) {
      const ns = doc.metadata.namespace || 'default';
      if (doc.kind === 'Namespace') {
        const enforce = doc.metadata.labels?.['pod-security.kubernetes.io/enforce'];
        if (enforce === 'restricted' || enforce === 'baseline') {
          psaRestrictedNamespaces.set(doc.metadata.name, doc);
        }
      } else if (doc.kind === 'NetworkPolicy') {
        let list = netpolDocsByNs.get(ns);
        if (!list) {
          list = [];
          netpolDocsByNs.set(ns, list);
        }
        list.push(doc);
      } else if (doc.kind === 'Service') {
        let list = servicesByNs.get(ns);
        if (!list) {
          list = [];
          servicesByNs.set(ns, list);
        }
        list.push(doc);
      } else if (doc.kind === 'Ingress' || doc.kind === 'HTTPRoute' || doc.kind === 'VirtualService') {
        let list = ingressesByNs.get(ns);
        if (!list) {
          list = [];
          ingressesByNs.set(ns, list);
        }
        list.push(doc);
      } else if (doc.kind === 'Role' || doc.kind === 'ClusterRole') {
        const rules = asArr(doc.rules);
        const hasScopedSecrets = rules.some((raw) => {
          const r = asRec(raw);
          if (!r) return false;
          const resources = asArr(r.resources).map(String);
          const verbs = asArr(r.verbs).map(String);
          const resourceNames = asArr(r.resourceNames).map(String);
          const hitsSecrets = resources.includes('secrets') || resources.includes('*');
          const hitsRead =
            verbs.includes('get') ||
            verbs.includes('list') ||
            verbs.includes('watch') ||
            verbs.includes('*');
          return hitsSecrets && hitsRead && resourceNames.length > 0;
        });
        if (hasScopedSecrets) {
          const rid =
            doc.kind === 'ClusterRole'
              ? `role:cluster/${doc.metadata.name}`
              : `role:${ns}/${doc.metadata.name}`;
          scopedSecretRoles.set(rid, doc);
        }
      } else if (doc.kind === 'CloudIAMRole') {
        const spec = asRec(doc.spec);
        const arn = String(spec?.arn ?? doc.metadata.annotations?.['kubecut.io/arn'] ?? doc.metadata.name);
        const cid = nodeMap.has(`cloud:${arn}`) ? `cloud:${arn}` : `cloud:${doc.metadata.name}`;
        const trust = asRec(spec?.trustPolicy) ?? asRec(spec?.assumeRolePolicyDocument);
        const statements = asArr(trust?.Statement ?? trust?.statements);
        for (const rawStmt of statements) {
          const st = asRec(rawStmt);
          if (!st) continue;
          const cond = asRec(st.Condition ?? st.condition);
          const eq = asRec(cond?.StringEquals);
          if (eq) {
            const subKey = Object.keys(eq).find((k) => k.endsWith(':sub') || k === 'sub');
            if (subKey) {
              const subVal = String(eq[subKey] ?? '');
              if (subVal && !subVal.includes('*')) {
                if (subVal.startsWith('system:serviceaccount:')) {
                  pinnedIrsaCloudRoles.set(cid, doc);
                } else if (subVal.startsWith('repo:') || subVal.includes('ref:refs/heads/')) {
                  pinnedWifCloudRoles.set(cid, doc);
                }
              }
            }
          }
        }
      } else if (doc.kind === 'PeerAuthentication') {
        const mtls = asRec(asRec(doc.spec)?.mtls);
        if (String(mtls?.mode ?? '').toUpperCase() === 'STRICT') {
          istioStrictNamespaces.add(ns);
        }
      } else if (doc.kind === 'CiliumNetworkPolicy' || doc.kind === 'CiliumClusterwideNetworkPolicy') {
        ciliumDenyNamespaces.add(doc.kind === 'CiliumClusterwideNetworkPolicy' ? '*' : ns);
      } else if (
        doc.kind === 'Pod' ||
        doc.kind === 'Deployment' ||
        doc.kind === 'DaemonSet' ||
        doc.kind === 'StatefulSet' ||
        doc.kind === 'Job' ||
        doc.kind === 'CronJob'
      ) {
        const wid = `wl:${ns}/${doc.kind.toLowerCase()}/${doc.metadata.name}`;
        const { podLabels } = extractDocPodSpec(doc);
        workloadLabelsById.set(wid, podLabels);
        workloadDocsById.set(wid, doc);
      }
    }

    // Identify workloads targeted by external Services/Ingresses (so NetPol/Mesh guards connect entry:internet -> wl)
    for (const wl of workloads) {
      const labels = workloadLabelsById.get(wl.id) ?? {};
      const nsServices = servicesByNs.get(wl.namespace) ?? [];
      for (const svc of nsServices) {
        const spec = asRec(svc.spec);
        const svcType = String(spec?.type ?? 'ClusterIP');
        const sel = asRec(spec?.selector);
        const matches =
          sel &&
          Object.keys(sel).length > 0 &&
          Object.entries(sel).every(([k, v]) => labels[k] === String(v));
        if (matches && (svcType === 'LoadBalancer' || svcType === 'NodePort')) {
          publicExposedWorkloads.add(wl.id);
        }
      }
      if ((ingressesByNs.get(wl.namespace)?.length ?? 0) > 0) {
        publicExposedWorkloads.add(wl.id);
      }
    }
  }

  // 1. AUTOMOUNT_FALSE — Workload -> ServiceAccount blocked by automountServiceAccountToken: false
  for (const wl of workloads) {
    const saName = typeof wl.metadata.serviceAccount === 'string' ? wl.metadata.serviceAccount : 'default';
    const saId = `sa:${wl.namespace}/${saName}`;
    const saNode = nodeMap.get(saId);
    if (!saNode) continue;

    const wlAutomountFalse = wl.metadata.automountToken === false;
    const saAutomountFalse = saNode.metadata.automountServiceAccountToken === false;
    if (wlAutomountFalse || saAutomountFalse) {
      emitGuard({
        from: wl.id,
        to: saId,
        guardKind: 'AUTOMOUNT_FALSE',
        resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
        description: `automountServiceAccountToken: false blocks ${wl.namespace}/${wl.name} from mounting ${saNode.name} JWT`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
      });
    }
  }

  // 2. NETPOL_DEFAULT_DENY — NetworkPolicy blocking external ingress (entry:internet -> wl)
  for (const wl of workloads) {
    const metaDeny =
      wl.metadata.netpolDefaultDeny === true ||
      wl.metadata.hasDefaultDenyNetPol === true ||
      wl.metadata.webhookPort8443Isolated === true;

    let docNetpol: ParsedDocument | undefined;
    const nsNetpols = netpolDocsByNs.get(wl.namespace) ?? [];
    const wlLabels = workloadLabelsById.get(wl.id) ?? {};
    for (const np of nsNetpols) {
      const spec = asRec(np.spec);
      const podSel = asRec(spec?.podSelector);
      const policyTypes = asArr(spec?.policyTypes).map(String);
      const hasIngressType = policyTypes.length === 0 || policyTypes.includes('Ingress');
      const ingressRules = asArr(spec?.ingress);
      const isRestrictive =
        hasIngressType &&
        (ingressRules.length === 0 ||
          !ingressRules.some((r) => {
            const rr = asRec(r);
            return rr && Object.keys(rr).length === 0;
          }));
      if (isRestrictive && selectorMatchesLabels(podSel, wlLabels)) {
        docNetpol = np;
        break;
      }
    }

    if (
      metaDeny ||
      (docNetpol &&
        (wl.metadata.hasPublicIngress === true ||
          publicExposedWorkloads.has(wl.id) ||
          nodeMap.has('entry:internet')))
    ) {
      const fromId =
        typeof wl.metadata.netpolGuardFrom === 'string'
          ? wl.metadata.netpolGuardFrom
          : 'entry:internet';
      emitGuard({
        from: fromId,
        to: wl.id,
        guardKind: 'NETPOL_DEFAULT_DENY',
        resourceRef: docNetpol
          ? `NetworkPolicy/${wl.namespace}/${docNetpol.metadata.name}`
          : `NetworkPolicy/${wl.namespace}/default-deny`,
        description: `NetworkPolicy default-deny isolates ingress into ${wl.namespace}/${wl.name}`,
        sourceFile: docNetpol?.__sourceFile ?? wl.sourceFile,
        sourceLine: docNetpol?.__sourceLine ?? wl.sourceLine,
      });
    }
  }

  // 3. PSA_RESTRICTED — Pod Security Admission restricted namespace blocking privileged pod-create escape
  const psaNamespacesFromMeta = new Set<string>(psaRestrictedNamespaces.keys());
  for (const n of compiled.nodes) {
    if (n.metadata.psaRestricted === true || n.metadata.psaEnforce === 'restricted') {
      psaNamespacesFromMeta.add(n.namespace);
    }
  }

  if (psaNamespacesFromMeta.size > 0 && defaultNodeId) {
    // Check Role nodes with pod-create pivot or metadata flag in PSA-restricted namespaces
    const rolesWithPodCreate = new Set<string>();
    for (const e of compiled.edges) {
      if (e.kind === 'POD_CREATE_SA_PIVOT' || e.kind === 'WORKLOAD_CONTROLLER_PATCH') {
        rolesWithPodCreate.add(e.from);
      }
    }
    for (const r of roles) {
      const psaHit =
        psaNamespacesFromMeta.has(r.namespace) &&
        (r.metadata.canCreatePods === true ||
          r.metadata.psaRestricted === true ||
          rolesWithPodCreate.has(r.id));
      if (psaHit) {
        const nsDoc = psaRestrictedNamespaces.get(r.namespace);
        emitGuard({
          from: r.id,
          to: defaultNodeId,
          guardKind: 'PSA_RESTRICTED',
          resourceRef: `Namespace/${r.namespace}`,
          description: `Pod Security Admission (restricted) on namespace ${r.namespace} blocks privileged pod creation from ${r.name}`,
          sourceFile: nsDoc?.__sourceFile ?? r.sourceFile,
          sourceLine: nsDoc?.__sourceLine ?? r.sourceLine,
        });
      }
    }
    // Also check workloads explicitly tagged with psaRestricted (blocking privileged pod spec admission)
    for (const wl of workloads) {
      if (wl.metadata.psaRestricted === true) {
        const nsDoc = psaRestrictedNamespaces.get(wl.namespace);
        emitGuard({
          from: wl.id,
          to: typeof wl.metadata.psaTargetNodeId === 'string' ? wl.metadata.psaTargetNodeId : defaultNodeId,
          guardKind: 'PSA_RESTRICTED',
          resourceRef: `Namespace/${wl.namespace}`,
          description: `Pod Security Admission (restricted) on namespace ${wl.namespace} blocks privileged escape from ${wl.name}`,
          sourceFile: nsDoc?.__sourceFile ?? wl.sourceFile,
          sourceLine: nsDoc?.__sourceLine ?? wl.sourceLine,
        });
      }
    }
  }

  // 4. RBAC_SCOPED — Role/ClusterRole secret access constrained via resourceNames or namespace scope
  if (secretsTzId) {
    for (const r of roles) {
      const scopedDoc = scopedSecretRoles.get(r.id);
      const metaScoped = r.metadata.rbacScoped === true || r.metadata.scopedSecretAccess === true;
      if (scopedDoc || metaScoped) {
        const target =
          typeof r.metadata.rbacScopedTarget === 'string' ? r.metadata.rbacScopedTarget : secretsTzId;
        emitGuard({
          from: r.id,
          to: target,
          guardKind: 'RBAC_SCOPED',
          resourceRef: `${r.kind}/${r.namespace}/${r.name}`,
          description: `RBAC resourceNames scoping on ${r.name} prevents cluster-wide Secret exfiltration`,
          sourceFile: scopedDoc?.__sourceFile ?? r.sourceFile,
          sourceLine: scopedDoc?.__sourceLine ?? r.sourceLine,
        });
      }
    }
  }

  // 5. IRSA_SUB_PIN — Cloud IAM trust policy pinned to a specific ServiceAccount sub (blocking wildcard assume)
  for (const cr of cloudRoles) {
    const pinnedDoc = pinnedIrsaCloudRoles.get(cr.id);
    const metaPinned = cr.metadata.irsaSubPinned === true || cr.metadata.oidcSubPinned === true;
    if (!pinnedDoc && !metaPinned) continue;

    const explicitFrom = typeof cr.metadata.irsaGuardFrom === 'string' ? cr.metadata.irsaGuardFrom : undefined;
    if (explicitFrom) {
      emitGuard({
        from: explicitFrom,
        to: cr.id,
        guardKind: 'IRSA_SUB_PIN',
        resourceRef: `CloudIAMRole/${cr.name}`,
        description: `IRSA StringEquals :sub pin on ${cr.name} blocks unauthorized ServiceAccount role assumption`,
        sourceFile: pinnedDoc?.__sourceFile ?? cr.sourceFile,
        sourceLine: pinnedDoc?.__sourceLine ?? cr.sourceLine,
      });
    } else {
      // Any ServiceAccount not already having a live edge to cr is guarded by the OIDC :sub pin
      for (const sa of serviceAccounts) {
        if (!liveEdgePairs.has(`${sa.id}=>${cr.id}`)) {
          emitGuard({
            from: sa.id,
            to: cr.id,
            guardKind: 'IRSA_SUB_PIN',
            resourceRef: `CloudIAMRole/${cr.name}`,
            description: `IRSA StringEquals :sub pin on ${cr.name} blocks ${sa.namespace}/${sa.name} from assuming cloud role`,
            sourceFile: pinnedDoc?.__sourceFile ?? cr.sourceFile,
            sourceLine: pinnedDoc?.__sourceLine ?? cr.sourceLine,
          });
        }
      }
    }
  }

  // 6. WIF_CONDITION_PIN — GCP WIF / Azure FIC / GitHub OIDC branch or environment condition pin
  for (const cr of cloudRoles) {
    const pinnedDoc = pinnedWifCloudRoles.get(cr.id);
    const metaPinned =
      cr.metadata.wifConditionPinned === true || cr.metadata.oidcBranchPinned === true;
    if (!pinnedDoc && !metaPinned) continue;

    const fromCandidates: string[] = [];
    if (typeof cr.metadata.wifGuardFrom === 'string') {
      fromCandidates.push(cr.metadata.wifGuardFrom);
    } else {
      for (const n of compiled.nodes) {
        if (n.label === 'CodeRepo' || n.label === 'Pipeline' || n.id === 'entry:internet') {
          fromCandidates.push(n.id);
        }
      }
      if (fromCandidates.length === 0) {
        for (const sa of serviceAccounts) fromCandidates.push(sa.id);
      }
    }
    for (const fromId of fromCandidates) {
      emitGuard({
        from: fromId,
        to: cr.id,
        guardKind: 'WIF_CONDITION_PIN',
        resourceRef: `WIF/${cr.name}`,
        description: `Workload Identity Federation branch/environment condition on ${cr.name} blocks untrusted OIDC federation`,
        sourceFile: pinnedDoc?.__sourceFile ?? cr.sourceFile,
        sourceLine: pinnedDoc?.__sourceLine ?? cr.sourceLine,
      });
    }
  }

  // 7. ISTIO_STRICT_AUTHZ — Istio STRICT mTLS + AuthorizationPolicy blocking unauthenticated / external access
  const meshPostures = compiled.meshPostures ?? {};
  for (const wl of workloads) {
    const posture = meshPostures[wl.id];
    const istioGuarded =
      (posture &&
        posture.mtlsMode === 'STRICT' &&
        (posture.istioAuthzEnforced || posture.istioExternalDenied)) ||
      wl.metadata.istioStrictAuthz === true ||
      istioStrictNamespaces.has(wl.namespace);

    if (istioGuarded) {
      const fromId =
        typeof wl.metadata.istioGuardFrom === 'string'
          ? wl.metadata.istioGuardFrom
          : 'entry:internet';
      emitGuard({
        from: fromId,
        to: wl.id,
        guardKind: 'ISTIO_STRICT_AUTHZ',
        resourceRef: `AuthorizationPolicy/${wl.namespace}/${wl.name}`,
        description: `Istio STRICT mTLS + AuthorizationPolicy blocks unauthorized traffic to ${wl.namespace}/${wl.name}`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
      });
    }
  }

  // 8. CILIUM_L7_DENY — Cilium L3/L4/L7 ingress default-deny or IMDS egress block
  for (const wl of workloads) {
    const posture = meshPostures[wl.id];
    const ciliumIngressGuarded =
      Boolean(posture && (posture.ciliumIngressDefaultDeny || posture.ciliumWorldDenied)) ||
      wl.metadata.ciliumL7Deny === true ||
      ciliumDenyNamespaces.has(wl.namespace) ||
      ciliumDenyNamespaces.has('*');

    if (ciliumIngressGuarded) {
      const fromId =
        typeof wl.metadata.ciliumGuardFrom === 'string'
          ? wl.metadata.ciliumGuardFrom
          : 'entry:internet';
      emitGuard({
        from: fromId,
        to: wl.id,
        guardKind: 'CILIUM_L7_DENY',
        resourceRef: `CiliumNetworkPolicy/${wl.namespace}/${wl.name}`,
        description: `Cilium L7/world deny policy isolates ${wl.namespace}/${wl.name} from untrusted ingress`,
        sourceFile: wl.sourceFile,
        sourceLine: wl.sourceLine,
      });
    }

    if (posture?.ciliumImdsEgressBlocked) {
      const targetCloudOrNode = cloudRoles[0]?.id ?? defaultNodeId;
      if (targetCloudOrNode) {
        emitGuard({
          from: wl.id,
          to: targetCloudOrNode,
          guardKind: 'CILIUM_L7_DENY',
          resourceRef: `CiliumNetworkPolicy/${wl.namespace}/block-imds`,
          description: `Cilium egress deny blocks ${wl.namespace}/${wl.name} from reaching 169.254.169.254 IMDS`,
          sourceFile: wl.sourceFile,
          sourceLine: wl.sourceLine,
        });
      }
    }
  }

  // 9. SECCOMP_RUNTIME_DEFAULT — Hardened container securityContext blocking kernel container escape
  if (defaultNodeId) {
    for (const wl of workloads) {
      let hardenedFromDoc = false;
      const doc = workloadDocsById.get(wl.id);
      if (doc) {
        const { podSpec } = extractDocPodSpec(doc);
        const containers = asArr(podSpec?.containers).map(asRec).filter(Boolean) as Array<
          Record<string, unknown>
        >;
        const podSC = asRec(podSpec?.securityContext);
        const podSeccomp = String(asRec(podSC?.seccompProfile)?.type ?? '');
        if (containers.length > 0) {
          hardenedFromDoc = containers.every((c) => {
            const sc = asRec(c.securityContext);
            if (sc?.privileged === true) return false;
            const seccomp = String(asRec(sc?.seccompProfile)?.type ?? '') || podSeccomp;
            const seccompOk = seccomp === 'RuntimeDefault' || seccomp === 'Localhost';
            const drops = asArr(asRec(sc?.capabilities)?.drop).map((d) =>
              String(d).toUpperCase().replace(/^CAP_/, '')
            );
            const nonRoot =
              sc?.runAsNonRoot === true ||
              podSC?.runAsNonRoot === true ||
              (typeof sc?.runAsUser === 'number' && sc.runAsUser > 0);
            return seccompOk && drops.includes('ALL') && nonRoot;
          });
        }
      }

      const metaHardened =
        wl.metadata.seccompRuntimeDefault === true || wl.metadata.seccompHardened === true;
      if (hardenedFromDoc || metaHardened) {
        const targetNode =
          typeof wl.metadata.seccompTargetNodeId === 'string'
            ? wl.metadata.seccompTargetNodeId
            : defaultNodeId;
        emitGuard({
          from: wl.id,
          to: targetNode,
          guardKind: 'SECCOMP_RUNTIME_DEFAULT',
          resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
          description: `Seccomp RuntimeDefault + drop ALL + runAsNonRoot hardens ${wl.namespace}/${wl.name} against host escape`,
          sourceFile: wl.sourceFile,
          sourceLine: wl.sourceLine,
        });
      }
    }
  }

  // 10. IMDSV2_HOP_1 — IMDSv2 hop-limit=1 blocking pod-to-instance-profile metadata theft
  const imdsTarget = cloudRoles[0]?.id ?? defaultNodeId;
  if (imdsTarget) {
    for (const wl of workloads) {
      const doc = workloadDocsById.get(wl.id);
      const docImds = doc?.metadata.annotations?.['kubecut.io/imdsv2-hop-limit-1'] === 'true';
      const metaImds = wl.metadata.imdsv2HopLimit1 === true;
      if (docImds || metaImds) {
        const target =
          typeof wl.metadata.imdsTargetId === 'string' ? wl.metadata.imdsTargetId : imdsTarget;
        emitGuard({
          from: wl.id,
          to: target,
          guardKind: 'IMDSV2_HOP_1',
          resourceRef: `${wl.kind}/${wl.namespace}/${wl.name}`,
          description: `IMDSv2 hop-limit=1 prevents container ${wl.namespace}/${wl.name} from stealing node cloud credentials`,
          sourceFile: wl.sourceFile,
          sourceLine: wl.sourceLine,
        });
      }
    }
  }

  // 11-15. KubeCut v3.1 Enterprise IdP (FIDO2 MFA, Entra PIM Approval) & Cloud Policy Guardrails (SCP, Boundary, GCP Deny)
  for (const idpGuard of compiled.idpGuardrailSummary?.latentGuardsAdded ?? []) {
    emitGuard(idpGuard);
  }

  return guards;
}

function resolveResilienceGrade(
  clusterMargin: number,
  activePaths: AttackPath[]
): string {
  if (clusterMargin === 0) {
    const hasToxic = activePaths.some(
      (p) => p.isToxicCombination || p.entryId === 'entry:internet'
    );
    if (hasToxic) return 'F';
    if (activePaths.length >= 10) return 'D';
    if (activePaths.length >= 3) return 'C';
    return 'B';
  }
  if (clusterMargin === 1) return 'A-';
  if (clusterMargin === 2) return 'A';
  return 'A+';
}

/**
 * Exact O(V + E_live + E_guard) Reverse Multi-Source 0-1 Deque BFS Security Margin (M*)
 * and 1-Edge Latent Fragility analyzer.
 *
 * - `clusterMargin = 0`: Active Tier-Zero attack path exists right now.
 * - `clusterMargin = 1`: 0 live paths, but a single guard failure opens a Tier-Zero breach (`A-`).
 * - `clusterMargin = 2`: At least 2 independent defense-in-depth guards protect every path (`A`).
 * - `clusterMargin >= 3` or `Infinity`: 3+ independent guard layers or structurally isolated (`A+`).
 */
export function analyzeSecurityMargin(
  compiled: CompiledGraph,
  activePaths: AttackPath[],
  latentGuards?: LatentGuardEdge[],
  parsedDocs?: ParsedDocument[]
): SecurityMarginReport {
  const start = performance.now();
  const guards = latentGuards ?? extractLatentGuards(compiled, parsedDocs);

  // 1. Densify vertices 0..V-1
  const idList: string[] = [];
  const idToIdx = new Map<string, number>();
  const ensureId = (id: string): number => {
    let idx = idToIdx.get(id);
    if (idx === undefined) {
      idx = idList.length;
      idList.push(id);
      idToIdx.set(id, idx);
    }
    return idx;
  };

  const entryIds = new Set<string>();
  const workloadEntryIds = new Set<string>();
  const tierZeroIndices: number[] = [];
  const tierZeroIds: string[] = [];

  for (const n of compiled.nodes) {
    const idx = ensureId(n.id);
    if (n.isEntryPoint) {
      entryIds.add(n.id);
      if (n.label === 'Workload' || n.label === 'EntryPoint' || n.label === 'CodeRepo' || n.label === 'Pipeline') {
        workloadEntryIds.add(n.id);
      }
    }
    if (n.tierZero) {
      tierZeroIndices.push(idx);
      tierZeroIds.push(n.id);
    }
  }

  for (const e of compiled.edges) {
    ensureId(e.from);
    ensureId(e.to);
  }
  for (const g of guards) {
    ensureId(g.from);
    ensureId(g.to);
    // If a guard originates at canonical external entry footholds, treat it as an entry foothold
    if (g.from === 'entry:internet' || g.from === 'entry:phishing-or-cred-stuffing') {
      entryIds.add(g.from);
      workloadEntryIds.add(g.from);
    }
  }
  for (const p of activePaths) {
    ensureId(p.entryId);
    ensureId(p.targetId);
    entryIds.add(p.entryId);
    workloadEntryIds.add(p.entryId);
  }

  const numV = idList.length;
  const numLive = compiled.edges.length;
  const numGuards = guards.length;

  // Build reverse CSR for live edges (w = 0) and reverse CSR for guard edges (w = 1)
  const revLiveDeg = new Int32Array(numV);
  const liveU = new Int32Array(numLive);
  const liveV = new Int32Array(numLive);
  for (let i = 0; i < numLive; i++) {
    const u = idToIdx.get(compiled.edges[i].from)!;
    const v = idToIdx.get(compiled.edges[i].to)!;
    liveU[i] = u;
    liveV[i] = v;
    revLiveDeg[v]++;
  }
  const revLiveHead = new Int32Array(numV + 1);
  for (let v = 0; v < numV; v++) revLiveHead[v + 1] = revLiveHead[v] + revLiveDeg[v];
  const revLiveFrom = new Int32Array(numLive);
  const revLiveCur = new Int32Array(revLiveHead);
  for (let i = 0; i < numLive; i++) {
    revLiveFrom[revLiveCur[liveV[i]]++] = liveU[i];
  }

  const revGuardDeg = new Int32Array(numV);
  const guardU = new Int32Array(numGuards);
  const guardV = new Int32Array(numGuards);
  for (let i = 0; i < numGuards; i++) {
    const u = idToIdx.get(guards[i].from)!;
    const v = idToIdx.get(guards[i].to)!;
    guardU[i] = u;
    guardV[i] = v;
    revGuardDeg[v]++;
  }
  const revGuardHead = new Int32Array(numV + 1);
  for (let v = 0; v < numV; v++) revGuardHead[v + 1] = revGuardHead[v] + revGuardDeg[v];
  const revGuardFrom = new Int32Array(numGuards);
  const revGuardCur = new Int32Array(revGuardHead);
  for (let i = 0; i < numGuards; i++) {
    revGuardFrom[revGuardCur[guardV[i]]++] = guardU[i];
  }

  // 2. Reverse Multi-Source 0-1 Deque BFS from all :TierZero sinks
  const dist = new Int32Array(numV);
  dist.fill(INF);
  const dqSize = Math.max(16, (numV + 2) * 4);
  const deque = new Int32Array(dqSize);
  let dqHead = Math.floor(dqSize / 2);
  let dqTail = dqHead;

  for (const tzIdx of tierZeroIndices) {
    if (dist[tzIdx] > 0) {
      dist[tzIdx] = 0;
      deque[dqTail++] = tzIdx;
    }
  }

  while (dqHead < dqTail) {
    const v = deque[dqHead++];
    const dv = dist[v];

    // 0-weight reverse live edges -> push front
    const lStart = revLiveHead[v];
    const lEnd = revLiveHead[v + 1];
    for (let e = lStart; e < lEnd; e++) {
      const u = revLiveFrom[e];
      if (dv < dist[u]) {
        dist[u] = dv;
        deque[--dqHead] = u;
      }
    }

    // 1-weight reverse guard edges -> push back
    const gStart = revGuardHead[v];
    const gEnd = revGuardHead[v + 1];
    const nextD = dv + 1;
    for (let e = gStart; e < gEnd; e++) {
      const u = revGuardFrom[e];
      if (nextD < dist[u]) {
        dist[u] = nextD;
        deque[dqTail++] = u;
      }
    }
  }

  // 3. Per-workload margins & cluster-wide M*
  const marginByWorkload: Record<string, number> = {};
  let minMargin = activePaths.length > 0 ? 0 : Infinity;

  for (const wid of workloadEntryIds) {
    const idx = idToIdx.get(wid);
    if (idx === undefined) continue;
    const d = dist[idx];
    const val = d >= INF ? Infinity : d;
    marginByWorkload[wid] = val;
    if (val < minMargin) minMargin = val;
  }

  for (const eid of entryIds) {
    const idx = idToIdx.get(eid);
    if (idx === undefined) continue;
    const d = dist[idx];
    const val = d >= INF ? Infinity : d;
    if (val < minMargin) minMargin = val;
  }

  // 4. Exact 1-Edge Latent Fragility Hotspot Detection
  //    For each TierZero target t (<= 5 on single-cluster graphs), compute live-only reverse reachability
  //    into a 32-bit bitmask `liveReachableTzMask[v]` (or Set fallback if > 30 targets).
  const useBitmask = tierZeroIndices.length <= 30;
  const liveTzMask = useBitmask ? new Int32Array(numV) : null;
  const liveTzSets: Array<Set<number>> | null = useBitmask
    ? null
    : Array.from({ length: numV }, () => new Set<number>());

  const bfsQueue = new Int32Array(Math.max(1, numV));
  const seenStamp = new Int32Array(numV);
  let stamp = 0;

  for (let ti = 0; ti < tierZeroIndices.length; ti++) {
    const tzIdx = tierZeroIndices[ti];
    stamp++;
    let qh = 0;
    let qt = 0;
    seenStamp[tzIdx] = stamp;
    bfsQueue[qt++] = tzIdx;
    const bit = useBitmask ? 1 << ti : 0;

    while (qh < qt) {
      const v = bfsQueue[qh++];
      if (liveTzMask) liveTzMask[v] |= bit;
      else liveTzSets![v].add(ti);

      const startE = revLiveHead[v];
      const endE = revLiveHead[v + 1];
      for (let e = startE; e < endE; e++) {
        const u = revLiveFrom[e];
        if (seenStamp[u] !== stamp) {
          seenStamp[u] = stamp;
          bfsQueue[qt++] = u;
        }
      }
    }
  }

  // Existing live (entry -> target) pairs (so we count only NEWLY unlocked pairs when a guard breaks)
  const existingLivePairs = new Set<string>();
  for (const p of activePaths) {
    existingLivePairs.add(`${p.entryId}=>${p.targetId}`);
  }
  const isEntryIdx = new Uint8Array(numV);
  for (const eid of entryIds) {
    const idx = idToIdx.get(eid);
    if (idx !== undefined) {
      isEntryIdx[idx] = 1;
      // Also record live pairs directly from liveTzMask in case activePaths was empty/partial
      if (liveTzMask) {
        const mask = liveTzMask[idx];
        if (mask !== 0) {
          for (let ti = 0; ti < tierZeroIndices.length; ti++) {
            if ((mask & (1 << ti)) !== 0) {
              existingLivePairs.add(`${eid}=>${tierZeroIds[ti]}`);
            }
          }
        }
      } else {
        for (const ti of liveTzSets![idx]) {
          existingLivePairs.add(`${eid}=>${tierZeroIds[ti]}`);
        }
      }
    }
  }

  // Cache reverse live-reachable entry indices per guard source node `u`
  const liveEntriesReachingNode = new Map<number, number[]>();
  const getEntriesReaching = (u: number): number[] => {
    const cached = liveEntriesReachingNode.get(u);
    if (cached) return cached;

    stamp++;
    let qh = 0;
    let qt = 0;
    seenStamp[u] = stamp;
    bfsQueue[qt++] = u;
    const reached: number[] = [];

    while (qh < qt) {
      const cur = bfsQueue[qh++];
      if (isEntryIdx[cur] === 1) reached.push(cur);
      const startE = revLiveHead[cur];
      const endE = revLiveHead[cur + 1];
      for (let e = startE; e < endE; e++) {
        const prev = revLiveFrom[e];
        if (seenStamp[prev] !== stamp) {
          seenStamp[prev] = stamp;
          bfsQueue[qt++] = prev;
        }
      }
    }
    liveEntriesReachingNode.set(u, reached);
    return reached;
  };

  const fragileGuards: SecurityMarginReport['fragileGuards'] = [];

  for (let i = 0; i < numGuards; i++) {
    const u = guardU[i];
    const v = guardV[i];

    // Check if v can reach ANY Tier Zero target using ONLY live 0-weight edges
    const reachableTargetIndices: number[] = [];
    if (liveTzMask) {
      const mask = liveTzMask[v];
      if (mask === 0) continue;
      for (let ti = 0; ti < tierZeroIndices.length; ti++) {
        if ((mask & (1 << ti)) !== 0) reachableTargetIndices.push(ti);
      }
    } else {
      if (liveTzSets![v].size === 0) continue;
      for (const ti of liveTzSets![v]) reachableTargetIndices.push(ti);
    }

    const entriesReachingU = getEntriesReaching(u);
    if (entriesReachingU.length === 0) continue;

    const unlockedEntries = new Set<string>();
    const unlockedTargets = new Set<string>();
    let newlyUnlockedPairs = 0;

    for (const eIdx of entriesReachingU) {
      const entryId = idList[eIdx];
      for (const ti of reachableTargetIndices) {
        const targetId = tierZeroIds[ti];
        if (entryId === targetId) continue;
        if (existingLivePairs.has(`${entryId}=>${targetId}`)) continue;
        unlockedEntries.add(entryId);
        unlockedTargets.add(targetId);
        newlyUnlockedPairs++;
      }
    }

    if (newlyUnlockedPairs > 0) {
      fragileGuards.push({
        guard: guards[i],
        unlockedTargetIds: [...unlockedTargets].sort(),
        unlockedEntryIds: [...unlockedEntries].sort(),
        blastRadiusCount: newlyUnlockedPairs,
      });
    }
  }

  fragileGuards.sort((a, b) => {
    if (b.blastRadiusCount !== a.blastRadiusCount) return b.blastRadiusCount - a.blastRadiusCount;
    if (b.unlockedEntryIds.length !== a.unlockedEntryIds.length) {
      return b.unlockedEntryIds.length - a.unlockedEntryIds.length;
    }
    return a.guard.id.localeCompare(b.guard.id);
  });

  const resilienceGrade = resolveResilienceGrade(minMargin, activePaths);

  return {
    clusterMargin: minMargin,
    resilienceGrade,
    marginByWorkload,
    fragileGuards,
    latentFragilityCount: fragileGuards.length,
    totalGuardsAudited: guards.length,
    elapsedMs: Number((performance.now() - start).toFixed(3)),
  };
}

/**
 * Optionally proves top 1-Edge Latent Fragility hotspots directly inside Relate 1.5.0
 * using rollback-only speculative MVCC transactions (`withSpeculativeTransaction` -> ROLLBACK).
 * Leaves ZERO mutations on the `.rl` store.
 */
export async function verifyFragileGuardsWithMvcc(
  driver: RelateDriver,
  report: SecurityMarginReport,
  maxHotspots = 5
): Promise<SecurityMarginReport> {
  if (!driver.withSpeculativeTransaction || report.fragileGuards.length === 0 || maxHotspots <= 0) {
    return report;
  }

  const baseRes = await driver.query(CYPHER_QUERIES.shortestPathsToTierZero);
  const basePairs = new Set<string>();
  for (const row of baseRes.rows) {
    if (row.entryId && row.targetId) {
      basePairs.add(`${String(row.entryId)}=>${String(row.targetId)}`);
    }
  }

  const updatedGuards = report.fragileGuards.map((fg) => ({ ...fg }));
  const limit = Math.min(maxHotspots, updatedGuards.length);

  for (let i = 0; i < limit; i++) {
    const item = updatedGuards[i];
    const g = item.guard;
    const verified = await driver.withSpeculativeTransaction(async (txQuery) => {
      // Ensure external entry foothold exists inside the rolled-back tx if needed (e.g. entry:internet / entry:phishing-or-cred-stuffing)
      if (g.from === 'entry:internet' || g.from === 'entry:phishing-or-cred-stuffing') {
        await txQuery(
          `MERGE (n:Asset {id: $id}) ON CREATE SET n:EntryPoint, n:AttackEntry, n.label = 'EntryPoint', n.kind = $kind, n.name = $name, n.namespace = 'external', n.tierZero = false, n.isEntryPoint = true, n.internetExposed = true`,
          {
            id: g.from,
            kind: g.from === 'entry:internet' ? 'Internet' : 'IdpPhishingEntry',
            name: g.from === 'entry:internet' ? 'internet' : 'Phishing / Credential Stuffing',
          }
        );
      }
      await txQuery(
        `MATCH (a:Asset {id: $fromId}), (b:Asset {id: $toId})
         CREATE (a)-[:ATTACK {id: $edgeId, cutId: $cutId, kind: 'LATENT_GUARD_REGRESSION', remediable: true}]->(b)`,
        {
          fromId: g.from,
          toId: g.to,
          edgeId: `__margin_probe__:${g.id}`,
          cutId: `__margin_probe__:${g.id}`,
        }
      );
      const afterRes = await txQuery(CYPHER_QUERIES.shortestPathsToTierZero);
      for (const row of afterRes.rows) {
        const key = `${String(row.entryId ?? '')}=>${String(row.targetId ?? '')}`;
        if (key !== '=>' && !basePairs.has(key)) {
          return true;
        }
      }
      return false;
    });

    updatedGuards[i] = {
      ...item,
      mvccVerified: verified,
    };
  }

  return {
    ...report,
    fragileGuards: updatedGuards,
  };
}

/** Utility export for checking all 10 canonical K8s/Mesh/Cloud guard kinds at runtime. */
export const ALL_LATENT_GUARD_KINDS: readonly LatentGuardKind[] = [
  'PSA_RESTRICTED',
  'NETPOL_DEFAULT_DENY',
  'AUTOMOUNT_FALSE',
  'RBAC_SCOPED',
  'IRSA_SUB_PIN',
  'WIF_CONDITION_PIN',
  'ISTIO_STRICT_AUTHZ',
  'CILIUM_L7_DENY',
  'SECCOMP_RUNTIME_DEFAULT',
  'IMDSV2_HOP_1',
] as const;

/** KubeCut v3.1 Enterprise IdP & Cloud Policy Guardrail latent guard kinds (5). */
export const IDP_GUARDRAIL_LATENT_GUARD_KINDS: readonly LatentGuardKind[] = [
  'CLOUD_SCP_GUARDRAIL',
  'PERMISSION_BOUNDARY',
  'GCP_IAM_DENY',
  'IDP_FIDO2_MFA',
  'AZURE_PIM_APPROVAL',
] as const;

/** Full v3.1 set of all 15 canonical LatentGuardKind controls (10 core + 5 IdP/Cloud Guardrail). */
export const ALL_V31_LATENT_GUARD_KINDS: readonly LatentGuardKind[] = [
  ...ALL_LATENT_GUARD_KINDS,
  ...IDP_GUARDRAIL_LATENT_GUARD_KINDS,
] as const;
