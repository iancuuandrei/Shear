// Independent Kubernetes NetworkPolicy (networking.k8s.io/v1) reachability oracle.
//
// Written from the Kubernetes API reference semantics, with no imports from @shear/core.
// Scope: podSelector / namespaceSelector (matchLabels + matchExpressions In/NotIn/Exists/DoesNotExist),
// ipBlock (IPv4 cidr + except), policyTypes defaulting, empty rule lists, ports (numeric, named, endPort).
// A connection src -> dst:port/proto is allowed iff
//   egress-allowed(src)  : src is not selected by any Egress policy, or some selecting Egress rule matches dst
//   ingress-allowed(dst) : dst is not selected by any Ingress policy, or some selecting Ingress rule matches src
// Traffic from a pod to itself is subject to the same rules (Kubernetes does not exempt loopback via pod IP;
// Cyclonus probes connect to the pod's service/IP, so we apply the policy rules uniformly).

function labelsMatch(selector, labels) {
  if (selector == null) return false; // absent selector matches nothing
  const ml = selector.matchLabels ?? {};
  for (const [k, v] of Object.entries(ml)) if (labels[k] !== String(v)) return false;
  for (const expr of selector.matchExpressions ?? []) {
    const has = Object.prototype.hasOwnProperty.call(labels, expr.key);
    const vals = (expr.values ?? []).map(String);
    switch (expr.operator) {
      case 'In': if (!has || !vals.includes(labels[expr.key])) return false; break;
      case 'NotIn': if (has && vals.includes(labels[expr.key])) return false; break;
      case 'Exists': if (!has) return false; break;
      case 'DoesNotExist': if (has) return false; break;
      default: throw new Error(`unsupported selector operator ${expr.operator}`);
    }
  }
  return true;
}

function ipToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) throw new Error(`bad IPv4 ${ip}`);
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
function inCidr(ip, cidr) {
  const [base, lenS] = cidr.split('/');
  const len = Number(lenS);
  const mask = len === 0 ? 0 : (~0 << (32 - len)) >>> 0;
  return ((ipToInt(ip) & mask) >>> 0) === ((ipToInt(base) & mask) >>> 0);
}

function policyTypes(pol) {
  const spec = pol.spec ?? {};
  if (Array.isArray(spec.policyTypes) && spec.policyTypes.length) return spec.policyTypes;
  // API default: Ingress always; Egress iff spec.egress is present.
  return spec.egress !== undefined ? ['Ingress', 'Egress'] : ['Ingress'];
}

function peerMatches(peer, policyNs, other, cluster) {
  if (peer.ipBlock) {
    if (!inCidr(other.ip, peer.ipBlock.cidr)) return false;
    return !(peer.ipBlock.except ?? []).some((c) => inCidr(other.ip, c));
  }
  const nsOk = peer.namespaceSelector
    ? labelsMatch(peer.namespaceSelector, cluster.namespaces[other.namespace] ?? {})
    : other.namespace === policyNs;
  if (!nsOk) return false;
  return peer.podSelector ? labelsMatch(peer.podSelector, other.labels) : true;
}

function portMatches(ports, port, protocol, targetPod) {
  if (ports == null || ports.length === 0) return true;
  return ports.some((p) => {
    const proto = (p.protocol ?? 'TCP').toUpperCase();
    if (proto !== protocol.toUpperCase()) return false;
    if (p.port === undefined) return true;
    if (typeof p.port === 'string') {
      const named = (targetPod.containers ?? []).find((c) => c.portName === p.port);
      return named ? named.port === port : false;
    }
    const end = p.endPort ?? p.port;
    return port >= p.port && port <= end;
  });
}

function rulesAllow(rules, peerKey, policyNs, other, cluster, port, protocol, targetPod) {
  for (const rule of rules ?? []) {
    const peers = rule[peerKey];
    const peerOk = peers == null || peers.length === 0 || peers.some((pr) => peerMatches(pr, policyNs, other, cluster));
    if (peerOk && portMatches(rule.ports, port, protocol, targetPod)) return true;
  }
  return false;
}

export function evaluateNetworkPolicies(policies, cluster, src, dst, port = 80, protocol = 'TCP') {
  const selecting = (pod, type) => policies.filter((pol) =>
    (pol.metadata?.namespace ?? 'default') === pod.namespace &&
    policyTypes(pol).includes(type) &&
    labelsMatch(pol.spec?.podSelector ?? {}, pod.labels));
  const egressPols = selecting(src, 'Egress');
  const ingressPols = selecting(dst, 'Ingress');
  const egressAllowed = egressPols.length === 0 || egressPols.some((pol) =>
    rulesAllow(pol.spec?.egress, 'to', pol.metadata?.namespace ?? 'default', dst, cluster, port, protocol, dst));
  const ingressAllowed = ingressPols.length === 0 || ingressPols.some((pol) =>
    rulesAllow(pol.spec?.ingress, 'from', pol.metadata?.namespace ?? 'default', src, cluster, port, protocol, dst));
  return {
    allowed: egressAllowed && ingressAllowed,
    egressAllowed, ingressAllowed,
    egressSelectedBy: egressPols.map((p) => p.metadata?.name),
    ingressSelectedBy: ingressPols.map((p) => p.metadata?.name),
  };
}

export function clusterFromCyclonusProbe(probe) {
  return {
    namespaces: probe.Resources.Namespaces,
    pods: probe.Resources.Pods.map((p) => ({
      namespace: p.Namespace, name: p.Name, labels: p.Labels, ip: p.IP,
      containers: (p.Containers ?? []).map((c) => ({ port: c.Port, portName: c.PortName, protocol: c.Protocol })),
    })),
  };
}
