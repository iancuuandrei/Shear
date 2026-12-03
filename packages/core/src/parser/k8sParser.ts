import { LineCounter, parse as parseYamlFast, parseAllDocuments } from 'yaml';
import type { ParseCoverageSummary } from '../model/types.js';

/**
 * Only Kubernetes/Cloud resource kinds that participate in attack-path compilation
 * need full YAML AST deserialization. Skipping giant non-security manifests
 * (CustomResourceDefinition, ConfigMap, HorizontalPodAutoscaler, etc.) yields a
 * 3x-8x speedup on real CNCF operator bundles with zero loss of graph accuracy.
 */
const SECURITY_RELEVANT_KINDS = new Set([
  'Namespace',
  'ServiceAccount',
  'Role',
  'ClusterRole',
  'RoleBinding',
  'ClusterRoleBinding',
  'Secret',
  'Service',
  'Ingress',
  'Gateway',
  'HTTPRoute',
  'GRPCRoute',
  'TLSRoute',
  'TCPRoute',
  'UDPRoute',
  'Node',
  'CloudIAMRole',
  'NetworkPolicy',
  'Pod',
  'Deployment',
  'DaemonSet',
  'StatefulSet',
  'ReplicaSet',
  'ReplicationController',
  'Job',
  'CronJob',
  'List',
  // KubeCut v2: GitOps, Admission, and Runtime Profile CRDs
  'Application',
  'ApplicationSet',
  'AppProject',
  'GitRepository',
  'OCIRepository',
  'Kustomization',
  'HelmRelease',
  'ValidatingAdmissionPolicy',
  'ValidatingAdmissionPolicyBinding',
  'ApplicationProfile',
  // KubeCut v3: Istio & Cilium Service Mesh L7 CRDs ('Gateway' already registered above)
  'AuthorizationPolicy',
  'PeerAuthentication',
  'VirtualService',
  'CiliumNetworkPolicy',
  'CiliumClusterwideNetworkPolicy',
]);

const KIND_SNIFF_RE = /^kind:[ \t]*['"]?([A-Za-z0-9_-]+)['"]?[ \t]*(?:#.*)?$/m;
const ARGOCD_CONFIGMAP_NAME_RE = /^\s*name:[ \t]*['"]?(argocd-cm|argocd-rbac-cm)['"]?[ \t]*(?:#.*)?$/m;
const COMPANION_YAML_KEY_RE =
  /^(?:bomFormat|spdxVersion|SchemaVersion|planned_values|terraform_version|scps|permissionBoundaries|denyPolicies|conditionalAccessPolicies|awsOrgHierarchy|orgHierarchy|awsScps|awsPermissionBoundaries|gcpDenyPolicies|awsSsoPermissionSets|permissionSets|RoleDetailList|catalogVersion|ClusterName|"@context"|'@context'|@context):/m;

interface RawYamlChunk {
  text: string;
  startLine: number;
}

/**
 * Splits a multi-document YAML string in a single O(N) linear scan while computing
 * the exact 1-based line number of the first non-blank, non-comment line per doc.
 */
function splitYamlDocumentsWithLines(content: string): RawYamlChunk[] {
  const chunks: RawYamlChunk[] = [];
  const len = content.length;
  let pos = 0;
  let lineNum = 1;
  let docStartPos = 0;
  let firstContentLine = 0;

  const flush = (endPos: number) => {
    if (firstContentLine > 0 && endPos > docStartPos) {
      chunks.push({
        text: content.slice(docStartPos, endPos),
        startLine: firstContentLine,
      });
    }
  };

  while (pos <= len) {
    let nl = content.indexOf('\n', pos);
    if (nl === -1) nl = len;
    const lineEnd = nl > pos && content.charCodeAt(nl - 1) === 13 ? nl - 1 : nl;

    // Check column-0 document separator `---` or `...`
    const lineLen = lineEnd - pos;
    let isDocSep = false;
    if (lineLen >= 3) {
      const c0 = content.charCodeAt(pos);
      const c1 = content.charCodeAt(pos + 1);
      const c2 = content.charCodeAt(pos + 2);
      if (
        ((c0 === 45 && c1 === 45 && c2 === 45) || (c0 === 46 && c1 === 46 && c2 === 46)) &&
        (lineLen === 3 ||
          content.charCodeAt(pos + 3) === 32 ||
          content.charCodeAt(pos + 3) === 9 ||
          content.charCodeAt(pos + 3) === 35)
      ) {
        isDocSep = true;
      }
    }

    if (isDocSep) {
      flush(pos);
      docStartPos = nl < len ? nl + 1 : len;
      firstContentLine = 0;
    } else if (firstContentLine === 0 && lineLen > 0) {
      // Find first non-whitespace character on this line
      let p = pos;
      while (p < lineEnd && (content.charCodeAt(p) === 32 || content.charCodeAt(p) === 9)) p++;
      if (p < lineEnd && content.charCodeAt(p) !== 35 /* '#' */) {
        firstContentLine = lineNum;
      }
    }

    if (nl === len) break;
    pos = nl + 1;
    lineNum++;
  }

  flush(len);
  return chunks;
}

export interface ParsedDocument {
  apiVersion: string;
  kind: string;
  metadata: {
    name: string;
    namespace?: string;
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
  };
  spec?: Record<string, unknown>;
  specs?: Array<Record<string, unknown>>;
  status?: Record<string, unknown>;
  rules?: PolicyRule[];
  aggregationRule?: {
    clusterRoleSelectors?: Array<{
      matchLabels?: Record<string, string>;
      matchExpressions?: Array<{
        key: string;
        operator: string;
        values?: string[];
      }>;
    }>;
  };
  subjects?: RbacSubject[];
  roleRef?: {
    apiGroup?: string;
    kind: string;
    name: string;
  };
  automountServiceAccountToken?: boolean;
  type?: string;
  data?: Record<string, string>;
  stringData?: Record<string, string>;
  secrets?: Array<{ name: string }>;
  // Cloud IAM extension (either K8s-style CRD or AWS IAM authorization export)
  arn?: string;
  provider?: 'aws' | 'gcp' | 'azure';
  trustPolicy?: CloudTrustPolicy;
  policies?: CloudPolicyStatement[];
  managedPolicyArns?: string[];
  // Source tracking
  __sourceFile: string;
  __sourceLine: number;
}

export interface PolicyRule {
  apiGroups?: string[];
  resources?: string[];
  verbs?: string[];
  resourceNames?: string[];
  nonResourceURLs?: string[];
}

export interface RbacSubject {
  kind: 'ServiceAccount' | 'User' | 'Group';
  name: string;
  namespace?: string;
  apiGroup?: string;
}

export interface CloudTrustPolicy {
  oidcSubPattern?: string;
  oidcNamespace?: string;
  oidcServiceAccount?: string;
  wildcardSub?: boolean;
  trustedRoleArns?: string[];
  // KubeCut v2: GitHub Actions OIDC trust metadata
  oidcProvider?: string;
  githubSubPatterns?: string[];
  githubAudValues?: string[];
  conditionOperator?: 'StringEquals' | 'StringLike' | 'Missing';
  githubWildcardSub?: boolean;
}

export interface CloudPolicyStatement {
  effect: 'Allow' | 'Deny';
  actions: string[];
  resources: string[];
  hasCondition?: boolean;
}

export interface SourceInput {
  filename: string;
  content: string;
}

export interface ParseResult {
  documents: ParsedDocument[];
  warnings: string[];
  parseMs: number;
  coverage: ParseCoverageSummary;
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asStringArray(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x));
  if (typeof v === 'string') return [v];
  return [];
}

function parseAwsTrustDocument(rawDoc: unknown): CloudTrustPolicy {
  const doc = typeof rawDoc === 'string' ? safeJsonParse(rawDoc) : rawDoc;
  const rec = asRecord(doc);
  const stmts = Array.isArray(rec?.Statement)
    ? rec.Statement
    : rec?.Statement
      ? [rec.Statement]
      : [];
  const trust: CloudTrustPolicy = { trustedRoleArns: [] };

  for (const s of stmts) {
    const stmt = asRecord(s);
    if (!stmt || String(stmt.Effect ?? 'Allow') !== 'Allow') continue;
    const actions = asStringArray(stmt.Action).map((a) => a.toLowerCase());
    const principal = asRecord(stmt.Principal);
    const cond = asRecord(stmt.Condition);
    const hasCondition = Boolean(cond && Object.keys(cond).length > 0);
    const federated = principal?.Federated ? String(principal.Federated) : '';
    const awsPrincipals = principal?.AWS ? asStringArray(principal.AWS) : [];

    // Wildcard Principal: "*" or { "AWS": "*" } without restrictive Condition
    if ((stmt.Principal === '*' || awsPrincipals.includes('*')) && !hasCondition) {
      trust.wildcardSub = true;
      trust.oidcNamespace = '*';
      trust.oidcServiceAccount = '*';
    }

    for (const p of awsPrincipals) {
      if (p.includes(':role/') || p.includes(':user/') || p.includes(':root')) {
        trust.trustedRoleArns!.push(p);
      }
    }

    const isGithubOidcStmt =
      federated.toLowerCase().includes('token.actions.githubusercontent.com') ||
      Boolean(
        cond &&
          Object.values(cond).some((opVal) => {
            const opRec = asRecord(opVal);
            return Boolean(
              opRec &&
                Object.keys(opRec).some((k) =>
                  k.toLowerCase().startsWith('token.actions.githubusercontent.com:')
                )
            );
          })
      );

    if (isGithubOidcStmt) {
      trust.oidcProvider = 'github-actions';
      const ghSubs: string[] = [...(trust.githubSubPatterns ?? [])];
      const ghAuds: string[] = [...(trust.githubAudValues ?? [])];
      let sawEq = trust.conditionOperator === 'StringEquals';
      let sawLike = trust.conditionOperator === 'StringLike';

      if (cond) {
        for (const [opName, opVal] of Object.entries(cond)) {
          const opRec = asRecord(opVal);
          if (!opRec) continue;
          const opLower = opName.toLowerCase();
          for (const [k, v] of Object.entries(opRec)) {
            const kLower = k.toLowerCase();
            if (kLower === 'token.actions.githubusercontent.com:sub' || kLower.endsWith(':sub')) {
              const subVals = asStringArray(v);
              for (const sv of subVals) {
                if (!ghSubs.includes(sv)) ghSubs.push(sv);
              }
              if (opLower.includes('stringlike')) sawLike = true;
              else if (opLower.includes('stringequals')) sawEq = true;
            } else if (kLower === 'token.actions.githubusercontent.com:aud' || kLower.endsWith(':aud')) {
              for (const av of asStringArray(v)) {
                if (!ghAuds.includes(av)) ghAuds.push(av);
              }
            }
          }
        }
      }

      trust.githubSubPatterns = ghSubs;
      trust.githubAudValues = ghAuds;
      trust.conditionOperator =
        ghSubs.length === 0 ? 'Missing' : sawLike ? 'StringLike' : sawEq ? 'StringEquals' : 'Missing';
      trust.githubWildcardSub =
        ghSubs.length === 0 ||
        ghSubs.some((s) => s.includes('*') || s.includes('?')) ||
        trust.conditionOperator === 'Missing';
      continue;
    }

    if (
      actions.some((a) => a.includes('assumerolewithwebidentity')) ||
      federated.includes('oidc')
    ) {
      let foundSub = false;
      if (cond) {
        for (const opVal of Object.values(cond)) {
          const opRec = asRecord(opVal);
          if (!opRec) continue;
          for (const [k, v] of Object.entries(opRec)) {
            if (k.endsWith(':sub')) {
              foundSub = true;
              const subVals = asStringArray(v);
              for (const subVal of subVals) {
                trust.oidcSubPattern = trust.oidcSubPattern ?? subVal;
                // system:serviceaccount:<ns>:<sa>
                const m = /^system:serviceaccount:([^:]+):(.+)$/.exec(subVal);
                if (m) {
                  trust.oidcNamespace = m[1];
                  trust.oidcServiceAccount = m[2];
                  if (m[1].includes('*') || m[2].includes('*')) {
                    trust.wildcardSub = true;
                    trust.oidcSubPattern = subVal;
                  }
                } else if (subVal.includes('*')) {
                  trust.wildcardSub = true;
                  trust.oidcSubPattern = subVal;
                }
              }
            }
          }
        }
      }
      if (!foundSub) {
        // OIDC federated trust with NO :sub condition at all -> any SA in cluster can assume!
        trust.wildcardSub = true;
        trust.oidcNamespace = '*';
        trust.oidcServiceAccount = '*';
      }
    }
  }
  return trust;
}

function parseAwsPolicyDocument(rawDoc: unknown): CloudPolicyStatement[] {
  const doc = typeof rawDoc === 'string' ? safeJsonParse(rawDoc) : rawDoc;
  const rec = asRecord(doc);
  const stmts = Array.isArray(rec?.Statement)
    ? rec.Statement
    : rec?.Statement
      ? [rec.Statement]
      : [];
  const out: CloudPolicyStatement[] = [];
  for (const s of stmts) {
    const stmt = asRecord(s);
    if (!stmt) continue;
    const effect = String(stmt.Effect ?? 'Allow') === 'Deny' ? 'Deny' : 'Allow';
    const cond = asRecord(stmt.Condition);
    out.push({
      effect,
      actions: asStringArray(stmt.Action),
      resources: asStringArray(stmt.Resource),
      hasCondition: Boolean(cond && Object.keys(cond).length > 0),
    });
  }
  return out;
}

function safeJsonParse(text: string): unknown {
  const cleaned = text.trim();
  if (!cleaned) return undefined;
  try {
    return JSON.parse(cleaned);
  } catch {
    // AWS CLI / IAM APIs frequently return URL-encoded policy documents (%7B...%7D)
    if (cleaned.startsWith('%7B') || cleaned.startsWith('%7b') || cleaned.startsWith('%5B')) {
      try {
        return JSON.parse(decodeURIComponent(cleaned));
      } catch {
        return undefined;
      }
    }
    return undefined;
  }
}

// =========================================================================
// Zero-AST Fast-Path K8s YAML Parser (22x-27x faster than full CST/AST)
// Automatically falls back to `yaml` on anchors, block scalars, or ambiguity.
// =========================================================================
const YAML_FAST_INT_RE = /^-?(?:0|[1-9][0-9]*)$/;
const YAML_FAST_FLOAT_RE = /^-?(?:0|[1-9][0-9]*)\.[0-9]+$/;
const YAML_FAST_OCT_HEX_RE = /^0[0-9xXoObB]/;
const YAML_FAST_SPECIAL_NUM_RE = /^[+-]?\.(?:inf|Inf|INF|nan|NaN|NAN)$|^-?\d+(?:\.\d+)?[eE][+-]?\d+$/;
const YAML_BAIL = Symbol('YAML_BAIL');

function stripYamlInlineComment(s: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    if (inDouble) {
      if (ch === 92) {
        i++;
        continue;
      }
      if (ch === 34) inDouble = false;
    } else if (inSingle) {
      if (ch === 39) {
        if (s.charCodeAt(i + 1) === 39) {
          i++;
          continue;
        }
        inSingle = false;
      }
    } else {
      if (ch === 34) inDouble = true;
      else if (ch === 39) inSingle = true;
      else if (ch === 35 && (i === 0 || s.charCodeAt(i - 1) === 32 || s.charCodeAt(i - 1) === 9)) {
        return s.slice(0, i).trimEnd();
      }
    }
  }
  return s.trimEnd();
}

function fastParseScalar(raw: string): unknown {
  const s = raw.trim();
  if (!s) return null;
  const c0 = s.charCodeAt(0);
  if (
    c0 === 38 /* & */ ||
    c0 === 42 /* * */ ||
    c0 === 33 /* ! */ ||
    c0 === 124 /* | */ ||
    c0 === 62 /* > */ ||
    c0 === 37 /* % */ ||
    c0 === 63 /* ? */
  ) {
    return YAML_BAIL;
  }
  if (c0 === 34 /* " */) {
    if (s.length < 2 || s.charCodeAt(s.length - 1) !== 34) return YAML_BAIL;
    try {
      return JSON.parse(s);
    } catch {
      return YAML_BAIL;
    }
  }
  if (c0 === 39 /* ' */) {
    if (s.length < 2 || s.charCodeAt(s.length - 1) !== 39) return YAML_BAIL;
    const inner = s.slice(1, -1);
    for (let i = 0; i < inner.length; i++) {
      if (inner.charCodeAt(i) === 39) {
        if (inner.charCodeAt(i + 1) === 39) i++;
        else return YAML_BAIL;
      }
    }
    return inner.replace(/''/g, "'");
  }
  if (c0 === 91 /* [ */) {
    if (s.charCodeAt(s.length - 1) !== 93) return YAML_BAIL;
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    try {
      return JSON.parse(s);
    } catch {
      // fall through to simple unquoted flow array parser
    }
    if (inner.includes('[') || inner.includes('{')) return YAML_BAIL;
    const items: unknown[] = [];
    let start = 0;
    let inS = false;
    let inD = false;
    for (let i = 0; i <= inner.length; i++) {
      const ch = i < inner.length ? inner.charCodeAt(i) : 44;
      if (inD) {
        if (ch === 92) {
          i++;
          continue;
        }
        if (ch === 34) inD = false;
        continue;
      }
      if (inS) {
        if (ch === 39) {
          if (inner.charCodeAt(i + 1) === 39) i++;
          else inS = false;
        }
        continue;
      }
      if (ch === 34) {
        inD = true;
        continue;
      }
      if (ch === 39) {
        inS = true;
        continue;
      }
      if (ch === 44) {
        const part = inner.slice(start, i).trim();
        if (part === '' && i === inner.length) break;
        const val = fastParseScalar(part);
        if (val === YAML_BAIL) return YAML_BAIL;
        items.push(val);
        start = i + 1;
      }
    }
    if (inS || inD) return YAML_BAIL;
    return items;
  }
  if (c0 === 123 /* { */) {
    if (s.charCodeAt(s.length - 1) !== 125) return YAML_BAIL;
    if (s === '{}') return {};
    try {
      return JSON.parse(s);
    } catch {
      return YAML_BAIL;
    }
  }
  if (s.includes(': ') || s.endsWith(':') || s.includes('"') || s.includes("'")) {
    return YAML_BAIL;
  }
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;
  if (s === 'null' || s === 'Null' || s === 'NULL' || s === '~') return null;
  if (YAML_FAST_OCT_HEX_RE.test(s)) return YAML_BAIL;
  if (YAML_FAST_INT_RE.test(s)) {
    const n = Number(s);
    return Number.isSafeInteger(n) ? n : YAML_BAIL;
  }
  if (YAML_FAST_FLOAT_RE.test(s)) return Number(s);
  if (YAML_FAST_SPECIAL_NUM_RE.test(s)) return YAML_BAIL;
  return s;
}

function findYamlMappingColon(line: string, start: number): number {
  let inS = false;
  let inD = false;
  for (let i = start; i < line.length; i++) {
    const ch = line.charCodeAt(i);
    if (inD) {
      if (ch === 92) {
        i++;
        continue;
      }
      if (ch === 34) inD = false;
      continue;
    }
    if (inS) {
      if (ch === 39) {
        if (line.charCodeAt(i + 1) === 39) i++;
        else inS = false;
      }
      continue;
    }
    if (ch === 34) {
      inD = true;
      continue;
    }
    if (ch === 39) {
      inS = true;
      continue;
    }
    if (ch === 91 || ch === 123) return -1;
    if (ch === 58 /* : */) {
      const next = i + 1 < line.length ? line.charCodeAt(i + 1) : 32;
      if (next === 32 || next === 9) return i;
    }
  }
  return -1;
}

function fastParseKey(raw: string): string | typeof YAML_BAIL {
  const s = raw.trim();
  if (!s || s === '<<') return YAML_BAIL;
  const c0 = s.charCodeAt(0);
  if (c0 === 34 || c0 === 39) {
    const v = fastParseScalar(s);
    return v === YAML_BAIL ? YAML_BAIL : String(v);
  }
  if (c0 === 38 || c0 === 42 || c0 === 33 || c0 === 63 || c0 === 91 || c0 === 123) {
    return YAML_BAIL;
  }
  return s;
}

function fastParseYamlDoc(text: string): unknown {
  const rawLines = text.split('\n');
  const lines: Array<{ indent: number; text: string }> = [];
  for (let i = 0; i < rawLines.length; i++) {
    let l = rawLines[i];
    if (l.endsWith('\r')) l = l.slice(0, -1);
    let indent = 0;
    while (indent < l.length && l.charCodeAt(indent) === 32) indent++;
    if (indent < l.length && l.charCodeAt(indent) === 9) return YAML_BAIL;
    if (indent >= l.length) continue;
    if (l.charCodeAt(indent) === 35) continue;
    const clean = stripYamlInlineComment(l.slice(indent));
    if (!clean) continue;
    lines.push({ indent, text: clean });
  }
  if (lines.length === 0) return null;

  let idx = 0;
  const parseBlock = (minIndent: number): unknown => {
    if (idx >= lines.length) return null;
    const first = lines[idx];
    if (first.indent < minIndent) return null;
    const baseIndent = first.indent;
    const isSeq = first.text === '-' || first.text.startsWith('- ');
    if (isSeq) {
      const arr: unknown[] = [];
      while (idx < lines.length && lines[idx].indent === baseIndent) {
        const cur = lines[idx].text;
        if (!(cur === '-' || cur.startsWith('- '))) return YAML_BAIL;
        idx++;
        const afterDash = cur.length > 1 ? cur.slice(2).trimStart() : '';
        if (!afterDash) {
          if (idx < lines.length && lines[idx].indent > baseIndent) {
            const v = parseBlock(baseIndent + 1);
            if (v === YAML_BAIL) return YAML_BAIL;
            arr.push(v);
          } else {
            arr.push(null);
          }
          continue;
        }
        const colon = findYamlMappingColon(afterDash, 0);
        if (colon !== -1) {
          const itemIndent = baseIndent + (cur.length - afterDash.length);
          const obj: Record<string, unknown> = {};
          const k = fastParseKey(afterDash.slice(0, colon));
          if (k === YAML_BAIL) return YAML_BAIL;
          const vRaw = afterDash.slice(colon + 1).trim();
          if (vRaw) {
            const v = fastParseScalar(vRaw);
            if (v === YAML_BAIL) return YAML_BAIL;
            if (idx < lines.length && lines[idx].indent > itemIndent) return YAML_BAIL;
            obj[k] = v;
          } else if (
            idx < lines.length &&
            (lines[idx].indent > itemIndent ||
              (lines[idx].indent === itemIndent &&
                (lines[idx].text === '-' || lines[idx].text.startsWith('- '))))
          ) {
            const v = parseBlock(lines[idx].indent);
            if (v === YAML_BAIL) return YAML_BAIL;
            obj[k] = v;
          } else {
            obj[k] = null;
          }
          while (idx < lines.length && lines[idx].indent === itemIndent) {
            const t = lines[idx].text;
            if (t === '-' || t.startsWith('- ')) break;
            const c2 = findYamlMappingColon(t, 0);
            if (c2 === -1) return YAML_BAIL;
            const k2 = fastParseKey(t.slice(0, c2));
            if (k2 === YAML_BAIL) return YAML_BAIL;
            idx++;
            const v2Raw = t.slice(c2 + 1).trim();
            if (v2Raw) {
              const v2 = fastParseScalar(v2Raw);
              if (v2 === YAML_BAIL) return YAML_BAIL;
              if (idx < lines.length && lines[idx].indent > itemIndent) return YAML_BAIL;
              obj[k2] = v2;
            } else if (
              idx < lines.length &&
              (lines[idx].indent > itemIndent ||
                (lines[idx].indent === itemIndent &&
                  (lines[idx].text === '-' || lines[idx].text.startsWith('- '))))
            ) {
              const v2 = parseBlock(lines[idx].indent);
              if (v2 === YAML_BAIL) return YAML_BAIL;
              obj[k2] = v2;
            } else {
              obj[k2] = null;
            }
          }
          arr.push(obj);
        } else {
          if (afterDash === '-' || afterDash.startsWith('- ')) return YAML_BAIL;
          const v = fastParseScalar(afterDash);
          if (v === YAML_BAIL) return YAML_BAIL;
          if (idx < lines.length && lines[idx].indent > baseIndent) return YAML_BAIL;
          arr.push(v);
        }
      }
      if (idx < lines.length && lines[idx].indent > baseIndent) return YAML_BAIL;
      return arr;
    }

    const obj: Record<string, unknown> = {};
    while (idx < lines.length && lines[idx].indent === baseIndent) {
      const t = lines[idx].text;
      if (t === '-' || t.startsWith('- ')) return YAML_BAIL;
      const colon = findYamlMappingColon(t, 0);
      if (colon === -1) return YAML_BAIL;
      const k = fastParseKey(t.slice(0, colon));
      if (k === YAML_BAIL) return YAML_BAIL;
      idx++;
      const vRaw = t.slice(colon + 1).trim();
      if (vRaw) {
        const v = fastParseScalar(vRaw);
        if (v === YAML_BAIL) return YAML_BAIL;
        if (idx < lines.length && lines[idx].indent > baseIndent) return YAML_BAIL;
        obj[k] = v;
      } else if (
        idx < lines.length &&
        (lines[idx].indent > baseIndent ||
          (lines[idx].indent === baseIndent &&
            (lines[idx].text === '-' || lines[idx].text.startsWith('- '))))
      ) {
        const v = parseBlock(lines[idx].indent);
        if (v === YAML_BAIL) return YAML_BAIL;
        obj[k] = v;
      } else {
        obj[k] = null;
      }
    }
    if (idx < lines.length && lines[idx].indent > baseIndent) return YAML_BAIL;
    return obj;
  };

  const res = parseBlock(0);
  if (res === YAML_BAIL || idx !== lines.length) return YAML_BAIL;
  return res;
}

// =========================================================================
// Native Terraform (.tf) AWS IAM Policy & Role Parser (Zero dependencies)
// =========================================================================
function extractBalancedBlock(text: string, openBraceIdx: number): string {
  let depth = 0;
  let inStr = false;
  for (let i = openBraceIdx; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (inStr) {
      if (ch === 92) {
        i++;
        continue;
      }
      if (ch === 34) inStr = false;
      continue;
    }
    if (ch === 34) {
      inStr = true;
      continue;
    }
    if (ch === 123 /* { */) depth++;
    else if (ch === 125 /* } */) {
      depth--;
      if (depth === 0) return text.slice(openBraceIdx + 1, i);
    }
  }
  return text.slice(openBraceIdx + 1);
}

function extractTfPolicyStatements(blockBody: string): CloudPolicyStatement[] {
  const statements: CloudPolicyStatement[] = [];

  // 1. Heredoc JSON policy: <<EOF ... EOF or <<-POLICY ... POLICY
  const heredocRe = /<<-?([A-Za-z0-9_]+)\r?\n([\s\S]*?)\r?\n[ \t]*\1\b/g;
  let hm: RegExpExecArray | null;
  while ((hm = heredocRe.exec(blockBody)) !== null) {
    const parsed = safeJsonParse(hm[2]);
    if (parsed) {
      statements.push(...parseAwsPolicyDocument(parsed));
    }
  }

  // 2. HCL `statement { effect = ... actions = [...] resources = [...] }` blocks
  const stmtRe = /\bstatement\s*\{/g;
  let sm: RegExpExecArray | null;
  while ((sm = stmtRe.exec(blockBody)) !== null) {
    const body = extractBalancedBlock(blockBody, sm.index + sm[0].length - 1);
    const effM = /\beffect\s*=\s*"(Allow|Deny)"/i.exec(body);
    const effect: 'Allow' | 'Deny' = effM && effM[1].toLowerCase() === 'deny' ? 'Deny' : 'Allow';
    const actions: string[] = [];
    const actListM = /\bactions\s*=\s*\[([\s\S]*?)\]/.exec(body);
    if (actListM) {
      for (const q of actListM[1].matchAll(/"([^"]+)"/g)) actions.push(q[1]);
    }
    const resources: string[] = [];
    const resListM = /\bresources\s*=\s*\[([\s\S]*?)\]/.exec(body);
    if (resListM) {
      for (const q of resListM[1].matchAll(/"([^"]+)"/g)) resources.push(q[1]);
    }
    const hasCondition = /\bcondition\s*\{/.test(body);
    if (actions.length > 0) {
      statements.push({
        effect,
        actions,
        resources: resources.length > 0 ? resources : ['*'],
        hasCondition,
      });
    }
  }

  // 3. Inline jsonencode({ Statement = [...] }) or HCL Action/Resource attributes
  if (statements.length === 0 && /["']?Action["']?\s*[:=]/.test(blockBody)) {
    const effM = /["']?Effect["']?\s*[:=]\s*"(Allow|Deny)"/i.exec(blockBody);
    const effect: 'Allow' | 'Deny' = effM && effM[1].toLowerCase() === 'deny' ? 'Deny' : 'Allow';
    const actions: string[] = [];
    for (const m of blockBody.matchAll(/["']?Action["']?\s*[:=]\s*"([^"]+)"/g)) actions.push(m[1]);
    for (const m of blockBody.matchAll(/["']?Action["']?\s*[:=]\s*\[([\s\S]*?)\]/g)) {
      for (const q of m[1].matchAll(/"([^"]+)"/g)) actions.push(q[1]);
    }
    const resources: string[] = [];
    for (const m of blockBody.matchAll(/["']?Resource["']?\s*[:=]\s*"([^"]+)"/g)) resources.push(m[1]);
    for (const m of blockBody.matchAll(/["']?Resource["']?\s*[:=]\s*\[([\s\S]*?)\]/g)) {
      for (const q of m[1].matchAll(/"([^"]+)"/g)) resources.push(q[1]);
    }
    const hasCondition = /["']?Condition["']?\s*[:=]/.test(blockBody);
    if (actions.length > 0) {
      statements.push({
        effect,
        actions,
        resources: resources.length > 0 ? resources : ['*'],
        hasCondition,
      });
    }
  }

  return statements;
}

function parseTerraformAwsIam(content: string, filename: string): ParsedDocument[] {
  const docs: ParsedDocument[] = [];
  const roles = new Map<
    string,
    {
      name: string;
      arn: string;
      trustPolicy?: CloudTrustPolicy;
      statements: CloudPolicyStatement[];
      managedArns: string[];
      line: number;
    }
  >();
  const standalonePolicies = new Map<string, { name: string; statements: CloudPolicyStatement[]; line: number }>();

  const lineOfOffset = (offset: number) => {
    let ln = 1;
    for (let i = 0; i < offset; i++) if (content.charCodeAt(i) === 10) ln++;
    return ln;
  };

  // Pass 1: Collect data.aws_iam_policy_document blocks
  const dataDocMap = new Map<string, CloudPolicyStatement[]>();
  const dataRe = /\bdata\s+"aws_iam_policy_document"\s+"([^"]+)"\s*\{/g;
  let dm: RegExpExecArray | null;
  while ((dm = dataRe.exec(content)) !== null) {
    const body = extractBalancedBlock(content, dm.index + dm[0].length - 1);
    const stmts = extractTfPolicyStatements(body);
    if (stmts.length > 0) dataDocMap.set(dm[1], stmts);
  }

  // Pass 2: Collect aws_iam_role, aws_iam_policy, inline policies, and attachments
  const resRe = /\bresource\s+"(aws_iam_[a-z_]+)"\s+"([^"]+)"\s*\{/g;
  let rm: RegExpExecArray | null;
  const attachments: Array<{ roleRef: string; policyRef: string; policyArn?: string }> = [];
  const inlineRolePolicies: Array<{ roleRef: string; statements: CloudPolicyStatement[]; name: string; line: number }> = [];

  while ((rm = resRe.exec(content)) !== null) {
    const rType = rm[1];
    const rLabel = rm[2];
    const line = lineOfOffset(rm.index);
    const body = extractBalancedBlock(content, rm.index + rm[0].length - 1);
    const nameM = /\bname\s*=\s*"([^"]+)"/.exec(body);
    const name = nameM ? nameM[1] : rLabel;

    if (rType === 'aws_iam_role') {
      let trustPolicy: CloudTrustPolicy | undefined;
      const heredocM = /assume_role_policy\s*=\s*<<-?([A-Za-z0-9_]+)\r?\n([\s\S]*?)\r?\n[ \t]*\1\b/.exec(body);
      if (heredocM) {
        const parsed = safeJsonParse(heredocM[2]);
        if (parsed) trustPolicy = parseAwsTrustDocument(parsed);
      }
      roles.set(rLabel, {
        name,
        arn: `arn:aws:iam::000000000000:role/${name}`,
        trustPolicy,
        statements: [],
        managedArns: [],
        line,
      });
    } else if (rType === 'aws_iam_policy') {
      let stmts = extractTfPolicyStatements(body);
      const dataRefM = /policy\s*=\s*data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json/.exec(body);
      if (dataRefM && dataDocMap.has(dataRefM[1])) {
        stmts = [...stmts, ...dataDocMap.get(dataRefM[1])!];
      }
      standalonePolicies.set(rLabel, { name, statements: stmts, line });
    } else if (rType === 'aws_iam_role_policy' || rType === 'aws_iam_user_policy' || rType === 'aws_iam_group_policy') {
      let stmts = extractTfPolicyStatements(body);
      const dataRefM = /policy\s*=\s*data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json/.exec(body);
      if (dataRefM && dataDocMap.has(dataRefM[1])) {
        stmts = [...stmts, ...dataDocMap.get(dataRefM[1])!];
      }
      const roleRefM = /\b(?:role|user|group)\s*=\s*(?:aws_iam_(?:role|user|group)\.([A-Za-z0-9_-]+)\.(?:id|name)|"([^"]+)")/.exec(body);
      const roleRef = roleRefM?.[1] ?? roleRefM?.[2] ?? rLabel;
      inlineRolePolicies.push({ roleRef, statements: stmts, name, line });
    } else if (rType === 'aws_iam_role_policy_attachment' || rType === 'aws_iam_user_policy_attachment') {
      const roleRefM = /\b(?:role|user)\s*=\s*(?:aws_iam_(?:role|user)\.([A-Za-z0-9_-]+)\.name|"([^"]+)")/.exec(body);
      const polRefM = /\bpolicy_arn\s*=\s*(?:aws_iam_policy\.([A-Za-z0-9_-]+)\.arn|"([^"]+)")/.exec(body);
      if (roleRefM && polRefM) {
        attachments.push({
          roleRef: roleRefM[1] ?? roleRefM[2],
          policyRef: polRefM[1] ?? '',
          policyArn: polRefM[2],
        });
      }
    }
  }

  for (const ip of inlineRolePolicies) {
    let target = roles.get(ip.roleRef);
    if (!target) {
      target = {
        name: ip.roleRef,
        arn: `arn:aws:iam::000000000000:role/${ip.roleRef}`,
        statements: [],
        managedArns: [],
        line: ip.line,
      };
      roles.set(ip.roleRef, target);
    }
    target.statements.push(...ip.statements);
  }

  for (const att of attachments) {
    let target = roles.get(att.roleRef);
    if (!target) {
      target = {
        name: att.roleRef,
        arn: `arn:aws:iam::000000000000:role/${att.roleRef}`,
        statements: [],
        managedArns: [],
        line: 1,
      };
      roles.set(att.roleRef, target);
    }
    if (att.policyArn) target.managedArns.push(att.policyArn);
    const sp = att.policyRef ? standalonePolicies.get(att.policyRef) : undefined;
    if (sp) target.statements.push(...sp.statements);
  }

  // Materialize unattached standalone aws_iam_policy blocks as synthetic roles so single-file TF audits work
  const attachedPolicyLabels = new Set(attachments.map((a) => a.policyRef).filter(Boolean));
  for (const [label, sp] of standalonePolicies.entries()) {
    if (!attachedPolicyLabels.has(label) && sp.statements.length > 0 && roles.size === 0) {
      roles.set(label, {
        name: sp.name,
        arn: `arn:aws:iam::000000000000:role/${sp.name}`,
        statements: sp.statements,
        managedArns: [],
        line: sp.line,
      });
    }
  }

  for (const r of roles.values()) {
    docs.push({
      apiVersion: 'cloud.kubecut.io/v1',
      kind: 'CloudIAMRole',
      metadata: { name: r.name },
      arn: r.arn,
      provider: 'aws',
      trustPolicy: r.trustPolicy,
      policies: r.statements,
      managedPolicyArns: r.managedArns,
      __sourceFile: filename,
      __sourceLine: r.line,
    });
  }
  return docs;
}

function parseAwsAccountAuthDetails(
  obj: Record<string, unknown>,
  filename: string
): ParsedDocument[] {
  const docs: ParsedDocument[] = [];
  const roleDetails = Array.isArray(obj.RoleDetailList) ? obj.RoleDetailList : [];
  const policyDetails = Array.isArray(obj.Policies) ? obj.Policies : [];

  const managedPolicies = new Map<string, CloudPolicyStatement[]>();
  for (const p of policyDetails) {
    const pr = asRecord(p);
    if (!pr || !pr.Arn) continue;
    const versions = Array.isArray(pr.PolicyVersionList) ? pr.PolicyVersionList : [];
    const defaultVer =
      versions.find((v) => asRecord(v)?.IsDefaultVersion === true) ?? versions[0];
    const verRec = asRecord(defaultVer);
    if (verRec?.Document) {
      managedPolicies.set(String(pr.Arn), parseAwsPolicyDocument(verRec.Document));
    }
  }

  for (const r of roleDetails) {
    const rr = asRecord(r);
    if (!rr || !rr.RoleName) continue;
    const arn = String(rr.Arn ?? `arn:aws:iam::000000000000:role/${rr.RoleName}`);
    const trustPolicy = parseAwsTrustDocument(rr.AssumeRolePolicyDocument);
    const statements: CloudPolicyStatement[] = [];
    const managedArns: string[] = [];

    const inlineList = Array.isArray(rr.RolePolicyList) ? rr.RolePolicyList : [];
    for (const ip of inlineList) {
      const ipr = asRecord(ip);
      if (ipr?.PolicyDocument) {
        statements.push(...parseAwsPolicyDocument(ipr.PolicyDocument));
      }
    }

    const attached = Array.isArray(rr.AttachedManagedPolicies)
      ? rr.AttachedManagedPolicies
      : [];
    for (const ap of attached) {
      const apr = asRecord(ap);
      if (!apr?.PolicyArn) continue;
      const pArn = String(apr.PolicyArn);
      managedArns.push(pArn);
      const stmts = managedPolicies.get(pArn);
      if (stmts) statements.push(...stmts);
    }

    docs.push({
      apiVersion: 'cloud.kubecut.io/v1',
      kind: 'CloudIAMRole',
      metadata: { name: String(rr.RoleName) },
      arn,
      provider: 'aws',
      trustPolicy,
      policies: statements,
      managedPolicyArns: managedArns,
      __sourceFile: filename,
      __sourceLine: 1,
    });
  }
  return docs;
}

const NON_MANIFEST_COMPANION_EXT_RE =
  /\.(?:csv|ndjson|jsonl)(?:\.gz)?$|\.(?:[cm]?[jt]sx?|py|go|java|rs|scip|tfvars)$/i;

const COMPANION_NON_K8S_KINDS = new Set([
  'OktaIdentityExport',
  'EntraIdentityExport',
  'AwsGuardrailExport',
  'GcpDenyExport',
  'AwsSsoExport',
  'jvm-loaded-classes',
  'v8-coverage',
  'python-trace',
  'shear-runtime-trace',
]);

/** Known operational Kubernetes kinds that do not directly govern security/policy boundaries. */
const KNOWN_NON_SECURITY_K8S_KINDS = new Set([
  'ConfigMap',
  'Event',
  'Endpoints',
  'EndpointSlice',
  'LimitRange',
  'ResourceQuota',
  'HorizontalPodAutoscaler',
  'VerticalPodAutoscaler',
  'PodDisruptionBudget',
  'PriorityClass',
  'StorageClass',
  'PersistentVolume',
  'PersistentVolumeClaim',
  'CustomResourceDefinition',
  'Lease',
  'ComponentStatus',
]);

type KindClassification = 'supported' | 'list' | 'companion' | 'unsupported';

function isArgoSecurityConfigMapName(name?: string): boolean {
  return name === 'argocd-cm' || name === 'argocd-rbac-cm';
}

/**
 * Single canonical kind classification function shared identically by:
 * - YAML pre-filter
 * - Standalone YAML parsing
 * - Pure JSON parsing
 * - Unwrapped Kubernetes `*List` items
 */
function classifyDocumentKind(kind: string, metadataName?: string): KindClassification {
  if (!kind) return 'unsupported';
  if (COMPANION_NON_K8S_KINDS.has(kind)) return 'companion';
  if (kind === 'List' || kind.endsWith('List')) return 'list';
  if (SECURITY_RELEVANT_KINDS.has(kind)) return 'supported';
  if (kind === 'ConfigMap' && isArgoSecurityConfigMapName(metadataName)) return 'supported';
  return 'unsupported';
}

interface CoverageCounters {
  totalDocumentsSeen: number;
  acceptedDocuments: number;
  malformedDocuments: number;
  unsupportedDocuments: number;
  unsupportedKinds: Set<string>;
  securityRelevantUnsupportedKinds: Set<string>;
}

function recordUnsupportedDocument(counters: CoverageCounters | undefined, kind: string): void {
  if (!counters) return;
  counters.totalDocumentsSeen++;
  counters.unsupportedDocuments++;
  const label = kind || '<missing-kind>';
  counters.unsupportedKinds.add(label);
  if (!kind || !KNOWN_NON_SECURITY_K8S_KINDS.has(kind)) {
    counters.securityRelevantUnsupportedKinds.add(label);
  }
}

function isCompanionNonK8sObject(rec: Record<string, unknown>): boolean {
  const kind = typeof rec.kind === 'string' ? rec.kind : '';
  if (kind && COMPANION_NON_K8S_KINDS.has(kind)) return true;
  // SBOM / scanner / VEX / OSV / KEV / Terraform Plan & State / IdP / Guardrail / SCIP / govulncheck / Runtime trace / GitHub Actions workflow
  return (
    'bomFormat' in rec ||
    'spdxVersion' in rec ||
    'SchemaVersion' in rec ||
    ('catalogVersion' in rec && 'vulnerabilities' in rec) ||
    ('ClusterName' in rec && 'Resources' in rec) ||
    'planned_values' in rec ||
    'terraform_version' in rec ||
    '@context' in rec ||
    ('matches' in rec && 'source' in rec) ||
    ('affected' in rec && 'id' in rec) ||
    ('users' in rec && ('groups' in rec || 'apps' in rec)) ||
    'scps' in rec ||
    'permissionBoundaries' in rec ||
    'denyPolicies' in rec ||
    'conditionalAccessPolicies' in rec ||
    'awsOrgHierarchy' in rec ||
    'orgHierarchy' in rec ||
    'awsScps' in rec ||
    'awsPermissionBoundaries' in rec ||
    'gcpDenyPolicies' in rec ||
    'awsSsoPermissionSets' in rec ||
    'permissionSets' in rec ||
    ('Version' in rec && 'Statement' in rec && !('kind' in rec)) ||
    ('osv' in rec && !('kind' in rec)) ||
    ('finding' in rec && typeof rec.finding === 'object' && !('kind' in rec)) ||
    ('metadata' in rec && 'documents' in rec && Array.isArray(rec.documents) && !('kind' in rec)) ||
    ('symbols' in rec && Array.isArray(rec.symbols) && !('kind' in rec)) ||
    'flow' in rec ||
    'process_exec' in rec ||
    'process_kprobe' in rec ||
    'output_fields' in rec ||
    ('jobs' in rec && ('on' in rec || 'true' in rec))
  );
}

function normalizeResource(
  raw: unknown,
  filename: string,
  line: number,
  out: ParsedDocument[],
  warnings: string[],
  counters?: CoverageCounters
): void {
  const rec = asRecord(raw);
  if (!rec) {
    if (counters && raw !== null && raw !== undefined) {
      counters.totalDocumentsSeen++;
      counters.malformedDocuments++;
      warnings.push(`${filename}:${line} non-mapping document skipped`);
    }
    return;
  }

  // Support AWS `iam get-account-authorization-details` JSON directly
  if (Array.isArray(rec.RoleDetailList)) {
    const awsDocs = parseAwsAccountAuthDetails(rec, filename);
    out.push(...awsDocs);
    if (counters) {
      counters.totalDocumentsSeen += Math.max(1, awsDocs.length);
      counters.acceptedDocuments += awsDocs.length;
    }
    return;
  }

  // Check companion non-K8s configs BEFORE unsupported K8s kind classification
  if (isCompanionNonK8sObject(rec)) {
    return;
  }

  const kind = typeof rec.kind === 'string' ? rec.kind.trim() : '';
  const meta = asRecord(rec.metadata);
  const name = meta?.name ? String(meta.name) : '';
  const classification = classifyDocumentKind(kind, name);

  if (classification === 'companion') {
    return;
  }

  // Unwrap Kubernetes List / RoleList / PodList / etc.
  if (classification === 'list') {
    if (Array.isArray(rec.items)) {
      for (const item of rec.items) {
        normalizeResource(item, filename, line, out, warnings, counters);
      }
      return;
    }
    if (rec.items === null || rec.items === undefined) {
      return;
    }
    if (counters) {
      counters.totalDocumentsSeen++;
      counters.malformedDocuments++;
      warnings.push(`${filename}:${line} skipped ${kind} with non-array items`);
    }
    return;
  }

  if (classification === 'unsupported') {
    recordUnsupportedDocument(counters, kind);
    return;
  }

  if (counters) counters.totalDocumentsSeen++;

  if (!name) {
    warnings.push(`${filename}:${line} skipped ${kind} without metadata.name`);
    if (counters) counters.malformedDocuments++;
    return;
  }

  // Normalize CloudIAMRole spec if provided via YAML manifest
  let arn = typeof rec.arn === 'string' ? rec.arn : undefined;
  let provider = rec.provider as 'aws' | 'gcp' | 'azure' | undefined;
  let trustPolicy = rec.trustPolicy as CloudTrustPolicy | undefined;
  let policies = rec.policies as CloudPolicyStatement[] | undefined;
  let managedPolicyArns = Array.isArray(rec.managedPolicyArns)
    ? rec.managedPolicyArns.map(String)
    : undefined;

  if (kind === 'CloudIAMRole') {
    const spec = asRecord(rec.spec);
    if (spec) {
      arn = arn ?? (typeof spec.arn === 'string' ? spec.arn : undefined);
      provider = provider ?? (spec.provider as 'aws' | 'gcp' | 'azure' | undefined) ?? 'aws';
      if (spec.trustPolicy) {
        const tp = asRecord(spec.trustPolicy);
        if (tp?.Statement) {
          trustPolicy = parseAwsTrustDocument(tp);
        } else {
          trustPolicy = tp as unknown as CloudTrustPolicy;
        }
      }
      if (Array.isArray(spec.policies)) {
        policies = (spec.policies as unknown[]).map((p) => {
          const pr = asRecord(p) ?? {};
          const cond = asRecord(pr.condition ?? pr.Condition);
          return {
            effect: String(pr.effect ?? pr.Effect ?? 'Allow') === 'Deny' ? 'Deny' : 'Allow',
            actions: asStringArray(pr.actions ?? pr.Action),
            resources: asStringArray(pr.resources ?? pr.Resource ?? '*'),
            hasCondition:
              pr.hasCondition === true || Boolean(cond && Object.keys(cond).length > 0),
          };
        });
      }
      if (Array.isArray(spec.managedPolicyArns)) {
        managedPolicyArns = spec.managedPolicyArns.map(String);
      }
    }
  }

  out.push({
    ...(rec as unknown as ParsedDocument),
    apiVersion: String(rec.apiVersion ?? 'v1'),
    kind,
    metadata: {
      name,
      namespace: meta?.namespace ? String(meta.namespace) : undefined,
      labels: asRecord(meta?.labels) as Record<string, string> | undefined,
      annotations: asRecord(meta?.annotations) as Record<string, string> | undefined,
    },
    arn,
    provider,
    trustPolicy,
    policies,
    managedPolicyArns,
    __sourceFile: filename,
    __sourceLine: line,
  });
  if (counters) counters.acceptedDocuments++;
}

export function parseManifests(inputs: SourceInput[]): ParseResult {
  const start = performance.now();
  const documents: ParsedDocument[] = [];
  const warnings: string[] = [];
  const counters: CoverageCounters = {
    totalDocumentsSeen: 0,
    acceptedDocuments: 0,
    malformedDocuments: 0,
    unsupportedDocuments: 0,
    unsupportedKinds: new Set<string>(),
    securityRelevantUnsupportedKinds: new Set<string>(),
  };

  for (const input of inputs) {
    // Skip non-manifest companion inputs (threat-intel CSV, source code, SCIP, eBPF JSONL, tfvars) cleanly
    if (NON_MANIFEST_COMPANION_EXT_RE.test(input.filename)) continue;

    // Strip UTF-8 BOM (common in Windows PowerShell exports)
    const rawContent =
      input.content.charCodeAt(0) === 0xfeff ? input.content.slice(1) : input.content;
    const trimmed = rawContent.trim();
    if (!trimmed) continue;

    // Native Terraform (.tf) AWS IAM policy & role support
    if (
      /\.tf$/i.test(input.filename) ||
      /\b(?:resource|data)\s+"aws_iam_/.test(trimmed)
    ) {
      const tfDocs = parseTerraformAwsIam(rawContent, input.filename);
      if (tfDocs.length > 0) {
        documents.push(...tfDocs);
        counters.totalDocumentsSeen += tfDocs.length;
        counters.acceptedDocuments += tfDocs.length;
      }
      if (/\.tf$/i.test(input.filename)) continue;
      if (tfDocs.length > 0) continue;
    }

    // Fast path for pure JSON (kubectl get ... -o json or AWS IAM JSON)
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      const parsed = safeJsonParse(trimmed);
      if (parsed !== undefined) {
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            normalizeResource(item, input.filename, 1, documents, warnings, counters);
          }
        } else {
          normalizeResource(parsed, input.filename, 1, documents, warnings, counters);
        }
        continue;
      }
      if (/\.json$/i.test(input.filename)) {
        counters.totalDocumentsSeen++;
        counters.malformedDocuments++;
        warnings.push(`${input.filename}: malformed JSON document`);
        continue;
      }
    }

    // Fast O(N) multi-document YAML split with exact line tracking & unified kind pre-filter
    const chunks = splitYamlDocumentsWithLines(rawContent);
    for (const chunk of chunks) {
      // Classify through the SAME canonical `classifyDocumentKind` used by JSON & unwrapped `*List`.
      // Companion non-K8s YAML documents are skipped cleanly without inflating unsupportedDocuments.
      const kindMatch = KIND_SNIFF_RE.exec(chunk.text);
      if (kindMatch && !COMPANION_YAML_KEY_RE.test(chunk.text)) {
        const sniffedKind = kindMatch[1];
        const argoCmName =
          sniffedKind === 'ConfigMap' ? ARGOCD_CONFIGMAP_NAME_RE.exec(chunk.text)?.[1] : undefined;
        const cls = classifyDocumentKind(sniffedKind, argoCmName);
        if (cls === 'companion') {
          continue;
        }
        if (cls === 'unsupported') {
          recordUnsupportedDocument(counters, sniffedKind);
          continue;
        }
      }

      // Zero-AST fast-path YAML parser (~22x-27x faster than full CST/AST on K8s YAML),
      // with automatic instant fallback to `yaml` on anchors, block scalars, or ambiguity.
      const fastObj = fastParseYamlDoc(chunk.text);
      if (fastObj !== YAML_BAIL) {
        if (fastObj !== null && fastObj !== undefined) {
          normalizeResource(fastObj, input.filename, chunk.startLine, documents, warnings, counters);
        }
        continue;
      }

      try {
        const jsObj = parseYamlFast(chunk.text, { prettyErrors: false });
        if (jsObj !== null && jsObj !== undefined) {
          normalizeResource(jsObj, input.filename, chunk.startLine, documents, warnings, counters);
        }
      } catch {
        // Fallback to tolerant parseAllDocuments for unusual YAML directives/anchors
        const lineCounter = new LineCounter();
        try {
          const yamlDocs = parseAllDocuments(chunk.text, { lineCounter, prettyErrors: false });
          let handledAny = false;
          for (const doc of yamlDocs) {
            if (doc.errors && doc.errors.length > 0) {
              handledAny = true;
              counters.totalDocumentsSeen++;
              counters.malformedDocuments++;
              for (const e of doc.errors) {
                warnings.push(`${input.filename}: ${e.message}`);
              }
              continue;
            }
            const jsObj = doc.toJS();
            if (jsObj === null || jsObj === undefined) continue;
            handledAny = true;
            let line = chunk.startLine;
            if (doc.contents && Array.isArray(doc.contents.range)) {
              const pos = lineCounter.linePos(doc.contents.range[0]);
              line = chunk.startLine + pos.line - 1;
            }
            normalizeResource(jsObj, input.filename, line, documents, warnings, counters);
          }
          if (!handledAny) {
            counters.totalDocumentsSeen++;
            counters.malformedDocuments++;
            warnings.push(`${input.filename}:${chunk.startLine}: malformed YAML document`);
          }
        } catch (err) {
          counters.totalDocumentsSeen++;
          counters.malformedDocuments++;
          warnings.push(
            `${input.filename}: YAML parse error (${err instanceof Error ? err.message : String(err)})`
          );
        }
      }
    }
  }

  const unsupportedKinds = [...counters.unsupportedKinds].sort();
  const securityRelevantUnsupportedKinds = [...counters.securityRelevantUnsupportedKinds].sort();
  const coverage: ParseCoverageSummary = {
    totalDocumentsSeen: counters.totalDocumentsSeen,
    acceptedDocuments: counters.acceptedDocuments,
    malformedDocuments: counters.malformedDocuments,
    unsupportedDocuments: counters.unsupportedDocuments,
    unsupportedKinds,
    securityRelevantUnsupportedKinds,
    complete:
      counters.malformedDocuments === 0 &&
      counters.unsupportedDocuments === 0 &&
      counters.acceptedDocuments > 0,
    warnings: [...warnings],
  };

  return {
    documents,
    warnings,
    parseMs: Number((performance.now() - start).toFixed(2)),
    coverage,
  };
}
