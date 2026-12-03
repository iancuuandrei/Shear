import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseAllDocuments, visit } from 'yaml';
import { z } from 'zod';
import {
  solveProtectedRepair,
  verifyProtectedRepair,
  type GraphNode,
  type GraphEdge,
  type ProtectedRepairContract,
  type ProtectedRepairResult,
} from '@shear/core';

const api = 'rbac.authorization.k8s.io';
const RBAC_KINDS = new Set(['Role', 'RoleBinding', 'ClusterRole', 'ClusterRoleBinding']);

const nonEmpty = z.string().min(1);
const dnsName = nonEmpty
  .max(253)
  .regex(/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*$/);
const rbacName = nonEmpty
  .max(253)
  .refine(
    (v) => v !== '.' && v !== '..' && !/[/%\\\s\x00-\x1f\x7f]/.test(v),
    'Invalid Kubernetes RBAC object name'
  );
const namespace = nonEmpty.max(63).regex(/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$/);
const optionalNamespace = z.union([z.literal(''), namespace]);
const saIdentity = z.object({ name: dnsName, namespace }).strict();

// ---------------------------------------------------------------------------
// Legacy v1 strict namespaced RBAC schemas (scope: 'supplied-namespaced-rbac')
// ---------------------------------------------------------------------------
const legacyMetadata = saIdentity.extend({
  annotations: z.record(z.string()).optional(),
  labels: z.record(z.string()).optional(),
});
const legacyRule = z
  .object({
    apiGroups: z.array(z.string()).min(1),
    resources: z.array(nonEmpty).min(1),
    verbs: z.array(nonEmpty).min(1),
    resourceNames: z.array(nonEmpty).optional(),
  })
  .strict();
const legacyRole = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('Role'),
    metadata: legacyMetadata,
    rules: z.array(legacyRule),
  })
  .strict();
const legacySubject = saIdentity.extend({
  kind: z.literal('ServiceAccount'),
  apiGroup: z.literal('').optional(),
});
const legacyBinding = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('RoleBinding'),
    metadata: legacyMetadata,
    roleRef: z.object({ apiGroup: z.literal(api), kind: z.literal('Role'), name: dnsName }).strict(),
    subjects: z.array(legacySubject).optional().default([]),
  })
  .strict();
const legacyRbacResource = z.discriminatedUnion('kind', [legacyRole, legacyBinding]);

const legacyRequest = z
  .object({
    serviceAccount: saIdentity,
    namespace,
    apiGroup: z.enum(['', 'apps']),
    resource: z.enum(['configmaps', 'secrets', 'deployments']),
    verb: z.enum(['get', 'update', 'patch', 'delete']),
    name: dnsName,
  })
  .strict()
  .refine((r) => r.apiGroup === (r.resource === 'deployments' ? 'apps' : ''), 'Unexpected API group');

const legacyEditBase = z
  .object({ id: nonEmpty, cost: z.number().int().positive().safe(), namespace, name: dnsName })
  .strict();
const legacyEditType = z.discriminatedUnion('op', [
  legacyEditBase.extend({ op: z.literal('remove-binding-subject'), subject: saIdentity }),
  legacyEditBase.extend({ op: z.literal('remove-role-rule'), ruleIndex: z.number().int().nonnegative().safe() }),
  legacyEditBase.extend({
    op: z.literal('remove-rule-verb'),
    ruleIndex: z.number().int().nonnegative().safe(),
    verb: nonEmpty,
  }),
]);

const legacySpecification = z
  .object({
    version: z.literal(1),
    scope: z.literal('supplied-namespaced-rbac'),
    forbidden: z.array(legacyRequest).min(1),
    required: z.array(legacyRequest),
    preserveOtherSupportedAccess: z.boolean().optional(),
    edits: z.array(legacyEditType).optional(),
    editCosts: z
      .object({
        'remove-binding-subject': z.number().int().positive().safe().optional(),
        'remove-role-rule': z.number().int().positive().safe().optional(),
        'remove-rule-verb': z.number().int().positive().safe().optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

// ---------------------------------------------------------------------------
// Full Kubernetes RBAC & mixed-manifest schemas (scope: 'supplied-kubernetes-rbac')
// ---------------------------------------------------------------------------
const stringRecordNullable = z
  .record(z.string())
  .nullable()
  .optional()
  .transform((v) => v ?? undefined);

const k8sNamespacedMetadata = z
  .object({
    name: rbacName,
    namespace: namespace.optional(),
    annotations: stringRecordNullable,
    labels: stringRecordNullable,
    creationTimestamp: z.null().optional(),
  })
  .strict();

const k8sClusterMetadata = z
  .object({
    name: rbacName,
    annotations: stringRecordNullable,
    labels: stringRecordNullable,
    creationTimestamp: z.null().optional(),
  })
  .strict();

const k8sResourceRule = z
  .object({
    apiGroups: z.array(z.string()).min(1),
    resources: z.array(nonEmpty).min(1),
    verbs: z.array(nonEmpty).min(1),
    resourceNames: z
      .array(nonEmpty)
      .nullable()
      .optional()
      .transform((v) => (v && v.length ? v : undefined)),
  })
  .strict();

const k8sNonResourceRule = z
  .object({
    nonResourceURLs: z.array(nonEmpty).min(1),
    verbs: z.array(nonEmpty).min(1),
  })
  .strict();

const k8sClusterRule = z.union([k8sResourceRule, k8sNonResourceRule]);

const k8sRoleDoc = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('Role'),
    metadata: k8sNamespacedMetadata,
    rules: z
      .array(k8sResourceRule)
      .nullable()
      .optional()
      .transform((v) => v ?? []),
  })
  .strict();

const k8sClusterRoleDoc = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('ClusterRole'),
    metadata: k8sClusterMetadata,
    rules: z
      .array(k8sClusterRule)
      .nullable()
      .optional()
      .transform((v) => v ?? []),
    aggregationRule: z.unknown().optional(),
  })
  .strict();

const k8sBindingSubject = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('ServiceAccount'),
      name: dnsName,
      namespace: namespace.optional(),
      apiGroup: z.literal('').optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('User'),
      name: nonEmpty,
      apiGroup: z.literal(api).optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('Group'),
      name: nonEmpty,
      apiGroup: z.literal(api).optional(),
    })
    .strict(),
]);

const k8sRoleBindingDoc = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('RoleBinding'),
    metadata: k8sNamespacedMetadata,
    roleRef: z
      .object({
        apiGroup: z.literal(api),
        kind: z.enum(['Role', 'ClusterRole']),
        name: rbacName,
      })
      .strict(),
    subjects: z
      .array(k8sBindingSubject)
      .nullable()
      .optional()
      .transform((v) => v ?? []),
  })
  .strict();

const k8sClusterRoleBindingDoc = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('ClusterRoleBinding'),
    metadata: k8sClusterMetadata,
    roleRef: z
      .object({
        apiGroup: z.literal(api),
        kind: z.literal('ClusterRole'),
        name: rbacName,
      })
      .strict(),
    subjects: z
      .array(k8sBindingSubject)
      .nullable()
      .optional()
      .transform((v) => v ?? []),
  })
  .strict();

const k8sRbacDoc = z
  .discriminatedUnion('kind', [
    k8sRoleDoc,
    k8sClusterRoleDoc,
    k8sRoleBindingDoc,
    k8sClusterRoleBindingDoc,
  ])
  .superRefine((doc, ctx) => {
    if (doc.kind === 'ClusterRole' && doc.aggregationRule !== undefined && doc.aggregationRule !== null) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'ClusterRole aggregationRule depends on cluster-wide label aggregation outside the supplied manifests',
      });
    }
  });

const contractSubjectSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('ServiceAccount'), namespace, name: dnsName }).strict(),
  z.object({ kind: z.literal('User'), name: nonEmpty }).strict(),
  z.object({ kind: z.literal('Group'), name: nonEmpty }).strict(),
]);

const concreteResourceName = nonEmpty.refine(
  (v) => v !== '*' && !v.startsWith('*/') && !v.endsWith('/*'),
  'Request resource must be a concrete resource or resource/subresource'
);
const concreteVerb = nonEmpty.refine((v) => v !== '*', 'Request verb must be concrete');
const concreteApiGroup = z.string().refine((v) => v !== '*', 'Request apiGroup must be concrete');
const concreteNonResourceUrl = nonEmpty.refine(
  (v) => v.startsWith('/') && !v.includes('*'),
  'Request nonResourceURL must be a concrete path starting with /'
);
const concreteObjectName = z.union([
  z.literal(''),
  nonEmpty.max(253).refine((v) => v !== '.' && v !== '..' && !/[/%\\\s\x00-\x1f\x7f]/.test(v), 'Invalid object name'),
]);

const k8sResourceRequest = z
  .object({
    serviceAccount: saIdentity.optional(),
    subject: contractSubjectSchema.optional(),
    namespace: optionalNamespace,
    apiGroup: concreteApiGroup,
    resource: concreteResourceName,
    verb: concreteVerb,
    name: concreteObjectName,
  })
  .strict()
  .refine((r) => Boolean(r.serviceAccount) !== Boolean(r.subject), 'Specify exactly one of serviceAccount or subject');

const k8sNonResourceRequest = z
  .object({
    serviceAccount: saIdentity.optional(),
    subject: contractSubjectSchema.optional(),
    nonResourceURL: concreteNonResourceUrl,
    verb: concreteVerb,
  })
  .strict()
  .refine((r) => Boolean(r.serviceAccount) !== Boolean(r.subject), 'Specify exactly one of serviceAccount or subject');

const k8sRequestSchema = z.union([k8sResourceRequest, k8sNonResourceRequest]);

const k8sEditSubjectSchema = z.union([contractSubjectSchema, saIdentity]);

const k8sEditType = z
  .discriminatedUnion('op', [
    z
      .object({
        id: nonEmpty,
        cost: z.number().int().positive().safe(),
        op: z.literal('remove-binding-subject'),
        targetKind: z.enum(['RoleBinding', 'ClusterRoleBinding']).optional(),
        namespace: namespace.optional(),
        name: rbacName,
        subject: k8sEditSubjectSchema,
      })
      .strict(),
    z
      .object({
        id: nonEmpty,
        cost: z.number().int().positive().safe(),
        op: z.literal('remove-role-rule'),
        targetKind: z.enum(['Role', 'ClusterRole']).optional(),
        namespace: namespace.optional(),
        name: rbacName,
        ruleIndex: z.number().int().nonnegative().safe(),
      })
      .strict(),
    z
      .object({
        id: nonEmpty,
        cost: z.number().int().positive().safe(),
        op: z.literal('remove-rule-verb'),
        targetKind: z.enum(['Role', 'ClusterRole']).optional(),
        namespace: namespace.optional(),
        name: rbacName,
        ruleIndex: z.number().int().nonnegative().safe(),
        verb: concreteVerb,
      })
      .strict(),
    z
      .object({
        id: nonEmpty,
        cost: z.number().int().positive().safe(),
        op: z.literal('remove-rule-resource'),
        targetKind: z.enum(['Role', 'ClusterRole']).optional(),
        namespace: namespace.optional(),
        name: rbacName,
        ruleIndex: z.number().int().nonnegative().safe(),
        resource: concreteResourceName,
      })
      .strict(),
  ])
  .superRefine((e, ctx) => {
    const kind =
      e.targetKind ?? (e.op === 'remove-binding-subject' ? 'RoleBinding' : 'Role');
    const isCluster = kind === 'ClusterRole' || kind === 'ClusterRoleBinding';
    if (isCluster && e.namespace !== undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: `${kind} edit must not specify namespace` });
    }
    if (!isCluster && e.namespace === undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: `${kind} edit requires namespace` });
    }
  });

const k8sSpecification = z
  .object({
    version: z.literal(1),
    scope: z.literal('supplied-kubernetes-rbac'),
    defaultNamespace: namespace.optional(),
    forbidden: z.array(k8sRequestSchema).min(1),
    required: z.array(k8sRequestSchema),
    preserveOtherSupportedAccess: z.boolean().optional(),
    edits: z.array(k8sEditType).optional(),
    editCosts: z
      .object({
        'remove-binding-subject': z.number().int().positive().safe().optional(),
        'remove-role-rule': z.number().int().positive().safe().optional(),
        'remove-rule-verb': z.number().int().positive().safe().optional(),
        'remove-rule-resource': z.number().int().positive().safe().optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

const specification = z.discriminatedUnion('scope', [legacySpecification, k8sSpecification]);

// ---------------------------------------------------------------------------
// Internal normalized model
// ---------------------------------------------------------------------------
export type RbacRepairScope = 'supplied-namespaced-rbac' | 'supplied-kubernetes-rbac';

type NormalizedSubject =
  | { kind: 'ServiceAccount'; namespace: string; name: string }
  | { kind: 'User'; name: string }
  | { kind: 'Group'; name: string };

interface NormalizedRule {
  apiGroups?: string[];
  resources?: string[];
  resourceNames?: string[];
  nonResourceURLs?: string[];
  verbs: string[];
}

interface NormalizedRole {
  kind: 'Role' | 'ClusterRole';
  namespace: string; // '' for ClusterRole
  name: string;
  rules: NormalizedRule[];
}

interface NormalizedBinding {
  kind: 'RoleBinding' | 'ClusterRoleBinding';
  namespace: string; // '' for ClusterRoleBinding
  name: string;
  roleRef: { kind: 'Role' | 'ClusterRole'; name: string };
  subjects: NormalizedSubject[];
}

type NormalizedResource = NormalizedRole | NormalizedBinding;

type NormalizedRequest =
  | {
      kind: 'resource';
      subject: NormalizedSubject;
      namespace: string;
      apiGroup: string;
      resource: string;
      verb: string;
      name: string;
    }
  | {
      kind: 'nonResource';
      subject: NormalizedSubject;
      nonResourceURL: string;
      verb: string;
    };

type NormalizedEdit =
  | {
      id: string;
      cost: number;
      op: 'remove-binding-subject';
      targetKind: 'RoleBinding' | 'ClusterRoleBinding';
      namespace: string;
      name: string;
      subject: NormalizedSubject;
    }
  | {
      id: string;
      cost: number;
      op: 'remove-role-rule';
      targetKind: 'Role' | 'ClusterRole';
      namespace: string;
      name: string;
      ruleIndex: number;
    }
  | {
      id: string;
      cost: number;
      op: 'remove-rule-verb';
      targetKind: 'Role' | 'ClusterRole';
      namespace: string;
      name: string;
      ruleIndex: number;
      verb: string;
    }
  | {
      id: string;
      cost: number;
      op: 'remove-rule-resource';
      targetKind: 'Role' | 'ClusterRole';
      namespace: string;
      name: string;
      ruleIndex: number;
      resource: string;
    };

interface NormalizedContract {
  version: 1;
  scope: RbacRepairScope;
  defaultNamespace?: string;
  forbidden: NormalizedRequest[];
  required: NormalizedRequest[];
  preserveOtherSupportedAccess: boolean;
  edits: NormalizedEdit[];
  editCosts?: {
    'remove-binding-subject'?: number;
    'remove-role-rule'?: number;
    'remove-rule-verb'?: number;
    'remove-rule-resource'?: number;
  };
}

type Location = {
  document: number;
  field: 'rules' | 'subjects';
  index: number;
  verb?: string;
  resource?: string;
};

interface BindingGrant {
  binding: NormalizedBinding;
  subjectIndex: number;
  role: NormalizedRole;
}

interface RuleGrant extends BindingGrant {
  ruleIndex: number;
}

const key = (...fields: (string | number)[]) => JSON.stringify(fields);
const resourceKey = (r: { kind: string; namespace: string; name: string }) => key(r.kind, r.namespace, r.name);
const subjectKey = (s: NormalizedSubject) =>
  s.kind === 'ServiceAccount' ? key(s.kind, s.namespace, s.name) : key(s.kind, s.name);
const locationKey = (l: Location) => key(l.document, l.field, l.index, l.verb ?? '', l.resource ?? '');
const digest = (input: string) => 'sha256:' + createHash('sha256').update(input).digest('hex');
const read = (file: string) =>
  new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(file));

function normalizeSubjectInput(s: z.infer<typeof k8sEditSubjectSchema>): NormalizedSubject {
  if ('kind' in s) return s;
  return { kind: 'ServiceAccount', namespace: s.namespace, name: s.name };
}

function normalizeRequest(raw: z.infer<typeof legacyRequest> | z.infer<typeof k8sRequestSchema>): NormalizedRequest {
  const subj: NormalizedSubject =
    'subject' in raw && raw.subject
      ? raw.subject
      : { kind: 'ServiceAccount', namespace: raw.serviceAccount!.namespace, name: raw.serviceAccount!.name };
  if ('nonResourceURL' in raw) {
    return {
      kind: 'nonResource',
      subject: subj,
      nonResourceURL: raw.nonResourceURL,
      verb: raw.verb,
    };
  }
  return {
    kind: 'resource',
    subject: subj,
    namespace: raw.namespace,
    apiGroup: raw.apiGroup,
    resource: raw.resource,
    verb: raw.verb,
    name: raw.name,
  };
}

function normalizeEdit(raw: z.infer<typeof legacyEditType> | z.infer<typeof k8sEditType>): NormalizedEdit {
  if (raw.op === 'remove-binding-subject') {
    const targetKind = 'targetKind' in raw && raw.targetKind ? raw.targetKind : 'RoleBinding';
    return {
      id: raw.id,
      cost: raw.cost,
      op: raw.op,
      targetKind,
      namespace: targetKind === 'ClusterRoleBinding' ? '' : raw.namespace!,
      name: raw.name,
      subject: normalizeSubjectInput(raw.subject),
    };
  }
  const targetKind = 'targetKind' in raw && raw.targetKind ? raw.targetKind : 'Role';
  const base = {
    id: raw.id,
    cost: raw.cost,
    targetKind,
    namespace: targetKind === 'ClusterRole' ? '' : raw.namespace!,
    name: raw.name,
    ruleIndex: raw.ruleIndex,
  } as const;
  if (raw.op === 'remove-role-rule') return { ...base, op: 'remove-role-rule' };
  if (raw.op === 'remove-rule-verb') return { ...base, op: 'remove-rule-verb', verb: raw.verb };
  return { ...base, op: 'remove-rule-resource', resource: raw.resource };
}

/**
 * Exact Kubernetes SubjectMatches semantics (k8s.io/kubernetes/plugin/pkg/auth/authorizer/rbac).
 */
function subjectMatches(req: NormalizedSubject, bind: NormalizedSubject): boolean {
  if (req.kind === 'ServiceAccount') {
    if (bind.kind === 'ServiceAccount') {
      return bind.namespace === req.namespace && bind.name === req.name;
    }
    if (bind.kind === 'User') {
      return bind.name === `system:serviceaccount:${req.namespace}:${req.name}`;
    }
    return (
      bind.name === 'system:authenticated' ||
      bind.name === 'system:serviceaccounts' ||
      bind.name === `system:serviceaccounts:${req.namespace}`
    );
  }
  if (req.kind === 'User') {
    if (bind.kind === 'User') return bind.name === req.name;
    if (bind.kind === 'ServiceAccount') {
      return req.name === `system:serviceaccount:${bind.namespace}:${bind.name}`;
    }
    if (req.name === 'system:anonymous') return bind.name === 'system:unauthenticated';
    if (bind.name === 'system:authenticated') return true;
    const saPrefix = 'system:serviceaccount:';
    if (req.name.startsWith(saPrefix)) {
      const rest = req.name.slice(saPrefix.length);
      const colon = rest.indexOf(':');
      if (colon > 0 && colon < rest.length - 1) {
        const ns = rest.slice(0, colon);
        if (bind.name === 'system:serviceaccounts' || bind.name === `system:serviceaccounts:${ns}`) {
          return true;
        }
      }
    }
    return false;
  }
  return bind.kind === 'Group' && bind.name === req.name;
}

/**
 * Exact Kubernetes ResourceMatches semantics (k8s.io/kubernetes/pkg/registry/rbac/validation/rule.go).
 */
function resourceMatches(ruleResources: string[], requestedResource: string): boolean {
  const slash = requestedResource.indexOf('/');
  const subresource = slash >= 0 ? requestedResource.slice(slash + 1) : '';
  for (const r of ruleResources) {
    if (r === '*' || r === requestedResource) return true;
    if (subresource.length > 0 && r === '*/' + subresource) return true;
  }
  return false;
}

/**
 * Exact Kubernetes NonResourceURLMatches semantics (k8s.io/kubernetes/pkg/registry/rbac/validation/rule.go).
 */
function nonResourceURLMatches(ruleURLs: string[], requestedURL: string): boolean {
  for (const u of ruleURLs) {
    if (u === '*' || u === requestedURL) return true;
    if (u.endsWith('*')) {
      const prefix = u.replace(/\*+$/, '');
      if (requestedURL.startsWith(prefix)) return true;
    }
  }
  return false;
}

function matchesResourceOperation(
  policy: NormalizedRule,
  op: { apiGroup: string; resource: string; verb: string }
): boolean {
  if (!policy.apiGroups || !policy.resources) return false;
  return (
    (policy.apiGroups.includes('*') || policy.apiGroups.includes(op.apiGroup)) &&
    resourceMatches(policy.resources, op.resource) &&
    (policy.verbs.includes('*') || policy.verbs.includes(op.verb))
  );
}

function matchesNonResourceOperation(
  policy: NormalizedRule,
  op: { nonResourceURL: string; verb: string }
): boolean {
  if (!policy.nonResourceURLs) return false;
  return (
    nonResourceURLMatches(policy.nonResourceURLs, op.nonResourceURL) &&
    (policy.verbs.includes('*') || policy.verbs.includes(op.verb))
  );
}

function isRbacLikeObject(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false;
  const obj = val as Record<string, unknown>;
  const k = typeof obj.kind === 'string' ? obj.kind : '';
  const apiVer = typeof obj.apiVersion === 'string' ? obj.apiVersion : '';
  if (RBAC_KINDS.has(k) || apiVer.startsWith(api + '/') || apiVer === api) return true;
  return false;
}

function containsRbacInList(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false;
  const obj = val as Record<string, unknown>;
  if (Array.isArray(obj.items)) {
    return obj.items.some((item) => isRbacLikeObject(item) || containsRbacInList(item));
  }
  return false;
}

function readResources(source: string, scope: RbacRepairScope, defaultNamespace?: string) {
  const docs = parseAllDocuments(source, { uniqueKeys: true });
  if (!docs.length) throw new Error('An authored RBAC manifest is required');
  const legacy = parseAllDocuments(source, { version: '1.1', merge: false, uniqueKeys: true });
  if (legacy.length !== docs.length) {
    throw new Error('Ambiguous YAML scalar or dialect; quote string values explicitly');
  }

  const resources: (NormalizedResource | null)[] = [];
  const positions = new Map<string, number>();

  for (let i = 0; i < docs.length; i++) {
    const doc = docs[i];
    const legDoc = legacy[i];

    if (scope === 'supplied-namespaced-rbac') {
      if (doc.errors.length || doc.warnings.length || doc.directives?.yaml.explicit) {
        throw new Error('Invalid YAML in document ' + (i + 1));
      }
      visit(doc, {
        Alias: () => {
          throw new Error('YAML aliases are outside the supported RBAC scope');
        },
      });
      const val = doc.toJS();
      const parsed = legacyRbacResource.safeParse(val);
      if (!parsed.success) {
        throw new Error('Unsupported RBAC document ' + (i + 1) + ': ' + parsed.error.message);
      }
      if (
        legDoc.errors.length ||
        legDoc.warnings.length ||
        JSON.stringify(legDoc.toJS()) !== JSON.stringify(val)
      ) {
        throw new Error('Ambiguous YAML scalar or dialect; quote string values explicitly');
      }
      const r = parsed.data;
      const normalized: NormalizedResource =
        r.kind === 'Role'
          ? {
              kind: 'Role',
              namespace: r.metadata.namespace,
              name: r.metadata.name,
              rules: r.rules.map((rule) => ({
                apiGroups: rule.apiGroups,
                resources: rule.resources,
                verbs: rule.verbs,
                ...(rule.resourceNames?.length ? { resourceNames: rule.resourceNames } : {}),
              })),
            }
          : {
              kind: 'RoleBinding',
              namespace: r.metadata.namespace,
              name: r.metadata.name,
              roleRef: { kind: 'Role', name: r.roleRef.name },
              subjects: r.subjects.map((s) => ({
                kind: 'ServiceAccount' as const,
                namespace: s.namespace,
                name: s.name,
              })),
            };
      const id = resourceKey(normalized);
      if (positions.has(id)) throw new Error('Duplicate RBAC object ' + id);
      positions.set(id, i);
      resources.push(normalized);
      continue;
    }

    // Scope: 'supplied-kubernetes-rbac'
    if (doc.errors.length) {
      throw new Error('Invalid YAML in document ' + (i + 1));
    }
    const val = doc.toJS();
    if (legDoc.errors.length) {
      throw new Error('Invalid YAML 1.1 document ' + (i + 1));
    }
    const legVal = legDoc.toJS();

    if (containsRbacInList(val) || containsRbacInList(legVal)) {
      throw new Error('RBAC resources inside List objects are outside the supported RBAC scope (document ' + (i + 1) + ')');
    }

    const rbac12 = isRbacLikeObject(val);
    const rbac11 = isRbacLikeObject(legVal);
    if (!rbac12 && !rbac11) {
      // Non-RBAC or empty document: preserved byte-for-byte untouched.
      resources.push(null);
      continue;
    }

    // Strict validation on every RBAC document.
    if (doc.warnings.length || doc.directives?.yaml.explicit) {
      throw new Error('Invalid YAML in RBAC document ' + (i + 1));
    }
    visit(doc, {
      Alias: () => {
        throw new Error('YAML aliases are outside the supported RBAC scope');
      },
    });
    if (legDoc.warnings.length || JSON.stringify(legVal) !== JSON.stringify(val)) {
      throw new Error('Ambiguous YAML scalar or dialect in RBAC document ' + (i + 1) + '; quote string values explicitly');
    }

    const parsed = k8sRbacDoc.safeParse(val);
    if (!parsed.success) {
      throw new Error('Unsupported RBAC document ' + (i + 1) + ': ' + parsed.error.message);
    }
    const r = parsed.data;
    let normalized: NormalizedResource;
    if (r.kind === 'Role') {
      const ns = r.metadata.namespace ?? defaultNamespace;
      if (!ns) {
        throw new Error(
          `Missing namespace on Role "${r.metadata.name}" (document ${i + 1}); specify defaultNamespace in contract for kubectl -n manifests`
        );
      }
      normalized = {
        kind: 'Role',
        namespace: ns,
        name: r.metadata.name,
        rules: r.rules.map((rule) => ({
          apiGroups: rule.apiGroups,
          resources: rule.resources,
          verbs: rule.verbs,
          ...(rule.resourceNames?.length ? { resourceNames: rule.resourceNames } : {}),
        })),
      };
    } else if (r.kind === 'ClusterRole') {
      normalized = {
        kind: 'ClusterRole',
        namespace: '',
        name: r.metadata.name,
        rules: r.rules.map((rule) =>
          'nonResourceURLs' in rule
            ? { nonResourceURLs: rule.nonResourceURLs, verbs: rule.verbs }
            : {
                apiGroups: rule.apiGroups,
                resources: rule.resources,
                verbs: rule.verbs,
                ...(rule.resourceNames?.length ? { resourceNames: rule.resourceNames } : {}),
              }
        ),
      };
    } else if (r.kind === 'RoleBinding') {
      const ns = r.metadata.namespace ?? defaultNamespace;
      if (!ns) {
        throw new Error(
          `Missing namespace on RoleBinding "${r.metadata.name}" (document ${i + 1}); specify defaultNamespace in contract for kubectl -n manifests`
        );
      }
      normalized = {
        kind: 'RoleBinding',
        namespace: ns,
        name: r.metadata.name,
        roleRef: { kind: r.roleRef.kind, name: r.roleRef.name },
        subjects: r.subjects.map((s) =>
          s.kind === 'ServiceAccount'
            ? { kind: 'ServiceAccount' as const, namespace: s.namespace ?? ns, name: s.name }
            : s.kind === 'User'
              ? { kind: 'User' as const, name: s.name }
              : { kind: 'Group' as const, name: s.name }
        ),
      };
    } else {
      normalized = {
        kind: 'ClusterRoleBinding',
        namespace: '',
        name: r.metadata.name,
        roleRef: { kind: 'ClusterRole', name: r.roleRef.name },
        subjects: r.subjects.map((s) => {
          if (s.kind === 'ServiceAccount') {
            if (!s.namespace) {
              throw new Error(
                `ClusterRoleBinding "${r.metadata.name}" ServiceAccount subject "${s.name}" requires an explicit namespace`
              );
            }
            return { kind: 'ServiceAccount' as const, namespace: s.namespace, name: s.name };
          }
          return s.kind === 'User'
            ? { kind: 'User' as const, name: s.name }
            : { kind: 'Group' as const, name: s.name };
        }),
      };
    }

    const id = resourceKey(normalized);
    if (positions.has(id)) throw new Error('Duplicate RBAC object ' + id);
    positions.set(id, i);
    resources.push(normalized);
  }

  // Resolve all binding roleRefs strictly (fail closed on unresolved external/built-in roles).
  const bindingGrants: BindingGrant[] = [];
  for (const r of resources) {
    if (!r || (r.kind !== 'RoleBinding' && r.kind !== 'ClusterRoleBinding')) continue;
    const refNs = r.roleRef.kind === 'ClusterRole' ? '' : r.namespace;
    const roleDocIdx = positions.get(key(r.roleRef.kind, refNs, r.roleRef.name));
    if (roleDocIdx === undefined) {
      throw new Error(`Missing ${r.roleRef.kind} ${refNs ? refNs + '/' : ''}${r.roleRef.name} for binding ${resourceKey(r)}`);
    }
    const targetRole = resources[roleDocIdx] as NormalizedRole;
    r.subjects.forEach((_subj, subjectIndex) => {
      bindingGrants.push({ binding: r, subjectIndex, role: targetRole });
    });
  }

  return { docs, resources, positions, bindingGrants };
}

type Inventory = ReturnType<typeof readResources>;

function editLocations(inv: Inventory, contract: NormalizedContract) {
  const edits = new Map<string, Location>();
  const labelAt = new Map<string, string>();
  for (const e of contract.edits) {
    const document = inv.positions.get(key(e.targetKind, e.namespace, e.name));
    if (document === undefined) throw new Error('No source object for edit ' + e.id);
    const r = inv.resources[document];
    if (!r) throw new Error('No RBAC object for edit ' + e.id);
    let loc: Location;
    if (e.op !== 'remove-binding-subject' && (r.kind === 'Role' || r.kind === 'ClusterRole')) {
      if (e.ruleIndex >= r.rules.length) throw new Error('Missing rule for edit ' + e.id);
      const targetRule = r.rules[e.ruleIndex];
      if (e.op === 'remove-rule-verb') {
        if (e.verb === '*' || !targetRule.verbs.includes(e.verb)) {
          throw new Error('Expected an explicit matching verb for edit ' + e.id);
        }
        loc = { document, field: 'rules', index: e.ruleIndex, verb: e.verb };
      } else if (e.op === 'remove-rule-resource') {
        if (
          e.resource === '*' ||
          !targetRule.resources ||
          !targetRule.resources.includes(e.resource)
        ) {
          throw new Error('Expected an explicit matching resource for edit ' + e.id);
        }
        loc = { document, field: 'rules', index: e.ruleIndex, resource: e.resource };
      } else {
        loc = { document, field: 'rules', index: e.ruleIndex };
      }
    } else if (
      e.op === 'remove-binding-subject' &&
      (r.kind === 'RoleBinding' || r.kind === 'ClusterRoleBinding')
    ) {
      const targetKey = subjectKey(e.subject);
      const hits = r.subjects
        .map((s, idx) => (subjectKey(s) === targetKey ? idx : -1))
        .filter((idx) => idx !== -1);
      if (hits.length !== 1) throw new Error('Missing or ambiguous subject for edit ' + e.id);
      loc = { document, field: 'subjects', index: hits[0] };
    } else {
      throw new Error('Invalid edit object');
    }
    if (edits.has(e.id) || labelAt.has(locationKey(loc))) {
      throw new Error('Duplicate edit id or location ' + e.id);
    }
    edits.set(e.id, loc);
    labelAt.set(locationKey(loc), e.id);
  }
  return { edits, labelAt };
}

function grants(inv: Inventory, q: NormalizedRequest): RuleGrant[] {
  const result: RuleGrant[] = [];
  for (const bg of inv.bindingGrants) {
    const boundSubj = bg.binding.subjects[bg.subjectIndex];
    if (!subjectMatches(q.subject, boundSubj)) continue;
    if (q.kind === 'nonResource') {
      // Only ClusterRoleBinding -> ClusterRole grants nonResourceURLs in Kubernetes.
      if (bg.binding.kind !== 'ClusterRoleBinding') continue;
      for (const [ruleIndex, policy] of bg.role.rules.entries()) {
        if (!matchesNonResourceOperation(policy, q)) continue;
        result.push({ ...bg, ruleIndex });
      }
    } else {
      // RoleBinding applies ONLY in its own namespace; ClusterRoleBinding applies everywhere (including cluster-scoped '').
      if (bg.binding.kind === 'RoleBinding' && bg.binding.namespace !== q.namespace) continue;
      for (const [ruleIndex, policy] of bg.role.rules.entries()) {
        if (!matchesResourceOperation(policy, q)) continue;
        if (policy.resourceNames?.length && !policy.resourceNames.includes(q.name)) continue;
        result.push({ ...bg, ruleIndex });
      }
    }
  }
  return result;
}

function requestIdentityKey(q: NormalizedRequest): string {
  if (q.kind === 'nonResource') {
    return key('nonResource', subjectKey(q.subject), q.nonResourceURL, q.verb);
  }
  return key('resource', subjectKey(q.subject), q.namespace, q.apiGroup, q.resource, q.verb, q.name);
}

function requestScopeKey(q: {
  subject: NormalizedSubject;
  namespace: string;
  apiGroup: string;
  resource: string;
  verb: string;
}): string {
  return key(subjectKey(q.subject), q.namespace, q.apiGroup, q.resource, q.verb);
}

function freshToken(existing: Set<string>, prefix: string): string {
  let candidate = prefix;
  let idx = 0;
  while (existing.has(candidate)) candidate = `${prefix}-${++idx}`;
  return candidate;
}

function preservationObligationsLegacy(inv: Inventory, spec: NormalizedContract): NormalizedRequest[] {
  const explicitNames = new Map<string, Set<string>>();
  const forbidden = new Set(spec.forbidden.map(requestIdentityKey));
  const required = new Map(spec.required.map((q) => [requestIdentityKey(q), q]));
  for (const q of [...spec.required, ...spec.forbidden]) {
    if (q.kind !== 'resource') continue;
    const scope = requestScopeKey(q);
    let names = explicitNames.get(scope);
    if (!names) explicitNames.set(scope, (names = new Set()));
    names.add(q.name);
  }

  // Group bindings by (namespace, SA) matching original namespaced scope.
  const contexts = new Map<string, { namespace: string; subject: NormalizedSubject; roles: Set<NormalizedRole> }>();
  for (const bg of inv.bindingGrants) {
    const subj = bg.binding.subjects[bg.subjectIndex];
    const ck = key(bg.binding.namespace, subjectKey(subj));
    let ctx = contexts.get(ck);
    if (!ctx) {
      ctx = { namespace: bg.binding.namespace, subject: subj, roles: new Set() };
      contexts.set(ck, ctx);
    }
    ctx.roles.add(bg.role);
  }

  for (const { namespace: ns, subject: subj, roles } of contexts.values()) {
    const rules = [...roles].flatMap((r) => r.rules);
    for (const [apiGroup, resource] of [
      ['', 'configmaps'],
      ['', 'secrets'],
      ['apps', 'deployments'],
    ] as const) {
      for (const verb of ['get', 'update', 'patch', 'delete'] as const) {
        const context = { subject: subj, namespace: ns, apiGroup, resource, verb };
        const scope = requestScopeKey(context);
        const names = new Set<string>();
        let anyName = false;
        for (const policy of rules) {
          if (!matchesResourceOperation(policy, context)) continue;
          if (!policy.resourceNames?.length) anyName = true;
          else {
            for (const literal of policy.resourceNames) {
              if (dnsName.safeParse(literal).success) names.add(literal);
            }
          }
        }
        if (anyName) {
          for (const literal of explicitNames.get(scope) ?? []) names.add(literal);
          names.add(freshToken(names, 'shear-other'));
        }
        for (const resourceName of names) {
          const req: NormalizedRequest = { kind: 'resource', ...context, name: resourceName };
          const id = requestIdentityKey(req);
          if (!forbidden.has(id) && !required.has(id)) required.set(id, req);
        }
      }
    }
  }
  return [...required.values()];
}

/**
 * Exact data-driven finite quotient of all Kubernetes RBAC requests over the
 * supplied manifest (namespaces, cluster scope, API groups, resources/subresources,
 * verbs, resourceNames, nonResourceURLs, and ServiceAccount/User/Group subjects).
 * Any request outside the explicit literals shares the exact authorization result
 * of its fresh wildcard representative before and after any allowed deletion.
 */
function preservationObligationsKubernetes(inv: Inventory, spec: NormalizedContract): NormalizedRequest[] {
  const forbidden = new Set(spec.forbidden.map(requestIdentityKey));
  const required = new Map(spec.required.map((q) => [requestIdentityKey(q), q]));

  const explicitNamesByScope = new Map<string, Set<string>>();
  const explicitUrlsBySubject = new Map<string, Set<string>>();
  const allNamespaces = new Set<string>();
  const allSaNames = new Set<string>();
  const allUserNames = new Set<string>();
  const subjectsMap = new Map<string, NormalizedSubject>();

  const registerSubject = (s: NormalizedSubject) => {
    subjectsMap.set(subjectKey(s), s);
    if (s.kind === 'ServiceAccount') {
      allNamespaces.add(s.namespace);
      allSaNames.add(s.name);
    } else if (s.kind === 'User') {
      allUserNames.add(s.name);
    }
  };

  let hasAuthGroup = false;
  let hasAllSaGroup = false;
  const nsSaGroups = new Set<string>();

  for (const bg of inv.bindingGrants) {
    if (bg.binding.kind === 'RoleBinding') allNamespaces.add(bg.binding.namespace);
    const s = bg.binding.subjects[bg.subjectIndex];
    registerSubject(s);
    if (s.kind === 'Group') {
      if (s.name === 'system:authenticated') hasAuthGroup = true;
      else if (s.name === 'system:serviceaccounts') hasAllSaGroup = true;
      else if (s.name.startsWith('system:serviceaccounts:')) {
        const gns = s.name.slice('system:serviceaccounts:'.length);
        if (namespace.safeParse(gns).success) {
          nsSaGroups.add(gns);
          allNamespaces.add(gns);
        }
      }
    }
  }

  for (const q of [...spec.required, ...spec.forbidden]) {
    registerSubject(q.subject);
    if (q.kind === 'resource') {
      if (q.namespace) allNamespaces.add(q.namespace);
      const scope = requestScopeKey(q);
      let names = explicitNamesByScope.get(scope);
      if (!names) explicitNamesByScope.set(scope, (names = new Set()));
      names.add(q.name);
    } else {
      const sk = subjectKey(q.subject);
      let urls = explicitUrlsBySubject.get(sk);
      if (!urls) explicitUrlsBySubject.set(sk, (urls = new Set()));
      urls.add(q.nonResourceURL);
    }
  }

  const freshNs = freshToken(allNamespaces, 'shear-other-ns');
  const freshSa = freshToken(allSaNames, 'shear-other-sa');
  const freshUser = freshToken(allUserNames, 'shear-other-user');

  if (hasAuthGroup || hasAllSaGroup) {
    registerSubject({ kind: 'ServiceAccount', namespace: freshNs, name: freshSa });
  }
  if (hasAuthGroup) {
    registerSubject({ kind: 'User', name: freshUser });
  }
  for (const gns of nsSaGroups) {
    registerSubject({ kind: 'ServiceAccount', namespace: gns, name: freshSa });
  }

  // Per-subject relevant explicit namespaces from forbidden/required queries.
  const queryNamespacesBySubject = new Map<string, Set<string>>();
  for (const q of [...spec.required, ...spec.forbidden]) {
    if (q.kind !== 'resource') continue;
    const sk = subjectKey(q.subject);
    let set = queryNamespacesBySubject.get(sk);
    if (!set) queryNamespacesBySubject.set(sk, (set = new Set()));
    set.add(q.namespace);
  }

  for (const subj of subjectsMap.values()) {
    const sk = subjectKey(subj);
    const matchingGrants = inv.bindingGrants.filter((bg) => subjectMatches(subj, bg.binding.subjects[bg.subjectIndex]));
    if (!matchingGrants.length) continue;

    const clusterGrants = matchingGrants.filter((bg) => bg.binding.kind === 'ClusterRoleBinding');
    const rbByNs = new Map<string, BindingGrant[]>();
    for (const bg of matchingGrants) {
      if (bg.binding.kind === 'RoleBinding') {
        let list = rbByNs.get(bg.binding.namespace);
        if (!list) rbByNs.set(bg.binding.namespace, (list = []));
        list.push(bg);
      }
    }

    // Target namespaces relevant to this subject:
    // - every namespace where this subject has a RoleBinding
    // - every namespace mentioned in forbidden/required for this subject
    // - cluster-scoped '' and freshNs when this subject has a ClusterRoleBinding
    const targetNamespaces = new Set<string>([...rbByNs.keys(), ...(queryNamespacesBySubject.get(sk) ?? [])]);
    if (clusterGrants.length > 0) {
      targetNamespaces.add('');
      targetNamespaces.add(freshNs);
    }

    // 1. Resource-rule obligations per target namespace
    for (const ns of targetNamespaces) {
      const activeGrants = [...clusterGrants, ...(rbByNs.get(ns) ?? [])];
      if (!activeGrants.length) continue;
      const rules = [...new Set(activeGrants.map((g) => g.role))].flatMap((r) =>
        r.rules.filter((rule) => Boolean(rule.apiGroups && rule.resources))
      );
      if (!rules.length) continue;

      const explicitGroups = new Set<string>();
      const explicitResources = new Set<string>();
      const explicitVerbs = new Set<string>();
      let hasWildcardGroup = false;
      let hasWildcardResource = false;
      let hasWildcardVerb = false;
      const wildcardSubresources = new Set<string>();

      for (const rule of rules) {
        for (const g of rule.apiGroups ?? []) {
          if (g === '*') hasWildcardGroup = true;
          else explicitGroups.add(g);
        }
        for (const res of rule.resources ?? []) {
          if (res === '*') hasWildcardResource = true;
          else if (res.startsWith('*/')) wildcardSubresources.add(res.slice(2));
          else explicitResources.add(res);
        }
        for (const v of rule.verbs) {
          if (v === '*') hasWildcardVerb = true;
          else explicitVerbs.add(v);
        }
      }
      for (const q of [...spec.required, ...spec.forbidden]) {
        if (q.kind === 'resource' && q.namespace === ns && subjectKey(q.subject) === sk) {
          explicitGroups.add(q.apiGroup);
          explicitResources.add(q.resource);
          explicitVerbs.add(q.verb);
        }
      }

      if (hasWildcardGroup) explicitGroups.add(freshToken(explicitGroups, 'shear-other.example'));
      if (hasWildcardResource) {
        explicitResources.add(freshToken(explicitResources, 'shear-other-res'));
        explicitResources.add(freshToken(explicitResources, 'shear-other-res/shear-other-sub'));
      }
      for (const sub of wildcardSubresources) {
        explicitResources.add(freshToken(explicitResources, 'shear-other-res/' + sub));
      }
      if (hasWildcardVerb) explicitVerbs.add(freshToken(explicitVerbs, 'shear-other-verb'));

      const allGroupsArr = [...explicitGroups];
      const allResourcesArr = [...explicitResources];
      const allVerbsArr = [...explicitVerbs];

      // Visit only (group, resource, verb) tuples actually authorized by at least one rule.
      const candidateOps = new Map<string, { apiGroup: string; resource: string; verb: string }>();
      for (const rule of rules) {
        const rGroups = rule.apiGroups!.includes('*') ? allGroupsArr : rule.apiGroups!;
        const rResources = rule.resources!.includes('*')
          ? allResourcesArr
          : [
              ...new Set(
                rule.resources!.flatMap((r) =>
                  r.startsWith('*/')
                    ? allResourcesArr.filter((cand) => cand.endsWith('/' + r.slice(2)))
                    : [r]
                )
              ),
            ];
        const rVerbs = rule.verbs.includes('*') ? allVerbsArr : rule.verbs;
        for (const apiGroup of rGroups) {
          for (const resource of rResources) {
            for (const verb of rVerbs) {
              const opKey = key(apiGroup, resource, verb);
              if (!candidateOps.has(opKey)) candidateOps.set(opKey, { apiGroup, resource, verb });
            }
          }
        }
      }

      for (const op of candidateOps.values()) {
        const context = { subject: subj, namespace: ns, ...op };
        const scope = requestScopeKey(context);
        const names = new Set<string>();
        let anyName = false;
        for (const policy of rules) {
          if (!matchesResourceOperation(policy, op)) continue;
          if (!policy.resourceNames?.length) anyName = true;
          else {
            for (const literal of policy.resourceNames) {
              if (concreteObjectName.safeParse(literal).success) names.add(literal);
            }
          }
        }
        if (anyName) {
          for (const literal of explicitNamesByScope.get(scope) ?? []) names.add(literal);
          names.add(freshToken(names, 'shear-other'));
        }
        for (const resourceName of names) {
          const req: NormalizedRequest = { kind: 'resource', ...context, name: resourceName };
          const id = requestIdentityKey(req);
          if (!forbidden.has(id) && !required.has(id)) required.set(id, req);
        }
      }
    }

    // 2. Non-resource URL obligations (ClusterRoleBinding -> ClusterRole only)
    if (clusterGrants.length > 0) {
      const nonResRules = [...new Set(clusterGrants.map((g) => g.role))].flatMap((r) =>
        r.rules.filter((rule) => Boolean(rule.nonResourceURLs?.length))
      );
      if (nonResRules.length > 0) {
        const urls = new Set<string>(explicitUrlsBySubject.get(sk) ?? []);
        const verbs = new Set<string>();
        let hasWildcardUrl = false;
        let hasWildcardVerb = false;
        const prefixUrls: string[] = [];

        for (const rule of nonResRules) {
          for (const u of rule.nonResourceURLs ?? []) {
            if (u === '*') hasWildcardUrl = true;
            else if (u.endsWith('*')) prefixUrls.push(u.replace(/\*+$/, ''));
            else if (u.startsWith('/')) urls.add(u);
          }
          for (const v of rule.verbs) {
            if (v === '*') hasWildcardVerb = true;
            else verbs.add(v);
          }
        }
        for (const q of [...spec.required, ...spec.forbidden]) {
          if (q.kind === 'nonResource' && subjectKey(q.subject) === sk) {
            urls.add(q.nonResourceURL);
            verbs.add(q.verb);
          }
        }
        if (hasWildcardUrl) urls.add(freshToken(urls, '/shear-other-url'));
        for (const pref of prefixUrls) {
          const base = pref.startsWith('/') ? pref : '/' + pref;
          const sep = base.endsWith('/') ? '' : '/';
          urls.add(freshToken(urls, `${base}${sep}shear-other-url`));
        }
        if (hasWildcardVerb) verbs.add(freshToken(verbs, 'shear-other-verb'));

        for (const nonResourceURL of urls) {
          for (const verb of verbs) {
            if (!nonResRules.some((rule) => matchesNonResourceOperation(rule, { nonResourceURL, verb }))) {
              continue;
            }
            const req: NormalizedRequest = { kind: 'nonResource', subject: subj, nonResourceURL, verb };
            const id = requestIdentityKey(req);
            if (!forbidden.has(id) && !required.has(id)) required.set(id, req);
          }
        }
      }
    }
  }

  return [...required.values()];
}

// Only grants authorizing a forbidden request can benefit from a positive-cost deletion.
function discoverEdits(inv: Inventory, spec: Omit<NormalizedContract, 'edits'>): NormalizedEdit[] {
  const edits = new Map<string, NormalizedEdit>();
  const isLegacy = spec.scope === 'supplied-namespaced-rbac';

  for (const q of spec.forbidden) {
    for (const grant of grants(inv, q)) {
      const { role, binding, ruleIndex } = grant;
      const boundSubj = binding.subjects[grant.subjectIndex];
      const unlinkId = isLegacy
        ? key('subject', binding.namespace, binding.name, (boundSubj as { namespace: string }).namespace, boundSubj.name)
        : key('subject', binding.kind, binding.namespace, binding.name, subjectKey(boundSubj));
      edits.set(unlinkId, {
        id: unlinkId,
        cost: spec.editCosts?.['remove-binding-subject'] ?? 3,
        op: 'remove-binding-subject',
        targetKind: binding.kind,
        namespace: binding.namespace,
        name: binding.name,
        subject: boundSubj,
      });

      const removeId = isLegacy
        ? key('rule', role.namespace, role.name, ruleIndex)
        : key('rule', role.kind, role.namespace, role.name, ruleIndex);
      edits.set(removeId, {
        id: removeId,
        cost: spec.editCosts?.['remove-role-rule'] ?? 2,
        op: 'remove-role-rule',
        targetKind: role.kind,
        namespace: role.namespace,
        name: role.name,
        ruleIndex,
      });

      const policy = role.rules[ruleIndex];
      if (policy.verbs.includes(q.verb) && !policy.verbs.includes('*')) {
        const trimVerbId = isLegacy
          ? key('verb', role.namespace, role.name, ruleIndex, q.verb)
          : key('verb', role.kind, role.namespace, role.name, ruleIndex, q.verb);
        edits.set(trimVerbId, {
          id: trimVerbId,
          cost: spec.editCosts?.['remove-rule-verb'] ?? 1,
          op: 'remove-rule-verb',
          targetKind: role.kind,
          namespace: role.namespace,
          name: role.name,
          ruleIndex,
          verb: q.verb,
        });
      }

      if (!isLegacy && q.kind === 'resource' && policy.resources) {
        const slash = q.resource.indexOf('/');
        const sub = slash >= 0 ? q.resource.slice(slash + 1) : '';
        if (
          policy.resources.includes(q.resource) &&
          !policy.resources.includes('*') &&
          (!sub || !policy.resources.includes('*/' + sub))
        ) {
          const trimResId = key('resource', role.kind, role.namespace, role.name, ruleIndex, q.resource);
          edits.set(trimResId, {
            id: trimResId,
            cost: spec.editCosts?.['remove-rule-resource'] ?? 1,
            op: 'remove-rule-resource',
            targetKind: role.kind,
            namespace: role.namespace,
            name: role.name,
            ruleIndex,
            resource: q.resource,
          });
        }
      }
    }
  }
  return [...edits.values()];
}

function model(inv: Inventory, spec: NormalizedContract, labels: Map<string, string>) {
  const graph: { nodes: GraphNode[]; edges: GraphEdge[] } = { nodes: [], edges: [] };
  const service: ProtectedRepairContract = {
    version: 1,
    nodes: [],
    edges: [],
    required: [],
    weights: Object.create(null),
  };
  const activeLabels = new Set<string>();
  const seenObligations = new Set<string>();

  function addNode(id: string, isEntryPoint: boolean, tierZero: boolean) {
    graph.nodes.push({
      id,
      label: 'Principal',
      kind: 'RbacRequest',
      name: id,
      namespace: '',
      tierZero,
      isEntryPoint,
      internetExposed: false,
      riskScore: 0,
      summary: '',
      sourceFile: '',
      sourceLine: 0,
      metadata: {},
    });
  }

  function addEdge(from: string, to: string, cutId?: string) {
    graph.edges.push({
      id: key(from, to),
      from,
      to,
      kind: 'BOUND_TO_ROLE',
      layer: 'rbac',
      technique: '',
      mitreId: '',
      severity: 'LOW',
      weight: 1,
      remediable: !!cutId,
      cutId: cutId ?? '',
      remediationKind: 'none',
      remediationTitle: '',
      remediationSummary: '',
      remediationPatch: '',
      reason: '',
      sourceFile: '',
      sourceLine: 0,
      resourceRef: '',
      evidenceState: 'PROVEN',
    });
  }

  // Independent request gadgets prevent paths from combining different callers
  // and verbs. Shared labels charge a single edit across all affected grants.
  for (const phase of ['forbidden', 'required'] as const) {
    for (const [i, query] of spec[phase].entries()) {
      const alternatives = grants(inv, query).map((grant) => {
        const bindingDoc = inv.positions.get(resourceKey(grant.binding))!;
        const roleDoc = inv.positions.get(resourceKey(grant.role))!;
        const ruleLoc = { document: roleDoc, field: 'rules' as const, index: grant.ruleIndex };
        const affected: (string | undefined)[] = [
          labels.get(locationKey({ document: bindingDoc, field: 'subjects', index: grant.subjectIndex })),
          labels.get(locationKey(ruleLoc)),
        ];
        const policy = grant.role.rules[grant.ruleIndex];
        // An explicit verb exclusion cannot neutralize a wildcard in the same rule.
        if (!policy.verbs.includes('*')) {
          const verbLabel = labels.get(locationKey({ ...ruleLoc, verb: query.verb }));
          if (verbLabel) affected.push(verbLabel);
        }
        // An explicit resource exclusion cannot neutralize '*' or '*/<subresource>' in the same rule.
        if (query.kind === 'resource' && policy.resources && !policy.resources.includes('*')) {
          const slash = query.resource.indexOf('/');
          const sub = slash >= 0 ? query.resource.slice(slash + 1) : '';
          if (!sub || !policy.resources.includes('*/' + sub)) {
            const resLabel = labels.get(locationKey({ ...ruleLoc, resource: query.resource }));
            if (resLabel) affected.push(resLabel);
          }
        }
        return affected;
      });
      if (phase === 'required' && spec.preserveOtherSupportedAccess) {
        // A grant survives precisely when none of its selectable edits occurs.
        // Requests with the same family of grant label-sets are equivalent under
        // every candidate. An immutable grant satisfies its obligation for free.
        const terms = alternatives.map((path) =>
          [...new Set(path.filter((id): id is string => id !== undefined && activeLabels.has(id)))].sort()
        );
        if (terms.some((term) => term.length === 0)) continue;
        const signature = JSON.stringify([...new Set(terms.map((term) => JSON.stringify(term)))].sort());
        if (seenObligations.has(signature)) continue;
        seenObligations.add(signature);
      }
      const start = key(phase, i, 'request');
      const end = key(phase, i, 'allowed');
      if (phase === 'forbidden') {
        addNode(start, true, false);
        addNode(end, false, true);
      } else {
        service.nodes.push(start, end);
        service.required.push({ from: start, to: end });
      }
      for (const [j, affected] of alternatives.entries()) {
        let from = start;
        for (const [k, label] of affected.entries()) {
          const last = k === affected.length - 1;
          const to = last ? end : key(phase, i, 'grant', j, k);
          if (phase === 'forbidden') {
            if (!last) addNode(to, false, false);
            addEdge(from, to, label);
            if (label) activeLabels.add(label);
          } else {
            if (!last) service.nodes.push(to);
            service.edges.push(label && activeLabels.has(label) ? { from, to, cutId: label } : { from, to });
          }
          from = to;
        }
      }
    }
  }
  // Deletion-only edits with positive costs which affect no forbidden grant
  // cannot improve a feasible plan. Their removal preserves the optimum.
  for (const e of spec.edits) if (activeLabels.has(e.id)) service.weights![e.id] = e.cost;
  return { graph, service };
}

function render(
  inv: Inventory,
  source: string,
  locations: Map<string, Location>,
  selected: string[]
): string {
  if (!selected.length) return source;
  const sorted = selected
    .map((id) => {
      const loc = locations.get(id);
      if (!loc) throw new Error('Unknown selected source edit ' + id);
      return loc;
    })
    .sort((a, b) => b.document - a.document || b.index - a.index);

  const itemsToRemove = new Map<string, Location>();
  for (const loc of sorted) {
    const doc = inv.docs[loc.document];
    if (!loc.verb && !loc.resource) {
      itemsToRemove.set(locationKey(loc), loc);
      continue;
    }
    if (loc.verb) {
      const verbs = doc.getIn(['rules', loc.index, 'verbs']) as {
        items: unknown[];
        delete(i: number): boolean;
      };
      for (let i = verbs.items.length - 1; i >= 0; i--) {
        if (doc.getIn(['rules', loc.index, 'verbs', i]) === loc.verb) verbs.delete(i);
      }
      if (!verbs.items.length) {
        const ruleLoc = { document: loc.document, field: 'rules' as const, index: loc.index };
        itemsToRemove.set(locationKey(ruleLoc), ruleLoc);
      }
    }
    if (loc.resource) {
      const resources = doc.getIn(['rules', loc.index, 'resources']) as {
        items: unknown[];
        delete(i: number): boolean;
      };
      for (let i = resources.items.length - 1; i >= 0; i--) {
        if (doc.getIn(['rules', loc.index, 'resources', i]) === loc.resource) resources.delete(i);
      }
      if (!resources.items.length) {
        const ruleLoc = { document: loc.document, field: 'rules' as const, index: loc.index };
        itemsToRemove.set(locationKey(ruleLoc), ruleLoc);
      }
    }
  }
  // Original rule and subject indices remain valid until all verb/resource edits finish.
  for (const loc of [...itemsToRemove.values()].sort((a, b) => b.document - a.document || b.index - a.index)) {
    if (!inv.docs[loc.document].deleteIn([loc.field, loc.index])) {
      throw new Error('Could not apply selected edit');
    }
  }
  const changed = new Set(sorted.map((loc) => loc.document));
  const starts = inv.docs.map((_, i) => (i === 0 ? 0 : inv.docs[i - 1].range![2]));
  // Keep all unchanged documents (including every non-RBAC resource) byte for byte.
  // Re-emit only edited YAML documents using the comment-aware syntax tree.
  return inv.docs
    .map((doc, i) => (changed.has(i) ? doc.toString() : source.slice(starts[i], starts[i + 1])))
    .join('');
}

function checkPatched(source: string, spec: NormalizedContract) {
  const inv = readResources(source, spec.scope, spec.defaultNamespace);
  // Independently evaluate the actual rewritten Role, ClusterRole, RoleBinding,
  // and ClusterRoleBinding objects without consulting solver structures.
  const roleMap = new Map<string, NormalizedRole>();
  for (const r of inv.resources) {
    if (r && (r.kind === 'Role' || r.kind === 'ClusterRole')) {
      roleMap.set(resourceKey(r), r);
    }
  }
  const bindings = inv.resources.filter(
    (r): r is NormalizedBinding => Boolean(r && (r.kind === 'RoleBinding' || r.kind === 'ClusterRoleBinding'))
  );

  const permitted = (q: NormalizedRequest): boolean => {
    for (const binding of bindings) {
      if (!binding.subjects.some((s) => subjectMatches(q.subject, s))) continue;
      if (q.kind === 'nonResource') {
        if (binding.kind !== 'ClusterRoleBinding') continue;
        const role = roleMap.get(key('ClusterRole', '', binding.roleRef.name))!;
        if (role.rules.some((policy) => matchesNonResourceOperation(policy, q))) return true;
      } else {
        if (binding.kind === 'RoleBinding' && binding.namespace !== q.namespace) continue;
        const refNs = binding.roleRef.kind === 'ClusterRole' ? '' : binding.namespace;
        const role = roleMap.get(key(binding.roleRef.kind, refNs, binding.roleRef.name))!;
        if (
          role.rules.some(
            (policy) =>
              matchesResourceOperation(policy, q) &&
              (!policy.resourceNames?.length || policy.resourceNames.includes(q.name))
          )
        ) {
          return true;
        }
      }
    }
    return false;
  };

  if (spec.forbidden.some(permitted)) throw new Error('Patched source still permits a forbidden request');
  if (!spec.required.every(permitted)) throw new Error('Patched source no longer permits a required request');
}

export interface RepairBundle {
  format: 'shear-rbac-repair-v1';
  scope: RbacRepairScope;
  sourceDigest: string;
  contractDigest: string;
  patchedSource: string | null;
  patchedDigest: string | null;
  plan: ProtectedRepairResult;
}

function prepareFromStrings(source: string, contract: string) {
  const input = specification.parse(JSON.parse(contract));
  if (input.edits && input.editCosts) throw new Error('editCosts applies only to automatic edit discovery');
  const defaultNs = input.scope === 'supplied-kubernetes-rbac' ? input.defaultNamespace : undefined;
  const inv = readResources(source, input.scope, defaultNs);
  const baseContract: Omit<NormalizedContract, 'edits'> = {
    version: 1,
    scope: input.scope,
    ...(defaultNs ? { defaultNamespace: defaultNs } : {}),
    forbidden: input.forbidden.map(normalizeRequest),
    required: input.required.map(normalizeRequest),
    preserveOtherSupportedAccess: Boolean(input.preserveOtherSupportedAccess),
    ...(input.editCosts ? { editCosts: input.editCosts } : {}),
  };
  const spec: NormalizedContract = {
    ...baseContract,
    edits: input.edits ? input.edits.map(normalizeEdit) : discoverEdits(inv, baseContract),
  };
  if (spec.preserveOtherSupportedAccess) {
    spec.required =
      spec.scope === 'supplied-namespaced-rbac'
        ? preservationObligationsLegacy(inv, spec)
        : preservationObligationsKubernetes(inv, spec);
  }
  const { edits, labelAt } = editLocations(inv, spec);
  const { graph, service } = model(inv, spec, labelAt);
  return { source, contract, spec, inv, edits, graph, service };
}

export function runRbacRepairFromStrings(
  source: string,
  contract: string,
  options: { timeBudgetMs?: number } = {}
): RepairBundle {
  const { spec, inv, edits, graph, service } = prepareFromStrings(source, contract);
  const plan = solveProtectedRepair(graph, service, options);
  const verified = verifyProtectedRepair(graph, service, plan);
  if (!verified.valid) throw new Error('Plan proof failed: ' + verified.errors.join(', '));
  const patchedSource = plan.selectedCutIds === null ? null : render(inv, source, edits, plan.selectedCutIds);
  if (patchedSource !== null) checkPatched(patchedSource, spec);
  return {
    format: 'shear-rbac-repair-v1',
    scope: spec.scope,
    sourceDigest: digest(source),
    contractDigest: digest(contract),
    patchedSource,
    patchedDigest: patchedSource === null ? null : digest(patchedSource),
    plan,
  };
}

export function verifyRbacRepairFromStrings(
  source: string,
  contract: string,
  bundle: unknown
): { valid: boolean; errors: string[] } {
  try {
    const b = bundle as RepairBundle;
    const { spec, inv, edits, graph, service } = prepareFromStrings(source, contract);
    if (
      !b ||
      b.format !== 'shear-rbac-repair-v1' ||
      b.scope !== spec.scope ||
      b.sourceDigest !== digest(source) ||
      b.contractDigest !== digest(contract)
    ) {
      throw new Error('Source or contract mismatch');
    }
    const verified = verifyProtectedRepair(graph, service, b.plan);
    if (!verified.valid) return verified;
    const expected =
      b.plan.selectedCutIds === null ? null : render(inv, source, edits, b.plan.selectedCutIds);
    if (expected !== b.patchedSource || b.patchedDigest !== (expected === null ? null : digest(expected))) {
      throw new Error('Patched source mismatch');
    }
    if (expected !== null) checkPatched(expected, spec);
    return { valid: true, errors: [] };
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}

export interface ResolvedRbacEdit {
  id: string;
  op: 'remove-binding-subject' | 'remove-role-rule' | 'remove-rule-verb' | 'remove-rule-resource';
  targetKind: 'Role' | 'ClusterRole' | 'RoleBinding' | 'ClusterRoleBinding';
  namespace: string;
  name: string;
  field: 'rules' | 'subjects';
  index: number;
  verb?: string;
  resource?: string;
}

export function resolveSelectedRbacEdits(
  source: string,
  contract: string,
  selectedCutIds: string[]
): ResolvedRbacEdit[] {
  const { spec, inv, edits } = prepareFromStrings(source, contract);
  const editById = new Map(spec.edits.map((e) => [e.id, e]));
  return selectedCutIds.map((id) => {
    const loc = edits.get(id);
    const meta = editById.get(id);
    if (!loc || !meta) throw new Error('Unknown selected RBAC edit ' + id);
    const target = inv.resources[loc.document];
    if (!target) throw new Error('Missing target RBAC resource for edit ' + id);
    return {
      id,
      op: meta.op,
      targetKind: target.kind,
      namespace: target.namespace,
      name: target.name,
      field: loc.field,
      index: loc.index,
      ...(loc.verb ? { verb: loc.verb } : {}),
      ...(loc.resource ? { resource: loc.resource } : {}),
    };
  });
}

export function runRbacRepair(
  sourceFile: string,
  contractFile: string,
  options: { timeBudgetMs?: number } = {}
): RepairBundle {
  return runRbacRepairFromStrings(read(sourceFile), read(contractFile), options);
}

export function verifyRbacRepair(
  sourceFile: string,
  contractFile: string,
  bundle: unknown
): { valid: boolean; errors: string[] } {
  try {
    return verifyRbacRepairFromStrings(read(sourceFile), read(contractFile), bundle);
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}
