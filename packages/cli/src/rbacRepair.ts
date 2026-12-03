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
const string = z.string().min(1);
const name = string.max(253).regex(/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*$/);
const namespace = string.max(63).regex(/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$/);
const identity = z.object({ name, namespace }).strict();
const metadata = identity.extend({
  annotations: z.record(z.string()).optional(),
  labels: z.record(z.string()).optional(),
});
const rule = z
  .object({
    apiGroups: z.array(z.string()).min(1),
    resources: z.array(string).min(1),
    verbs: z.array(string).min(1),
    resourceNames: z.array(string).optional(),
  })
  .strict();
const role = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('Role'),
    metadata,
    rules: z.array(rule),
  })
  .strict();
const subject = identity.extend({ kind: z.literal('ServiceAccount'), apiGroup: z.literal('').optional() });
const binding = z
  .object({
    apiVersion: z.literal(api + '/v1'),
    kind: z.literal('RoleBinding'),
    metadata,
    roleRef: z.object({ apiGroup: z.literal(api), kind: z.literal('Role'), name }).strict(),
    subjects: z.array(subject).optional().default([]),
  })
  .strict();
const rbacResource = z.discriminatedUnion('kind', [role, binding]);
const request = z
  .object({
    serviceAccount: identity,
    namespace,
    apiGroup: z.enum(['', 'apps']),
    resource: z.enum(['configmaps', 'secrets', 'deployments']),
    verb: z.enum(['get', 'update', 'patch', 'delete']),
    name,
  })
  .strict()
  .refine((r) => r.apiGroup === (r.resource === 'deployments' ? 'apps' : ''), 'Unexpected API group');
const editBase = z.object({ id: string, cost: z.number().int().positive().safe(), namespace, name }).strict();
const editType = z.discriminatedUnion('op', [
  editBase.extend({ op: z.literal('remove-binding-subject'), subject: identity }),
  editBase.extend({ op: z.literal('remove-role-rule'), ruleIndex: z.number().int().nonnegative().safe() }),
  editBase.extend({
    op: z.literal('remove-rule-verb'),
    ruleIndex: z.number().int().nonnegative().safe(),
    verb: string,
  }),
]);
const specification = z
  .object({
    version: z.literal(1),
    scope: z.literal('supplied-namespaced-rbac'),
    forbidden: z.array(request).min(1),
    required: z.array(request),
    preserveOtherSupportedAccess: z.boolean().optional(),
    edits: z.array(editType).optional(),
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

type Request = z.infer<typeof request>;
type Editable = z.infer<typeof editType>;
type Contract = z.infer<typeof specification> & { edits: Editable[] };
type Resource = z.infer<typeof rbacResource>;
type Role = z.infer<typeof role>;
type Binding = z.infer<typeof binding>;
type Location = { document: number; field: 'rules' | 'subjects'; index: number; verb?: string };
type Grant = { binding: Binding; subjectIndex: number; role: Role; ruleIndex: number };

const key = (...fields: (string | number)[]) => JSON.stringify(fields);
const resourceKey = (r: Resource) => key(r.kind, r.metadata.namespace, r.metadata.name);
const locationKey = (l: Location) => key(l.document, l.field, l.index, l.verb ?? '');
const digest = (input: string) => 'sha256:' + createHash('sha256').update(input).digest('hex');
const read = (file: string) =>
  new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(file));

function readResources(source: string) {
  const docs = parseAllDocuments(source, { uniqueKeys: true });
  if (!docs.length) throw new Error('An authored RBAC manifest is required');
  const resources = docs.map((doc, i) => {
    if (doc.errors.length || doc.warnings.length || doc.directives?.yaml.explicit)
      throw new Error('Invalid YAML in document ' + (i + 1));
    visit(doc, {
      Alias: () => {
        throw new Error('YAML aliases are outside the supported RBAC scope');
      },
    });
    const result = rbacResource.safeParse(doc.toJS());
    if (!result.success)
      throw new Error('Unsupported RBAC document ' + (i + 1) + ': ' + result.error.message);
    return result.data;
  });
  const legacy = parseAllDocuments(source, { version: '1.1', merge: false, uniqueKeys: true });
  if (
    legacy.length !== docs.length ||
    legacy.some(
      (doc, i) =>
        doc.errors.length ||
        doc.warnings.length ||
        JSON.stringify(doc.toJS()) !== JSON.stringify(docs[i].toJS())
    )
  ) {
    throw new Error('Ambiguous YAML scalar or dialect; quote string values explicitly');
  }
  const positions = new Map<string, number>();
  for (const [i, r] of resources.entries()) {
    const id = resourceKey(r);
    if (positions.has(id)) throw new Error('Duplicate RBAC object ' + id);
    positions.set(id, i);
  }
  const bindingContexts = new Map<
    string,
    {
      namespace: string;
      serviceAccount: Request['serviceAccount'];
      grants: { binding: Binding; role: Role; subjectIndex: number }[];
    }
  >();
  for (const r of resources) {
    if (r.kind === 'RoleBinding' && !positions.has(key('Role', r.metadata.namespace, r.roleRef.name))) {
      throw new Error('Missing Role for binding ' + resourceKey(r));
    }
    if (r.kind !== 'RoleBinding') continue;
    const role = resources[positions.get(key('Role', r.metadata.namespace, r.roleRef.name))!] as Role;
    r.subjects.forEach((subject, subjectIndex) => {
      const contextKey = key(r.metadata.namespace, subject.namespace, subject.name);
      let context = bindingContexts.get(contextKey);
      if (!context) {
        context = {
          namespace: r.metadata.namespace,
          serviceAccount: { namespace: subject.namespace, name: subject.name },
          grants: [],
        };
        bindingContexts.set(contextKey, context);
      }
      context.grants.push({ binding: r, role, subjectIndex });
    });
  }
  return { docs, resources, positions, bindingContexts };
}

type Inventory = ReturnType<typeof readResources>;

function editLocations(inv: Inventory, contract: Contract) {
  const edits = new Map<string, Location>();
  const labelAt = new Map<string, string>();
  for (const e of contract.edits) {
    const kind = e.op === 'remove-binding-subject' ? 'RoleBinding' : 'Role';
    const document = inv.positions.get(key(kind, e.namespace, e.name));
    if (document === undefined) throw new Error('No source object for edit ' + e.id);
    const r = inv.resources[document];
    let loc: Location;
    if (e.op !== 'remove-binding-subject' && r.kind === 'Role') {
      if (e.ruleIndex >= r.rules.length) throw new Error('Missing rule for edit ' + e.id);
      if (e.op === 'remove-rule-verb' && (e.verb === '*' || !r.rules[e.ruleIndex].verbs.includes(e.verb))) {
        throw new Error('Expected an explicit matching verb for edit ' + e.id);
      }
      loc = {
        document,
        field: 'rules',
        index: e.ruleIndex,
        ...(e.op === 'remove-rule-verb' ? { verb: e.verb } : {}),
      };
    } else if (e.op === 'remove-binding-subject' && r.kind === 'RoleBinding') {
      const hits = r.subjects
        .map((s, i) => (s.name === e.subject.name && s.namespace === e.subject.namespace ? i : -1))
        .filter((i) => i !== -1);
      if (hits.length !== 1) throw new Error('Missing or ambiguous subject for edit ' + e.id);
      loc = { document, field: 'subjects', index: hits[0] };
    } else throw new Error('Invalid edit object');
    if (edits.has(e.id) || labelAt.has(locationKey(loc)))
      throw new Error('Duplicate edit id or location ' + e.id);
    edits.set(e.id, loc);
    labelAt.set(locationKey(loc), e.id);
  }
  return { edits, labelAt };
}

function grants(inv: Inventory, q: Request): Grant[] {
  const result: Grant[] = [];
  const context = inv.bindingContexts.get(
    key(q.namespace, q.serviceAccount.namespace, q.serviceAccount.name)
  );
  for (const source of context?.grants ?? []) {
    for (const [ruleIndex, policy] of source.role.rules.entries()) {
      if (!matchesOperation(policy, q)) continue;
      if (policy.resourceNames?.length && !policy.resourceNames.includes(q.name)) continue;
      result.push({ ...source, ruleIndex });
    }
  }
  return result;
}

type Operation = Pick<Request, 'apiGroup' | 'resource' | 'verb'>;
function matchesOperation(policy: Role['rules'][number], q: Operation): boolean {
  return (
    (policy.apiGroups.includes('*') || policy.apiGroups.includes(q.apiGroup)) &&
    (policy.resources.includes('*') || policy.resources.includes(q.resource)) &&
    (policy.verbs.includes('*') || policy.verbs.includes(q.verb))
  );
}

function requestScope(q: Omit<Request, 'name'>): string {
  return key(q.serviceAccount.namespace, q.serviceAccount.name, q.namespace, q.apiGroup, q.resource, q.verb);
}

/**
 * Direct Role/RoleBinding grants can only distinguish a resource name by
 * equality to a rule literal. Within one (subject, namespace, kind, verb)
 * context all other valid names therefore share a single authorization result,
 * both before and after any allowed deletion.
 */
function preservationObligations(inv: Inventory, spec: Contract): Request[] {
  const explicitNames = new Map<string, Set<string>>();
  const forbidden = new Set(spec.forbidden.map((q) => key(requestScope(q), q.name)));
  const required = new Map(spec.required.map((q) => [key(requestScope(q), q.name), q]));
  for (const q of [...spec.required, ...spec.forbidden]) {
    const scope = requestScope(q);
    let names = explicitNames.get(scope);
    if (!names) explicitNames.set(scope, (names = new Set()));
    names.add(q.name);
  }
  for (const { namespace, serviceAccount, grants } of inv.bindingContexts.values()) {
    // Multiple bindings may grant the same Role to this subject.
    const rules = [...new Set(grants.map((g) => g.role))].flatMap((r) => r.rules);
    for (const [apiGroup, resource] of [
      ['', 'configmaps'],
      ['', 'secrets'],
      ['apps', 'deployments'],
    ] as const) {
      for (const verb of ['get', 'update', 'patch', 'delete'] as const) {
        const context = { namespace, serviceAccount, apiGroup, resource, verb };
        const scope = requestScope(context);
        const names = new Set<string>();
        let anyName = false;
        for (const policy of rules) {
          if (!matchesOperation(policy, context)) continue;
          if (!policy.resourceNames?.length) anyName = true;
          else
            for (const literal of policy.resourceNames) {
              if (name.safeParse(literal).success) names.add(literal);
            }
        }
        if (anyName) {
          for (const literal of explicitNames.get(scope) ?? []) names.add(literal);
          let other = 'shear-other',
            index = 0;
          while (names.has(other)) other = 'shear-other-' + ++index;
          names.add(other);
        }
        for (const resourceName of names) {
          const id = key(scope, resourceName);
          if (!forbidden.has(id) && !required.has(id)) required.set(id, { ...context, name: resourceName });
        }
      }
    }
  }
  return [...required.values()];
}

// Only grants authorizing a forbidden request can benefit from a positive-cost deletion.
function discoverEdits(inv: Inventory, input: z.infer<typeof specification>): Editable[] {
  const edits = new Map<string, Editable>();
  for (const q of input.forbidden) {
    for (const grant of grants(inv, q)) {
      const { role, binding, ruleIndex } = grant;
      const sa = binding.subjects[grant.subjectIndex];
      const owner = { namespace: role.metadata.namespace, name: role.metadata.name, ruleIndex };
      const unlink = key('subject', binding.metadata.namespace, binding.metadata.name, sa.namespace, sa.name);
      edits.set(unlink, {
        id: unlink,
        cost: input.editCosts?.['remove-binding-subject'] ?? 3,
        op: 'remove-binding-subject',
        namespace: binding.metadata.namespace,
        name: binding.metadata.name,
        subject: { namespace: sa.namespace, name: sa.name },
      });
      const remove = key('rule', owner.namespace, owner.name, ruleIndex);
      edits.set(remove, {
        ...owner,
        id: remove,
        cost: input.editCosts?.['remove-role-rule'] ?? 2,
        op: 'remove-role-rule',
      });
      const verbs = role.rules[ruleIndex].verbs;
      if (verbs.includes(q.verb) && !verbs.includes('*')) {
        const trim = key('verb', owner.namespace, owner.name, ruleIndex, q.verb);
        edits.set(trim, {
          ...owner,
          id: trim,
          cost: input.editCosts?.['remove-rule-verb'] ?? 1,
          op: 'remove-rule-verb',
          verb: q.verb,
        });
      }
    }
  }
  return [...edits.values()];
}

function model(inv: Inventory, spec: Contract, labels: Map<string, string>) {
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
        const affected = [
          labels.get(locationKey({ document: bindingDoc, field: 'subjects', index: grant.subjectIndex })),
          labels.get(locationKey(ruleLoc)),
        ];
        // An explicit verb exclusion cannot neutralize a wildcard in the same rule.
        if (!grant.role.rules[grant.ruleIndex].verbs.includes('*')) {
          const verbLabel = labels.get(locationKey({ ...ruleLoc, verb: query.verb }));
          if (verbLabel) affected.push(verbLabel);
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
      const start = key(phase, i, 'request'),
        end = key(phase, i, 'allowed');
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
    .sort((a, b) => b.index - a.index);
  const rulesToRemove = new Map<string, Location>();
  for (const loc of sorted) {
    const doc = inv.docs[loc.document];
    if (!loc.verb) {
      rulesToRemove.set(locationKey(loc), loc);
      continue;
    }
    const verbs = doc.getIn(['rules', loc.index, 'verbs']) as {
      items: unknown[];
      delete(i: number): boolean;
    };
    for (let i = verbs.items.length - 1; i >= 0; i--) {
      if (doc.getIn(['rules', loc.index, 'verbs', i]) === loc.verb) verbs.delete(i);
    }
    if (!verbs.items.length) {
      const ruleLoc = { document: loc.document, field: 'rules' as const, index: loc.index };
      rulesToRemove.set(locationKey(ruleLoc), ruleLoc);
    }
  }
  // Original rule and subject indices remain valid until all verb edits finish.
  for (const loc of [...rulesToRemove.values()].sort((a, b) => b.index - a.index)) {
    if (!inv.docs[loc.document].deleteIn([loc.field, loc.index]))
      throw new Error('Could not apply selected edit');
  }
  const changed = new Set(sorted.map((loc) => loc.document));
  const starts = inv.docs.map((_, i) => (i === 0 ? 0 : inv.docs[i - 1].range![2]));
  // Keep all unchanged documents byte for byte. Re-emit only edited YAML
  // documents using the comment-aware syntax tree.
  return inv.docs
    .map((doc, i) => (changed.has(i) ? doc.toString() : source.slice(starts[i], starts[i + 1])))
    .join('');
}

function checkPatched(source: string, spec: Contract) {
  const inv = readResources(source);
  // Evaluate the actual rewritten Role and RoleBinding objects. This check
  // does not inspect solver nodes, edges, cuts, or its calculated reachability.
  const roles = new Map(
    inv.resources
      .filter((r): r is Role => r.kind === 'Role')
      .map((r) => [key(r.metadata.namespace, r.metadata.name), r])
  );
  const effective = new Map<string, Set<Role>>();
  for (const binding of inv.resources) {
    if (binding.kind !== 'RoleBinding') continue;
    const role = roles.get(key(binding.metadata.namespace, binding.roleRef.name))!;
    for (const subject of binding.subjects) {
      const context = key(binding.metadata.namespace, subject.namespace, subject.name);
      let authorized = effective.get(context);
      if (!authorized) effective.set(context, (authorized = new Set()));
      authorized.add(role);
    }
  }
  const matches = (patterns: string[], literal: string) => patterns.some((p) => p === '*' || p === literal);
  const permitted = (q: Request) => {
    for (const role of effective.get(key(q.namespace, q.serviceAccount.namespace, q.serviceAccount.name)) ??
      []) {
      if (
        role.rules.some(
          (policy) =>
            matches(policy.verbs, q.verb) &&
            matches(policy.resources, q.resource) &&
            matches(policy.apiGroups, q.apiGroup) &&
            (!policy.resourceNames?.length || policy.resourceNames.includes(q.name))
        )
      )
        return true;
    }
    return false;
  };
  if (spec.forbidden.some(permitted)) throw new Error('Patched source still permits a forbidden request');
  if (!spec.required.every(permitted)) throw new Error('Patched source no longer permits a required request');
}

interface RepairBundle {
  format: 'shear-rbac-repair-v1';
  scope: 'supplied-namespaced-rbac';
  sourceDigest: string;
  contractDigest: string;
  patchedSource: string | null;
  patchedDigest: string | null;
  plan: ProtectedRepairResult;
}
function prepare(sourceFile: string, contractFile: string) {
  const source = read(sourceFile),
    contract = read(contractFile);
  const input = specification.parse(JSON.parse(contract));
  if (input.edits && input.editCosts) throw new Error('editCosts applies only to automatic edit discovery');
  const inv = readResources(source);
  const spec: Contract = { ...input, edits: input.edits ?? discoverEdits(inv, input) };
  if (spec.preserveOtherSupportedAccess) spec.required = preservationObligations(inv, spec);
  const { edits, labelAt } = editLocations(inv, spec);
  const { graph, service } = model(inv, spec, labelAt);
  return { source, contract, spec, inv, edits, graph, service };
}

export function runRbacRepair(
  sourceFile: string,
  contractFile: string,
  options: { timeBudgetMs?: number } = {}
): RepairBundle {
  const { source, contract, spec, inv, edits, graph, service } = prepare(sourceFile, contractFile);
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

export function verifyRbacRepair(
  sourceFile: string,
  contractFile: string,
  bundle: unknown
): { valid: boolean; errors: string[] } {
  try {
    const b = bundle as RepairBundle;
    const { source, contract, spec, inv, edits, graph, service } = prepare(sourceFile, contractFile);
    if (
      !b ||
      b.format !== 'shear-rbac-repair-v1' ||
      b.scope !== spec.scope ||
      b.sourceDigest !== digest(source) ||
      b.contractDigest !== digest(contract)
    )
      throw new Error('Source or contract mismatch');
    const verified = verifyProtectedRepair(graph, service, b.plan);
    if (!verified.valid) return verified;
    const expected =
      b.plan.selectedCutIds === null ? null : render(inv, source, edits, b.plan.selectedCutIds);
    if (expected !== b.patchedSource || b.patchedDigest !== (expected === null ? null : digest(expected)))
      throw new Error('Patched source mismatch');
    if (expected !== null) checkPatched(expected, spec);
    return { valid: true, errors: [] };
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}
