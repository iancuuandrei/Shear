import type {
  AwsPermissionBoundary,
  AwsPolicyStatement,
  AwsScpPolicy,
  AwsSsoPermissionSetBinding,
  GcpDenyPolicy,
  HclResourceBlock,
} from '../model/types.js';
import type {
  CloudPolicyStatement,
  CloudTrustPolicy,
  ParsedDocument,
  PolicyRule,
  RbacSubject,
  SourceInput,
} from './k8sParser.js';

// ============================================================================
// Pure-TypeScript Terraform Plan JSON (`terraform show -json`) &
// Terraform State v4 (`terraform.tfstate`) Parser
// Pure TypeScript — 100% Node CLI & Browser WASM compatible
// ============================================================================

export interface ParsedTerraformPlanResult {
  format: 'terraform-plan-json' | 'terraform-tfstate-v4';
  blocks: HclResourceBlock[];
  awsScps: AwsScpPolicy[];
  awsPermissionBoundaries: AwsPermissionBoundary[];
  gcpDenyPolicies: GcpDenyPolicy[];
  awsSsoPermissionSets: AwsSsoPermissionSetBinding[];
  k8sDocuments: ParsedDocument[];
  awsIamDocuments: ParsedDocument[];
  /** Unresolved resource values, grouped by input and address (paths are JSON Pointers). */
  unknownValues: { sourceFile: string; address: string; paths: string[] }[];
  resourcesExtracted: number;
  modulesTraversed: number;
}

const SINGLE_OBJECT_BLOCK_KEYS = new Set([
  'oidc',
  'aws',
  'workload_identity_config',
  'master_authorized_networks_config',
  'private_cluster_config',
  'node_config',
  'workload_metadata_config',
  'access',
  'permissions',
  'access_policy',
  'network_rules',
  'inline_policy',
  'condition',
  'claims_matching_expression',
  'role_based_access_control',
  'api_server_access_profile',
  'kubelet_identity',
  'deny_rule',
  'rules',
  'metadata',
  'spec',
  'role_ref',
  'subject',
  'rule',
  'template',
  'container',
  'init_container',
  'security_context',
  'capabilities',
  'seccomp_profile',
  'volume',
  'volume_mount',
  'host_path',
  'secret',
  'projected',
  'port',
  'selector',
  'default_backend',
  'http',
  'path',
  'backend',
  'service',
  'aggregation_rule',
  'cluster_role_selectors',
  'customer_managed_policy_reference',
]);

const NON_PLAN_EXTENSIONS = new Set([
  '.tf',
  '.tfvars',
  '.hcl',
  '.yaml',
  '.yml',
  '.csv',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.java',
  '.rs',
  '.md',
  '.sh',
]);

interface NormalizedPlanResource {
  address: string;
  moduleAddress: string;
  mode: 'managed' | 'data';
  type: string;
  name: string;
  index?: string | number;
  values: Record<string, unknown>;
  sourceFile: string;
  sourceLine: number;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function asRec(v: unknown): Record<string, unknown> | undefined {
  return isPlainObject(v) ? v : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStr(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

function asStrArr(v: unknown): string[] {
  if (Array.isArray(v)) {
    return v.map((x) => asStr(x).trim()).filter(Boolean);
  }
  const s = asStr(v).trim();
  return s ? [s] : [];
}

function asStrMap(v: unknown): Record<string, string> | undefined {
  const rec = asRec(v);
  if (!rec) return undefined;
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(rec)) {
    if (val === null || val === undefined) continue;
    out[k] = asStr(val);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function stripBom(raw: string): string {
  return raw.length > 0 && raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
}

function safeJsonParse(raw: unknown): unknown {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw !== 'string') return undefined;
  const cleaned = stripBom(raw).trim();
  if (!cleaned) return undefined;
  try {
    return JSON.parse(cleaned);
  } catch {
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

function decodeUriMaybe(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.includes('%')) return trimmed;
  try {
    return decodeURIComponent(trimmed);
  } catch {
    return trimmed;
  }
}

function shortAwsName(arnOrName: string): string {
  const trimmed = arnOrName.trim();
  const slashIdx = trimmed.lastIndexOf('/');
  return slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed;
}

function getFirstBlockObj(raw: unknown): Record<string, unknown> | undefined {
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const rec = asRec(item);
      if (rec) return rec;
    }
    return undefined;
  }
  return asRec(raw);
}

function getBlockArray(raw: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(raw)) {
    return raw.filter(isPlainObject);
  }
  const single = asRec(raw);
  return single ? [single] : [];
}

function hasNonPlanExtension(filename: string): boolean {
  const low = filename.toLowerCase();
  if (low.endsWith('.tfstate') || low.endsWith('.tfstate.backup') || low.endsWith('.json')) {
    return false;
  }
  const lastDot = low.lastIndexOf('.');
  if (lastDot < 0) return false;
  return NON_PLAN_EXTENSIONS.has(low.slice(lastDot));
}

function detectParsedTerraformFormat(
  parsed: unknown
): 'terraform-plan-json' | 'terraform-tfstate-v4' | null {
  const rec = asRec(parsed);
  if (!rec) return null;

  // Reject K8s / SBOM / IdP / AWS AuthDetails payloads up front
  if (
    rec.bomFormat ||
    rec.spdxVersion ||
    rec.RoleDetailList ||
    (typeof rec.apiVersion === 'string' && typeof rec.kind === 'string')
  ) {
    return null;
  }

  // 1. Terraform Plan JSON (`terraform show -json`)
  const hasPlannedValues = isPlainObject(rec.planned_values);
  const hasPriorState = isPlainObject(rec.prior_state);
  const hasResourceChanges = Array.isArray(rec.resource_changes);
  const hasConfig = isPlainObject(rec.configuration);
  if (
    typeof rec.format_version === 'string' &&
    (hasPlannedValues || hasPriorState || hasResourceChanges || hasConfig)
  ) {
    return 'terraform-plan-json';
  }
  if (
    (hasPlannedValues && isPlainObject((rec.planned_values as Record<string, unknown>).root_module)) ||
    (hasPriorState &&
      isPlainObject(asRec((rec.prior_state as Record<string, unknown>).values)?.root_module)) ||
    (hasResourceChanges && typeof rec.terraform_version === 'string')
  ) {
    return 'terraform-plan-json';
  }

  // 2. Terraform State v4 (`terraform.tfstate`)
  if (Number(rec.version) === 4 && Array.isArray(rec.resources)) {
    const resources = rec.resources as unknown[];
    const hasStateHeader =
      typeof rec.terraform_version === 'string' ||
      typeof rec.serial === 'number' ||
      typeof rec.lineage === 'string';
    const hasStateResources = resources.some((item) => {
      const r = asRec(item);
      return Boolean(
        r &&
          typeof r.type === 'string' &&
          typeof r.name === 'string' &&
          Array.isArray(r.instances)
      );
    });
    if (hasStateResources || hasStateHeader) {
      return 'terraform-tfstate-v4';
    }
  }

  return null;
}

/**
 * Fast, browser-WASM-pure detector for Terraform Plan JSON (`terraform show -json`)
 * and Terraform State v4 (`terraform.tfstate`) files.
 */
export function isTerraformPlanOrStateJson(filename: string, content: string): boolean {
  if (hasNonPlanExtension(filename)) return false;
  const trimmed = stripBom(content).trim();
  if (!trimmed || trimmed.charCodeAt(0) !== 123 /* '{' */) return false;

  // Quick token check before running JSON.parse on unrelated JSON files
  if (
    !trimmed.includes('"format_version"') &&
    !trimmed.includes('"planned_values"') &&
    !trimmed.includes('"prior_state"') &&
    !trimmed.includes('"resource_changes"') &&
    !trimmed.includes('"terraform_version"') &&
    !trimmed.includes('"resources"')
  ) {
    return false;
  }

  const parsed = safeJsonParse(trimmed);
  return detectParsedTerraformFormat(parsed) !== null;
}

// ============================================================================
// 1. Canonical Attribute / Nested-Block Conversion -> HclResourceBlock
// ============================================================================

function convertNestedBlockItem(raw: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const nestedBlocks: Record<string, Array<Record<string, unknown>>> = {};

  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    if (Array.isArray(v) && v.length > 0 && v.every(isPlainObject)) {
      const convertedArr = v.map((item) => convertNestedBlockItem(item));
      out[k] = convertedArr;
      nestedBlocks[k] = convertedArr;
    } else if (isPlainObject(v) && SINGLE_OBJECT_BLOCK_KEYS.has(k)) {
      const converted = convertNestedBlockItem(v);
      out[k] = [converted];
      nestedBlocks[k] = [converted];
    } else {
      out[k] = v;
    }
  }

  if (Object.keys(nestedBlocks).length > 0) {
    out.__blocks = nestedBlocks;
  }
  return out;
}

function formatInstanceLabel(
  moduleAddress: string,
  name: string,
  index?: string | number
): string {
  const base = moduleAddress ? `${moduleAddress}.${name}` : name;
  if (index === undefined || index === null || index === '') return base;
  return `${base}[${String(index)}]`;
}

function toHclResourceBlock(res: NormalizedPlanResource): HclResourceBlock {
  const attributes: Record<string, unknown> = {};
  const blocks: Record<string, Array<Record<string, unknown>>> = {};

  for (const [k, v] of Object.entries(res.values)) {
    if (v === undefined) continue;
    attributes[k] = v;

    if (Array.isArray(v) && v.length > 0 && v.every(isPlainObject)) {
      blocks[k] = v.map((item) => convertNestedBlockItem(item));
    } else if (isPlainObject(v) && SINGLE_OBJECT_BLOCK_KEYS.has(k)) {
      blocks[k] = [convertNestedBlockItem(v)];
    }
  }

  return {
    blockType: res.mode === 'data' ? 'data' : 'resource',
    resourceType: res.type,
    name: formatInstanceLabel(res.moduleAddress, res.name, res.index),
    attributes,
    blocks,
    sourceFile: res.sourceFile,
    sourceLine: res.sourceLine,
  };
}

// ============================================================================
// 2. Extraction of Resources from Plan JSON & State v4
// ============================================================================

/** Remove masked values while preserving known siblings and list positions. */
function omitUnknownValues(
  value: unknown,
  mask: unknown,
  pointer: string,
  unknownPaths: Set<string>
): unknown {
  if (mask === true) {
    unknownPaths.add(pointer);
    return undefined;
  }
  if (Array.isArray(mask)) {
    const items = Array.isArray(value) ? [...value] : undefined;
    for (const [i, childMask] of mask.entries()) {
      const item = omitUnknownValues(items?.[i], childMask, `${pointer}/${i}`, unknownPaths);
      if (items && i < items.length) items[i] = item ?? null;
    }
    return items ?? value;
  }
  if (isPlainObject(mask)) {
    const fields = isPlainObject(value) ? { ...value } : undefined;
    for (const [key, childMask] of Object.entries(mask)) {
      const token = key.replace(/~/g, '~0').replace(/\//g, '~1');
      const child = omitUnknownValues(fields?.[key], childMask, `${pointer}/${token}`, unknownPaths);
      if (!fields || !Object.hasOwn(fields, key)) continue;
      if (child === undefined) delete fields[key];
      else fields[key] = child;
    }
    return fields ?? value;
  }
  return value;
}

function buildCanonicalAddress(
  moduleAddress: string,
  mode: 'managed' | 'data',
  type: string,
  name: string,
  index?: string | number
): string {
  const modPrefix = moduleAddress ? `${moduleAddress}.` : '';
  const modePrefix = mode === 'data' ? 'data.' : '';
  const idxSuffix =
    index === undefined || index === null || index === ''
      ? ''
      : typeof index === 'number'
        ? `[${index}]`
        : `[${JSON.stringify(String(index))}]`;
  return `${modPrefix}${modePrefix}${type}.${name}${idxSuffix}`;
}

function normalizeMode(raw: unknown): 'managed' | 'data' {
  return String(raw ?? 'managed').toLowerCase() === 'data' ? 'data' : 'managed';
}

function traversePlanModule(
  modRaw: unknown,
  parentModuleAddr: string,
  sourceFile: string,
  outMap: Map<string, NormalizedPlanResource>,
  visitedModules: Set<string>,
  depth = 0
): void {
  if (depth > 64) return;
  const mod = asRec(modRaw);
  if (!mod) return;

  const moduleAddr = asStr(mod.address).trim() || parentModuleAddr;
  visitedModules.add(moduleAddr || 'root');

  for (const rawRes of asArr(mod.resources)) {
    const r = asRec(rawRes);
    if (!r) continue;
    const type = asStr(r.type).trim();
    const name = asStr(r.name).trim();
    if (!type || !name) continue;
    const mode = normalizeMode(r.mode);
    const index =
      typeof r.index === 'string' || typeof r.index === 'number' ? r.index : undefined;
    const address =
      asStr(r.address).trim() || buildCanonicalAddress(moduleAddr, mode, type, name, index);
    const values = asRec(r.values) ?? {};

    const existing = outMap.get(address);
    if (existing) {
      existing.values = { ...existing.values, ...values };
    } else {
      outMap.set(address, {
        address,
        moduleAddress: moduleAddr,
        mode,
        type,
        name,
        index,
        values: { ...values },
        sourceFile,
        sourceLine: 1,
      });
    }
  }

  for (const child of asArr(mod.child_modules)) {
    traversePlanModule(child, moduleAddr, sourceFile, outMap, visitedModules, depth + 1);
  }
}

function extractResourcesFromPlanJson(
  planObj: Record<string, unknown>,
  sourceFile: string
): { resources: NormalizedPlanResource[]; modulesTraversed: number; unknownValues: ParsedTerraformPlanResult['unknownValues'] } {
  const visitedModules = new Set<string>();
  const plannedMap = new Map<string, NormalizedPlanResource>();
  const priorMap = new Map<string, NormalizedPlanResource>();

  const plannedRoot = asRec(asRec(planObj.planned_values)?.root_module);
  if (plannedRoot) {
    traversePlanModule(plannedRoot, '', sourceFile, plannedMap, visitedModules, 0);
  }

  const priorRoot = asRec(asRec(asRec(planObj.prior_state)?.values)?.root_module);
  if (priorRoot) {
    const priorModules = new Set<string>();
    traversePlanModule(priorRoot, '', sourceFile, priorMap, priorModules, 0);
    for (const m of priorModules) visitedModules.add(m);
  }

  // A complete planned snapshot describes the post-state. A change-only export
  // can still supply prior resources which have no change entry.
  const finalMap = new Map(plannedRoot ? plannedMap : priorMap);
  const masksByAddress = new Map<string, unknown>();
  const changes = asArr(planObj.resource_changes);
  if (!plannedRoot) {
    // Remove old identities before applying the changes. Their addresses may
    // legitimately be reused by newly created resources later in the plan.
    for (const change of changes) {
      const oldAddress = asStr(asRec(change)?.previous_address);
      if (oldAddress) finalMap.delete(oldAddress);
    }
  }
  for (const rcRaw of changes) {
    const rc = asRec(rcRaw);
    if (!rc || rc.deposed) continue; // A deposed instance has a different identity.
    const type = asStr(rc.type).trim();
    const name = asStr(rc.name).trim();
    if (!type || !name) continue;
    const mode = normalizeMode(rc.mode);
    const moduleAddr = asStr(rc.module_address).trim();
    const index =
      typeof rc.index === 'string' || typeof rc.index === 'number' ? rc.index : undefined;
    const address =
      asStr(rc.address).trim() || buildCanonicalAddress(moduleAddr, mode, type, name, index);

    const change = asRec(rc.change);
    const actions = asStrArr(change?.actions).map((a) => a.toLowerCase());
    if (actions.length > 0 && actions.every((a) => a === 'delete')) {
      finalMap.delete(address);
      continue;
    }

    visitedModules.add(moduleAddr || 'root');
    const after = asRec(change?.after);
    const planned = plannedMap.get(address);
    // Historical attributes are valid only for a no-op. In particular, a
    // known null or an omitted, unknown future value must not resurrect them.
    const unchanged = actions.length === 1 && actions[0] === 'no-op';
    const baseline = unchanged ? asRec(change?.before) ?? priorMap.get(address)?.values : undefined;
    const values = { ...baseline, ...planned?.values, ...after };
    // An update without any future view cannot inherit certainty from "before".
    const hasFutureView = Boolean(after || planned || baseline);
    masksByAddress.set(address, hasFutureView ? change?.after_unknown : true);
    finalMap.set(address, {
      address,
      moduleAddress: moduleAddr,
      mode,
      type,
      name,
      index,
      values,
      sourceFile,
      sourceLine: 1,
    });
  }

  // Some producers supply a plan-wide unknown mask in the same module tree
  // layout as planned_values, in addition to per-change after_unknown masks.
  const proposedMasks = new Map<string, NormalizedPlanResource>();
  const proposedRoot = asRec(asRec(planObj.proposed_unknown)?.root_module);
  if (proposedRoot) traversePlanModule(proposedRoot, '', sourceFile, proposedMasks, visitedModules, 0);
  const unknownValues: ParsedTerraformPlanResult['unknownValues'] = [];
  for (const resource of finalMap.values()) {
    const afterMask = masksByAddress.get(resource.address);
    const proposedMask = proposedMasks.get(resource.address)?.values;
    if (afterMask === undefined && proposedMask === undefined) continue;
    const paths = new Set<string>();
    let known = omitUnknownValues(resource.values, afterMask, '', paths);
    known = omitUnknownValues(known, proposedMask, '', paths);
    resource.values = asRec(known) ?? {};
    if (paths.size) unknownValues.push({ sourceFile, address: resource.address, paths: [...paths].sort() });
  }
  return { resources: [...finalMap.values()], modulesTraversed: visitedModules.size, unknownValues };
}

function registerModuleHierarchy(moduleAddr: string, visitedModules: Set<string>): void {
  visitedModules.add('root');
  if (!moduleAddr) return;
  visitedModules.add(moduleAddr);
  // Register intermediate parent modules (e.g., "module.a.module.b" -> also "module.a")
  const parts = moduleAddr.split('.module.');
  if (parts.length > 1) {
    let prefix = parts[0];
    visitedModules.add(prefix);
    for (let i = 1; i < parts.length; i++) {
      prefix = `${prefix}.module.${parts[i]}`;
      visitedModules.add(prefix);
    }
  }
}

function extractResourcesFromTfStateV4(
  stateObj: Record<string, unknown>,
  sourceFile: string
): { resources: NormalizedPlanResource[]; modulesTraversed: number } {
  const visitedModules = new Set<string>();
  const resources: NormalizedPlanResource[] = [];
  const rawResources = asArr(stateObj.resources);

  if (rawResources.length > 0) {
    visitedModules.add('root');
  }

  for (const rawRes of rawResources) {
    const r = asRec(rawRes);
    if (!r) continue;
    const type = asStr(r.type).trim();
    const name = asStr(r.name).trim();
    if (!type || !name) continue;
    const mode = normalizeMode(r.mode);
    const moduleAddr = asStr(r.module).trim();
    registerModuleHierarchy(moduleAddr, visitedModules);

    const instances = asArr(r.instances);
    for (const rawInst of instances) {
      const inst = asRec(rawInst);
      if (!inst) continue;
      const index =
        typeof inst.index_key === 'string' || typeof inst.index_key === 'number'
          ? inst.index_key
          : undefined;
      const attrs = asRec(inst.attributes) ?? {};
      const address = buildCanonicalAddress(moduleAddr, mode, type, name, index);
      resources.push({
        address,
        moduleAddress: moduleAddr,
        mode,
        type,
        name,
        index,
        values: { ...attrs },
        sourceFile,
        sourceLine: 1,
      });
    }
  }

  return {
    resources,
    modulesTraversed: visitedModules.size,
  };
}

// ============================================================================
// 3. AWS IAM Policy & Trust Document Helpers (matches k8sParser / idpParser)
// ============================================================================

function parseAwsStatements(rawDoc: unknown): AwsPolicyStatement[] {
  const parsed = typeof rawDoc === 'string' ? safeJsonParse(rawDoc) : rawDoc;
  if (!parsed) return [];

  let rawStatements: unknown[] = [];
  if (Array.isArray(parsed)) {
    rawStatements = parsed;
  } else {
    const rec = asRec(parsed);
    if (!rec) return [];
    const st = rec.Statement ?? rec.statements;
    if (Array.isArray(st)) {
      rawStatements = st;
    } else if (isPlainObject(st)) {
      rawStatements = [st];
    } else if (rec.policyDocument || rec.PolicyDocument || rec.Content || rec.Document) {
      return parseAwsStatements(
        rec.policyDocument ?? rec.PolicyDocument ?? rec.Content ?? rec.Document
      );
    }
  }

  const out: AwsPolicyStatement[] = [];
  for (const item of rawStatements) {
    const st = asRec(item);
    if (!st) continue;
    const rawEff = asStr(st.Effect ?? st.effect ?? 'Allow').toLowerCase();
    const effect: 'Allow' | 'Deny' = rawEff === 'deny' ? 'Deny' : 'Allow';
    const actions = asStrArr(st.Action ?? st.action ?? st.actions);
    const resources = asStrArr(st.Resource ?? st.resource ?? st.resources);
    const rawCond = asRec(st.Condition ?? st.condition ?? st.conditions);
    let conditions: Record<string, Record<string, string | string[]>> | undefined;
    if (rawCond && Object.keys(rawCond).length > 0) {
      conditions = {};
      for (const [op, val] of Object.entries(rawCond)) {
        const inner = asRec(val);
        if (!inner) continue;
        conditions[op] = {};
        for (const [k, v] of Object.entries(inner)) {
          conditions[op][k] = Array.isArray(v) ? v.map(String) : String(v);
        }
      }
    }
    if (actions.length === 0) continue;
    out.push({
      effect,
      actions,
      resources: resources.length > 0 ? resources : ['*'],
      ...(conditions ? { conditions } : {}),
    });
  }
  return out;
}

function toCloudPolicyStatements(stmts: AwsPolicyStatement[]): CloudPolicyStatement[] {
  return stmts.map((s) => ({
    effect: s.effect,
    actions: s.actions,
    resources: s.resources,
    hasCondition: Boolean(s.conditions && Object.keys(s.conditions).length > 0),
  }));
}

function parseAwsTrustDocument(rawDoc: unknown): CloudTrustPolicy | undefined {
  const doc = typeof rawDoc === 'string' ? safeJsonParse(rawDoc) : rawDoc;
  const rec = asRec(doc);
  if (!rec) return undefined;
  const stmts = Array.isArray(rec.Statement)
    ? rec.Statement
    : rec.Statement
      ? [rec.Statement]
      : [];
  if (stmts.length === 0) return undefined;

  const trust: CloudTrustPolicy = { trustedRoleArns: [] };

  for (const s of stmts) {
    const stmt = asRec(s);
    if (!stmt || asStr(stmt.Effect ?? 'Allow').toLowerCase() !== 'allow') continue;
    const actions = asStrArr(stmt.Action).map((a) => a.toLowerCase());
    const principal = asRec(stmt.Principal);
    const cond = asRec(stmt.Condition);
    const hasCondition = Boolean(cond && Object.keys(cond).length > 0);
    const federated = principal?.Federated ? asStrArr(principal.Federated).join(' ') : '';
    const awsPrincipals = principal?.AWS ? asStrArr(principal.AWS) : [];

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
            const opRec = asRec(opVal);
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
          const opRec = asRec(opVal);
          if (!opRec) continue;
          const opLower = opName.toLowerCase();
          for (const [k, v] of Object.entries(opRec)) {
            const kLower = k.toLowerCase();
            if (kLower === 'token.actions.githubusercontent.com:sub' || kLower.endsWith(':sub')) {
              for (const sv of asStrArr(v)) {
                if (!ghSubs.includes(sv)) ghSubs.push(sv);
              }
              if (opLower.includes('stringlike')) sawLike = true;
              else if (opLower.includes('stringequals')) sawEq = true;
            } else if (kLower === 'token.actions.githubusercontent.com:aud' || kLower.endsWith(':aud')) {
              for (const av of asStrArr(v)) {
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
        ghSubs.some((sub) => sub.includes('*') || sub.includes('?')) ||
        trust.conditionOperator === 'Missing';
      continue;
    }

    if (
      actions.some((a) => a.includes('assumerolewithwebidentity')) ||
      federated.toLowerCase().includes('oidc')
    ) {
      let foundSub = false;
      if (cond) {
        for (const opVal of Object.values(cond)) {
          const opRec = asRec(opVal);
          if (!opRec) continue;
          for (const [k, v] of Object.entries(opRec)) {
            if (k.toLowerCase().endsWith(':sub')) {
              foundSub = true;
              for (const subVal of asStrArr(v)) {
                trust.oidcSubPattern = trust.oidcSubPattern ?? subVal;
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
        trust.wildcardSub = true;
        trust.oidcNamespace = '*';
        trust.oidcServiceAccount = '*';
      }
    }
  }

  return trust;
}

// ============================================================================
// 4. Kubernetes Terraform Resource -> Canonical K8s ParsedDocument Synthesis
// ============================================================================

function convertTfSecurityContext(raw: unknown): Record<string, unknown> | undefined {
  const sc = getFirstBlockObj(raw);
  if (!sc) return undefined;
  const out: Record<string, unknown> = {};
  if (typeof sc.privileged === 'boolean') out.privileged = sc.privileged;
  if (typeof sc.proc_mount === 'string' && sc.proc_mount) out.procMount = sc.proc_mount;
  if (typeof sc.run_as_non_root === 'boolean') out.runAsNonRoot = sc.run_as_non_root;
  if (typeof sc.run_as_user === 'number') out.runAsUser = sc.run_as_user;
  if (typeof sc.run_as_group === 'number') out.runAsGroup = sc.run_as_group;
  if (typeof sc.allow_privilege_escalation === 'boolean') {
    out.allowPrivilegeEscalation = sc.allow_privilege_escalation;
  }
  if (typeof sc.read_only_root_filesystem === 'boolean') {
    out.readOnlyRootFilesystem = sc.read_only_root_filesystem;
  }
  const caps = getFirstBlockObj(sc.capabilities);
  if (caps) {
    const capObj: Record<string, unknown> = {};
    const add = asStrArr(caps.add);
    const drop = asStrArr(caps.drop);
    if (add.length > 0) capObj.add = add;
    if (drop.length > 0) capObj.drop = drop;
    if (Object.keys(capObj).length > 0) out.capabilities = capObj;
  }
  const seccomp = getFirstBlockObj(sc.seccomp_profile);
  if (seccomp && asStr(seccomp.type)) {
    out.seccompProfile = {
      type: asStr(seccomp.type),
      ...(asStr(seccomp.localhost_profile)
        ? { localhostProfile: asStr(seccomp.localhost_profile) }
        : {}),
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function convertTfContainer(raw: Record<string, unknown>): Record<string, unknown> {
  const c: Record<string, unknown> = {};
  if (asStr(raw.name)) c.name = asStr(raw.name);
  if (asStr(raw.image)) c.image = asStr(raw.image);
  const cmd = asStrArr(raw.command);
  if (cmd.length > 0) c.command = cmd;
  const args = asStrArr(raw.args);
  if (args.length > 0) c.args = args;

  const sc = convertTfSecurityContext(raw.security_context);
  if (sc) c.securityContext = sc;

  const ports = getBlockArray(raw.port).map((p) => ({
    ...(asStr(p.name) ? { name: asStr(p.name) } : {}),
    ...(typeof p.container_port === 'number' ? { containerPort: p.container_port } : {}),
    ...(typeof p.host_port === 'number' && p.host_port > 0 ? { hostPort: p.host_port } : {}),
    ...(asStr(p.host_ip) ? { hostIP: asStr(p.host_ip) } : {}),
    ...(asStr(p.protocol) ? { protocol: asStr(p.protocol) } : {}),
  }));
  if (ports.length > 0) c.ports = ports;

  const volumeMounts = getBlockArray(raw.volume_mount).map((vm) => ({
    name: asStr(vm.name),
    mountPath: asStr(vm.mount_path),
    ...(typeof vm.read_only === 'boolean' ? { readOnly: vm.read_only } : {}),
  }));
  if (volumeMounts.length > 0) c.volumeMounts = volumeMounts;

  const env = getBlockArray(raw.env).map((e) => {
    const out: Record<string, unknown> = { name: asStr(e.name) };
    if (e.value !== undefined && e.value !== null) out.value = asStr(e.value);
    const vf = getFirstBlockObj(e.value_from);
    if (vf) {
      const sk = getFirstBlockObj(vf.secret_key_ref);
      if (sk && asStr(sk.name)) {
        out.valueFrom = {
          secretKeyRef: {
            name: asStr(sk.name),
            ...(asStr(sk.key) ? { key: asStr(sk.key) } : {}),
          },
        };
      }
    }
    return out;
  });
  if (env.length > 0) c.env = env;

  const envFrom = getBlockArray(raw.env_from)
    .map((ef) => {
      const sr = getFirstBlockObj(ef.secret_ref);
      if (sr && asStr(sr.name)) {
        return { secretRef: { name: asStr(sr.name) } };
      }
      return null;
    })
    .filter(Boolean);
  if (envFrom.length > 0) c.envFrom = envFrom;

  return c;
}

function convertTfVolume(raw: Record<string, unknown>): Record<string, unknown> {
  const v: Record<string, unknown> = { name: asStr(raw.name) };
  const hp = getFirstBlockObj(raw.host_path);
  if (hp && asStr(hp.path)) {
    v.hostPath = {
      path: asStr(hp.path),
      ...(asStr(hp.type) ? { type: asStr(hp.type) } : {}),
    };
  }
  const sec = getFirstBlockObj(raw.secret);
  if (sec && asStr(sec.secret_name)) {
    v.secret = { secretName: asStr(sec.secret_name) };
  }
  const proj = getFirstBlockObj(raw.projected);
  if (proj) {
    const sources = getBlockArray(proj.sources).map((s) => {
      const srcObj: Record<string, unknown> = {};
      const sat = getFirstBlockObj(s.service_account_token);
      if (sat) {
        srcObj.serviceAccountToken = {
          ...(asStr(sat.audience) ? { audience: asStr(sat.audience) } : {}),
          ...(asStr(sat.path) ? { path: asStr(sat.path) } : {}),
        };
      }
      const pSec = getFirstBlockObj(s.secret);
      if (pSec && asStr(pSec.name)) {
        srcObj.secret = { name: asStr(pSec.name) };
      }
      return srcObj;
    });
    if (sources.length > 0) v.projected = { sources };
  }
  return v;
}

function convertTfPodSpec(raw: Record<string, unknown>): Record<string, unknown> {
  const spec: Record<string, unknown> = {};
  if (asStr(raw.service_account_name)) spec.serviceAccountName = asStr(raw.service_account_name);
  if (typeof raw.automount_service_account_token === 'boolean') {
    spec.automountServiceAccountToken = raw.automount_service_account_token;
  }
  if (typeof raw.host_network === 'boolean') spec.hostNetwork = raw.host_network;
  if (typeof raw.host_pid === 'boolean') spec.hostPID = raw.host_pid;
  if (typeof raw.host_ipc === 'boolean') spec.hostIPC = raw.host_ipc;
  if (typeof raw.share_process_namespace === 'boolean') {
    spec.shareProcessNamespace = raw.share_process_namespace;
  }
  if (asStr(raw.node_name)) spec.nodeName = asStr(raw.node_name);

  const podSc = convertTfSecurityContext(raw.security_context);
  if (podSc) spec.securityContext = podSc;

  const containers = getBlockArray(raw.container).map(convertTfContainer);
  if (containers.length > 0) spec.containers = containers;

  const initContainers = getBlockArray(raw.init_container).map(convertTfContainer);
  if (initContainers.length > 0) spec.initContainers = initContainers;

  const volumes = getBlockArray(raw.volume).map(convertTfVolume);
  if (volumes.length > 0) spec.volumes = volumes;

  const tolerations = getBlockArray(raw.toleration).map((t) => ({
    ...(asStr(t.key) ? { key: asStr(t.key) } : {}),
    ...(asStr(t.operator) ? { operator: asStr(t.operator) } : {}),
    ...(asStr(t.value) ? { value: asStr(t.value) } : {}),
    ...(asStr(t.effect) ? { effect: asStr(t.effect) } : {}),
  }));
  if (tolerations.length > 0) spec.tolerations = tolerations;

  return spec;
}

function extractTfK8sMetadata(
  attrs: Record<string, unknown>,
  fallbackName: string
): ParsedDocument['metadata'] {
  const m = getFirstBlockObj(attrs.metadata);
  const name = asStr(m?.name) || asStr(m?.generate_name) || fallbackName;
  const namespace = asStr(m?.namespace) || undefined;
  const labels = asStrMap(m?.labels);
  const annotations = asStrMap(m?.annotations);
  return {
    name,
    ...(namespace ? { namespace } : {}),
    ...(labels ? { labels } : {}),
    ...(annotations ? { annotations } : {}),
  };
}

function synthesizeK8sDocument(res: NormalizedPlanResource): ParsedDocument | null {
  if (res.mode !== 'managed') return null;
  const attrs = res.values;
  const baseType = res.type.replace(/_v1$/, '');

  switch (baseType) {
    case 'kubernetes_namespace': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      return {
        apiVersion: 'v1',
        kind: 'Namespace',
        metadata,
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_service_account': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const secrets = getBlockArray(attrs.secret)
        .map((s) => asStr(s.name))
        .filter(Boolean)
        .map((name) => ({ name }));
      return {
        apiVersion: 'v1',
        kind: 'ServiceAccount',
        metadata,
        ...(typeof attrs.automount_service_account_token === 'boolean'
          ? { automountServiceAccountToken: attrs.automount_service_account_token }
          : {}),
        ...(secrets.length > 0 ? { secrets } : {}),
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_secret': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const data = asStrMap(attrs.data);
      return {
        apiVersion: 'v1',
        kind: 'Secret',
        metadata,
        type: asStr(attrs.type) || 'Opaque',
        ...(data ? { data } : {}),
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_pod': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rawSpec = getFirstBlockObj(attrs.spec) ?? {};
      return {
        apiVersion: 'v1',
        kind: 'Pod',
        metadata,
        spec: convertTfPodSpec(rawSpec),
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_deployment':
    case 'kubernetes_daemonset':
    case 'kubernetes_daemon_set':
    case 'kubernetes_stateful_set': {
      const kind =
        baseType === 'kubernetes_deployment'
          ? 'Deployment'
          : baseType === 'kubernetes_stateful_set'
            ? 'StatefulSet'
            : 'DaemonSet';
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rawSpec = getFirstBlockObj(attrs.spec) ?? {};
      const selObj = getFirstBlockObj(rawSpec.selector);
      const matchLabels = asStrMap(selObj?.match_labels);
      const rawTmpl = getFirstBlockObj(rawSpec.template) ?? {};
      const tmplMeta = getFirstBlockObj(rawTmpl.metadata);
      const tmplLabels = asStrMap(tmplMeta?.labels);
      const tmplAnnos = asStrMap(tmplMeta?.annotations);
      const tmplPodSpec = convertTfPodSpec(getFirstBlockObj(rawTmpl.spec) ?? {});

      const spec: Record<string, unknown> = {
        ...(typeof rawSpec.replicas === 'number' || typeof rawSpec.replicas === 'string'
          ? { replicas: Number(rawSpec.replicas) }
          : {}),
        ...(matchLabels ? { selector: { matchLabels } } : {}),
        template: {
          metadata: {
            ...(tmplLabels ? { labels: tmplLabels } : {}),
            ...(tmplAnnos ? { annotations: tmplAnnos } : {}),
          },
          spec: tmplPodSpec,
        },
      };

      return {
        apiVersion: 'apps/v1',
        kind,
        metadata,
        spec,
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_cluster_role':
    case 'kubernetes_role': {
      const isCluster = baseType === 'kubernetes_cluster_role';
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rules: PolicyRule[] = getBlockArray(attrs.rule).map((r) => {
        const apiGroups = Array.isArray(r.api_groups)
          ? r.api_groups.map((g) => asStr(g))
          : r.api_groups !== undefined && r.api_groups !== null
            ? [asStr(r.api_groups)]
            : [''];
        const resources = asStrArr(r.resources);
        const verbs = asStrArr(r.verbs);
        const resourceNames = asStrArr(r.resource_names);
        const nonResourceURLs = asStrArr(r.non_resource_urls);
        return {
          apiGroups,
          resources,
          verbs,
          ...(resourceNames.length > 0 ? { resourceNames } : {}),
          ...(nonResourceURLs.length > 0 ? { nonResourceURLs } : {}),
        };
      });

      const aggRaw = getFirstBlockObj(attrs.aggregation_rule);
      let aggregationRule: ParsedDocument['aggregationRule'];
      if (aggRaw) {
        const selectors = getBlockArray(aggRaw.cluster_role_selectors).map((sel) => {
          const matchLabels = asStrMap(sel.match_labels);
          const matchExpressions = getBlockArray(sel.match_expressions).map((me) => ({
            key: asStr(me.key),
            operator: asStr(me.operator),
            values: asStrArr(me.values),
          }));
          return {
            ...(matchLabels ? { matchLabels } : {}),
            ...(matchExpressions.length > 0 ? { matchExpressions } : {}),
          };
        });
        if (selectors.length > 0) {
          aggregationRule = { clusterRoleSelectors: selectors };
        }
      }

      return {
        apiVersion: 'rbac.authorization.k8s.io/v1',
        kind: isCluster ? 'ClusterRole' : 'Role',
        metadata,
        rules,
        ...(aggregationRule ? { aggregationRule } : {}),
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_cluster_role_binding':
    case 'kubernetes_role_binding': {
      const isCluster = baseType === 'kubernetes_cluster_role_binding';
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rawRoleRef = getFirstBlockObj(attrs.role_ref);
      const roleRef = rawRoleRef
        ? {
            apiGroup: asStr(rawRoleRef.api_group) || 'rbac.authorization.k8s.io',
            kind: asStr(rawRoleRef.kind) || (isCluster ? 'ClusterRole' : 'Role'),
            name: asStr(rawRoleRef.name),
          }
        : undefined;

      const subjects: RbacSubject[] = getBlockArray(attrs.subject)
        .map((s) => {
          const kindRaw = asStr(s.kind);
          const kind: RbacSubject['kind'] =
            kindRaw === 'ServiceAccount' || kindRaw === 'User' || kindRaw === 'Group'
              ? kindRaw
              : 'ServiceAccount';
          const name = asStr(s.name);
          if (!name) return null;
          const ns = asStr(s.namespace) || undefined;
          const apiGroup = asStr(s.api_group) || undefined;
          return {
            kind,
            name,
            ...(ns ? { namespace: ns } : {}),
            ...(apiGroup ? { apiGroup } : {}),
          } as RbacSubject;
        })
        .filter((s): s is RbacSubject => s !== null);

      return {
        apiVersion: 'rbac.authorization.k8s.io/v1',
        kind: isCluster ? 'ClusterRoleBinding' : 'RoleBinding',
        metadata,
        ...(roleRef ? { roleRef } : {}),
        subjects,
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_service': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rawSpec = getFirstBlockObj(attrs.spec) ?? {};
      const selector = asStrMap(rawSpec.selector);
      const externalIPs = asStrArr(rawSpec.external_ips);
      const ports = getBlockArray(rawSpec.port).map((p) => ({
        ...(asStr(p.name) ? { name: asStr(p.name) } : {}),
        ...(typeof p.port === 'number' ? { port: p.port } : {}),
        ...(p.target_port !== undefined && p.target_port !== null
          ? { targetPort: p.target_port }
          : {}),
        ...(typeof p.node_port === 'number' && p.node_port > 0 ? { nodePort: p.node_port } : {}),
        ...(asStr(p.protocol) ? { protocol: asStr(p.protocol) } : {}),
      }));
      return {
        apiVersion: 'v1',
        kind: 'Service',
        metadata,
        spec: {
          type: asStr(rawSpec.type) || 'ClusterIP',
          ...(selector ? { selector } : {}),
          ...(externalIPs.length > 0 ? { externalIPs } : {}),
          ...(ports.length > 0 ? { ports } : {}),
        },
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_ingress': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rawSpec = getFirstBlockObj(attrs.spec) ?? {};
      const spec: Record<string, unknown> = {};
      if (asStr(rawSpec.ingress_class_name)) {
        spec.ingressClassName = asStr(rawSpec.ingress_class_name);
      }

      const defBackend = getFirstBlockObj(rawSpec.default_backend ?? rawSpec.backend);
      if (defBackend) {
        const svc = getFirstBlockObj(defBackend.service);
        const svcName = asStr(svc?.name) || asStr(defBackend.service_name);
        if (svcName) {
          spec.defaultBackend = { service: { name: svcName } };
        }
      }

      const rules = getBlockArray(rawSpec.rule).map((r) => {
        const http = getFirstBlockObj(r.http);
        const paths = http
          ? getBlockArray(http.path).map((p) => {
              const backend = getFirstBlockObj(p.backend);
              const svc = getFirstBlockObj(backend?.service);
              const svcName = asStr(svc?.name) || asStr(backend?.service_name);
              const portObj = getFirstBlockObj(svc?.port);
              const portNum =
                typeof portObj?.number === 'number'
                  ? portObj.number
                  : typeof backend?.service_port === 'number'
                    ? backend.service_port
                    : undefined;
              return {
                path: asStr(p.path) || '/',
                ...(asStr(p.path_type) ? { pathType: asStr(p.path_type) } : {}),
                backend: {
                  ...(svcName
                    ? {
                        service: {
                          name: svcName,
                          ...(portNum !== undefined ? { port: { number: portNum } } : {}),
                        },
                      }
                    : {}),
                },
              };
            })
          : [];
        return {
          ...(asStr(r.host) ? { host: asStr(r.host) } : {}),
          ...(paths.length > 0 ? { http: { paths } } : {}),
        };
      });
      if (rules.length > 0) spec.rules = rules;

      return {
        apiVersion: 'networking.k8s.io/v1',
        kind: 'Ingress',
        metadata,
        spec,
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    case 'kubernetes_network_policy': {
      const metadata = extractTfK8sMetadata(attrs, res.name);
      const rawSpec = getFirstBlockObj(attrs.spec) ?? {};
      const podSel = getFirstBlockObj(rawSpec.pod_selector);
      const matchLabels = asStrMap(podSel?.match_labels);
      const policyTypes = asStrArr(rawSpec.policy_types);
      const ingress = getBlockArray(rawSpec.ingress).map((ing) => {
        const from = getBlockArray(ing.from).map((f) => {
          const item: Record<string, unknown> = {};
          const ipb = getFirstBlockObj(f.ip_block);
          if (ipb && asStr(ipb.cidr)) item.ipBlock = { cidr: asStr(ipb.cidr) };
          const nsSel = getFirstBlockObj(f.namespace_selector);
          if (nsSel) item.namespaceSelector = asStrMap(nsSel.match_labels) ? { matchLabels: asStrMap(nsSel.match_labels) } : {};
          const pSel = getFirstBlockObj(f.pod_selector);
          if (pSel) item.podSelector = asStrMap(pSel.match_labels) ? { matchLabels: asStrMap(pSel.match_labels) } : {};
          return item;
        });
        const ports = getBlockArray(ing.ports).map((p) => ({
          ...(p.port !== undefined && p.port !== null ? { port: p.port } : {}),
          ...(asStr(p.protocol) ? { protocol: asStr(p.protocol) } : {}),
        }));
        return {
          ...(from.length > 0 ? { from } : {}),
          ...(ports.length > 0 ? { ports } : {}),
        };
      });

      return {
        apiVersion: 'networking.k8s.io/v1',
        kind: 'NetworkPolicy',
        metadata,
        spec: {
          podSelector: matchLabels ? { matchLabels } : {},
          ...(policyTypes.length > 0 ? { policyTypes } : {}),
          ...(rawSpec.ingress !== undefined ? { ingress } : {}),
        },
        __sourceFile: res.sourceFile,
        __sourceLine: res.sourceLine,
      };
    }

    default:
      return null;
  }
}

// ============================================================================
// 5. Main Entry Point: `parseTerraformPlanOrStateInputs`
// ============================================================================

export function parseTerraformPlanOrStateInputs(inputs: SourceInput[]): ParsedTerraformPlanResult {
  let sawPlanJson = false;
  let sawTfState = false;

  const allResources: NormalizedPlanResource[] = [];
  const unknownValues: ParsedTerraformPlanResult['unknownValues'] = [];
  let modulesTraversed = 0;

  for (const input of inputs) {
    if (hasNonPlanExtension(input.filename)) continue;
    const trimmed = stripBom(input.content).trim();
    if (!trimmed || trimmed.charCodeAt(0) !== 123) continue;

    const parsed = safeJsonParse(trimmed);
    const fmt = detectParsedTerraformFormat(parsed);
    if (!fmt) continue;

    const obj = parsed as Record<string, unknown>;
    if (fmt === 'terraform-plan-json') {
      sawPlanJson = true;
      const extracted = extractResourcesFromPlanJson(obj, input.filename);
      for (const unknown of extracted.unknownValues) unknownValues.push(unknown);
      allResources.push(...extracted.resources);
      modulesTraversed += extracted.modulesTraversed;
    } else {
      sawTfState = true;
      const extracted = extractResourcesFromTfStateV4(obj, input.filename);
      allResources.push(...extracted.resources);
      modulesTraversed += extracted.modulesTraversed;
    }
  }

  const format: ParsedTerraformPlanResult['format'] =
    sawTfState && !sawPlanJson ? 'terraform-tfstate-v4' : 'terraform-plan-json';

  const blocks: HclResourceBlock[] = allResources.map(toHclResourceBlock);
  const awsScps: AwsScpPolicy[] = [];
  const awsPermissionBoundaries: AwsPermissionBoundary[] = [];
  const gcpDenyPolicies: GcpDenyPolicy[] = [];
  const awsSsoPermissionSets: AwsSsoPermissionSetBinding[] = [];
  const k8sDocuments: ParsedDocument[] = [];
  const awsIamDocuments: ParsedDocument[] = [];

  if (allResources.length === 0) {
    return {
      format,
      blocks,
      awsScps,
      awsPermissionBoundaries,
      gcpDenyPolicies,
      awsSsoPermissionSets,
      k8sDocuments,
      awsIamDocuments,
      unknownValues,
      resourcesExtracted: 0,
      modulesTraversed,
    };
  }

  // ---- Pass 1: Pre-index AWS Policies, Organizations Accounts/Attachments, IdentityStore, SSO Permission Sets ----
  const awsPoliciesByKey = new Map<
    string,
    { name: string; arn?: string; statements: AwsPolicyStatement[]; sourceFile: string }
  >();
  const registerAwsPolicy = (
    keys: string[],
    entry: { name: string; arn?: string; statements: AwsPolicyStatement[]; sourceFile: string }
  ) => {
    for (const k of keys) {
      const clean = k.trim();
      if (clean) awsPoliciesByKey.set(clean.toLowerCase(), entry);
    }
  };

  const orgAccountsByParent = new Map<string, string[]>();
  const orgAttachmentsByPolicy = new Map<string, string[]>();
  const identityStoreGroupNames = new Map<string, string>();
  const identityStoreUserNames = new Map<string, string>();

  interface SsoPermSetEntry {
    name: string;
    arn?: string;
    managedPolicyArns: string[];
    inlinePolicyStatements: AwsPolicyStatement[];
    sourceFile: string;
    sourceLine: number;
  }
  const ssoPermSetsByKey = new Map<string, SsoPermSetEntry>();
  const registerSsoPermSet = (keys: string[], entry: SsoPermSetEntry) => {
    for (const k of keys) {
      const clean = k.trim();
      if (clean) ssoPermSetsByKey.set(clean.toLowerCase(), entry);
    }
  };

  interface AwsRoleAccum {
    name: string;
    arn: string;
    trustPolicy?: CloudTrustPolicy;
    statements: CloudPolicyStatement[];
    managedPolicyArns: string[];
    permissionsBoundaryRef?: string;
    sourceFile: string;
    sourceLine: number;
  }
  const awsRolesByKey = new Map<string, AwsRoleAccum>();
  const uniqueAwsRoles: AwsRoleAccum[] = [];
  const registerAwsRole = (keys: string[], role: AwsRoleAccum) => {
    for (const k of keys) {
      const clean = k.trim();
      if (clean) awsRolesByKey.set(clean.toLowerCase(), role);
    }
  };

  for (const res of allResources) {
    const attrs = res.values;
    const label = formatInstanceLabel(res.moduleAddress, res.name, res.index);

    if (res.type === 'aws_iam_policy') {
      const name = asStr(attrs.name) || asStr(attrs.name_prefix) || res.name;
      const arn = asStr(attrs.arn) || undefined;
      const id = asStr(attrs.id) || undefined;
      const stmts = parseAwsStatements(attrs.policy);
      const entry = { name, arn, statements: stmts, sourceFile: res.sourceFile };
      registerAwsPolicy(
        [
          arn ?? '',
          id ?? '',
          name,
          res.name,
          label,
          res.address,
          arn ? shortAwsName(arn) : '',
        ],
        entry
      );
    } else if (res.type === 'aws_organizations_account') {
      const acctId = asStr(attrs.id).trim();
      const parentId = asStr(attrs.parent_id).trim();
      if (acctId && parentId) {
        const list = orgAccountsByParent.get(parentId.toLowerCase()) ?? [];
        if (!list.includes(acctId)) list.push(acctId);
        orgAccountsByParent.set(parentId.toLowerCase(), list);
      }
    } else if (res.type === 'aws_organizations_policy_attachment' && res.mode === 'managed') {
      const policyId = asStr(attrs.policy_id).trim();
      const targetId = asStr(attrs.target_id).trim();
      if (policyId && targetId) {
        const key = policyId.toLowerCase();
        const list = orgAttachmentsByPolicy.get(key) ?? [];
        if (!list.includes(targetId)) list.push(targetId);
        orgAttachmentsByPolicy.set(key, list);
      }
    } else if (res.type === 'aws_identitystore_group') {
      const gid = asStr(attrs.group_id).trim();
      const id = asStr(attrs.id).trim();
      const displayName = asStr(attrs.display_name).trim();
      if (displayName) {
        if (gid) identityStoreGroupNames.set(gid.toLowerCase(), displayName);
        if (id) identityStoreGroupNames.set(id.toLowerCase(), displayName);
      }
    } else if (res.type === 'aws_identitystore_user') {
      const uid = asStr(attrs.user_id).trim();
      const id = asStr(attrs.id).trim();
      const emails = getBlockArray(attrs.emails);
      const primaryEmail = asStr(emails[0]?.value).trim();
      const userName = primaryEmail || asStr(attrs.user_name).trim() || asStr(attrs.display_name).trim();
      if (userName) {
        if (uid) identityStoreUserNames.set(uid.toLowerCase(), userName);
        if (id) identityStoreUserNames.set(id.toLowerCase(), userName);
      }
    } else if (res.type === 'aws_ssoadmin_permission_set') {
      const name = asStr(attrs.name).trim() || res.name;
      const rawId = asStr(attrs.id).trim();
      const arnFromId = rawId.includes(',') ? rawId.split(',')[0].trim() : rawId;
      const arn = asStr(attrs.arn).trim() || (arnFromId.startsWith('arn:') ? arnFromId : undefined);
      const entry: SsoPermSetEntry = {
        name,
        arn,
        managedPolicyArns: [],
        inlinePolicyStatements: [],
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      registerSsoPermSet(
        [arn ?? '', rawId, arnFromId, name, res.name, label, res.address],
        entry
      );
    } else if (res.type === 'aws_iam_role' && res.mode === 'managed') {
      const name = asStr(attrs.name).trim() || asStr(attrs.name_prefix).trim() || res.name;
      const arn = asStr(attrs.arn).trim() || `arn:aws:iam::000000000000:role/${name}`;
      const id = asStr(attrs.id).trim();
      const trustPolicy = parseAwsTrustDocument(attrs.assume_role_policy);
      const managedArns = asStrArr(attrs.managed_policy_arns);
      const statements: CloudPolicyStatement[] = [];

      for (const ip of getBlockArray(attrs.inline_policy)) {
        const stmts = parseAwsStatements(ip.policy);
        statements.push(...toCloudPolicyStatements(stmts));
      }

      const boundaryRef = asStr(attrs.permissions_boundary).trim() || undefined;
      const roleAccum: AwsRoleAccum = {
        name,
        arn,
        trustPolicy,
        statements,
        managedPolicyArns: [...managedArns],
        permissionsBoundaryRef: boundaryRef,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      };
      uniqueAwsRoles.push(roleAccum);
      registerAwsRole([arn, name, id, res.name, label, res.address], roleAccum);
    }
  }

  // ---- Pass 2: Attach Policies to Roles & Permission Sets, Extract SCPs, Boundaries, GCP Deny, K8s Docs ----
  const ssoAssignments: NormalizedPlanResource[] = [];

  for (const res of allResources) {
    const attrs = res.values;

    // Synthesize K8s documents
    if (res.type.startsWith('kubernetes_')) {
      const k8sDoc = synthesizeK8sDocument(res);
      if (k8sDoc) k8sDocuments.push(k8sDoc);
      continue;
    }

    if (res.mode !== 'managed') continue;

    // AWS Organizations Service Control Policies
    if (res.type === 'aws_organizations_policy') {
      const pType = asStr(attrs.type || 'SERVICE_CONTROL_POLICY').toUpperCase();
      if (pType !== 'SERVICE_CONTROL_POLICY') continue;
      const statements = parseAwsStatements(attrs.content);
      if (statements.length === 0) continue;

      const id = asStr(attrs.id).trim() || asStr(attrs.arn).trim() || asStr(attrs.name).trim() || res.name;
      const name = asStr(attrs.name).trim() || id;
      const arn = asStr(attrs.arn).trim();

      const rawTargets = new Set<string>();
      for (const k of [id, arn, name, res.name, res.address]) {
        if (!k) continue;
        for (const t of orgAttachmentsByPolicy.get(k.toLowerCase()) ?? []) {
          rawTargets.add(t);
          // Expand OU target IDs into known child account IDs when aws_organizations_account is in the plan
          for (const childAcct of orgAccountsByParent.get(t.toLowerCase()) ?? []) {
            rawTargets.add(childAcct);
          }
        }
      }

      awsScps.push({
        id,
        name,
        targetAccounts: rawTargets.size > 0 ? [...rawTargets] : ['*'],
        statements,
        sourceFile: res.sourceFile,
        sourceLine: res.sourceLine,
      });
      continue;
    }

    // GCP IAM v2 Deny Policies
    if (res.type === 'google_iam_deny_policy') {
      const baseId = asStr(attrs.name).trim() || asStr(attrs.uid).trim() || res.name;
      const displayName = asStr(attrs.display_name).trim() || baseId;
      const targetResource = decodeUriMaybe(asStr(attrs.parent).trim() || 'organizations/*');
      const rules = getBlockArray(attrs.rules);

      rules.forEach((ruleObj, idx) => {
        const denyRule = getFirstBlockObj(ruleObj.deny_rule ?? ruleObj.denyRule) ?? ruleObj;
        const deniedPermissions = asStrArr(
          denyRule.denied_permissions ?? denyRule.deniedPermissions
        );
        if (deniedPermissions.length === 0) return;
        const deniedPrincipals = asStrArr(denyRule.denied_principals ?? denyRule.deniedPrincipals);
        const exceptionPrincipals = asStrArr(
          denyRule.exception_principals ?? denyRule.exceptionPrincipals
        );
        const ruleDesc = asStr(ruleObj.description).trim();

        gcpDenyPolicies.push({
          id: rules.length > 1 ? `${baseId}#rule-${idx + 1}` : baseId,
          displayName: ruleDesc && rules.length > 1 ? `${displayName} (${ruleDesc})` : displayName,
          targetResource,
          deniedPrincipals:
            deniedPrincipals.length > 0 ? deniedPrincipals : ['principalSet://goog/public:all'],
          exceptionPrincipals,
          deniedPermissions,
          sourceFile: res.sourceFile,
          sourceLine: res.sourceLine,
        });
      });
      continue;
    }

    // AWS IAM Role Inline Policies & Attachments
    if (res.type === 'aws_iam_role_policy' || res.type === 'aws_iam_user_policy') {
      const roleRef = asStr(attrs.role || attrs.user).trim();
      const stmts = parseAwsStatements(attrs.policy);
      if (roleRef && stmts.length > 0) {
        let role =
          awsRolesByKey.get(roleRef.toLowerCase()) ??
          awsRolesByKey.get(shortAwsName(roleRef).toLowerCase());
        if (!role) {
          const roleName = shortAwsName(roleRef);
          role = {
            name: roleName,
            arn: roleRef.startsWith('arn:') ? roleRef : `arn:aws:iam::000000000000:role/${roleName}`,
            statements: [],
            managedPolicyArns: [],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          uniqueAwsRoles.push(role);
          registerAwsRole([roleRef, roleName, role.arn], role);
        }
        role.statements.push(...toCloudPolicyStatements(stmts));
      }
      continue;
    }

    if (
      res.type === 'aws_iam_role_policy_attachment' ||
      res.type === 'aws_iam_user_policy_attachment'
    ) {
      const roleRef = asStr(attrs.role || attrs.user).trim();
      const policyArn = asStr(attrs.policy_arn).trim();
      if (roleRef && policyArn) {
        let role =
          awsRolesByKey.get(roleRef.toLowerCase()) ??
          awsRolesByKey.get(shortAwsName(roleRef).toLowerCase());
        if (!role) {
          const roleName = shortAwsName(roleRef);
          role = {
            name: roleName,
            arn: roleRef.startsWith('arn:') ? roleRef : `arn:aws:iam::000000000000:role/${roleName}`,
            statements: [],
            managedPolicyArns: [],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          uniqueAwsRoles.push(role);
          registerAwsRole([roleRef, roleName, role.arn], role);
        }
        if (!role.managedPolicyArns.includes(policyArn)) {
          role.managedPolicyArns.push(policyArn);
        }
      }
      continue;
    }

    if (res.type === 'aws_iam_role_policy_attachments_exclusive') {
      const roleRef = asStr(attrs.role_name).trim();
      const policyArns = asStrArr(attrs.policy_arns);
      if (roleRef && policyArns.length > 0) {
        const role =
          awsRolesByKey.get(roleRef.toLowerCase()) ??
          awsRolesByKey.get(shortAwsName(roleRef).toLowerCase());
        if (role) {
          for (const pArn of policyArns) {
            if (!role.managedPolicyArns.includes(pArn)) role.managedPolicyArns.push(pArn);
          }
        }
      }
      continue;
    }

    // AWS IAM User Permissions Boundary
    if (res.type === 'aws_iam_user') {
      const boundaryRef = asStr(attrs.permissions_boundary).trim();
      if (boundaryRef) {
        const userName = asStr(attrs.name).trim() || res.name;
        const userArn = asStr(attrs.arn).trim() || `arn:aws:iam::000000000000:user/${userName}`;
        const resolved =
          awsPoliciesByKey.get(boundaryRef.toLowerCase()) ??
          awsPoliciesByKey.get(shortAwsName(boundaryRef).toLowerCase());
        const boundaryStmts =
          resolved && resolved.statements.length > 0
            ? resolved.statements
            : parseAwsStatements(boundaryRef);
        if (boundaryStmts.length > 0) {
          awsPermissionBoundaries.push({
            roleNameOrArn: userArn,
            policyName: resolved?.name ?? shortAwsName(boundaryRef),
            statements: boundaryStmts,
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          });
        }
      }
      continue;
    }

    // AWS SSO Admin Managed / Customer / Inline Policy Attachments & Assignments
    if (res.type === 'aws_ssoadmin_managed_policy_attachment') {
      const psArn = asStr(attrs.permission_set_arn).trim();
      const managedArn = asStr(attrs.managed_policy_arn).trim();
      if (psArn && managedArn) {
        let ps = ssoPermSetsByKey.get(psArn.toLowerCase());
        if (!ps) {
          ps = {
            name: shortAwsName(psArn),
            arn: psArn,
            managedPolicyArns: [],
            inlinePolicyStatements: [],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          registerSsoPermSet([psArn, ps.name], ps);
        }
        if (!ps.managedPolicyArns.includes(managedArn)) {
          ps.managedPolicyArns.push(managedArn);
        }
      }
      continue;
    }

    if (res.type === 'aws_ssoadmin_customer_managed_policy_attachment') {
      const psArn = asStr(attrs.permission_set_arn).trim();
      const refObj = getFirstBlockObj(attrs.customer_managed_policy_reference);
      const polName = asStr(refObj?.name).trim();
      if (psArn && polName) {
        let ps = ssoPermSetsByKey.get(psArn.toLowerCase());
        if (!ps) {
          ps = {
            name: shortAwsName(psArn),
            arn: psArn,
            managedPolicyArns: [],
            inlinePolicyStatements: [],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          registerSsoPermSet([psArn, ps.name], ps);
        }
        const resolved = awsPoliciesByKey.get(polName.toLowerCase());
        if (resolved && resolved.statements.length > 0) {
          ps.inlinePolicyStatements.push(...resolved.statements);
        }
        const syntheticArn = resolved?.arn ?? `arn:aws:iam::000000000000:policy/${polName}`;
        if (!ps.managedPolicyArns.includes(syntheticArn)) {
          ps.managedPolicyArns.push(syntheticArn);
        }
      }
      continue;
    }

    if (res.type === 'aws_ssoadmin_permission_set_inline_policy') {
      const psArn = asStr(attrs.permission_set_arn).trim();
      const stmts = parseAwsStatements(attrs.inline_policy);
      if (psArn && stmts.length > 0) {
        let ps = ssoPermSetsByKey.get(psArn.toLowerCase());
        if (!ps) {
          ps = {
            name: shortAwsName(psArn),
            arn: psArn,
            managedPolicyArns: [],
            inlinePolicyStatements: [],
            sourceFile: res.sourceFile,
            sourceLine: res.sourceLine,
          };
          registerSsoPermSet([psArn, ps.name], ps);
        }
        ps.inlinePolicyStatements.push(...stmts);
      }
      continue;
    }

    if (res.type === 'aws_ssoadmin_account_assignment') {
      ssoAssignments.push(res);
      continue;
    }
  }

  // ---- Pass 3: Finalize AWS IAM CloudIAMRole Docs & Permission Boundaries ----
  for (const role of uniqueAwsRoles) {
    // Also expand any role-level `managed_policy_arns` that match a local `aws_iam_policy`
    for (const mArn of role.managedPolicyArns) {
      const resolved =
        awsPoliciesByKey.get(mArn.toLowerCase()) ??
        awsPoliciesByKey.get(shortAwsName(mArn).toLowerCase());
      if (resolved && resolved.statements.length > 0) {
        role.statements.push(...toCloudPolicyStatements(resolved.statements));
      }
    }

    // Resolve attached permissions_boundary -> AwsPermissionBoundary
    if (role.permissionsBoundaryRef) {
      const ref = role.permissionsBoundaryRef;
      const resolved =
        awsPoliciesByKey.get(ref.toLowerCase()) ??
        awsPoliciesByKey.get(shortAwsName(ref).toLowerCase());
      const boundaryStmts =
        resolved && resolved.statements.length > 0
          ? resolved.statements
          : parseAwsStatements(ref);
      if (boundaryStmts.length > 0) {
        awsPermissionBoundaries.push({
          roleNameOrArn: role.arn || role.name,
          policyName: resolved?.name ?? shortAwsName(ref),
          statements: boundaryStmts,
          sourceFile: role.sourceFile,
          sourceLine: role.sourceLine,
        });
      }
    }

    awsIamDocuments.push({
      apiVersion: 'cloud.shear.io/v1',
      kind: 'CloudIAMRole',
      metadata: { name: role.name },
      arn: role.arn,
      provider: 'aws',
      ...(role.trustPolicy ? { trustPolicy: role.trustPolicy } : {}),
      policies: role.statements,
      managedPolicyArns: role.managedPolicyArns,
      __sourceFile: role.sourceFile,
      __sourceLine: role.sourceLine,
    });
  }

  // ---- Pass 4: Finalize AWS SSO Permission Set Bindings ----
  for (const assign of ssoAssignments) {
    const attrs = assign.values;
    const psArn = asStr(attrs.permission_set_arn).trim();
    const accountId = asStr(attrs.target_id).trim() || '000000000000';
    const rawPType = asStr(attrs.principal_type || 'GROUP').toUpperCase();
    const principalType: 'GROUP' | 'USER' = rawPType === 'USER' ? 'USER' : 'GROUP';
    const rawPrincipalId = asStr(attrs.principal_id).trim();
    if (!psArn || !rawPrincipalId) continue;

    const resolvedPrincipalName =
      principalType === 'GROUP'
        ? identityStoreGroupNames.get(rawPrincipalId.toLowerCase()) ?? rawPrincipalId
        : identityStoreUserNames.get(rawPrincipalId.toLowerCase()) ?? rawPrincipalId;

    const ps =
      ssoPermSetsByKey.get(psArn.toLowerCase()) ??
      ssoPermSetsByKey.get(shortAwsName(psArn).toLowerCase());

    awsSsoPermissionSets.push({
      permissionSetName: ps?.name ?? shortAwsName(psArn),
      permissionSetArn: ps?.arn ?? (psArn.startsWith('arn:') ? psArn : undefined),
      accountId,
      principalType,
      principalIdOrName: resolvedPrincipalName,
      managedPolicyArns: ps ? [...ps.managedPolicyArns] : [],
      inlinePolicyStatements: ps ? [...ps.inlinePolicyStatements] : [],
      sourceFile: assign.sourceFile,
      sourceLine: assign.sourceLine,
    });
  }

  return {
    format,
    blocks,
    awsScps,
    awsPermissionBoundaries,
    gcpDenyPolicies,
    awsSsoPermissionSets,
    k8sDocuments,
    awsIamDocuments,
    unknownValues,
    resourcesExtracted: allResources.length,
    modulesTraversed,
  };
}
