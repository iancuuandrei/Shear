import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { parseAllDocuments, parseDocument } from 'yaml';
import {
  resolveSelectedRbacEdits,
  runRbacRepairFromStrings,
  verifyRbacRepairFromStrings,
  type RepairBundle,
  type ResolvedRbacEdit,
} from './rbacRepair.js';

const KUSTOMIZATION_FILENAMES = ['kustomization.yaml', 'kustomization.yml', 'Kustomization'];
const RBAC_KINDS = new Set(['Role', 'RoleBinding', 'ClusterRole', 'ClusterRoleBinding']);

export interface KustomizeRendererInfo {
  command: 'kustomize' | 'kubectl';
  args: string[];
  version: string;
}

export interface RbacSourceProvenance {
  kind: 'Role' | 'ClusterRole' | 'RoleBinding' | 'ClusterRoleBinding';
  namespace: string;
  name: string;
  authoredFiles: string[];
  layer: 'overlay' | 'base' | 'generated';
}

export type KustomizeJson6902Op =
  | { op: 'remove'; path: string }
  | { op: 'replace'; path: '/rules'; value: unknown[] };

export interface KustomizePatchEntry {
  target: {
    group: 'rbac.authorization.k8s.io';
    version: 'v1';
    kind: 'Role' | 'ClusterRole' | 'RoleBinding' | 'ClusterRoleBinding';
    name: string;
    namespace?: string;
  };
  patchPath: string;
  operations: KustomizeJson6902Op[];
}

export interface SourceRepairReceipt {
  format: 'shear-source-repair-v1';
  tool: 'kustomize';
  renderer: KustomizeRendererInfo;
  overlayRelativePath: string;
  sourceTreeDigest: string;
  contractDigest: string;
  renderedBeforeDigest: string;
  renderedAfterDigest: string | null;
  provenance: RbacSourceProvenance[];
  patches: KustomizePatchEntry[];
  overlayEdits: Record<string, string> | null;
  rbacRepair: RepairBundle;
  verification: {
    rbacExactMatch: boolean;
    nonRbacUnchangedCount: number;
    renderedAfterSatisfiesContract: boolean;
  } | null;
}

const sha256 = (data: string | Buffer) =>
  'sha256:' + createHash('sha256').update(data).digest('hex');

const toPosix = (p: string) => p.split(path.sep).join('/');

function readUtf8(filePath: string): string {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(filePath));
}

function findKustomizationFile(dir: string): string {
  for (const name of KUSTOMIZATION_FILENAMES) {
    const candidate = path.join(dir, name);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  throw new Error(`No kustomization.yaml found in ${dir}`);
}

export function detectKustomizeRenderer(): KustomizeRendererInfo {
  const candidates: Array<{ command: 'kustomize' | 'kubectl'; args: string[]; versionArgs: string[] }> = [
    { command: 'kustomize', args: ['build'], versionArgs: ['version'] },
    { command: 'kubectl', args: ['kustomize'], versionArgs: ['version', '--client'] },
  ];
  for (const c of candidates) {
    try {
      const out = execFileSync(c.command, c.versionArgs, {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 10000,
      }).trim();
      const firstLine = out
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .join(' | ');
      return { command: c.command, args: c.args, version: firstLine || c.command };
    } catch {
      // try next renderer
    }
  }
  throw new Error('Kustomize renderer not found (install kubectl with built-in kustomize or standalone kustomize)');
}

export function renderKustomize(
  overlayDir: string,
  renderer: KustomizeRendererInfo = detectKustomizeRenderer()
): string {
  // Resolve junctions/symlinks (e.g. Windows junctions or macOS /var -> /private/var) so Go's EvalSymlinks succeeds.
  const realDir = fs.realpathSync(path.resolve(overlayDir));
  return execFileSync(renderer.command, [...renderer.args, realDir], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30000,
  });
}

function isRemoteRef(ref: string): boolean {
  return /^(?:https?:\/\/|ssh:\/\/|git::|oci:\/\/|github\.com\/|gitlab\.com\/)/i.test(ref.trim());
}

interface KustomizeClosure {
  closureRoot: string;
  overlayRealDir: string;
  overlayRelativePath: string;
  kustomizationFilename: string;
  overlayNamespace?: string;
  overlayNamePrefix?: string;
  overlayNameSuffix?: string;
  files: string[]; // absolute real paths
  sourceTreeDigest: string;
  provenanceByRbacKey: Map<string, { authoredFiles: string[]; layer: 'overlay' | 'base'; authoredNamespace?: string; authoredName: string }>;
}

function commonAncestorDir(pathsList: string[]): string {
  const parts = pathsList.map((p) => path.resolve(p).split(path.sep));
  const minLen = Math.min(...parts.map((a) => a.length));
  const shared: string[] = [];
  for (let i = 0; i < minLen; i++) {
    const seg = parts[0][i];
    if (parts.every((a) => a[i] === seg)) shared.push(seg);
    else break;
  }
  if (!shared.length) throw new Error('Kustomize closure spans disjoint filesystem roots');
  const joined = shared.join(path.sep);
  return joined.endsWith(':') ? joined + path.sep : joined;
}

function collectKustomizeClosure(overlayDir: string): KustomizeClosure {
  const overlayRealDir = fs.realpathSync(path.resolve(overlayDir));
  const visitedDirs = new Set<string>();
  const collectedFiles = new Set<string>();
  const rbacSources = new Map<string, { files: Set<string>; authoredNamespace?: string; authoredName: string }>();
  let overlayNamespace: string | undefined;
  let overlayNamePrefix: string | undefined;
  let overlayNameSuffix: string | undefined;

  function recordRbacFromFile(absFile: string) {
    if (!/\.(ya?ml|json)$/i.test(absFile)) return;
    let raw: string;
    try {
      raw = readUtf8(absFile);
    } catch {
      return;
    }
    const docs = parseAllDocuments(raw, { uniqueKeys: true });
    for (const d of docs) {
      if (d.errors.length) continue;
      const val = d.toJS();
      if (!val || typeof val !== 'object') continue;
      const obj = val as { kind?: string; metadata?: { namespace?: string; name?: string } };
      if (!obj.kind || !RBAC_KINDS.has(obj.kind) || !obj.metadata?.name) continue;
      const isCluster = obj.kind === 'ClusterRole' || obj.kind === 'ClusterRoleBinding';
      const ns = isCluster ? '' : (obj.metadata.namespace ?? '');
      const addEntry = (k: string) => {
        let entry = rbacSources.get(k);
        if (!entry) {
          entry = {
            files: new Set(),
            authoredNamespace: isCluster ? undefined : obj.metadata!.namespace,
            authoredName: obj.metadata!.name!,
          };
          rbacSources.set(k, entry);
        }
        entry.files.add(absFile);
      };
      addEntry(JSON.stringify([obj.kind, ns, obj.metadata.name]));
      if (!isCluster) {
        addEntry(JSON.stringify([obj.kind, '*', obj.metadata.name]));
      }
    }
  }

  function addRef(baseDir: string, ref: unknown) {
    if (typeof ref !== 'string' || !ref.trim()) return;
    if (isRemoteRef(ref)) {
      throw new Error(`Remote Kustomize reference "${ref}" is outside offline source-repair scope`);
    }
    const resolved = fs.realpathSync(path.resolve(baseDir, ref));
    const stat = fs.statSync(resolved);
    if (stat.isDirectory()) {
      walkKustomizeDir(resolved);
    } else if (stat.isFile()) {
      collectedFiles.add(resolved);
      recordRbacFromFile(resolved);
    }
  }

  function walkKustomizeDir(dir: string) {
    if (visitedDirs.has(dir)) return;
    visitedDirs.add(dir);
    const kustFile = findKustomizationFile(dir);
    collectedFiles.add(kustFile);
    const parsed = parseDocument(readUtf8(kustFile), { uniqueKeys: true });
    if (parsed.errors.length) throw new Error(`Invalid YAML in ${kustFile}: ${parsed.errors[0].message}`);
    const obj = (parsed.toJS() ?? {}) as Record<string, unknown>;
    if (dir === overlayRealDir) {
      if (typeof obj.namespace === 'string' && obj.namespace.trim()) overlayNamespace = obj.namespace.trim();
      if (typeof obj.namePrefix === 'string' && obj.namePrefix) overlayNamePrefix = obj.namePrefix;
      if (typeof obj.nameSuffix === 'string' && obj.nameSuffix) overlayNameSuffix = obj.nameSuffix;
    }

    for (const listField of ['resources', 'bases', 'components', 'crds', 'configurations', 'transformers', 'generators', 'patchesStrategicMerge']) {
      const items = obj[listField];
      if (Array.isArray(items)) {
        for (const item of items) addRef(dir, item);
      }
    }
    if (Array.isArray(obj.patches)) {
      for (const p of obj.patches) {
        if (typeof p === 'string') addRef(dir, p);
        else if (p && typeof p === 'object' && 'path' in p) addRef(dir, (p as { path?: unknown }).path);
      }
    }
    if (Array.isArray(obj.patchesJson6902)) {
      for (const p of obj.patchesJson6902) {
        if (p && typeof p === 'object' && 'path' in p) addRef(dir, (p as { path?: unknown }).path);
      }
    }
    for (const genField of ['configMapGenerator', 'secretGenerator']) {
      const gens = obj[genField];
      if (!Array.isArray(gens)) continue;
      for (const g of gens) {
        if (!g || typeof g !== 'object') continue;
        const gObj = g as { files?: unknown[]; envs?: unknown[]; env?: unknown };
        if (Array.isArray(gObj.files)) {
          for (const f of gObj.files) {
            if (typeof f === 'string') {
              const eq = f.indexOf('=');
              addRef(dir, eq >= 0 ? f.slice(eq + 1) : f);
            }
          }
        }
        if (Array.isArray(gObj.envs)) {
          for (const e of gObj.envs) addRef(dir, e);
        }
        if (typeof gObj.env === 'string') addRef(dir, gObj.env);
      }
    }
  }

  walkKustomizeDir(overlayRealDir);
  const files = [...collectedFiles].sort();
  const closureRoot = commonAncestorDir([...files.map((f) => path.dirname(f)), overlayRealDir]);
  const overlayRelativePath = toPosix(path.relative(closureRoot, overlayRealDir)) || '.';
  const kustomizationFilename = path.basename(findKustomizationFile(overlayRealDir));

  const manifestEntries = files.map((f) => [
    toPosix(path.relative(closureRoot, f)),
    sha256(fs.readFileSync(f)),
  ]);
  const sourceTreeDigest = sha256(JSON.stringify(manifestEntries));

  const provenanceByRbacKey = new Map<
    string,
    { authoredFiles: string[]; layer: 'overlay' | 'base'; authoredNamespace?: string; authoredName: string }
  >();
  for (const [k, info] of rbacSources.entries()) {
    const absList = [...info.files].sort();
    const relList = absList.map((f) => toPosix(path.relative(closureRoot, f)));
    const inOverlay = absList.some((f) => path.relative(overlayRealDir, f).startsWith('..') === false);
    provenanceByRbacKey.set(k, {
      authoredFiles: relList,
      layer: inOverlay ? 'overlay' : 'base',
      authoredNamespace: info.authoredNamespace,
      authoredName: info.authoredName,
    });
  }

  return {
    closureRoot,
    overlayRealDir,
    overlayRelativePath,
    kustomizationFilename,
    overlayNamespace,
    overlayNamePrefix,
    overlayNameSuffix,
    files,
    sourceTreeDigest,
    provenanceByRbacKey,
  };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) out[k] = canonicalize(v);
    }
    return out;
  }
  return value;
}

interface ParsedK8sDoc {
  apiVersion: string;
  kind: string;
  namespace: string;
  name: string;
  raw: Record<string, unknown>;
}

function parseK8sStream(yamlText: string): ParsedK8sDoc[] {
  const docs = parseAllDocuments(yamlText, { uniqueKeys: true });
  const out: ParsedK8sDoc[] = [];
  for (const d of docs) {
    if (d.errors.length) throw new Error('Rendered YAML error: ' + d.errors[0].message);
    const val = d.toJS();
    if (!val || typeof val !== 'object') continue;
    const obj = val as Record<string, unknown>;
    const meta = (obj.metadata ?? {}) as Record<string, unknown>;
    out.push({
      apiVersion: String(obj.apiVersion ?? ''),
      kind: String(obj.kind ?? ''),
      namespace: typeof meta.namespace === 'string' ? meta.namespace : '',
      name: typeof meta.name === 'string' ? meta.name : '',
      raw: obj,
    });
  }
  return out;
}

function docIdentity(d: ParsedK8sDoc): string {
  return JSON.stringify([d.apiVersion, d.kind, d.namespace, d.name]);
}

function slugify(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'target';
}

function resolveProvenanceEntry(
  closure: KustomizeClosure,
  kind: 'Role' | 'ClusterRole' | 'RoleBinding' | 'ClusterRoleBinding',
  renderedNamespace: string,
  renderedName: string
) {
  let candidateName = renderedName;
  if (closure.overlayNamePrefix && candidateName.startsWith(closure.overlayNamePrefix)) {
    candidateName = candidateName.slice(closure.overlayNamePrefix.length);
  }
  if (closure.overlayNameSuffix && candidateName.endsWith(closure.overlayNameSuffix)) {
    candidateName = candidateName.slice(0, candidateName.length - closure.overlayNameSuffix.length);
  }
  return (
    closure.provenanceByRbacKey.get(JSON.stringify([kind, renderedNamespace, renderedName])) ??
    closure.provenanceByRbacKey.get(JSON.stringify([kind, renderedNamespace, candidateName])) ??
    closure.provenanceByRbacKey.get(JSON.stringify([kind, '*', renderedName])) ??
    closure.provenanceByRbacKey.get(JSON.stringify([kind, '*', candidateName]))
  );
}

function buildKustomizePatches(
  renderedBefore: string,
  patchedSource: string,
  resolvedEdits: ResolvedRbacEdit[],
  closure: KustomizeClosure
): KustomizePatchEntry[] {
  const beforeDocs = parseK8sStream(renderedBefore);
  const candidates = new Map<string, ParsedK8sDoc>();
  if (resolvedEdits.some((e) => e.op === 'remove-rule-cell')) {
    for (const candidate of parseK8sStream(patchedSource)) {
      candidates.set(docIdentity(candidate), candidate);
    }
  }
  const byTargetKey = new Map<string, ParsedK8sDoc>();
  for (const d of beforeDocs) {
    if (RBAC_KINDS.has(d.kind)) {
      byTargetKey.set(JSON.stringify([d.kind, d.namespace, d.name]), d);
    }
  }

  const editsByTarget = new Map<string, ResolvedRbacEdit[]>();
  for (const e of resolvedEdits) {
    const tk = JSON.stringify([e.targetKind, e.namespace, e.name]);
    let list = editsByTarget.get(tk);
    if (!list) editsByTarget.set(tk, (list = []));
    list.push(e);
  }

  const patchEntries: KustomizePatchEntry[] = [];
  let seq = 0;

  for (const [tk, targetEdits] of [...editsByTarget.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const doc = byTargetKey.get(tk);
    if (!doc) throw new Error(`Rendered RBAC target missing for edit ${tk}`);
    const first = targetEdits[0];
    const ops: KustomizeJson6902Op[] = [];

    if (first.targetKind === 'RoleBinding' || first.targetKind === 'ClusterRoleBinding') {
      const indices = [...new Set(targetEdits.map((e) => e.index))].sort((a, b) => b - a);
      for (const idx of indices) {
        ops.push({ op: 'remove', path: `/subjects/${idx}` });
      }
    } else if (targetEdits.some((e) => e.op === 'remove-rule-cell')) {
      // Splitting changes rule indices. Use the certified rules once, including all
      // other edits on this role, without duplicating the RBAC partition algorithm.
      const rules = candidates.get(docIdentity(doc))?.raw.rules;
      if (!Array.isArray(rules)) throw new Error(`Missing candidate rules for ${tk}`);
      ops.push({ op: 'replace', path: '/rules', value: rules });
    } else {
      const rules = Array.isArray(doc.raw.rules) ? (doc.raw.rules as Array<Record<string, unknown>>) : [];
      const wholeRuleDeletes = new Set<number>();
      const verbDeletesByRule = new Map<number, Set<string>>();
      const resourceDeletesByRule = new Map<number, Set<string>>();

      for (const e of targetEdits) {
        if (e.op === 'remove-role-rule') {
          wholeRuleDeletes.add(e.index);
        } else if (e.op === 'remove-rule-verb' && e.verb) {
          let set = verbDeletesByRule.get(e.index);
          if (!set) verbDeletesByRule.set(e.index, (set = new Set()));
          set.add(e.verb);
        } else if (e.op === 'remove-rule-resource' && e.resource) {
          let set = resourceDeletesByRule.get(e.index);
          if (!set) resourceDeletesByRule.set(e.index, (set = new Set()));
          set.add(e.resource);
        }
      }

      // Check whether verb/resource deletions empty a rule; if so, remove the entire rule cleanly.
      const subArrayOps: Array<{ ruleIndex: number; subIndex: number; path: string }> = [];
      const touchedRules = new Set([...verbDeletesByRule.keys(), ...resourceDeletesByRule.keys()]);
      for (const ruleIdx of touchedRules) {
        if (wholeRuleDeletes.has(ruleIdx)) continue;
        const ruleObj = rules[ruleIdx];
        if (!ruleObj) throw new Error(`Rule index ${ruleIdx} missing on ${tk}`);
        const verbs = Array.isArray(ruleObj.verbs) ? (ruleObj.verbs as string[]) : [];
        const resources = Array.isArray(ruleObj.resources) ? (ruleObj.resources as string[]) : [];
        const delVerbs = verbDeletesByRule.get(ruleIdx) ?? new Set<string>();
        const delResources = resourceDeletesByRule.get(ruleIdx) ?? new Set<string>();

        const verbIdxs: number[] = [];
        for (let i = 0; i < verbs.length; i++) if (delVerbs.has(verbs[i])) verbIdxs.push(i);
        const resIdxs: number[] = [];
        for (let i = 0; i < resources.length; i++) if (delResources.has(resources[i])) resIdxs.push(i);

        const emptiesVerbs = verbs.length > 0 && verbIdxs.length >= verbs.length;
        const emptiesResources = resources.length > 0 && resIdxs.length >= resources.length;
        if (emptiesVerbs || emptiesResources) {
          wholeRuleDeletes.add(ruleIdx);
          continue;
        }
        for (const vi of verbIdxs.sort((a, b) => b - a)) {
          subArrayOps.push({ ruleIndex: ruleIdx, subIndex: vi, path: `/rules/${ruleIdx}/verbs/${vi}` });
        }
        for (const ri of resIdxs.sort((a, b) => b - a)) {
          subArrayOps.push({ ruleIndex: ruleIdx, subIndex: ri, path: `/rules/${ruleIdx}/resources/${ri}` });
        }
      }

      // Apply sub-array removals before whole-rule removals so every ruleIndex stays valid.
      subArrayOps.sort((a, b) => b.ruleIndex - a.ruleIndex || b.subIndex - a.subIndex);
      for (const s of subArrayOps) ops.push({ op: 'remove', path: s.path });
      for (const ri of [...wholeRuleDeletes].sort((a, b) => b - a)) {
        ops.push({ op: 'remove', path: `/rules/${ri}` });
      }
    }

    seq++;
    let patchPath = `patches/shear-rbac-repair-${seq}-${slugify(first.targetKind + '-' + first.name)}.yaml`;
    let suffix = 1;
    while (fs.existsSync(path.join(closure.overlayRealDir, patchPath))) {
      patchPath = `patches/shear-rbac-repair-${seq}-${slugify(first.targetKind + '-' + first.name)}-${++suffix}.yaml`;
    }

    // Kustomize applies overlay patches BEFORE the overlay's own namespace / namePrefix / nameSuffix transforms.
    const prov = resolveProvenanceEntry(closure, first.targetKind, first.namespace, first.name);
    const patchTargetName = prov?.authoredName ?? first.name;
    const isCluster = first.targetKind === 'ClusterRole' || first.targetKind === 'ClusterRoleBinding';
    const patchTargetNamespace = isCluster
      ? undefined
      : closure.overlayNamespace
        ? prov?.authoredNamespace
        : first.namespace || undefined;

    patchEntries.push({
      target: {
        group: 'rbac.authorization.k8s.io',
        version: 'v1',
        kind: first.targetKind,
        name: patchTargetName,
        ...(patchTargetNamespace ? { namespace: patchTargetNamespace } : {}),
      },
      patchPath,
      operations: ops,
    });
  }

  return patchEntries;
}

function buildOverlayEdits(
  closure: KustomizeClosure,
  patchEntries: KustomizePatchEntry[]
): Record<string, string> {
  const kustFile = path.join(closure.overlayRealDir, closure.kustomizationFilename);
  const kustDoc = parseDocument(readUtf8(kustFile), { uniqueKeys: true });
  if (kustDoc.errors.length) {
    throw new Error(`Invalid YAML in ${kustFile}: ${kustDoc.errors[0].message}`);
  }
  const edits: Record<string, string> = {};
  const existingPatches = kustDoc.get('patches');
  const patchSpecs = patchEntries.map((entry) => ({
    target: entry.target,
    path: entry.patchPath,
  }));

  if (existingPatches && typeof existingPatches === 'object' && 'items' in (existingPatches as Record<string, unknown>)) {
    const seqNode = existingPatches as { add(v: unknown): void };
    for (const ps of patchSpecs) seqNode.add(kustDoc.createNode(ps));
  } else {
    kustDoc.set('patches', kustDoc.createNode(patchSpecs));
  }

  edits[closure.kustomizationFilename] = kustDoc.toString();

  for (const entry of patchEntries) {
    const header =
      `# Certified minimum-cost RBAC repair generated by Shear\n` +
      `# Target: ${entry.target.kind}/${entry.target.namespace ? entry.target.namespace + '/' : ''}${entry.target.name}\n`;
    const body = entry.operations
      .map((op) => `- op: ${op.op}\n  path: ${op.path}\n` +
        (op.op === 'replace' ? `  value: ${JSON.stringify(op.value)}\n` : ''))
      .join('');
    edits[entry.patchPath] = header + body;
  }

  return edits;
}

function stageClosureWithOverlayEdits(
  closure: KustomizeClosure,
  overlayEdits: Record<string, string>,
  destRoot: string
): string {
  for (const absFile of closure.files) {
    const rel = path.relative(closure.closureRoot, absFile);
    const dst = path.join(destRoot, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(absFile, dst);
  }
  const stagedOverlayDir = path.resolve(destRoot, closure.overlayRelativePath);
  for (const [relFile, content] of Object.entries(overlayEdits)) {
    if (!relFile || path.isAbsolute(relFile)) {
      throw new Error(`Invalid overlay edit path: ${relFile}`);
    }
    const dst = path.resolve(stagedOverlayDir, relFile);
    const relCheck = path.relative(stagedOverlayDir, dst);
    if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
      throw new Error(`Overlay edit path escapes overlay directory: ${relFile}`);
    }
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, content, 'utf8');
  }
  return stagedOverlayDir;
}

function verifyRenderedEquivalence(
  renderedBefore: string,
  expectedPatchedYaml: string,
  renderedAfter: string,
  contractJson: string
): { rbacExactMatch: boolean; nonRbacUnchangedCount: number; renderedAfterSatisfiesContract: boolean } {
  const beforeDocs = parseK8sStream(renderedBefore);
  const expectedDocs = parseK8sStream(expectedPatchedYaml);
  const afterDocs = parseK8sStream(renderedAfter);

  const indexByKind = (docs: ParsedK8sDoc[], wantRbac: boolean) => {
    const map = new Map<string, unknown>();
    for (const d of docs) {
      if (RBAC_KINDS.has(d.kind) !== wantRbac) continue;
      map.set(docIdentity(d), canonicalize(d.raw));
    }
    return map;
  };

  // 1. Every RBAC object in re-rendered Kustomize output must canonically match the certified patched RBAC output.
  const expectedRbac = indexByKind(expectedDocs, true);
  const afterRbac = indexByKind(afterDocs, true);
  if (expectedRbac.size !== afterRbac.size) {
    throw new Error(`Re-rendered RBAC object count mismatch (${afterRbac.size} vs ${expectedRbac.size})`);
  }
  for (const [id, expVal] of expectedRbac.entries()) {
    if (!afterRbac.has(id) || JSON.stringify(afterRbac.get(id)) !== JSON.stringify(expVal)) {
      throw new Error(`Re-rendered RBAC object ${id} does not match certified optimal repair`);
    }
  }

  // 2. Every non-RBAC object (Deployment, Service, ConfigMap, Namespace, ServiceAccount, etc.) must be unchanged.
  const beforeNonRbac = indexByKind(beforeDocs, false);
  const afterNonRbac = indexByKind(afterDocs, false);
  if (beforeNonRbac.size !== afterNonRbac.size) {
    throw new Error(`Re-rendered non-RBAC object count changed (${afterNonRbac.size} vs ${beforeNonRbac.size})`);
  }
  for (const [id, befVal] of beforeNonRbac.entries()) {
    if (!afterNonRbac.has(id) || JSON.stringify(afterNonRbac.get(id)) !== JSON.stringify(befVal)) {
      throw new Error(`Unexpected collateral change to non-RBAC object ${id} after Kustomize re-render`);
    }
  }

  // 3. Independently verify re-rendered YAML directly against the contract with zero permitted edits.
  const parsedContract = JSON.parse(contractJson) as Record<string, unknown>;
  const { editCosts: _omitCosts, ...rest } = parsedContract;
  const zeroEditContract = JSON.stringify({ ...rest, edits: [], preserveOtherSupportedAccess: false });
  const directCheck = runRbacRepairFromStrings(renderedAfter, zeroEditContract);
  if (directCheck.plan.status !== 'optimal' || directCheck.plan.cost !== 0) {
    throw new Error(`Re-rendered Kustomize output failed direct contract verification (status=${directCheck.plan.status})`);
  }

  return {
    rbacExactMatch: true,
    nonRbacUnchangedCount: beforeNonRbac.size,
    renderedAfterSatisfiesContract: true,
  };
}

export function runKustomizeSourceRepair(
  overlayDir: string,
  contractFile: string,
  options: { timeBudgetMs?: number; patchedOverlayOut?: string } = {}
): SourceRepairReceipt {
  const renderer = detectKustomizeRenderer();
  const closure = collectKustomizeClosure(overlayDir);
  const contractJson = readUtf8(contractFile);
  const renderedBefore = renderKustomize(closure.overlayRealDir, renderer);
  const rbacRepair = runRbacRepairFromStrings(renderedBefore, contractJson, {
    timeBudgetMs: options.timeBudgetMs,
  });

  if (rbacRepair.plan.status !== 'optimal' || rbacRepair.patchedSource === null || rbacRepair.plan.selectedCutIds === null) {
    return {
      format: 'shear-source-repair-v1',
      tool: 'kustomize',
      renderer,
      overlayRelativePath: closure.overlayRelativePath,
      sourceTreeDigest: closure.sourceTreeDigest,
      contractDigest: sha256(contractJson),
      renderedBeforeDigest: sha256(renderedBefore),
      renderedAfterDigest: null,
      provenance: [],
      patches: [],
      overlayEdits: null,
      rbacRepair,
      verification: null,
    };
  }

  const resolvedEdits = resolveSelectedRbacEdits(renderedBefore, contractJson, rbacRepair.plan.selectedCutIds);
  const patches = buildKustomizePatches(renderedBefore, rbacRepair.patchedSource, resolvedEdits, closure);
  const provenanceByTarget = new Map<string, RbacSourceProvenance>();
  for (const e of resolvedEdits) {
    const tk = JSON.stringify([e.targetKind, e.namespace, e.name]);
    if (provenanceByTarget.has(tk)) continue;
    const found = resolveProvenanceEntry(closure, e.targetKind, e.namespace, e.name);
    provenanceByTarget.set(tk, {
      kind: e.targetKind,
      namespace: e.namespace,
      name: e.name,
      authoredFiles: found ? found.authoredFiles : [],
      layer: found ? found.layer : 'generated',
    });
  }
  const provenance = [...provenanceByTarget.values()];

  const overlayEdits = patches.length ? buildOverlayEdits(closure, patches) : {};

  // Stage into a fresh temp copy, re-render with Kustomize, and verify equivalence before returning.
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'shear-kustomize-repair-'));
  let renderedAfter: string;
  let verification: SourceRepairReceipt['verification'];
  try {
    const stagedOverlayDir = stageClosureWithOverlayEdits(closure, overlayEdits, tmpRoot);
    renderedAfter = renderKustomize(stagedOverlayDir, renderer);
    verification = verifyRenderedEquivalence(
      renderedBefore,
      rbacRepair.patchedSource,
      renderedAfter,
      contractJson
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  if (options.patchedOverlayOut) {
    const absOut = path.resolve(options.patchedOverlayOut);
    if (fs.existsSync(absOut)) {
      throw new Error(`Output directory already exists: ${absOut}`);
    }
    fs.mkdirSync(absOut, { recursive: true });
    stageClosureWithOverlayEdits(closure, overlayEdits, absOut);
  }

  return {
    format: 'shear-source-repair-v1',
    tool: 'kustomize',
    renderer,
    overlayRelativePath: closure.overlayRelativePath,
    sourceTreeDigest: closure.sourceTreeDigest,
    contractDigest: sha256(contractJson),
    renderedBeforeDigest: sha256(renderedBefore),
    renderedAfterDigest: sha256(renderedAfter),
    provenance,
    patches,
    overlayEdits,
    rbacRepair,
    verification,
  };
}

export function verifyKustomizeSourceRepair(
  overlayDir: string,
  contractFile: string,
  receipt: unknown,
  patchedWorkspaceDir?: string
): { valid: boolean; errors: string[] } {
  try {
    const r = receipt as SourceRepairReceipt;
    if (!r || r.format !== 'shear-source-repair-v1' || r.tool !== 'kustomize') {
      throw new Error('Invalid source-repair receipt format');
    }
    const renderer = detectKustomizeRenderer();
    const closure = collectKustomizeClosure(overlayDir);
    const contractJson = readUtf8(contractFile);
    if (r.sourceTreeDigest !== closure.sourceTreeDigest) {
      throw new Error('Authored Kustomize source tree digest mismatch');
    }
    if (r.contractDigest !== sha256(contractJson)) {
      throw new Error('Contract digest mismatch');
    }
    const renderedBefore = renderKustomize(closure.overlayRealDir, renderer);
    if (r.renderedBeforeDigest !== sha256(renderedBefore)) {
      throw new Error('Rendered Kustomize baseline digest mismatch');
    }
    const rbacVerdict = verifyRbacRepairFromStrings(renderedBefore, contractJson, r.rbacRepair);
    if (!rbacVerdict.valid) {
      return { valid: false, errors: rbacVerdict.errors };
    }
    if (r.rbacRepair.patchedSource === null) {
      if (r.overlayEdits !== null || r.renderedAfterDigest !== null || !isDeepStrictEqual(r.patches, [])) {
        throw new Error('Non-candidate receipt must not carry overlay edits');
      }
      return { valid: true, errors: [] };
    }
    if (!r.overlayEdits || typeof r.overlayEdits !== 'object') {
      throw new Error('Missing overlayEdits on candidate receipt');
    }
    const ids = r.rbacRepair.plan.selectedCutIds;
    if (ids === null) throw new Error('Missing selected edits on candidate receipt');
    const edits = resolveSelectedRbacEdits(renderedBefore, contractJson, ids);
    const patches = buildKustomizePatches(renderedBefore, r.rbacRepair.patchedSource, edits, closure);
    if (!isDeepStrictEqual(r.patches, patches)) throw new Error('Certified patch operations mismatch');
    const expectedOverlay = patches.length ? buildOverlayEdits(closure, patches) : {};
    if (!isDeepStrictEqual(r.overlayEdits, expectedOverlay)) throw new Error('Certified overlay edits mismatch');

    // Re-stage & re-render independently in an isolated temp workspace.
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'shear-kustomize-verify-'));
    try {
      const stagedOverlayDir = stageClosureWithOverlayEdits(closure, r.overlayEdits, tmpRoot);
      const renderedAfter = renderKustomize(stagedOverlayDir, renderer);
      if (r.renderedAfterDigest !== sha256(renderedAfter)) {
        throw new Error('Re-rendered Kustomize output digest mismatch');
      }
      verifyRenderedEquivalence(renderedBefore, r.rbacRepair.patchedSource, renderedAfter, contractJson);

      // If a materialized patched workspace directory was supplied, verify EVERY file byte-for-byte
      // (confirming shared base files are untouched and overlay edits match verbatim!).
      if (patchedWorkspaceDir) {
        const absPatched = fs.realpathSync(path.resolve(patchedWorkspaceDir));
        const overlayEditRelPaths = new Set(
          Object.keys(r.overlayEdits).map((k) => toPosix(path.join(closure.overlayRelativePath, k)))
        );
        for (const origAbs of closure.files) {
          const relPosix = toPosix(path.relative(closure.closureRoot, origAbs));
          const candidatePath = path.join(absPatched, relPosix);
          if (!fs.existsSync(candidatePath)) {
            throw new Error(`Missing file in patched workspace: ${relPosix}`);
          }
          if (!overlayEditRelPaths.has(relPosix)) {
            if (!fs.readFileSync(candidatePath).equals(fs.readFileSync(origAbs))) {
              throw new Error(`Untouched source file modified in patched workspace: ${relPosix}`);
            }
          }
        }
        const patchedOverlayDir = path.join(absPatched, closure.overlayRelativePath);
        for (const [relOverlayFile, expectedContent] of Object.entries(r.overlayEdits)) {
          const candidatePath = path.join(patchedOverlayDir, relOverlayFile);
          if (!fs.existsSync(candidatePath)) {
            throw new Error(`Missing patched overlay file: ${relOverlayFile}`);
          }
          if (!fs.readFileSync(candidatePath).equals(Buffer.from(expectedContent, 'utf8'))) {
            throw new Error(`Patched overlay file differs from verified receipt: ${relOverlayFile}`);
          }
        }
        const workspaceRendered = renderKustomize(patchedOverlayDir, renderer);
        if (sha256(workspaceRendered) !== r.renderedAfterDigest) {
          throw new Error('Patched workspace Kustomize render differs from verified rendered output');
        }
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }

    return { valid: true, errors: [] };
  } catch (error) {
    return { valid: false, errors: [error instanceof Error ? error.message : String(error)] };
  }
}
