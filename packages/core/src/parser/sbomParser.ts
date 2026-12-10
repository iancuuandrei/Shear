import type {
  CanonicalImageRef,
  NormalizedArtifactScan,
  NormalizedPackage,
  NormalizedVulnerability,
  RuntimePackageScope,
  Severity,
  SupplyChainBundle,
  SupplyChainFormat,
  VexAssertion,
  VexProductScope,
  VexStatus,
} from '../model/types.js';
import type { SourceInput } from './k8sParser.js';
import { normalizeImageRef, normalizePurl, parseOciPurl } from './imageRef.js';

const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;
const OSV_ID_RE = /^(?:GHSA|CVE|PYSEC|GO|RUSTSEC|OSV|DSA|DLA|ALPINE|UBUNTU|RHSA|ALSA|MAL|BIT|CGA)-/i;
const DIGEST_RE = /^(?:sha256|sha512):[a-f0-9]{64,128}$/i;

const OS_ECOSYSTEMS = new Set(['apk', 'deb', 'rpm', 'dpkg', 'alpm', 'alpine', 'debian', 'ubuntu', 'redhat', 'centos', 'rhel', 'suse', 'opensuse', 'rocky', 'alma', 'amazon', 'oracle', 'photon', 'wolfi', 'chainguard']);

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStr(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

function stripBom(content: string): string {
  return content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
}

function mapSeverity(raw: unknown, cvssScore?: number): Severity {
  const s = String(raw ?? '').trim().toUpperCase();
  if (s === 'CRITICAL') return 'CRITICAL';
  if (s === 'HIGH') return 'HIGH';
  if (s === 'MEDIUM' || s === 'MODERATE') return 'MEDIUM';
  if (s === 'LOW' || s === 'NEGLIGIBLE' || s === 'INFO' || s === 'NONE') return 'LOW';
  if (typeof cvssScore === 'number' && Number.isFinite(cvssScore)) {
    if (cvssScore >= 9.0) return 'CRITICAL';
    if (cvssScore >= 7.0) return 'HIGH';
    if (cvssScore >= 4.0) return 'MEDIUM';
  }
  return 'LOW';
}

function normalizeCweList(raw: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of asArr(raw)) {
    let norm = '';
    if (typeof item === 'number' && Number.isInteger(item) && item > 0) {
      norm = `CWE-${item}`;
    } else if (typeof item === 'string') {
      const m = /(?:CWE-)?(\d+)/i.exec(item.trim());
      if (m) norm = `CWE-${m[1]}`;
    }
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function extractEcosystemFromPurl(purl: string, fallback = 'unknown'): string {
  const m = /^pkg:([a-z0-9.+-]+)\//i.exec(purl.trim());
  return m ? m[1].toLowerCase() : fallback.toLowerCase();
}

function synthesizePurl(ecosystem: string, name: string, version: string, group?: string): string {
  const eco = mapToPurlType(ecosystem);
  const pathPart = group ? `${group}/${name}` : name;
  return normalizePurl(`pkg:${eco}/${pathPart}${version ? `@${version}` : ''}`);
}

function mapToPurlType(rawType: string): string {
  const t = rawType.trim().toLowerCase();
  if (t === 'alpine' || t === 'apk') return 'apk';
  if (t === 'debian' || t === 'ubuntu' || t === 'dpkg' || t === 'deb') return 'deb';
  if (t === 'redhat' || t === 'centos' || t === 'rhel' || t === 'rocky' || t === 'alma' || t === 'amazon' || t === 'rpm') return 'rpm';
  if (t === 'gobinary' || t === 'gomod' || t === 'go' || t === 'go-module') return 'golang';
  if (t === 'jar' || t === 'pom' || t === 'java-archive' || t === 'gradle') return 'maven';
  if (t === 'pip' || t === 'poetry' || t === 'pipenv' || t === 'python' || t === 'python-pkg') return 'pypi';
  if (t === 'node-pkg' || t === 'yarn' || t === 'pnpm' || t === 'npm') return 'npm';
  if (t === 'rust-crate' || t === 'cargo') return 'cargo';
  if (t === 'bundler' || t === 'gemspec' || t === 'gem') return 'gem';
  if (t === 'composer' || t === 'php-composer') return 'composer';
  if (t === 'dotnet' || t === 'nuget') return 'nuget';
  return t || 'generic';
}

function inferPkgClass(ecosystem: string, explicitClass?: string): 'os-pkgs' | 'lang-pkgs' | 'unknown' {
  if (explicitClass === 'os-pkgs' || explicitClass === 'lang-pkgs') return explicitClass;
  if (OS_ECOSYSTEMS.has(ecosystem.toLowerCase())) return 'os-pkgs';
  if (ecosystem && ecosystem !== 'unknown' && ecosystem !== 'generic') return 'lang-pkgs';
  return 'unknown';
}

function looksLikeLocalFilePath(s: string): boolean {
  if (!s) return true;
  if (/^[a-zA-Z]:[\\/]/.test(s)) return true;
  if (s.startsWith('./') || s.startsWith('../') || s.startsWith('/')) return true;
  if (/\.(?:json|yaml|yml|spdx|cdx|xml|lock|txt|tar|gz)$/i.test(s) && !s.includes('@sha256:')) return true;
  return false;
}

function dedupeImageRefs(refs: CanonicalImageRef[]): CanonicalImageRef[] {
  const seen = new Set<string>();
  const out: CanonicalImageRef[] = [];
  for (const r of refs) {
    if (!r.repository) continue;
    const key = `${r.canonicalDigestKey ?? ''}|${r.canonicalTagKey ?? ''}|${r.repoKey}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(r);
    }
  }
  return out;
}

function combineNameAndVersionRef(name: string, version?: string): CanonicalImageRef | null {
  const cleanName = name.trim();
  if (!cleanName || looksLikeLocalFilePath(cleanName)) return null;
  const cleanVer = (version ?? '').trim();
  if (cleanName.includes('@sha256:') || cleanName.includes('@sha512:')) {
    return normalizeImageRef(cleanName);
  }
  const lastSlash = cleanName.lastIndexOf('/');
  const lastColon = cleanName.lastIndexOf(':');
  const hasTag = lastColon > lastSlash;
  if (!hasTag && cleanVer && cleanVer !== 'NOASSERTION' && cleanVer !== 'NONE') {
    if (DIGEST_RE.test(cleanVer)) {
      return normalizeImageRef(`${cleanName}@${cleanVer}`);
    }
    if (!/\s/.test(cleanVer) && !cleanVer.includes('/')) {
      return normalizeImageRef(`${cleanName}:${cleanVer}`);
    }
  }
  return normalizeImageRef(cleanName);
}

function mapVexState(raw: unknown): VexStatus {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s === 'not_affected' || s === 'not-affected' || s === 'not_exploitable') return 'not_affected';
  if (s === 'resolved' || s === 'resolved_with_pedigree' || s === 'fixed') return 'fixed';
  if (s === 'false_positive' || s === 'false-positive') return 'false_positive';
  if (s === 'exploitable') return 'exploitable';
  if (s === 'affected') return 'affected';
  if (s === 'in_triage' || s === 'under_investigation') return 'under_investigation';
  return 'unknown';
}

function pickCanonicalCveId(primary: string, aliases: string[]): { id: string; aliases: string[] } {
  const all = [primary, ...aliases].map((s) => s.trim()).filter(Boolean);
  const uniq = [...new Set(all)];
  const cve = uniq.find((id) => CVE_ID_RE.test(id));
  const canonical = (cve ?? uniq[0] ?? primary).toUpperCase();
  return {
    id: canonical,
    aliases: uniq.filter((a) => a.toUpperCase() !== canonical),
  };
}

function isOsvRecord(rec: Record<string, unknown> | undefined): boolean {
  if (!rec) return false;
  if (typeof rec.id !== 'string' || !Array.isArray(rec.affected)) return false;
  return typeof rec.schema_version === 'string' || OSV_ID_RE.test(rec.id);
}

function safeParseJson(trimmed: string): unknown {
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

/**
 * Deterministic 10-format priority sniffer for non-K8s SBOM, vulnerability scanner,
 * VEX overlay, CISA KEV, FIRST EPSS CSV, and OSV offline bundle inputs.
 * Returns `null` for standard Kubernetes YAML/JSON, AWS IAM exports, Terraform, or CI/CD YAML.
 */
export function sniffSupplyChainFormat(input: SourceInput): SupplyChainFormat | null {
  const raw = stripBom(input.content);
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // 1. FIRST EPSS CSV (`#model_version:...` or `cve,epss,percentile`)
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
    const firstNl = trimmed.indexOf('\n');
    const line1 = (firstNl >= 0 ? trimmed.slice(0, firstNl) : trimmed).trim();
    if (
      line1.startsWith('#model_version:') ||
      /^cve\s*,\s*epss\s*,\s*percentile/i.test(line1)
    ) {
      return 'epss-csv';
    }
    return null;
  }

  // Try full JSON parse; if NDJSON (multiple lines starting with `{`), inspect first line
  let parsed = safeParseJson(trimmed);
  if (parsed === undefined && trimmed.startsWith('{')) {
    const firstNl = trimmed.indexOf('\n');
    if (firstNl > 0) {
      const line1Obj = asRec(safeParseJson(trimmed.slice(0, firstNl).trim()));
      if (isOsvRecord(line1Obj)) return 'osv-json';
    }
    return null;
  }

  if (Array.isArray(parsed)) {
    const first = asRec(parsed[0]);
    if (isOsvRecord(first)) return 'osv-json';
    return null;
  }

  const obj = asRec(parsed);
  if (!obj) return null;

  // 2. CycloneDX v1.4-v1.6 JSON
  if (obj.bomFormat === 'CycloneDX' && typeof obj.specVersion === 'string') {
    return 'cyclonedx';
  }

  // 3. SPDX v2.2-v2.3 JSON
  if (typeof obj.spdxVersion === 'string' && /^SPDX-2\.[23]$/i.test(obj.spdxVersion)) {
    return 'spdx';
  }

  // 4. OpenVEX v0.2.0 JSON
  if (
    typeof obj['@context'] === 'string' &&
    obj['@context'].toLowerCase().includes('openvex.dev') &&
    Array.isArray(obj.statements)
  ) {
    return 'openvex';
  }

  // 5. CISA KEV JSON
  if (
    typeof obj.catalogVersion === 'string' &&
    Array.isArray(obj.vulnerabilities) &&
    (obj.vulnerabilities.length === 0 || typeof asRec(obj.vulnerabilities[0])?.cveID === 'string')
  ) {
    return 'cisa-kev';
  }

  // 6. Trivy K8s JSON
  if (
    typeof obj.ClusterName === 'string' &&
    Array.isArray(obj.Resources) &&
    (obj.Resources.length === 0 || Array.isArray(asRec(obj.Resources[0])?.Results))
  ) {
    return 'trivy-k8s';
  }

  // 7. Trivy JSON v2 (image / fs / sbom / repository)
  if (
    obj.SchemaVersion === 2 &&
    (Array.isArray(obj.Results) || typeof obj.ArtifactType === 'string')
  ) {
    return 'trivy-json';
  }

  // 8. Anchore Grype JSON
  if (
    Array.isArray(obj.matches) &&
    (asRec(obj.descriptor)?.name === 'grype' ||
      (asRec(obj.source) !== undefined && typeof asRec(obj.source)?.type === 'string'))
  ) {
    return 'grype-json';
  }

  // 9. OSV JSON
  if (isOsvRecord(obj)) {
    return 'osv-json';
  }

  return null;
}

// ============================================================================
// CycloneDX v1.4 - v1.6 Parser (SBOM + Embedded Vulns + VEX Overlays)
// ============================================================================

const RATING_METHOD_PRIORITY: Record<string, number> = {
  CVSSv4: 5,
  CVSSv40: 5,
  CVSSv31: 4,
  CVSSv3: 3,
  CVSSv2: 2,
  OWASP: 1,
  SSVC: 1,
  other: 0,
};

function selectCycloneDxRating(ratings: unknown[]): {
  score?: number;
  vector?: string;
  severityRaw?: string;
} {
  let bestPrio = -1;
  let bestScore: number | undefined;
  let bestVector: string | undefined;
  let bestSev: string | undefined;

  for (const rRaw of ratings) {
    const r = asRec(rRaw);
    if (!r) continue;
    const method = asStr(r.method) || 'other';
    const prio = RATING_METHOD_PRIORITY[method] ?? 0;
    const score = typeof r.score === 'number' && Number.isFinite(r.score) ? r.score : undefined;
    const vector = asStr(r.vector) || undefined;
    const sev = asStr(r.severity) || undefined;

    if (
      prio > bestPrio ||
      (prio === bestPrio && (score ?? -1) > (bestScore ?? -1)) ||
      (prio === bestPrio && !bestVector && Boolean(vector))
    ) {
      bestPrio = prio;
      bestScore = score ?? bestScore;
      bestVector = vector ?? bestVector;
      bestSev = sev ?? bestSev;
    }
  }
  return { score: bestScore, vector: bestVector, severityRaw: bestSev };
}

function extractCdxProperties(comp: Record<string, unknown>): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const pRaw of asArr(comp.properties)) {
    const p = asRec(pRaw);
    const k = asStr(p?.name);
    const v = asStr(p?.value);
    if (!k || !v) continue;
    const list = map.get(k);
    if (list) list.push(v);
    else map.set(k, [v]);
  }
  return map;
}

function stripBomLinkUrn(ref: string): string {
  const hashIdx = ref.indexOf('#');
  if (ref.startsWith('urn:cdx:') && hashIdx >= 0) {
    return ref.slice(hashIdx + 1);
  }
  return ref;
}

function parseCycloneDx(
  obj: Record<string, unknown>,
  filename: string,
  warnings: string[]
): { scan: NormalizedArtifactScan | null; vexOverlays: VexAssertion[] } {
  const vexOverlays: VexAssertion[] = [];
  const imageRefs: CanonicalImageRef[] = [];

  const meta = asRec(obj.metadata);
  const rootComp = asRec(meta?.component);
  let rootBomRef = '';

  if (rootComp) {
    rootBomRef = asStr(rootComp['bom-ref']);
    const props = extractCdxProperties(rootComp);
    for (const propName of [
      'aquasecurity:trivy:RepoDigest',
      'aquasecurity:trivy:RepoTag',
      'syft:image:digest',
      'syft:image:tag',
      'cdx:oci:imageDigest',
    ]) {
      for (const val of props.get(propName) ?? []) {
        if (val && !looksLikeLocalFilePath(val)) {
          imageRefs.push(normalizeImageRef(val));
        }
      }
    }
    const rootPurl = asStr(rootComp.purl);
    if (rootPurl && /^pkg:oci\//i.test(rootPurl)) {
      const oci = parseOciPurl(rootPurl);
      if (oci) imageRefs.push(oci);
    }
    const rootType = asStr(rootComp.type).toLowerCase();
    const rootName = asStr(rootComp.name);
    const rootVer = asStr(rootComp.version);
    if (rootType === 'container' || (rootName.includes('/') && !looksLikeLocalFilePath(rootName))) {
      const combined = combineNameAndVersionRef(rootName, rootVer);
      if (combined) imageRefs.push(combined);
    }
  }

  // Recursive component walk
  const pkgByBomRef = new Map<string, NormalizedPackage>();
  const pkgByPurl = new Map<string, NormalizedPackage>();
  const packages: NormalizedPackage[] = [];

  const visitComponent = (raw: unknown) => {
    const c = asRec(raw);
    if (!c) return;
    const cType = asStr(c.type).toLowerCase();
    const name = asStr(c.name);
    const group = asStr(c.group);
    const version = asStr(c.version);
    const bomRef = asStr(c['bom-ref']);
    const rawPurl = asStr(c.purl);
    const props = extractCdxProperties(c);

    // Skip pure operating-system / container wrapper pseudo-entries if they have no purl & no version
    if (name && cType !== 'operating-system') {
      const eco = rawPurl
        ? extractEcosystemFromPurl(rawPurl)
        : mapToPurlType(props.get('aquasecurity:trivy:PkgType')?.[0] ?? props.get('syft:package:type')?.[0] ?? cType);
      const purl = rawPurl ? normalizePurl(rawPurl) : synthesizePurl(eco, name, version, group);

      let runtimeScope: RuntimePackageScope = 'runtime';
      const rawScope = asStr(c.scope).toLowerCase();
      if (rawScope === 'excluded') runtimeScope = 'excluded';
      else if (rawScope === 'optional') runtimeScope = 'optional';

      if (
        props.get('cdx:npm:package:development')?.includes('true') ||
        props.get('aquasecurity:trivy:PkgRelationship')?.includes('dev') ||
        props.get('syft:metadata:scope')?.some((s) => s === 'test' || s === 'provided' || s === 'dev')
      ) {
        runtimeScope = 'dev';
      }

      const filePath =
        props.get('aquasecurity:trivy:FilePath')?.[0] ??
        props.get('syft:location:0:path')?.[0];

      const pkgId = purl || bomRef || `${eco}:${name}@${version}`;
      const existing = pkgByPurl.get(pkgId);
      if (existing) {
        if (bomRef) pkgByBomRef.set(bomRef, existing);
        if (runtimeScope === 'runtime' && existing.runtimeScope !== 'runtime') {
          existing.runtimeScope = 'runtime';
        }
      } else {
        const pkg: NormalizedPackage = {
          id: pkgId,
          bomRef: bomRef || undefined,
          purl: pkgId,
          name: group && eco === 'maven' ? `${group}:${name}` : name,
          version,
          ecosystem: eco,
          runtimeScope,
          direct: false,
          dependencyDepth: -1,
          filePath,
          pkgClass: inferPkgClass(eco),
        };
        packages.push(pkg);
        pkgByPurl.set(pkgId, pkg);
        if (bomRef) pkgByBomRef.set(bomRef, pkg);
      }
    }

    for (const nested of asArr(c.components)) {
      visitComponent(nested);
    }
  };

  for (const c of asArr(obj.components)) {
    visitComponent(c);
  }

  // Dependencies graph + BFS depth from root component
  const depAdj = new Map<string, string[]>();
  const dependencies: Array<{ from: string; to: string }> = [];
  const seenDepEdges = new Set<string>();

  for (const dRaw of asArr(obj.dependencies)) {
    const d = asRec(dRaw);
    const parentRef = asStr(d?.ref);
    if (!parentRef) continue;
    const children = asArr(d?.dependsOn).map(asStr).filter(Boolean);
    depAdj.set(parentRef, children);

    const parentPkg = pkgByBomRef.get(parentRef);
    for (const childRef of children) {
      const childPkg = pkgByBomRef.get(childRef);
      if (parentPkg && childPkg && parentPkg.id !== childPkg.id) {
        const key = `${parentPkg.id}|${childPkg.id}`;
        if (!seenDepEdges.has(key)) {
          seenDepEdges.add(key);
          dependencies.push({ from: parentPkg.id, to: childPkg.id });
        }
      }
    }
  }

  // BFS depth assignment from rootBomRef (or from components referenced only as parents)
  if (rootBomRef && depAdj.has(rootBomRef)) {
    const visited = new Map<string, number>([[rootBomRef, 0]]);
    const queue: string[] = [rootBomRef];
    for (let qi = 0; qi < queue.length; qi++) {
      const cur = queue[qi];
      const depth = visited.get(cur)!;
      for (const next of depAdj.get(cur) ?? []) {
        if (!visited.has(next)) {
          visited.set(next, depth + 1);
          queue.push(next);
          const pkg = pkgByBomRef.get(next);
          if (pkg) {
            pkg.dependencyDepth = depth + 1;
            pkg.direct = depth + 1 === 1;
          }
        }
      }
    }
  } else {
    // When root component isn't in dependencies[], mark packages with no incoming dep edges as direct
    const hasIncoming = new Set<string>();
    for (const d of dependencies) hasIncoming.add(d.to);
    for (const pkg of packages) {
      if (!hasIncoming.has(pkg.id)) {
        pkg.direct = true;
        pkg.dependencyDepth = 1;
      } else {
        pkg.dependencyDepth = 2;
      }
    }
  }

  // Vulnerabilities + VEX analysis extraction
  const vulnerabilities: NormalizedVulnerability[] = [];
  let suppressedCount = 0;
  const isStandaloneVex = packages.length === 0 && asArr(obj.vulnerabilities).length > 0;

  for (const vRaw of asArr(obj.vulnerabilities)) {
    const v = asRec(vRaw);
    const rawId = asStr(v?.id);
    if (!v || !rawId) continue;

    const rating = selectCycloneDxRating(asArr(v.ratings));
    const cwes = normalizeCweList(v.cwes);
    const analysis = asRec(v.analysis);
    const vexStatus = mapVexState(analysis?.state);
    const vexJustification = asStr(analysis?.justification) || undefined;
    const vexDetail = asStr(analysis?.detail) || undefined;
    const responses = asArr(analysis?.response).map((r) => String(r).toLowerCase());
    const wontFix = responses.includes('will_not_fix') || responses.includes('can_not_fix');
    const summary = asStr(v.description) || asStr(v.detail) || undefined;

    const rawAffects = asArr(v.affects);
    const affectRefs: string[] = [];

    for (const affRaw of rawAffects) {
      const aff = asRec(affRaw);
      const rawRef = asStr(aff?.ref);
      if (!rawRef) continue;
      affectRefs.push(rawRef);

      const strippedRef = stripBomLinkUrn(rawRef);
      const matchedPkg =
        pkgByBomRef.get(rawRef) ??
        pkgByBomRef.get(strippedRef) ??
        pkgByPurl.get(normalizePurl(strippedRef));

      // Extract version-level affected / fixed status
      const fixedVersions: string[] = [];
      let explicitlyUnaffectedVersion = false;
      for (const verRaw of asArr(aff?.versions)) {
        const ver = asRec(verRaw);
        const st = asStr(ver?.status).toLowerCase();
        const verStr = asStr(ver?.version);
        if (st === 'unaffected') {
          if (matchedPkg && verStr && verStr === matchedPkg.version) {
            explicitlyUnaffectedVersion = true;
          } else if (verStr && !verStr.includes('*')) {
            fixedVersions.push(verStr);
          }
        }
      }

      if (explicitlyUnaffectedVersion) {
        suppressedCount++;
        continue;
      }

      // Fallback fix extraction from `recommendation` prose (e.g., "Upgrade to 2.17.1")
      if (fixedVersions.length === 0 && !wontFix) {
        const rec = asStr(v.recommendation);
        const m = /(?:upgrade|update)\s+(?:[^\s]+\s+)?to\s+(?:version\s+)?([0-9][0-9A-Za-z._+-]*)/i.exec(rec);
        if (m) fixedVersions.push(m[1]);
      }

      if (matchedPkg) {
        const isSuppressed =
          vexStatus === 'not_affected' || vexStatus === 'fixed' || vexStatus === 'false_positive';
        if (isSuppressed) suppressedCount++;

        const { id: canonId, aliases } = pickCanonicalCveId(rawId, []);
        vulnerabilities.push({
          id: canonId,
          aliases,
          packageKey: matchedPkg.id,
          packageName: matchedPkg.name,
          installedVersion: matchedPkg.version,
          fixedVersions: wontFix ? [] : [...new Set(fixedVersions)],
          vendorStatus: wontFix
            ? 'will_not_fix'
            : fixedVersions.length > 0
              ? 'fixed'
              : 'affected',
          severity: mapSeverity(rating.severityRaw, rating.score),
          cvssScore: rating.score,
          cvssVector: rating.vector,
          cwes,
          vexStatus,
          vexJustification,
          sourceFile: filename,
          summary,
        });
      }
    }

    // Emit VEX overlay assertion whenever analysis.state is declared (essential for standalone VEX BOMs!)
    if (analysis && vexStatus !== 'unknown') {
      const rootProductRefs: string[] = [];
      const affectProductRefs: string[] = [];
      const subcomponentPurls: string[] = [];

      if (rootComp) {
        const rPurl = asStr(rootComp.purl);
        const rName = asStr(rootComp.name);
        const rVer = asStr(rootComp.version);
        const rType = asStr(rootComp.type).toLowerCase();
        const rRef = asStr(rootComp['bom-ref']);
        if (rPurl) rootProductRefs.push(normalizePurl(rPurl));
        for (const img of imageRefs) {
          if (img.canonicalDigestKey) rootProductRefs.push(img.canonicalDigestKey);
          if (img.canonicalTagKey) rootProductRefs.push(img.canonicalTagKey);
        }
        if (rName) {
          if (rType === 'container' || (rName.includes('/') && !looksLikeLocalFilePath(rName))) {
            const combined = combineNameAndVersionRef(rName, rVer);
            if (combined?.canonicalDigestKey) rootProductRefs.push(combined.canonicalDigestKey);
            else if (combined?.canonicalTagKey) rootProductRefs.push(combined.canonicalTagKey);
            else rootProductRefs.push(rName);
          } else {
            rootProductRefs.push(rVer ? `${rName}@${rVer}` : rName);
          }
        }
        if (rRef) rootProductRefs.push(rRef);
      }

      for (const rawRef of affectRefs) {
        const stripped = stripBomLinkUrn(rawRef);
        const lower = stripped.toLowerCase();
        const matchedComp = pkgByBomRef.get(rawRef) ?? pkgByBomRef.get(stripped);
        if (matchedComp) {
          subcomponentPurls.push(matchedComp.purl);
        } else if (lower.startsWith('pkg:oci/')) {
          affectProductRefs.push(normalizePurl(stripped));
          if (stripped !== rawRef) affectProductRefs.push(rawRef);
        } else if (lower.startsWith('pkg:')) {
          subcomponentPurls.push(normalizePurl(stripped));
        } else if (stripped && stripped !== rootBomRef) {
          affectProductRefs.push(stripped);
          if (stripped !== rawRef) affectProductRefs.push(rawRef);
        }
      }

      const isValidProductRef = (ref: string): boolean => {
        const trimmed = ref.trim();
        return Boolean(trimmed) && trimmed !== '*' && trimmed.toUpperCase() !== 'ALL';
      };

      const uniqueProductRefs = [
        ...new Set([...rootProductRefs, ...affectProductRefs].filter(isValidProductRef)),
      ];
      const uniqueSubPurls = [...new Set(subcomponentPurls.filter(Boolean))];

      const productScopes: VexProductScope[] = uniqueProductRefs.map((productRef) => ({
        productRef,
        ...(uniqueSubPurls.length > 0 ? { subcomponentPurls: uniqueSubPurls } : {}),
      }));
      const scopeBound = productScopes.length > 0;
      const isNegativeStatus =
        vexStatus === 'not_affected' || vexStatus === 'fixed' || vexStatus === 'false_positive';

      const { id: canonId, aliases } = pickCanonicalCveId(rawId, []);
      if (isNegativeStatus && !scopeBound) {
        warnings.push(
          `${filename}: unscoped negative CycloneDX VEX statement (${vexStatus}) for ${canonId} has no product identifier and will NOT be eligible for automatic suppression.`
        );
      }

      vexOverlays.push({
        vulnerabilityId: canonId,
        aliases,
        productRefs: uniqueProductRefs,
        subcomponentPurls: uniqueSubPurls,
        productScopes,
        scopeBound,
        status: vexStatus,
        justification: vexJustification,
        impactStatement: vexDetail,
        sourceFile: filename,
      });
    }
  }

  if (isStandaloneVex && vulnerabilities.length === 0) {
    return { scan: null, vexOverlays };
  }

  return {
    scan: {
      format: 'cyclonedx',
      sourceFile: filename,
      imageRefs: dedupeImageRefs(imageRefs),
      packages,
      dependencies,
      vulnerabilities,
      suppressedCount,
    },
    vexOverlays,
  };
}

// ============================================================================
// SPDX v2.2 - v2.3 Parser (Container Root + Inverse Rels + Dev/Build Exclusion)
// ============================================================================

const SPDX_RUNTIME_FORWARD = new Set(['CONTAINS', 'DEPENDS_ON']);
const SPDX_RUNTIME_INVERSE = new Set(['CONTAINED_BY', 'DEPENDENCY_OF', 'RUNTIME_DEPENDENCY_OF']);
const SPDX_OPTIONAL_INVERSE = new Set(['OPTIONAL_DEPENDENCY_OF']);
const SPDX_DEV_INVERSE = new Set(['DEV_DEPENDENCY_OF', 'TEST_DEPENDENCY_OF', 'TEST_TOOL_OF']);
const SPDX_BUILD_INVERSE = new Set(['BUILD_TOOL_OF', 'BUILD_DEPENDENCY_OF', 'DEV_TOOL_OF']);

function parseSpdx(obj: Record<string, unknown>, filename: string): NormalizedArtifactScan {
  const imageRefs: CanonicalImageRef[] = [];
  const rootIds = new Set<string>();

  for (const d of asArr(obj.documentDescribes)) {
    const s = asStr(d);
    if (s) rootIds.add(s);
  }

  const rawRels = asArr(obj.relationships);
  for (const rRaw of rawRels) {
    const r = asRec(rRaw);
    const left = asStr(r?.spdxElementId);
    const relType = asStr(r?.relationshipType).toUpperCase();
    const right = asStr(r?.relatedSpdxElement);
    if (relType === 'DESCRIBES' && left === 'SPDXRef-DOCUMENT' && right) {
      rootIds.add(right);
    } else if (relType === 'DESCRIBED_BY' && right === 'SPDXRef-DOCUMENT' && left) {
      rootIds.add(left);
    }
  }

  const pkgBySpdxId = new Map<string, NormalizedPackage>();
  const pkgByPurl = new Map<string, NormalizedPackage>();
  const packages: NormalizedPackage[] = [];
  const rootContainerIds = new Set<string>();

  for (const pRaw of asArr(obj.packages)) {
    const p = asRec(pRaw);
    if (!p) continue;
    const spdxId = asStr(p.SPDXID);
    const name = asStr(p.name);
    const version = asStr(p.versionInfo);
    const purpose = asStr(p.primaryPackagePurpose).toUpperCase();

    let purl = '';
    for (const refRaw of asArr(p.externalRefs)) {
      const ref = asRec(refRaw);
      const cat = asStr(ref?.referenceCategory).toUpperCase().replace(/_/g, '-');
      const typ = asStr(ref?.referenceType).toLowerCase();
      const loc = asStr(ref?.referenceLocator);
      if (cat === 'PACKAGE-MANAGER' && typ === 'purl' && loc) {
        purl = loc;
        break;
      }
    }

    const isContainerRoot =
      purpose === 'CONTAINER' ||
      (rootIds.has(spdxId) && (purpose === '' || purpose === 'CONTAINER' || /^pkg:oci\//i.test(purl)));

    if (isContainerRoot) {
      rootContainerIds.add(spdxId);
      rootIds.add(spdxId);
      if (purl && /^pkg:oci\//i.test(purl)) {
        const oci = parseOciPurl(purl);
        if (oci) imageRefs.push(oci);
      }
      const combined = combineNameAndVersionRef(name, version);
      if (combined) imageRefs.push(combined);
      for (const chkRaw of asArr(p.checksums)) {
        const chk = asRec(chkRaw);
        if (asStr(chk?.algorithm).toUpperCase() === 'SHA256') {
          const hex = asStr(chk?.checksumValue).toLowerCase();
          if (/^[a-f0-9]{64}$/.test(hex) && combined) {
            imageRefs.push(normalizeImageRef(`${combined.repoKey}@sha256:${hex}`));
          }
        }
      }
      continue;
    }

    if (!name || purpose === 'OPERATING-SYSTEM') continue;

    const cleanVer = version === 'NOASSERTION' || version === 'NONE' ? '' : version;
    const eco = purl ? extractEcosystemFromPurl(purl) : 'generic';
    const normPurl = purl ? normalizePurl(purl) : synthesizePurl(eco, name, cleanVer);
    const pkgId = normPurl || spdxId || `${eco}:${name}@${cleanVer}`;

    const existing = pkgByPurl.get(pkgId);
    if (existing) {
      if (spdxId) pkgBySpdxId.set(spdxId, existing);
    } else {
      const pkg: NormalizedPackage = {
        id: pkgId,
        bomRef: spdxId || undefined,
        purl: pkgId,
        name,
        version: cleanVer,
        ecosystem: eco,
        runtimeScope: 'runtime',
        direct: false,
        dependencyDepth: -1,
        pkgClass: inferPkgClass(eco),
      };
      packages.push(pkg);
      pkgByPurl.set(pkgId, pkg);
      if (spdxId) pkgBySpdxId.set(spdxId, pkg);
    }
  }

  // Fallback image ref from document name if no CONTAINER package had one
  if (imageRefs.length === 0) {
    const docName = asStr(obj.name);
    if (docName && !looksLikeLocalFilePath(docName) && (docName.includes('/') || docName.includes(':'))) {
      imageRefs.push(normalizeImageRef(docName));
    }
  }

  // Directional relationship normalization + scoped BFS
  const runtimeAdj = new Map<string, string[]>();
  const nonRuntimeScopeBySpdxId = new Map<string, RuntimePackageScope>();
  const dependencies: Array<{ from: string; to: string }> = [];
  const seenDepEdges = new Set<string>();

  const pushAdj = (parent: string, child: string) => {
    const list = runtimeAdj.get(parent);
    if (list) list.push(child);
    else runtimeAdj.set(parent, [child]);
  };

  for (const rRaw of rawRels) {
    const r = asRec(rRaw);
    const left = asStr(r?.spdxElementId);
    const relType = asStr(r?.relationshipType).toUpperCase();
    const right = asStr(r?.relatedSpdxElement);
    if (!left || !right || left === right) continue;

    let parent = '';
    let child = '';
    let scope: RuntimePackageScope | null = null;

    if (SPDX_RUNTIME_FORWARD.has(relType)) {
      parent = left;
      child = right;
      scope = 'runtime';
    } else if (SPDX_RUNTIME_INVERSE.has(relType)) {
      parent = right;
      child = left;
      scope = 'runtime';
    } else if (SPDX_OPTIONAL_INVERSE.has(relType)) {
      parent = right;
      child = left;
      scope = 'optional';
    } else if (SPDX_DEV_INVERSE.has(relType)) {
      parent = right;
      child = left;
      scope = 'dev';
    } else if (SPDX_BUILD_INVERSE.has(relType)) {
      parent = right;
      child = left;
      scope = 'build';
    }

    if (!scope) continue;

    if (scope === 'runtime') {
      pushAdj(parent, child);
      const pPkg = pkgBySpdxId.get(parent);
      const cPkg = pkgBySpdxId.get(child);
      if (pPkg && cPkg && pPkg.id !== cPkg.id) {
        const key = `${pPkg.id}|${cPkg.id}`;
        if (!seenDepEdges.has(key)) {
          seenDepEdges.add(key);
          dependencies.push({ from: pPkg.id, to: cPkg.id });
        }
      }
    } else {
      // Track restricted scope on child (and anything transitively under it if not runtime-reachable)
      if (!nonRuntimeScopeBySpdxId.has(child)) {
        nonRuntimeScopeBySpdxId.set(child, scope);
      }
    }
  }

  // Multi-path runtime BFS from roots: runtime reachability takes priority over dev/build tags
  const runtimeReachable = new Map<string, number>();
  const rootsToWalk = rootContainerIds.size > 0 ? [...rootContainerIds] : [...rootIds];
  const queue: string[] = [];
  for (const rid of rootsToWalk) {
    runtimeReachable.set(rid, 0);
    queue.push(rid);
  }
  for (let qi = 0; qi < queue.length; qi++) {
    const cur = queue[qi];
    const d = runtimeReachable.get(cur)!;
    for (const next of runtimeAdj.get(cur) ?? []) {
      if (!runtimeReachable.has(next)) {
        runtimeReachable.set(next, d + 1);
        queue.push(next);
      }
    }
  }

  for (const [spdxId, pkg] of pkgBySpdxId.entries()) {
    const depth = runtimeReachable.get(spdxId);
    if (depth !== undefined) {
      pkg.runtimeScope = 'runtime';
      pkg.dependencyDepth = depth;
      pkg.direct = depth <= 1;
    } else if (nonRuntimeScopeBySpdxId.has(spdxId)) {
      pkg.runtimeScope = nonRuntimeScopeBySpdxId.get(spdxId)!;
      pkg.dependencyDepth = 1;
    } else if (rootsToWalk.length === 0) {
      pkg.runtimeScope = 'runtime';
      pkg.dependencyDepth = 1;
      pkg.direct = true;
    }
  }

  return {
    format: 'spdx',
    sourceFile: filename,
    imageRefs: dedupeImageRefs(imageRefs),
    packages,
    dependencies,
    vulnerabilities: [],
    suppressedCount: 0,
  };
}

// ============================================================================
// OpenVEX v0.2.0 Overlay Parser
// ============================================================================

function parseOpenVex(
  obj: Record<string, unknown>,
  filename: string,
  warnings: string[]
): VexAssertion[] {
  const out: VexAssertion[] = [];
  for (const sRaw of asArr(obj.statements)) {
    const s = asRec(sRaw);
    if (!s) continue;
    const vulnObj = asRec(s.vulnerability);
    const rawName = asStr(vulnObj?.name) || asStr(vulnObj?.['@id']);
    if (!rawName) continue;
    const rawAliases = asArr(vulnObj?.aliases).map(asStr).filter(Boolean);
    const { id: canonId, aliases } = pickCanonicalCveId(rawName, rawAliases);

    const status = mapVexState(s.status);
    if (status === 'unknown') continue;

    const productRefs: string[] = [];
    const subcomponentPurls: string[] = [];
    const productScopes: VexProductScope[] = [];
    const seenScopeKeys = new Set<string>();

    for (const prodRaw of asArr(s.products)) {
      const prodIds: string[] = [];
      const prodSubs: string[] = [];

      if (typeof prodRaw === 'string') {
        const rawProd = asStr(prodRaw);
        if (rawProd) {
          prodIds.push(rawProd.toLowerCase().startsWith('pkg:') ? normalizePurl(rawProd) : rawProd);
        }
      } else {
        const prod = asRec(prodRaw);
        if (!prod) continue;
        const pId = asStr(prod['@id']);
        const pPurl = asStr(asRec(prod.identifiers)?.purl);
        if (pId) prodIds.push(pId.toLowerCase().startsWith('pkg:') ? normalizePurl(pId) : pId);
        if (pPurl) prodIds.push(normalizePurl(pPurl));

        for (const subRaw of asArr(prod.subcomponents)) {
          if (typeof subRaw === 'string') {
            const rawSub = asStr(subRaw);
            if (rawSub) {
              prodSubs.push(rawSub.toLowerCase().startsWith('pkg:') ? normalizePurl(rawSub) : rawSub);
            }
            continue;
          }
          const sub = asRec(subRaw);
          if (!sub) continue;
          const subId = asStr(sub['@id']);
          const subPurl = asStr(asRec(sub.identifiers)?.purl);
          // Capture BOTH @id and identifiers.purl on subcomponents without dropping either
          if (subPurl) prodSubs.push(normalizePurl(subPurl));
          if (subId) {
            prodSubs.push(subId.toLowerCase().startsWith('pkg:') ? normalizePurl(subId) : subId);
          }
        }
      }

      const uniqueProdIds = [
        ...new Set(
          prodIds.filter((id) => {
            const t = id.trim();
            return Boolean(t) && t !== '*' && t.toUpperCase() !== 'ALL';
          })
        ),
      ];
      const uniqueProdSubs = [...new Set(prodSubs.filter(Boolean))];

      for (const pid of uniqueProdIds) {
        productRefs.push(pid);
        const scopeKey = `${pid}|${uniqueProdSubs.join(',')}`;
        if (!seenScopeKeys.has(scopeKey)) {
          seenScopeKeys.add(scopeKey);
          productScopes.push({
            productRef: pid,
            ...(uniqueProdSubs.length > 0 ? { subcomponentPurls: uniqueProdSubs } : {}),
          });
        }
      }
      for (const sub of uniqueProdSubs) {
        subcomponentPurls.push(sub);
      }
    }

    const uniqueProductRefs = [...new Set(productRefs)];
    const uniqueSubPurls = [...new Set(subcomponentPurls)];
    const scopeBound = productScopes.length > 0;
    const isNegativeStatus =
      status === 'not_affected' || status === 'fixed' || status === 'false_positive';

    if (isNegativeStatus && productScopes.length === 0 && uniqueProductRefs.length === 0) {
      warnings.push(
        `${filename}: unscoped negative OpenVEX statement (${status}) for ${canonId} has no product identifier and will NOT be eligible for automatic suppression.`
      );
    }

    out.push({
      vulnerabilityId: canonId,
      aliases,
      productRefs: uniqueProductRefs,
      subcomponentPurls: uniqueSubPurls,
      productScopes,
      scopeBound,
      status,
      justification: asStr(s.justification) || undefined,
      impactStatement: asStr(s.impact_statement) || asStr(s.action_statement) || undefined,
      sourceFile: filename,
    });
  }
  return out;
}

// ============================================================================
// Trivy JSON v2 (image / fs / sbom / k8s) Parser
// ============================================================================

function selectTrivyCvss(
  cvssObj: Record<string, unknown> | undefined,
  severitySource: string
): { score?: number; vector?: string } {
  if (!cvssObj) return {};

  const extract = (entry: Record<string, unknown> | undefined) => {
    if (!entry) return null;
    const v4Score = typeof entry.V4Score === 'number' ? entry.V4Score : undefined;
    const v4Vec = asStr(entry.V4Vector) || undefined;
    if (v4Score !== undefined || v4Vec) return { score: v4Score, vector: v4Vec, ver: 4 };
    const v3Score = typeof entry.V3Score === 'number' ? entry.V3Score : undefined;
    const v3Vec = asStr(entry.V3Vector) || undefined;
    if (v3Score !== undefined || v3Vec) return { score: v3Score, vector: v3Vec, ver: 3 };
    const v2Score = typeof entry.V2Score === 'number' ? entry.V2Score : undefined;
    const v2Vec = asStr(entry.V2Vector) || undefined;
    if (v2Score !== undefined || v2Vec) return { score: v2Score, vector: v2Vec, ver: 2 };
    return null;
  };

  if (severitySource && cvssObj[severitySource]) {
    const preferred = extract(asRec(cvssObj[severitySource]));
    if (preferred) return { score: preferred.score, vector: preferred.vector };
  }
  if (cvssObj.nvd) {
    const nvd = extract(asRec(cvssObj.nvd));
    if (nvd) return { score: nvd.score, vector: nvd.vector };
  }

  let best: { score?: number; vector?: string; ver: number } | null = null;
  for (const val of Object.values(cvssObj)) {
    const cand = extract(asRec(val));
    if (!cand) continue;
    if (
      !best ||
      cand.ver > best.ver ||
      (cand.ver === best.ver && (cand.score ?? -1) > (best.score ?? -1))
    ) {
      best = cand;
    }
  }
  return best ? { score: best.score, vector: best.vector } : {};
}

function mapTrivyVendorStatus(raw: unknown, hasFix: boolean): NormalizedVulnerability['vendorStatus'] {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s === 'fixed') return 'fixed';
  if (s === 'affected') return 'affected';
  if (s === 'will_not_fix') return 'will_not_fix';
  if (s === 'end_of_life') return 'end_of_life';
  if (s === 'fix_deferred') return 'fix_deferred';
  if (s === 'not_affected') return 'not_affected';
  return hasFix ? 'fixed' : 'unknown';
}

function parseTrivyResults(
  results: unknown[],
  filename: string
): {
  packages: NormalizedPackage[];
  dependencies: Array<{ from: string; to: string }>;
  vulnerabilities: NormalizedVulnerability[];
  suppressedCount: number;
} {
  const pkgById = new Map<string, NormalizedPackage>();
  const pkgByPurl = new Map<string, NormalizedPackage>();
  const packages: NormalizedPackage[] = [];
  const dependencies: Array<{ from: string; to: string }> = [];
  const seenDepEdges = new Set<string>();
  const vulnerabilities: NormalizedVulnerability[] = [];
  let suppressedCount = 0;

  for (const resRaw of results) {
    const res = asRec(resRaw);
    if (!res) continue;
    const resClass = asStr(res.Class);
    const resType = asStr(res.Type);
    const resTarget = asStr(res.Target);

    // 1. Parse Packages[] first so Dev flags and DependsOn graphs are indexed
    const rawDeps: Array<{ fromId: string; toIds: string[] }> = [];
    for (const pRaw of asArr(res.Packages)) {
      const p = asRec(pRaw);
      if (!p) continue;
      const name = asStr(p.Name);
      const version = asStr(p.Version);
      const rawId = asStr(p.ID) || (name ? `${name}@${version}` : '');
      const ident = asRec(p.Identifier);
      const rawPurl = asStr(ident?.PURL);
      const eco = rawPurl ? extractEcosystemFromPurl(rawPurl) : mapToPurlType(resType);
      const purl = rawPurl ? normalizePurl(rawPurl) : synthesizePurl(eco, name, version);
      if (!purl) continue;

      const isDev = p.Dev === true;
      const rel = asStr(p.Relationship).toLowerCase();
      const depth = rel === 'root' ? 0 : rel === 'direct' ? 1 : rel === 'indirect' ? 2 : 1;

      const existing = pkgByPurl.get(purl);
      if (existing) {
        if (rawId) pkgById.set(rawId, existing);
        if (!isDev && existing.runtimeScope === 'dev') existing.runtimeScope = 'runtime';
      } else {
        const pkg: NormalizedPackage = {
          id: purl,
          bomRef: rawId || undefined,
          purl,
          name: name || rawId,
          version,
          ecosystem: eco,
          runtimeScope: isDev ? 'dev' : 'runtime',
          direct: rel === 'direct' || rel === 'root',
          dependencyDepth: depth,
          filePath: asStr(p.FilePath) || (resClass === 'lang-pkgs' ? resTarget : undefined),
          pkgClass: inferPkgClass(eco, resClass),
        };
        packages.push(pkg);
        pkgByPurl.set(purl, pkg);
        if (rawId) pkgById.set(rawId, pkg);
      }

      const deps = asArr(p.DependsOn).map(asStr).filter(Boolean);
      if (rawId && deps.length > 0) {
        rawDeps.push({ fromId: rawId, toIds: deps });
      }
    }

    for (const dep of rawDeps) {
      const fromPkg = pkgById.get(dep.fromId);
      if (!fromPkg) continue;
      for (const tid of dep.toIds) {
        const toPkg = pkgById.get(tid);
        if (toPkg && fromPkg.id !== toPkg.id) {
          const key = `${fromPkg.id}|${toPkg.id}`;
          if (!seenDepEdges.has(key)) {
            seenDepEdges.add(key);
            dependencies.push({ from: fromPkg.id, to: toPkg.id });
          }
        }
      }
    }

    // 2. Count VEX-suppressed ModifiedFindings[]
    const modified = asArr(res.ModifiedFindings);
    suppressedCount += modified.length;

    // 3. Parse Vulnerabilities[]
    for (const vRaw of asArr(res.Vulnerabilities)) {
      const v = asRec(vRaw);
      const rawId = asStr(v?.VulnerabilityID);
      if (!v || !rawId) continue;

      const pkgIdRaw = asStr(v.PkgID);
      const pkgName = asStr(v.PkgName);
      const installedVersion = asStr(v.InstalledVersion);
      const rawPurl = asStr(asRec(v.PkgIdentifier)?.PURL);
      const eco = rawPurl ? extractEcosystemFromPurl(rawPurl) : mapToPurlType(resType);
      const normPurl = rawPurl ? normalizePurl(rawPurl) : synthesizePurl(eco, pkgName, installedVersion);

      let matchedPkg = (pkgIdRaw ? pkgById.get(pkgIdRaw) : undefined) ?? pkgByPurl.get(normPurl);
      if (!matchedPkg) {
        matchedPkg = {
          id: normPurl,
          bomRef: pkgIdRaw || undefined,
          purl: normPurl,
          name: pkgName || pkgIdRaw,
          version: installedVersion,
          ecosystem: eco,
          runtimeScope: 'runtime',
          direct: true,
          dependencyDepth: 1,
          filePath: asStr(v.PkgPath) || (resClass === 'lang-pkgs' ? resTarget : undefined),
          pkgClass: inferPkgClass(eco, resClass),
        };
        packages.push(matchedPkg);
        pkgByPurl.set(normPurl, matchedPkg);
        if (pkgIdRaw) pkgById.set(pkgIdRaw, matchedPkg);
      }

      const fixedRaw = asStr(v.FixedVersion);
      const fixedVersions = fixedRaw
        ? [...new Set(fixedRaw.split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean))]
        : [];
      const vendorStatus = mapTrivyVendorStatus(v.Status, fixedVersions.length > 0);
      if (vendorStatus === 'not_affected') {
        suppressedCount++;
      }

      const cvss = selectTrivyCvss(asRec(v.CVSS), asStr(v.SeveritySource));
      const cwes = normalizeCweList(v.CweIDs);
      const vendorIds = asArr(v.VendorIDs).map(asStr).filter(Boolean);
      const { id: canonId, aliases } = pickCanonicalCveId(rawId, vendorIds);

      vulnerabilities.push({
        id: canonId,
        aliases,
        packageKey: matchedPkg.id,
        packageName: matchedPkg.name,
        installedVersion: installedVersion || matchedPkg.version,
        fixedVersions:
          vendorStatus === 'will_not_fix' || vendorStatus === 'end_of_life' ? [] : fixedVersions,
        vendorStatus,
        severity: mapSeverity(v.Severity, cvss.score),
        cvssScore: cvss.score,
        cvssVector: cvss.vector,
        cwes,
        vexStatus: vendorStatus === 'not_affected' ? 'not_affected' : 'affected',
        sourceFile: filename,
        summary: asStr(v.Title) || asStr(v.Description) || undefined,
      });
    }
  }

  return { packages, dependencies, vulnerabilities, suppressedCount };
}

function parseTrivyReport(obj: Record<string, unknown>, filename: string): NormalizedArtifactScan {
  const imageRefs: CanonicalImageRef[] = [];
  const meta = asRec(obj.Metadata);
  const artifactType = asStr(obj.ArtifactType).toLowerCase();
  const artifactName = asStr(obj.ArtifactName);

  for (const d of asArr(meta?.RepoDigests)) {
    const s = asStr(d);
    if (s) imageRefs.push(normalizeImageRef(s));
  }
  for (const t of asArr(meta?.RepoTags)) {
    const s = asStr(t);
    if (s) imageRefs.push(normalizeImageRef(s));
  }
  if (
    artifactName &&
    (artifactType === 'container_image' || !looksLikeLocalFilePath(artifactName))
  ) {
    imageRefs.push(normalizeImageRef(artifactName));
  }

  const parsed = parseTrivyResults(asArr(obj.Results), filename);
  return {
    format: 'trivy-json',
    sourceFile: filename,
    imageRefs: dedupeImageRefs(imageRefs),
    ...parsed,
  };
}

function parseTrivyK8sReport(obj: Record<string, unknown>, filename: string): NormalizedArtifactScan[] {
  const scans: NormalizedArtifactScan[] = [];
  for (const resRaw of asArr(obj.Resources)) {
    const res = asRec(resRaw);
    if (!res) continue;
    const ns = asStr(res.Namespace) || 'default';
    const kind = asStr(res.Kind) || 'Pod';
    const name = asStr(res.Name);
    if (!name) continue;

    const imageRefs: CanonicalImageRef[] = [];
    const meta = asRec(res.Metadata);
    for (const d of asArr(meta?.RepoDigests)) {
      const s = asStr(d);
      if (s) imageRefs.push(normalizeImageRef(s));
    }
    for (const t of asArr(meta?.RepoTags)) {
      const s = asStr(t);
      if (s) imageRefs.push(normalizeImageRef(s));
    }

    const parsed = parseTrivyResults(asArr(res.Results), filename);
    if (parsed.packages.length === 0 && parsed.vulnerabilities.length === 0) continue;

    scans.push({
      format: 'trivy-k8s',
      sourceFile: filename,
      imageRefs: dedupeImageRefs(imageRefs),
      workloadHint: { namespace: ns, kind, name },
      ...parsed,
    });
  }
  return scans;
}

// ============================================================================
// Anchore Grype JSON Parser (relatedVulnerabilities CVE Canonicalization)
// ============================================================================

function selectGrypeCvss(entries: unknown[]): { score?: number; vector?: string } {
  let bestVer = -1;
  let bestScore: number | undefined;
  let bestVec: string | undefined;

  for (const raw of entries) {
    const c = asRec(raw);
    if (!c) continue;
    const verStr = asStr(c.version);
    const verNum = verStr.startsWith('4') ? 4 : verStr.startsWith('3.1') ? 3.1 : verStr.startsWith('3') ? 3 : 2;
    const metrics = asRec(c.metrics);
    const score = typeof metrics?.baseScore === 'number' ? metrics.baseScore : undefined;
    const vector = asStr(c.vector) || undefined;

    if (
      verNum > bestVer ||
      (verNum === bestVer && (score ?? -1) > (bestScore ?? -1)) ||
      (verNum === bestVer && !bestVec && Boolean(vector))
    ) {
      bestVer = verNum;
      bestScore = score ?? bestScore;
      bestVec = vector ?? bestVec;
    }
  }
  return { score: bestScore, vector: bestVec };
}

function parseGrype(obj: Record<string, unknown>, filename: string): NormalizedArtifactScan {
  const imageRefs: CanonicalImageRef[] = [];
  const source = asRec(obj.source);
  const target = asRec(source?.target);
  const legacyImgMeta = asRec(target?.imageMetadata);

  const repoDigests = [
    ...asArr(target?.repoDigests),
    ...asArr(legacyImgMeta?.repoDigests),
  ].map(asStr).filter(Boolean);
  for (const rd of repoDigests) {
    imageRefs.push(normalizeImageRef(rd));
  }

  for (const tagStr of asArr(target?.tags).map(asStr).filter(Boolean)) {
    imageRefs.push(normalizeImageRef(tagStr));
  }

  const userInput = asStr(target?.userInput) || asStr(target?.userImage);
  const manifestDigest = asStr(target?.manifestDigest);
  if (userInput && !looksLikeLocalFilePath(userInput)) {
    if (manifestDigest) {
      const combined = combineNameAndVersionRef(userInput, manifestDigest);
      if (combined) imageRefs.push(combined);
    } else {
      imageRefs.push(normalizeImageRef(userInput));
    }
  }

  const pkgByPurl = new Map<string, NormalizedPackage>();
  const packages: NormalizedPackage[] = [];
  const vulnerabilities: NormalizedVulnerability[] = [];

  for (const mRaw of asArr(obj.matches)) {
    const m = asRec(mRaw);
    const vuln = asRec(m?.vulnerability);
    const art = asRec(m?.artifact);
    if (!m || !vuln || !art) continue;

    const rawVulnId = asStr(vuln.id);
    if (!rawVulnId) continue;

    const related = asArr(m.relatedVulnerabilities).map(asRec).filter((r): r is Record<string, unknown> => Boolean(r));
    const relatedIds = related.map((r) => asStr(r.id)).filter(Boolean);
    const { id: canonId, aliases } = pickCanonicalCveId(rawVulnId, relatedIds);

    const artName = asStr(art.name);
    const artVer = asStr(art.version);
    const artType = asStr(art.type);
    const rawPurl = asStr(art.purl);
    const eco = rawPurl ? extractEcosystemFromPurl(rawPurl) : mapToPurlType(artType);
    const normPurl = rawPurl ? normalizePurl(rawPurl) : synthesizePurl(eco, artName, artVer);

    let pkg = pkgByPurl.get(normPurl);
    if (!pkg) {
      const loc0 = asRec(asArr(art.locations)[0]);
      pkg = {
        id: normPurl,
        bomRef: asStr(art.id) || undefined,
        purl: normPurl,
        name: artName,
        version: artVer,
        ecosystem: eco,
        runtimeScope: 'runtime',
        direct: true,
        dependencyDepth: 1,
        filePath: asStr(loc0?.path) || undefined,
        pkgClass: inferPkgClass(eco),
      };
      packages.push(pkg);
      pkgByPurl.set(normPurl, pkg);
    }

    const fix = asRec(vuln.fix);
    const fixState = asStr(fix?.state).toLowerCase();
    const fixVers = asArr(fix?.versions).map(asStr).filter(Boolean);
    let vendorStatus: NormalizedVulnerability['vendorStatus'] = 'unknown';
    if (fixState === 'fixed' && fixVers.length > 0) vendorStatus = 'fixed';
    else if (fixState === 'wont-fix' || fixState === 'will_not_fix') vendorStatus = 'will_not_fix';
    else if (fixState === 'not-fixed') vendorStatus = 'affected';
    else if (fixVers.length > 0) vendorStatus = 'fixed';

    const allCvss = [
      ...asArr(vuln.cvss),
      ...related.flatMap((r) => asArr(r.cvss)),
    ];
    const cvss = selectGrypeCvss(allCvss);

    // Optional EPSS / KEV fields present in newer Grype DB versions
    const epssArr = asArr(vuln.epss);
    const epss0 = asRec(epssArr[0]);
    const epssScore = typeof epss0?.epss === 'number' ? epss0.epss : undefined;
    const epssPercentile = typeof epss0?.percentile === 'number' ? epss0.percentile : undefined;
    const knownExploited = asArr(vuln.knownExploited).length > 0;

    vulnerabilities.push({
      id: canonId,
      aliases,
      packageKey: pkg.id,
      packageName: pkg.name,
      installedVersion: pkg.version,
      fixedVersions: vendorStatus === 'will_not_fix' ? [] : [...new Set(fixVers)],
      vendorStatus,
      severity: mapSeverity(vuln.severity, cvss.score),
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      cwes: [],
      vexStatus: 'affected',
      inKev: knownExploited || undefined,
      epssScore,
      epssPercentile,
      sourceFile: filename,
      summary: asStr(vuln.description) || undefined,
    });
  }

  const ignoredMatches = asArr(obj.ignoredMatches);

  return {
    format: 'grype-json',
    sourceFile: filename,
    imageRefs: dedupeImageRefs(imageRefs),
    packages,
    dependencies: [],
    vulnerabilities,
    suppressedCount: ignoredMatches.length,
  };
}

// ============================================================================
// CISA KEV + Streaming FIRST EPSS CSV Helpers
// ============================================================================

function parseCisaKevIntoBundle(obj: Record<string, unknown>, bundle: SupplyChainBundle): void {
  for (const vRaw of asArr(obj.vulnerabilities)) {
    const v = asRec(vRaw);
    const cveId = asStr(v?.cveID).toUpperCase();
    if (!cveId) continue;
    bundle.kevIds.add(cveId);
    if (asStr(v?.knownRansomwareCampaignUse).toLowerCase() === 'known') {
      bundle.kevRansomwareIds.add(cveId);
    }
    const cwes = normalizeCweList(v?.cwes);
    if (cwes.length > 0) {
      bundle.kevCwes.set(cveId, cwes);
    }
  }
}

function parseEpssCsvStreaming(
  content: string,
  filterIds: Set<string> | null,
  outMap: Map<string, { epss: number; percentile: number }>
): void {
  const clean = stripBom(content);
  const len = clean.length;
  let pos = 0;

  while (pos < len) {
    let nl = clean.indexOf('\n', pos);
    if (nl === -1) nl = len;
    const lineEnd = nl > pos && clean.charCodeAt(nl - 1) === 13 ? nl - 1 : nl;
    if (lineEnd > pos) {
      const c0 = clean.charCodeAt(pos);
      if (c0 !== 35 /* '#' */) {
        const line = clean.slice(pos, lineEnd);
        const c1 = line.indexOf(',');
        if (c1 > 0) {
          const cve = line.slice(0, c1).trim().toUpperCase();
          if (cve !== 'CVE' && (!filterIds || filterIds.has(cve))) {
            const c2 = line.indexOf(',', c1 + 1);
            if (c2 > c1) {
              const epss = Number(line.slice(c1 + 1, c2).trim());
              const pct = Number(line.slice(c2 + 1).trim());
              if (Number.isFinite(epss) && Number.isFinite(pct)) {
                outMap.set(cve, { epss, percentile: pct });
              }
            }
          }
        }
      }
    }
    pos = nl + 1;
  }
}

// ============================================================================
// Cross-Scan Image Ref Inheritance (e.g., `trivy sbom foo.cdx.json` + `foo.cdx.json`)
// ============================================================================

function fileStem(filename: string): string {
  const base = filename.split(/[\\/]/).pop() ?? filename;
  return base
    .replace(/\.gz$/i, '')
    .replace(/\.(?:trivy|grype|cdx|spdx|cyclonedx|sbom|vex|openvex)\.json$/i, '')
    .replace(/\.json$/i, '')
    .toLowerCase();
}

function linkOrphanScannerImageRefs(scans: NormalizedArtifactScan[]): void {
  const anchoredScans = scans.filter((s) => s.imageRefs.length > 0);
  if (anchoredScans.length === 0) return;

  const byStem = new Map<string, NormalizedArtifactScan>();
  for (const s of anchoredScans) {
    const stem = fileStem(s.sourceFile);
    if (stem && !byStem.has(stem)) byStem.set(stem, s);
  }

  for (const scan of scans) {
    if (scan.imageRefs.length > 0 || scan.workloadHint) continue;

    // 1. Filename stem match (e.g., `boa-frontend.trivy.json` -> `boa-frontend.cdx.json`)
    const stemMatch = byStem.get(fileStem(scan.sourceFile));
    if (stemMatch) {
      scan.imageRefs = [...stemMatch.imageRefs];
      continue;
    }

    // 2. Package PURL overlap >= 50%
    if (scan.packages.length === 0) continue;
    const scanPurls = new Set(scan.packages.map((p) => p.purl));
    let bestOverlap = 0;
    let bestAnchor: NormalizedArtifactScan | null = null;
    for (const anchor of anchoredScans) {
      if (anchor.packages.length === 0) continue;
      let hits = 0;
      for (const p of anchor.packages) {
        if (scanPurls.has(p.purl)) hits++;
      }
      const ratio = hits / Math.min(scanPurls.size, anchor.packages.length);
      if (ratio >= 0.5 && ratio > bestOverlap) {
        bestOverlap = ratio;
        bestAnchor = anchor;
      }
    }
    if (bestAnchor) {
      scan.imageRefs = [...bestAnchor.imageRefs];
    }
  }
}

/**
 * Parses all recognized SBOM (CycloneDX v1.4-v1.6, SPDX v2.2-v2.3), vulnerability scanner
 * (Trivy JSON v2 / K8s, Grype JSON), VEX overlay (OpenVEX v0.2.0, CycloneDX VEX), CISA KEV,
 * FIRST EPSS CSV, and OSV JSON inputs into a unified browser-safe SupplyChainBundle.
 */
export function parseSupplyChainInputs(inputs: SourceInput[]): SupplyChainBundle {
  const bundle: SupplyChainBundle = {
    scans: [],
    vexOverlays: [],
    kevIds: new Set<string>(),
    kevRansomwareIds: new Set<string>(),
    kevCwes: new Map<string, string[]>(),
    epssMap: new Map<string, { epss: number; percentile: number }>(),
    osvAdvisories: [],
    warnings: [],
  };

  const deferredEpssInputs: SourceInput[] = [];

  for (const input of inputs) {
    const fmt = sniffSupplyChainFormat(input);
    if (!fmt) continue;

    if (fmt === 'epss-csv') {
      deferredEpssInputs.push(input);
      continue;
    }

    const trimmed = stripBom(input.content).trim();
    if (fmt === 'osv-json') {
      const parsed = safeParseJson(trimmed);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const rec = asRec(item);
          if (isOsvRecord(rec) && !rec?.withdrawn) bundle.osvAdvisories.push(rec!);
        }
      } else if (asRec(parsed)) {
        const rec = asRec(parsed)!;
        if (isOsvRecord(rec) && !rec.withdrawn) bundle.osvAdvisories.push(rec);
      } else {
        // NDJSON OSV stream
        for (const line of trimmed.split(/\r?\n/)) {
          const l = line.trim();
          if (!l) continue;
          const rec = asRec(safeParseJson(l));
          if (isOsvRecord(rec) && !rec?.withdrawn) bundle.osvAdvisories.push(rec!);
        }
      }
      continue;
    }

    const parsed = safeParseJson(trimmed);
    const obj = asRec(parsed);
    if (!obj) {
      bundle.warnings.push(`${input.filename}: failed to parse ${fmt} JSON`);
      continue;
    }

    switch (fmt) {
      case 'cyclonedx': {
        const { scan, vexOverlays } = parseCycloneDx(obj, input.filename, bundle.warnings);
        if (scan) bundle.scans.push(scan);
        if (vexOverlays.length > 0) bundle.vexOverlays.push(...vexOverlays);
        break;
      }
      case 'spdx': {
        bundle.scans.push(parseSpdx(obj, input.filename));
        break;
      }
      case 'openvex': {
        bundle.vexOverlays.push(...parseOpenVex(obj, input.filename, bundle.warnings));
        break;
      }
      case 'cisa-kev': {
        parseCisaKevIntoBundle(obj, bundle);
        break;
      }
      case 'trivy-json': {
        bundle.scans.push(parseTrivyReport(obj, input.filename));
        break;
      }
      case 'trivy-k8s': {
        bundle.scans.push(...parseTrivyK8sReport(obj, input.filename));
        break;
      }
      case 'grype-json': {
        bundle.scans.push(parseGrype(obj, input.filename));
        break;
      }
    }
  }

  // Link Trivy SBOM-mode scans to sibling CycloneDX/SPDX image references
  linkOrphanScannerImageRefs(bundle.scans);

  // Stream-parse deferred EPSS CSV files filtered strictly to discovered CVEs (avoids 260k-row GC spikes!)
  if (deferredEpssInputs.length > 0) {
    const discovered = new Set<string>();
    for (const scan of bundle.scans) {
      for (const v of scan.vulnerabilities) {
        discovered.add(v.id.toUpperCase());
        for (const a of v.aliases) discovered.add(a.toUpperCase());
      }
    }
    for (const adv of bundle.osvAdvisories) {
      const id = asStr(adv.id).toUpperCase();
      if (id) discovered.add(id);
      for (const a of asArr(adv.aliases)) {
        const s = asStr(a).toUpperCase();
        if (s) discovered.add(s);
      }
    }
    const filterSet = discovered.size > 0 ? discovered : null;
    for (const epssInput of deferredEpssInputs) {
      parseEpssCsvStreaming(epssInput.content, filterSet, bundle.epssMap);
    }
  }

  return bundle;
}
