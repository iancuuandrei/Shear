import type {
  CveExploitClass,
  NormalizedArtifactScan,
  NormalizedPackage,
  NormalizedVulnerability,
  SupplyChainBundle,
  VexAssertion,
  VexStatus,
} from '../model/types.js';
import {
  DEFAULT_OFFLINE_INTEL,
  type OfflineIntelCatalog,
} from '../data/offlineIntel.js';
import { normalizeImageRef, normalizePurl } from '../parser/imageRef.js';
import { matchOsvAdvisories } from './osvMatcher.js';

// MITRE CWE sets for deterministic exploitability classification
const RCE_CWES = new Set([
  'CWE-20',  // Improper Input Validation
  'CWE-22',  // Path Traversal (often RCE via file write / classload)
  'CWE-74',  // Injection
  'CWE-77',  // Command Injection
  'CWE-78',  // OS Command Injection
  'CWE-94',  // Code Injection
  'CWE-95',  // Eval Injection
  'CWE-119', // Memory Buffer Bounds
  'CWE-120', // Buffer Copy without Size Check
  'CWE-121', // Stack-based Buffer Overflow
  'CWE-122', // Heap-based Buffer Overflow
  'CWE-125', // Out-of-bounds Read
  'CWE-190', // Integer Overflow
  'CWE-362', // Race Condition
  'CWE-367', // TOCTOU Race Condition
  'CWE-416', // Use After Free
  'CWE-434', // Unrestricted Upload of Dangerous File
  'CWE-502', // Deserialization of Untrusted Data
  'CWE-506', // Embedded Malicious Code
  'CWE-787', // Out-of-bounds Write
  'CWE-917', // Expression Language Injection (Log4Shell / SpEL / OGNL)
]);

const AUTH_BYPASS_CWES = new Set([
  'CWE-285', // Improper Authorization
  'CWE-287', // Improper Authentication
  'CWE-288', // Authentication Bypass Using Alternate Path
  'CWE-290', // Authentication Bypass by Spoofing
  'CWE-306', // Missing Authentication for Critical Function
  'CWE-862', // Missing Authorization
  'CWE-863', // Incorrect Authorization
]);

const DOS_ONLY_CWES = new Set([
  'CWE-400',  // Uncontrolled Resource Consumption
  'CWE-674',  // Uncontrolled Recursion
  'CWE-770',  // Allocation of Resources Without Limits
  'CWE-776',  // Recursive Entity References
  'CWE-835',  // Infinite Loop
  'CWE-1333', // Inefficient Regular Expression Complexity (ReDoS)
]);

const CONTAINER_RUNTIME_OR_KERNEL_PKGS = new Set([
  'runc',
  'containerd',
  'cri-o',
  'crio',
  'buildkit',
  'moby',
  'docker',
  'linux',
  'linux-kernel',
  'linux-image',
  'kernel',
  'kubelet',
  'glibc',
  'libc6',
]);

export interface ParsedCvssVector {
  version: '4.0' | '3.1' | '3.0' | '2.0';
  metrics: Record<string, string>;
  attackVector?: string;     // N | A | L | P
  privilegesRequired?: string; // N | L | H
  userInteraction?: string;  // N | R | P | A
  scope?: string;            // U | C (v3.x)
  c?: string;                // N | L | H (v3.x)
  i?: string;                // N | L | H (v3.x)
  a?: string;                // N | L | H (v3.x)
  vc?: string;               // N | L | H (v4.0)
  vi?: string;               // N | L | H (v4.0)
  va?: string;               // N | L | H (v4.0)
  sc?: string;               // N | L | H (v4.0)
  si?: string;               // N | L | H (v4.0)
  sa?: string;               // N | L | H (v4.0)
}

/**
 * Parses CVSS v2.0, v3.0, v3.1, and v4.0 vector strings into structured metrics.
 */
export function parseCvssVector(vector?: string): ParsedCvssVector | null {
  if (!vector) return null;
  const trimmed = vector.trim();
  if (!trimmed) return null;

  let version: ParsedCvssVector['version'] = '3.1';
  let body = trimmed;
  if (body.startsWith('CVSS:4.0/')) {
    version = '4.0';
    body = body.slice('CVSS:4.0/'.length);
  } else if (body.startsWith('CVSS:3.1/')) {
    version = '3.1';
    body = body.slice('CVSS:3.1/'.length);
  } else if (body.startsWith('CVSS:3.0/')) {
    version = '3.0';
    body = body.slice('CVSS:3.0/'.length);
  } else if (body.startsWith('(') && body.endsWith(')')) {
    version = '2.0';
    body = body.slice(1, -1);
  } else if (body.includes('/VC:') || body.includes('/SC:')) {
    version = '4.0';
  } else if (body.includes('/Au:')) {
    version = '2.0';
  }

  const metrics: Record<string, string> = {};
  for (const part of body.split('/')) {
    const colon = part.indexOf(':');
    if (colon <= 0) continue;
    const k = part.slice(0, colon).trim().toUpperCase();
    const v = part.slice(colon + 1).trim().toUpperCase();
    if (k && v) metrics[k] = v;
  }
  if (Object.keys(metrics).length === 0) return null;

  return {
    version,
    metrics,
    attackVector: metrics.AV,
    privilegesRequired: metrics.PR,
    userInteraction: metrics.UI,
    scope: metrics.S,
    c: metrics.C,
    i: metrics.I,
    a: metrics.A,
    vc: metrics.VC,
    vi: metrics.VI,
    va: metrics.VA,
    sc: metrics.SC,
    si: metrics.SI,
    sa: metrics.SA,
  };
}

/**
 * Returns `true` when the CVSS vector proves availability-only (DoS) impact
 * with ZERO confidentiality and ZERO integrity loss (e.g., HTTP/2 Rapid Reset C:N/I:N/A:H).
 */
export function isDosOnlyCvss(parsed: ParsedCvssVector | null): boolean {
  if (!parsed) return false;
  if (parsed.version === '4.0') {
    const noConfOrInt =
      (parsed.vc ?? 'N') === 'N' &&
      (parsed.vi ?? 'N') === 'N' &&
      (parsed.sc ?? 'N') === 'N' &&
      (parsed.si ?? 'N') === 'N';
    const hasAvail = (parsed.va ?? 'N') !== 'N' || (parsed.sa ?? 'N') !== 'N';
    return noConfOrInt && hasAvail;
  }
  if (parsed.version === '3.1' || parsed.version === '3.0') {
    return parsed.c === 'N' && parsed.i === 'N' && (parsed.a === 'H' || parsed.a === 'L');
  }
  if (parsed.version === '2.0') {
    return parsed.c === 'N' && parsed.i === 'N' && (parsed.a === 'C' || parsed.a === 'P');
  }
  return false;
}

/**
 * Streaming O(N) FIRST EPSS CSV parser.
 * Skips the `#model_version:...,score_date:...` metadata header and `cve,epss,percentile` row.
 * When `filterCveIds` is provided, retains ONLY matching CVEs to avoid 260k-entry GC overhead.
 */
export function parseEpssCsv(
  csvContent: string,
  filterCveIds?: ReadonlySet<string>
): Map<string, { epss: number; percentile: number }> {
  const out = new Map<string, { epss: number; percentile: number }>();
  const clean = csvContent.charCodeAt(0) === 0xfeff ? csvContent.slice(1) : csvContent;
  const len = clean.length;
  let pos = 0;

  while (pos < len) {
    let nl = clean.indexOf('\n', pos);
    if (nl === -1) nl = len;
    const lineEnd = nl > pos && clean.charCodeAt(nl - 1) === 13 ? nl - 1 : nl;
    if (lineEnd > pos && clean.charCodeAt(pos) !== 35 /* '#' */) {
      const line = clean.slice(pos, lineEnd);
      const c1 = line.indexOf(',');
      if (c1 > 0) {
        const cve = line.slice(0, c1).trim().toUpperCase();
        if (cve !== 'CVE' && (!filterCveIds || filterCveIds.has(cve))) {
          const c2 = line.indexOf(',', c1 + 1);
          if (c2 > c1) {
            const epss = Number(line.slice(c1 + 1, c2).trim());
            const percentile = Number(line.slice(c2 + 1).trim());
            if (Number.isFinite(epss) && Number.isFinite(percentile)) {
              out.set(cve, { epss, percentile });
            }
          }
        }
      }
    }
    pos = nl + 1;
  }

  return out;
}

/**
 * Parses a user-supplied CISA KEV `known_exploited_vulnerabilities.json` object.
 */
export function parseCisaKevJson(raw: unknown): {
  catalogVersion: string;
  kevIds: Set<string>;
  kevRansomwareIds: Set<string>;
  kevCwes: Map<string, string[]>;
} {
  const kevIds = new Set<string>();
  const kevRansomwareIds = new Set<string>();
  const kevCwes = new Map<string, string[]>();
  const obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : undefined;
  const catalogVersion = typeof obj?.catalogVersion === 'string' ? obj.catalogVersion : '';
  const vulns = Array.isArray(obj?.vulnerabilities) ? obj.vulnerabilities : [];

  for (const item of vulns) {
    if (!item || typeof item !== 'object') continue;
    const v = item as Record<string, unknown>;
    const cveID = typeof v.cveID === 'string' ? v.cveID.trim().toUpperCase() : '';
    if (!cveID) continue;
    kevIds.add(cveID);
    if (typeof v.knownRansomwareCampaignUse === 'string' && v.knownRansomwareCampaignUse.toLowerCase() === 'known') {
      kevRansomwareIds.add(cveID);
    }
    if (Array.isArray(v.cwes)) {
      const cwes = v.cwes
        .map((c) => (typeof c === 'string' ? c.trim().toUpperCase() : ''))
        .filter((c) => /^CWE-\d+$/.test(c));
      if (cwes.length > 0) kevCwes.set(cveID, cwes);
    }
  }

  return { catalogVersion, kevIds, kevRansomwareIds, kevCwes };
}

const OCI_DIGEST_RE = /^(?:sha256|sha512):[a-f0-9]{64,128}$/i;
const OCI_DIGEST_SUFFIX_RE = /@((?:sha256|sha512):[a-f0-9]{64,128})$/i;
const RUNTIME_SCHEME_PREFIX_RE = /^(?:docker-pullable|docker|containerd|cri-o|oci):\/\//i;

const KNOWN_PKG_ECOSYSTEMS = new Set([
  'npm',
  'pypi',
  'maven',
  'golang',
  'go',
  'apk',
  'deb',
  'rpm',
  'dpkg',
  'cargo',
  'gem',
  'nuget',
  'composer',
  'oci',
  'generic',
  'hex',
  'pub',
  'swift',
  'cocoapods',
]);

const VEX_CONFLICT_PRIORITY: Record<VexStatus, number> = {
  exploitable: 6,
  affected: 5,
  under_investigation: 4,
  fixed: 3,
  false_positive: 2,
  not_affected: 1,
  unknown: 0,
};

function isNegativeVexStatus(status: VexStatus | undefined): boolean {
  return status === 'not_affected' || status === 'fixed' || status === 'false_positive';
}

function normalizeEcosystemAlias(eco: string): string {
  const lower = eco.trim().toLowerCase();
  if (lower === 'go' || lower === 'gomod' || lower === 'gobinary') return 'golang';
  if (lower === 'dpkg') return 'deb';
  return lower;
}

function parseNormalizedPurlParts(normPurl: string): {
  ecosystem: string;
  pkgPath: string;
  version: string;
} | null {
  if (!normPurl.toLowerCase().startsWith('pkg:')) return null;
  const rest = normPurl.slice(4);
  const slashIdx = rest.indexOf('/');
  if (slashIdx < 0) return null;
  const ecosystem = normalizeEcosystemAlias(rest.slice(0, slashIdx));
  const qIdx = rest.indexOf('?', slashIdx + 1);
  const pathAndVer = qIdx >= 0 ? rest.slice(slashIdx + 1, qIdx) : rest.slice(slashIdx + 1);
  const atIdx = pathAndVer.lastIndexOf('@');
  if (atIdx >= 0) {
    return {
      ecosystem,
      pkgPath: pathAndVer.slice(0, atIdx),
      version: pathAndVer.slice(atIdx + 1),
    };
  }
  return { ecosystem, pkgPath: pathAndVer, version: '' };
}

function refMatchesPackage(ref: string, pkg: NormalizedPackage | undefined, vuln: NormalizedVulnerability): boolean {
  const cleanRef = ref.trim();
  if (!cleanRef || cleanRef === '*' || cleanRef.toUpperCase() === 'ALL') return false;

  const targetEco = normalizeEcosystemAlias(pkg?.ecosystem ?? '');
  const targetVer = (pkg?.version || vuln.installedVersion || '').trim();
  const targetName = (pkg?.name || vuln.packageName || '').trim();
  const targetPurl = pkg?.purl
    ? normalizePurl(pkg.purl)
    : vuln.packageKey.toLowerCase().startsWith('pkg:')
      ? normalizePurl(vuln.packageKey)
      : '';

  // 1. PURL reference: strictly enforce ecosystem, package path, and version (if present)
  if (cleanRef.toLowerCase().startsWith('pkg:')) {
    const normRef = normalizePurl(cleanRef);
    const refParts = parseNormalizedPurlParts(normRef);
    if (!refParts) return false;

    if (targetPurl) {
      if (normRef === targetPurl) return true;
      const targetParts = parseNormalizedPurlParts(targetPurl);
      if (targetParts) {
        if (refParts.ecosystem !== targetParts.ecosystem) return false;
        if (refParts.pkgPath !== targetParts.pkgPath) return false;
        // If ref carries an explicit version, it MUST match target version
        if (refParts.version) return refParts.version === targetParts.version;
        return true;
      }
      if (!refParts.version && targetPurl.startsWith(`${normRef}@`)) return true;
      return false;
    }

    if (targetEco && refParts.ecosystem !== targetEco) return false;
    if (refParts.version && targetVer && refParts.version !== targetVer) return false;
    const refShortName = refParts.pkgPath.split('/').pop() ?? refParts.pkgPath;
    return (
      refParts.pkgPath.toLowerCase() === targetName.toLowerCase() ||
      refShortName.toLowerCase() === targetName.toLowerCase()
    );
  }

  // 2. Exact opaque ID / bomRef match
  if (cleanRef === vuln.packageKey) return true;
  if (pkg && (cleanRef === pkg.id || (pkg.bomRef && cleanRef === pkg.bomRef))) return true;

  // 3. Structured non-PURL ref: `[eco:]name[@version]` — NEVER match on bare name when version or ecosystem conflicts
  let basePart = cleanRef;
  let refVer = '';
  const atIdx = cleanRef.lastIndexOf('@');
  if (atIdx > 0) {
    basePart = cleanRef.slice(0, atIdx);
    refVer = cleanRef.slice(atIdx + 1).trim();
  }

  let refEco = '';
  let refName = basePart;
  const colonIdx = basePart.indexOf(':');
  if (colonIdx > 0) {
    const maybeEco = basePart.slice(0, colonIdx).toLowerCase();
    if (KNOWN_PKG_ECOSYSTEMS.has(maybeEco)) {
      refEco = normalizeEcosystemAlias(maybeEco);
      refName = basePart.slice(colonIdx + 1);
    }
  }

  if (refEco && targetEco && refEco !== targetEco) return false;
  if (refVer) {
    if (!targetVer || refVer !== targetVer) return false;
  }

  return Boolean(refName) && refName === targetName;
}

function parseVexProductRef(cleanRef: string): {
  normImg: ReturnType<typeof normalizeImageRef>;
  explicitDigest?: string;
  explicitTag?: string;
  isOciPurl: boolean;
} {
  const lower = cleanRef.toLowerCase();
  const isOciPurl = lower.startsWith('pkg:oci/');
  let explicitDigest: string | undefined;
  let explicitTag: string | undefined;

  if (isOciPurl) {
    const hashIdx = cleanRef.indexOf('#');
    const noSubpath = hashIdx >= 0 ? cleanRef.slice(0, hashIdx) : cleanRef;
    const qIdx = noSubpath.indexOf('?');
    const mainPart = qIdx >= 0 ? noSubpath.slice(0, qIdx) : noSubpath;
    const queryPart = qIdx >= 0 ? noSubpath.slice(qIdx + 1) : '';
    const body = mainPart.slice('pkg:oci/'.length);
    const atIdx = body.indexOf('@');
    if (atIdx >= 0) {
      let rawVer = body.slice(atIdx + 1);
      try {
        rawVer = decodeURIComponent(rawVer);
      } catch {
        // retain raw version
      }
      if (OCI_DIGEST_RE.test(rawVer)) {
        explicitDigest = rawVer.toLowerCase();
      } else if (rawVer) {
        explicitTag = rawVer;
      }
    }
    if (queryPart) {
      for (const pair of queryPart.split('&')) {
        const eq = pair.indexOf('=');
        if (eq < 0) continue;
        const k = pair.slice(0, eq).toLowerCase();
        if (k === 'tag') {
          let v = pair.slice(eq + 1);
          try {
            v = decodeURIComponent(v);
          } catch {
            // retain raw tag
          }
          if (v) explicitTag = v;
        }
      }
    }
  } else {
    let rest = cleanRef.replace(RUNTIME_SCHEME_PREFIX_RE, '');
    const dm = OCI_DIGEST_SUFFIX_RE.exec(rest);
    if (dm) {
      explicitDigest = dm[1].toLowerCase();
      rest = rest.slice(0, dm.index);
    }
    const lastSlash = rest.lastIndexOf('/');
    const lastColon = rest.lastIndexOf(':');
    if (lastColon > lastSlash) {
      const t = rest.slice(lastColon + 1).trim();
      if (t) explicitTag = t;
    }
  }

  return {
    normImg: normalizeImageRef(cleanRef),
    explicitDigest,
    explicitTag,
    isOciPurl,
  };
}

function refMatchesScanProduct(ref: string, scan: NormalizedArtifactScan): boolean {
  const cleanRef = ref.trim();
  if (!cleanRef || cleanRef === '*' || cleanRef.toUpperCase() === 'ALL') return false;

  const lower = cleanRef.toLowerCase();

  // Non-OCI package PURLs (e.g. pkg:npm/..., pkg:maven/...) are subcomponents, NEVER container products!
  if (lower.startsWith('pkg:') && !lower.startsWith('pkg:oci/')) {
    return false;
  }

  // Workload-scoped ref matches ONLY when scan carries matching trivy-k8s workloadHint
  if (lower.startsWith('wl:')) {
    if (!scan.workloadHint) return false;
    const h = scan.workloadHint;
    const expected = `wl:${h.namespace}/${h.kind.toLowerCase()}/${h.name}`.toLowerCase();
    return lower === expected;
  }

  // Pure digest reference (e.g. `sha256:...`)
  if (OCI_DIGEST_RE.test(cleanRef)) {
    return scan.imageRefs.some((imgRef) => imgRef.digest?.toLowerCase() === lower);
  }

  if (scan.imageRefs.length === 0) return false;

  const { normImg, explicitDigest, explicitTag } = parseVexProductRef(cleanRef);

  // 1. Explicit digest in VEX product ref -> REQUIRE matching digest on scan
  if (explicitDigest) {
    const digestMatched = scan.imageRefs.some(
      (imgRef) => imgRef.digest?.toLowerCase() === explicitDigest
    );
    if (!digestMatched) return false;
    // If VEX ref ALSO specified an explicit tag and the scan has tagged refs for the same repo, require tag agreement
    if (explicitTag && normImg.canonicalTagKey) {
      const sameRepoTagged = scan.imageRefs.filter(
        (imgRef) => imgRef.repoKey === normImg.repoKey && Boolean(imgRef.canonicalTagKey)
      );
      if (
        sameRepoTagged.length > 0 &&
        !sameRepoTagged.some((imgRef) => imgRef.canonicalTagKey === normImg.canonicalTagKey)
      ) {
        return false;
      }
    }
    return true;
  }

  // 2. Explicit tag in VEX product ref (e.g. `:1.0.0` or `@1.0.0` in `pkg:oci/...`) -> REQUIRE exact repo+tag match
  if (explicitTag) {
    if (!normImg.canonicalTagKey) return false;
    return scan.imageRefs.some(
      (imgRef) => Boolean(imgRef.canonicalTagKey) && imgRef.canonicalTagKey === normImg.canonicalTagKey
    );
  }

  // 3. Versionless/untagged repository product ref (no digest, no tag) -> match strictly by canonical repoKey
  return scan.imageRefs.some((imgRef) => imgRef.repoKey === normImg.repoKey);
}

function assertionMatchesVuln(
  assertion: VexAssertion,
  scan: NormalizedArtifactScan,
  pkg: NormalizedPackage | undefined,
  vuln: NormalizedVulnerability
): boolean {
  const vulnIds = new Set([vuln.id.toUpperCase(), ...vuln.aliases.map((a) => a.toUpperCase())]);
  const assertIds = [assertion.vulnerabilityId.toUpperCase(), ...assertion.aliases.map((a) => a.toUpperCase())];
  if (!assertIds.some((id) => vulnIds.has(id))) return false;

  const isNegative = isNegativeVexStatus(assertion.status);
  const hasScopes = Boolean(assertion.productScopes && assertion.productScopes.length > 0);
  const hasProd = assertion.productRefs.length > 0;
  const hasSub = assertion.subcomponentPurls.length > 0;

  // CRITICAL: Negative suppressions MUST be explicitly product-scope-bound; NEVER suppress unscoped!
  if (isNegative && (assertion.scopeBound === false || (!hasScopes && !hasProd))) {
    return false;
  }

  // Structured per-product -> subcomponent scope bindings (preserves multi-product boundaries)
  if (hasScopes) {
    return assertion.productScopes!.some((scope) => {
      if (!refMatchesScanProduct(scope.productRef, scan)) return false;
      const subs = scope.subcomponentPurls;
      if (subs && subs.length > 0) {
        return subs.some((sub) => refMatchesPackage(sub, pkg, vuln));
      }
      return true;
    });
  }

  // Legacy fallback when `productScopes` is absent: REQUIRE scan product match on `productRefs`
  // (NEVER let `refMatchesPackage` substitute for a product match!)
  if (hasProd) {
    const prodMatched = assertion.productRefs.some((pr) => refMatchesScanProduct(pr, scan));
    if (!prodMatched) return false;
    if (hasSub) {
      return assertion.subcomponentPurls.some((sp) => refMatchesPackage(sp, pkg, vuln));
    }
    return true;
  }

  // Unscoped positive/investigative assertions (affected / exploitable / under_investigation) may still narrow by subcomponent
  if (!isNegative && hasSub) {
    return assertion.subcomponentPurls.some((sp) => refMatchesPackage(sp, pkg, vuln));
  }

  return false;
}

/**
 * Applies all CycloneDX VEX and OpenVEX v0.2.0 overlays across ingested scans.
 * Resolves conflicting matching assertions deterministically with conservative precedence
 * (`exploitable > affected > under_investigation > fixed > false_positive > not_affected`).
 * Returns the count of vulnerabilities newly suppressed (`not_affected` / `fixed` / `false_positive`).
 */
export function applyVexOverlays(bundle: SupplyChainBundle): number {
  if (bundle.vexOverlays.length === 0) return 0;

  // Index overlays by uppercase vulnerability ID & alias for O(1) lookup
  const byVulnId = new Map<string, VexAssertion[]>();
  for (const a of bundle.vexOverlays) {
    const keys = [...new Set([a.vulnerabilityId.toUpperCase(), ...a.aliases.map((x) => x.toUpperCase())])];
    for (const k of keys) {
      const list = byVulnId.get(k);
      if (list) list.push(a);
      else byVulnId.set(k, [a]);
    }
  }

  let newlySuppressed = 0;

  for (const scan of bundle.scans) {
    const pkgByKey = new Map<string, NormalizedPackage>();
    for (const p of scan.packages) pkgByKey.set(p.id, p);

    for (const vuln of scan.vulnerabilities) {
      const lookupKeys = [vuln.id.toUpperCase(), ...vuln.aliases.map((x) => x.toUpperCase())];
      const seenAssertions = new Set<VexAssertion>();
      const candidates: VexAssertion[] = [];
      for (const k of lookupKeys) {
        for (const a of byVulnId.get(k) ?? []) {
          if (!seenAssertions.has(a)) {
            seenAssertions.add(a);
            candidates.push(a);
          }
        }
      }
      if (candidates.length === 0) continue;

      const pkg = pkgByKey.get(vuln.packageKey);
      let winningAssertion: VexAssertion | null = null;
      let winningPrio = -1;

      for (const assertion of candidates) {
        if (!assertionMatchesVuln(assertion, scan, pkg, vuln)) continue;
        const prio = VEX_CONFLICT_PRIORITY[assertion.status] ?? 0;
        if (
          !winningAssertion ||
          prio > winningPrio ||
          (prio === winningPrio &&
            ((Boolean(assertion.justification) && !winningAssertion.justification) ||
              (Boolean(assertion.justification) === Boolean(winningAssertion.justification) &&
                assertion.sourceFile.localeCompare(winningAssertion.sourceFile) < 0)))
        ) {
          winningAssertion = assertion;
          winningPrio = prio;
        }
      }

      if (!winningAssertion) continue;

      const wasSuppressed = isNegativeVexStatus(vuln.vexStatus);
      const nowSuppressed = isNegativeVexStatus(winningAssertion.status);

      vuln.vexStatus = winningAssertion.status;
      if (winningAssertion.justification) {
        vuln.vexJustification = winningAssertion.justification;
      } else if (!nowSuppressed) {
        vuln.vexJustification = undefined;
      }
      if (!wasSuppressed && nowSuppressed) {
        newlySuppressed++;
        scan.suppressedCount++;
      } else if (wasSuppressed && !nowSuppressed && scan.suppressedCount > 0) {
        scan.suppressedCount--;
      }
    }
  }

  return newlySuppressed;
}

/**
 * Returns `true` if a vulnerability is suppressed by VEX / vendor `not_affected` or resides
 * strictly in a non-runtime (`dev` / `build` / `excluded`) package scope.
 */
export function isVulnerabilitySuppressedOrNonRuntime(
  vuln: NormalizedVulnerability,
  pkg?: NormalizedPackage
): boolean {
  if (
    vuln.vexStatus === 'not_affected' ||
    vuln.vexStatus === 'fixed' ||
    vuln.vexStatus === 'false_positive' ||
    vuln.vendorStatus === 'not_affected'
  ) {
    return true;
  }
  if (
    pkg &&
    (pkg.runtimeScope === 'dev' || pkg.runtimeScope === 'build' || pkg.runtimeScope === 'excluded')
  ) {
    return true;
  }
  return false;
}

/**
 * Deterministic 5-class exploitability classifier combining:
 * 1. Hard VEX / dev-build exclusion
 * 2. Curated cloud-native / K8s / container-escape / DoS override table
 * 3. CVSS v3.1 & v4.0 vector parsing (including DoS-only C:N/I:N & VC:N/VI:N/SC:N/SI:N filtering)
 * 4. MITRE CWE taxonomy + CISA KEV + FIRST EPSS signals
 */
export function classifyVulnerability(
  vuln: NormalizedVulnerability,
  pkg?: NormalizedPackage,
  intel: OfflineIntelCatalog = DEFAULT_OFFLINE_INTEL
): CveExploitClass {
  const idUpper = vuln.id.toUpperCase();
  const curated = intel.curatedIntel.get(idUpper);

  // 1. Curated DoS-only override (e.g., CVE-2023-44487 HTTP/2 Rapid Reset in KEV) ALWAYS classifies as DOS_ONLY
  if (curated?.exploitClass === 'DOS_ONLY') {
    return 'DOS_ONLY';
  }

  // 2. Parse CVSS v3.x / v4.0 vector and apply hard DoS-only filter BEFORE exploitability checks
  const vec = parseCvssVector(vuln.cvssVector);
  if (isDosOnlyCvss(vec)) {
    return 'DOS_ONLY';
  }

  // 3. Curated cloud-native / K8s / runtime escape / RCE / SSRF override
  if (curated) {
    return curated.exploitClass;
  }

  // 4. Hard-suppress VEX not_affected / fixed / false_positive & dev/build/excluded packages
  if (isVulnerabilitySuppressedOrNonRuntime(vuln, pkg)) {
    return 'INFO_ONLY';
  }

  const inKev = Boolean(vuln.inKev);
  const epss = vuln.epssScore ?? 0;
  const cvss = vuln.cvssScore ?? 0;
  const cwes = vuln.cwes;
  const hasRceCwe = cwes.some((c) => RCE_CWES.has(c));
  const hasAuthCwe = cwes.some((c) => AUTH_BYPASS_CWES.has(c));
  const hasSsrfCwe = cwes.includes('CWE-918');
  const onlyDosCwes = cwes.length > 0 && cwes.every((c) => DOS_ONLY_CWES.has(c));

  if (onlyDosCwes && !hasRceCwe && !hasAuthCwe) {
    return 'DOS_ONLY';
  }

  // 5. Container Escape heuristic: local vector + scope change (v3.1 S:C or v4.0 SC:H/SI:H) on runtime/kernel pkg
  const pkgLower = (pkg?.name ?? vuln.packageName ?? '').toLowerCase();
  const isKernelOrRuntime =
    CONTAINER_RUNTIME_OR_KERNEL_PKGS.has(pkgLower) ||
    pkgLower.startsWith('linux-image') ||
    pkgLower.startsWith('linux-headers') ||
    pkgLower.includes('runc') ||
    pkgLower.includes('containerd');

  if (vec && vec.attackVector === 'L') {
    const scopeChangedHigh =
      (vec.version !== '4.0' && vec.scope === 'C' && (vec.c === 'H' || vec.i === 'H')) ||
      (vec.version === '4.0' && (vec.sc === 'H' || vec.si === 'H'));
    if (scopeChangedHigh && isKernelOrRuntime) {
      return 'CONTAINER_ESCAPE';
    }
    // Local vulnerabilities on non-runtime/non-kernel libraries do not escape containers
    return 'INFO_ONLY';
  }

  // 6. SSRF to Cloud IMDS (CWE-918)
  if (hasSsrfCwe && (!vec || vec.attackVector === 'N')) {
    const highImpact =
      !vec ||
      vec.c === 'H' ||
      vec.vc === 'H' ||
      vec.scope === 'C' ||
      vec.sc === 'H' ||
      cvss >= 7.5;
    if (highImpact && (inKev || epss >= 0.1 || cvss >= 7.5 || vuln.vexStatus === 'exploitable')) {
      return 'SSRF_IMDS';
    }
  }

  // 7. Network Auth / Authz Bypass
  if (hasAuthCwe && (!vec || vec.attackVector === 'N')) {
    const highImpact =
      !vec ||
      vec.c === 'H' ||
      vec.i === 'H' ||
      vec.vc === 'H' ||
      vec.vi === 'H' ||
      cvss >= 8.5;
    if (highImpact && (inKev || epss >= 0.1 || cvss >= 8.5 || vuln.vexStatus === 'exploitable')) {
      return 'AUTH_BYPASS';
    }
  }

  // 8. Remote Code Execution (RCE)
  if (vuln.vexStatus === 'exploitable') {
    return 'REMOTE_RCE';
  }

  if (vec) {
    const isNetwork = vec.attackVector === 'N';
    const highConfInt =
      vec.version === '4.0'
        ? (vec.vc === 'H' && vec.vi === 'H') || (vec.sc === 'H' && vec.si === 'H')
        : vec.version === '2.0'
          ? vec.c === 'C' && vec.i === 'C'
          : vec.c === 'H' && vec.i === 'H';
    const lowOrNoPriv =
      vec.version === '2.0' ? true : vec.privilegesRequired === 'N' || vec.privilegesRequired === 'L';
    const noUserInteraction =
      vec.version === '2.0' ? true : vec.userInteraction === 'N';

    if (
      isNetwork &&
      highConfInt &&
      lowOrNoPriv &&
      noUserInteraction &&
      (hasRceCwe || inKev || epss >= 0.1 || cvss >= 9.0) &&
      (inKev || epss >= 0.05 || cvss >= 9.0)
    ) {
      return 'REMOTE_RCE';
    }
  } else {
    // Fallback when scanner/SBOM omitted CVSS vector string
    if (
      (inKev || cvss >= 9.5) &&
      !onlyDosCwes &&
      (cwes.length === 0 || hasRceCwe)
    ) {
      return 'REMOTE_RCE';
    }
  }

  return 'INFO_ONLY';
}

/**
 * Returns `true` iff this vulnerability should materialize an active Plane-A `:ATTACK` edge.
 */
export function isActionableAttackCve(
  vuln: NormalizedVulnerability,
  pkg?: NormalizedPackage
): boolean {
  if (isVulnerabilitySuppressedOrNonRuntime(vuln, pkg)) return false;
  const cls = vuln.exploitClass ?? 'INFO_ONLY';
  return (
    cls === 'REMOTE_RCE' ||
    cls === 'AUTH_BYPASS' ||
    cls === 'CONTAINER_ESCAPE' ||
    cls === 'K8S_CLUSTER_NET_RCE' ||
    cls === 'SSRF_IMDS'
  );
}

/**
 * End-to-end offline enrichment & classification pipeline:
 * 1. Matches offline OSV.dev advisories against SBOM packages (essential for SPDX 2.3 & vuln-free CycloneDX).
 * 2. Applies OpenVEX & CycloneDX VEX overlays across all scans.
 * 3. Merges genuine embedded CISA KEV + user-supplied KEV + FIRST EPSS + curated cloud-native intel.
 * 4. Runs the deterministic 5-class exploitability classifier on every vulnerability.
 */
export function enrichAndClassifyVulnerabilities(
  bundle: SupplyChainBundle,
  offlineIntel: OfflineIntelCatalog = DEFAULT_OFFLINE_INTEL
): SupplyChainBundle {
  // 1. Offline OSV matching for scans when OSV advisories are provided
  if (bundle.osvAdvisories.length > 0) {
    for (const scan of bundle.scans) {
      const existingKeys = new Set(
        scan.vulnerabilities.map((v) => `${v.id.toUpperCase()}|${v.packageKey}`)
      );
      const osvHits = matchOsvAdvisories(scan.packages, bundle.osvAdvisories, 'osv-offline');
      for (const hit of osvHits) {
        const k = `${hit.id.toUpperCase()}|${hit.packageKey}`;
        if (!existingKeys.has(k)) {
          existingKeys.add(k);
          scan.vulnerabilities.push(hit);
        }
      }
    }
  }

  // 2. Apply VEX overlays (OpenVEX v0.2.0 + CycloneDX VEX)
  applyVexOverlays(bundle);

  // 3. Merge genuine offline KEV + user-supplied KEV + EPSS + curated intel + classify
  for (const scan of bundle.scans) {
    const pkgByKey = new Map<string, NormalizedPackage>();
    for (const p of scan.packages) pkgByKey.set(p.id, p);

    for (const vuln of scan.vulnerabilities) {
      const idUpper = vuln.id.toUpperCase();
      const allIds = [idUpper, ...vuln.aliases.map((a) => a.toUpperCase())];

      // Genuine CISA KEV membership (user KEV unioned with genuine CC0-1.0 offline KEV)
      const inKev = allIds.some(
        (id) => bundle.kevIds.has(id) || offlineIntel.kevIds.has(id)
      );
      const kevRansomware = allIds.some(
        (id) => bundle.kevRansomwareIds.has(id) || offlineIntel.kevRansomwareIds.has(id)
      );
      vuln.inKev = inKev;
      vuln.kevRansomware = kevRansomware;

      // Backfill missing CWEs from user KEV or curated cloud-native table
      const curated = offlineIntel.curatedIntel.get(idUpper);
      if (vuln.cwes.length === 0) {
        const kevCwes = bundle.kevCwes.get(idUpper);
        if (kevCwes && kevCwes.length > 0) {
          vuln.cwes = [...kevCwes];
        } else if (curated && curated.cwes.length > 0) {
          vuln.cwes = [...curated.cwes];
        }
      }

      // Backfill missing CVSS score from curated catalog if scanner omitted score
      if (vuln.cvssScore === undefined && curated) {
        vuln.cvssScore = curated.defaultCvss;
      }

      // Backfill EPSS from user-supplied EPSS CSV map
      if (vuln.epssScore === undefined) {
        for (const id of allIds) {
          const ep = bundle.epssMap.get(id);
          if (ep) {
            vuln.epssScore = ep.epss;
            vuln.epssPercentile = ep.percentile;
            break;
          }
        }
      }

      const pkg = pkgByKey.get(vuln.packageKey);
      vuln.exploitClass = classifyVulnerability(vuln, pkg, offlineIntel);

      // Default reachability annotation for Plane-B inventory
      if (!vuln.reachability) {
        if (vuln.vexStatus === 'not_affected' || vuln.vexStatus === 'false_positive') {
          vuln.reachability = 'UNREACHABLE';
        } else if (vuln.vexStatus === 'exploitable') {
          vuln.reachability = 'STATIC_CALLGRAPH';
        } else if (pkg && (pkg.runtimeScope === 'dev' || pkg.runtimeScope === 'build' || pkg.runtimeScope === 'excluded')) {
          vuln.reachability = 'UNREACHABLE';
        } else {
          vuln.reachability = 'PACKAGE_PRESENT';
        }
      }
    }
  }

  return bundle;
}
