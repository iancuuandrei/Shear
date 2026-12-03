import type { NormalizedPackage, NormalizedVulnerability, Severity } from '../model/types.js';
import { normalizePurl } from '../parser/imageRef.js';

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;

function asRec(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStr(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

const PURL_TYPE_TO_OSV_ECOSYSTEM: Record<string, string> = {
  npm: 'npm',
  pypi: 'PyPI',
  golang: 'Go',
  maven: 'Maven',
  cargo: 'crates.io',
  apk: 'Alpine',
  deb: 'Debian',
  rpm: 'Red Hat',
  nuget: 'NuGet',
  gem: 'RubyGems',
  composer: 'Packagist',
  pub: 'Pub',
  hex: 'Hex',
};

export function mapPurlEcosystemToOsv(purlType: string): string {
  return PURL_TYPE_TO_OSV_ECOSYSTEM[purlType.toLowerCase()] ?? purlType;
}

function normalizeOsvEcosystem(eco: string): string {
  // Strip distro release suffix e.g. "Debian:12", "Alpine:v3.19", "Ubuntu:22.04"
  const base = eco.split(':')[0].trim().toLowerCase();
  if (base === 'alpine') return 'alpine';
  if (base === 'debian' || base === 'ubuntu') return base;
  if (base === 'pypi') return 'pypi';
  if (base === 'go' || base === 'golang') return 'go';
  if (base === 'maven') return 'maven';
  if (base === 'npm') return 'npm';
  if (base === 'crates.io' || base === 'cargo') return 'crates.io';
  if (base === 'nuget') return 'nuget';
  if (base === 'rubygems' || base === 'gem') return 'rubygems';
  if (base === 'packagist' || base === 'composer') return 'packagist';
  return base;
}

function normalizeOsvPkgName(ecosystem: string, name: string): string {
  const eco = normalizeOsvEcosystem(ecosystem);
  const trimmed = name.trim();
  if (eco === 'pypi') return trimmed.toLowerCase().replace(/[-_.]+/g, '-');
  if (eco === 'npm' || eco === 'alpine' || eco === 'debian' || eco === 'ubuntu' || eco === 'crates.io' || eco === 'nuget') {
    return trimmed.toLowerCase();
  }
  return trimmed;
}

interface ParsedSemver {
  nums: number[];
  prerelease: string[];
}

function parseSemverLoose(raw: string): ParsedSemver | null {
  let s = raw.trim();
  if (!s) return null;
  // Strip leading 'v' or 'V'
  if (s.startsWith('v') || s.startsWith('V')) s = s.slice(1);
  // Strip build metadata `+...`
  const plusIdx = s.indexOf('+');
  if (plusIdx >= 0) s = s.slice(0, plusIdx);

  const dashIdx = s.indexOf('-');
  const core = dashIdx >= 0 ? s.slice(0, dashIdx) : s;
  const pre = dashIdx >= 0 ? s.slice(dashIdx + 1) : '';

  const parts = core.split('.');
  if (parts.length === 0 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    nums.push(Number(p));
  }
  while (nums.length < 3) nums.push(0);

  return {
    nums,
    prerelease: pre ? pre.split('.').filter(Boolean) : [],
  };
}

/**
 * SemVer 2.0.0 compliant comparator (pure TS).
 * Returns -1 if a < b, 0 if a == b, 1 if a > b.
 */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemverLoose(a);
  const pb = parseSemverLoose(b);
  if (!pa || !pb) return compareNaturalVersion(a, b);

  const maxLen = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < maxLen; i++) {
    const na = pa.nums[i] ?? 0;
    const nb = pb.nums[i] ?? 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }

  // SemVer §11: release version has higher precedence than pre-release
  const aHasPre = pa.prerelease.length > 0;
  const bHasPre = pb.prerelease.length > 0;
  if (!aHasPre && !bHasPre) return 0;
  if (!aHasPre && bHasPre) return 1;
  if (aHasPre && !bHasPre) return -1;

  const minPre = Math.min(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < minPre; i++) {
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === ib) continue;
    const aNum = /^\d+$/.test(ia);
    const bNum = /^\d+$/.test(ib);
    if (aNum && bNum) return Number(ia) < Number(ib) ? -1 : 1;
    if (aNum && !bNum) return -1;
    if (!aNum && bNum) return 1;
    return ia < ib ? -1 : 1;
  }
  if (pa.prerelease.length !== pb.prerelease.length) {
    return pa.prerelease.length < pb.prerelease.length ? -1 : 1;
  }
  return 0;
}

const KNOWN_OSV_ECOSYSTEMS = new Set([
  'npm',
  'pypi',
  'go',
  'maven',
  'crates.io',
  'alpine',
  'debian',
  'ubuntu',
  'red hat',
  'redhat',
  'nuget',
  'rubygems',
  'packagist',
  'pub',
  'hex',
]);

export interface ParsedPep440Version {
  epoch: number;
  release: number[];
  pre: { rank: 0 | 1 | 2; num: number } | null;
  post: number | null;
  dev: number | null;
  local: Array<number | string>;
}

const PEP440_RE =
  /^[vV]?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|a|b|c|rc)[-_.]?(\d+)?)?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d+)?))?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/i;

/**
 * Parses a PyPI version string strictly according to PEP 440 (`[N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local]`).
 * Returns `null` if the string is not a valid PEP 440 version.
 */
export function parsePep440Version(raw: string): ParsedPep440Version | null {
  const s = raw.trim();
  if (!s) return null;
  const m = PEP440_RE.exec(s);
  if (!m) return null;

  const epoch = m[1] ? Number(m[1]) : 0;
  const release = m[2].split('.').map((p) => Number(p));
  // Normalize trailing zeros so `1.0 == 1.0.0`
  while (release.length > 1 && release[release.length - 1] === 0) {
    release.pop();
  }

  let pre: ParsedPep440Version['pre'] = null;
  if (m[3]) {
    const preL = m[3].toLowerCase();
    const rank: 0 | 1 | 2 =
      preL === 'a' || preL === 'alpha' ? 0 : preL === 'b' || preL === 'beta' ? 1 : 2;
    pre = { rank, num: m[4] ? Number(m[4]) : 0 };
  }

  let post: number | null = null;
  if (m[5] !== undefined) {
    post = Number(m[5]);
  } else if (m[6]) {
    post = m[7] ? Number(m[7]) : 0;
  }

  let dev: number | null = null;
  if (m[8]) {
    dev = m[9] ? Number(m[9]) : 0;
  }

  const local: Array<number | string> = [];
  if (m[10]) {
    for (const seg of m[10].toLowerCase().split(/[-_.]+/)) {
      if (!seg) continue;
      local.push(/^\d+$/.test(seg) ? Number(seg) : seg);
    }
  }

  return { epoch, release, pre, post, dev, local };
}

function comparePep440Parsed(pa: ParsedPep440Version, pb: ParsedPep440Version): number {
  if (pa.epoch !== pb.epoch) return pa.epoch < pb.epoch ? -1 : 1;

  const maxRel = Math.max(pa.release.length, pb.release.length);
  for (let i = 0; i < maxRel; i++) {
    const na = pa.release[i] ?? 0;
    const nb = pb.release[i] ?? 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }

  // PEP 440 canonical ordering tuple (matching Python packaging.version._cmpkey):
  // - Pure dev release (`1.0.devN`) sorts BEFORE all pre-releases (`1.0a0.dev0`)
  // - Pre-releases (`a < b < rc`) sort BEFORE final (`1.0`)
  // - Post releases (`1.0.postN`) sort AFTER final (`1.0`), with `1.0.postN.devM < 1.0.postN`
  const preKey = (p: ParsedPep440Version): [number, number] => {
    if (p.pre === null && p.post === null && p.dev !== null) return [-Infinity, 0];
    if (p.pre === null) return [Infinity, 0];
    return [p.pre.rank, p.pre.num];
  };
  const [paPre0, paPre1] = preKey(pa);
  const [pbPre0, pbPre1] = preKey(pb);
  if (paPre0 !== pbPre0) return paPre0 < pbPre0 ? -1 : 1;
  if (paPre1 !== pbPre1) return paPre1 < pbPre1 ? -1 : 1;

  const paPost = pa.post === null ? -Infinity : pa.post;
  const pbPost = pb.post === null ? -Infinity : pb.post;
  if (paPost !== pbPost) return paPost < pbPost ? -1 : 1;

  const paDev = pa.dev === null ? Infinity : pa.dev;
  const pbDev = pb.dev === null ? Infinity : pb.dev;
  if (paDev !== pbDev) return paDev < pbDev ? -1 : 1;

  // Local version segments (`1.0+abc > 1.0`; numeric segments > string segments per PEP 440)
  const aHasLoc = pa.local.length > 0;
  const bHasLoc = pb.local.length > 0;
  if (!aHasLoc && !bHasLoc) return 0;
  if (!aHasLoc && bHasLoc) return -1;
  if (aHasLoc && !bHasLoc) return 1;

  const minLoc = Math.min(pa.local.length, pb.local.length);
  for (let i = 0; i < minLoc; i++) {
    const la = pa.local[i];
    const lb = pb.local[i];
    const aNum = typeof la === 'number';
    const bNum = typeof lb === 'number';
    if (aNum && bNum) {
      if (la !== lb) return la < lb ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? 1 : -1;
    } else if (la !== lb) {
      return la < lb ? -1 : 1;
    }
  }
  if (pa.local.length !== pb.local.length) {
    return pa.local.length < pb.local.length ? -1 : 1;
  }
  return 0;
}

/**
 * PEP 440 compliant PyPI version comparator.
 * Returns -1 if a < b, 0 if a == b, 1 if a > b.
 */
export function comparePep440Version(a: string, b: string): number {
  const pa = parsePep440Version(a);
  const pb = parsePep440Version(b);
  if (!pa || !pb) return compareNaturalVersion(a, b);
  return comparePep440Parsed(pa, pb);
}

function dpkgCharOrder(code: number | undefined): number {
  // Debian Policy §5.6.12: `~` sorts before everything including end-of-string;
  // then end-of-string; then ASCII letters; then all other non-digit chars in ASCII order.
  if (code === 126) return -2; // '~'
  if (code === undefined) return -1;
  if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) return code;
  return code + 256;
}

function isAsciiDigitCode(code: number): boolean {
  return code >= 48 && code <= 57;
}

function compareDpkgFragment(a: string, b: string): number {
  let ia = 0;
  let ib = 0;
  const la = a.length;
  const lb = b.length;

  while (ia < la || ib < lb) {
    // 1. Compare non-digit prefix
    while (
      (ia < la && !isAsciiDigitCode(a.charCodeAt(ia))) ||
      (ib < lb && !isAsciiDigitCode(b.charCodeAt(ib)))
    ) {
      const ca = ia < la && !isAsciiDigitCode(a.charCodeAt(ia)) ? a.charCodeAt(ia) : undefined;
      const cb = ib < lb && !isAsciiDigitCode(b.charCodeAt(ib)) ? b.charCodeAt(ib) : undefined;
      const oa = dpkgCharOrder(ca);
      const ob = dpkgCharOrder(cb);
      if (oa !== ob) return oa < ob ? -1 : 1;
      if (ca !== undefined) ia++;
      if (cb !== undefined) ib++;
    }

    // 2. Compare numeric prefix (skip leading zeros, compare magnitude accurately)
    while (ia < la && a.charCodeAt(ia) === 48) ia++;
    while (ib < lb && b.charCodeAt(ib) === 48) ib++;
    let daEnd = ia;
    while (daEnd < la && isAsciiDigitCode(a.charCodeAt(daEnd))) daEnd++;
    let dbEnd = ib;
    while (dbEnd < lb && isAsciiDigitCode(b.charCodeAt(dbEnd))) dbEnd++;

    const lenA = daEnd - ia;
    const lenB = dbEnd - ib;
    if (lenA !== lenB) return lenA < lenB ? -1 : 1;
    for (let k = 0; k < lenA; k++) {
      const ca = a.charCodeAt(ia + k);
      const cb = b.charCodeAt(ib + k);
      if (ca !== cb) return ca < cb ? -1 : 1;
    }
    ia = daEnd;
    ib = dbEnd;
  }
  return 0;
}

const DPKG_VERSION_RE = /^(?:(\d+):)?([0-9][0-9A-Za-z.+:~-]*)$/;

function splitDpkgVersion(v: string): { epoch: number; upstream: string; revision: string } | null {
  const s = v.trim();
  if (!s) return null;
  const m = DPKG_VERSION_RE.exec(s);
  if (!m) return null;
  const epoch = m[1] ? Number(m[1]) : 0;
  const rest = m[2];
  const lastDash = rest.lastIndexOf('-');
  if (lastDash >= 0) {
    return { epoch, upstream: rest.slice(0, lastDash), revision: rest.slice(lastDash + 1) };
  }
  return { epoch, upstream: rest, revision: '' };
}

/**
 * Debian Policy §5.6.12 `dpkg --compare-versions` compliant comparator.
 * Returns -1 if a < b, 0 if a == b, 1 if a > b.
 */
export function compareDpkgVersion(a: string, b: string): number {
  const pa = splitDpkgVersion(a);
  const pb = splitDpkgVersion(b);
  if (!pa || !pb) return compareNaturalVersion(a, b);
  if (pa.epoch !== pb.epoch) return pa.epoch < pb.epoch ? -1 : 1;
  const up = compareDpkgFragment(pa.upstream, pb.upstream);
  if (up !== 0) return up;
  return compareDpkgFragment(pa.revision, pb.revision);
}

/**
 * Alphanumeric natural version comparator handling Alpine epochs (`1:2.3-r0`),
 * tilde pre-releases (`~deb12u1`), and numeric segments.
 */
export function compareNaturalVersion(a: string, b: string): number {
  const splitEpoch = (v: string): [number, string] => {
    const m = /^(\d+):(.*)$/.exec(v.trim());
    return m ? [Number(m[1]), m[2]] : [0, v.trim()];
  };
  const [ea, ra] = splitEpoch(a);
  const [eb, rb] = splitEpoch(b);
  if (ea !== eb) return ea < eb ? -1 : 1;

  const tokenize = (s: string) => s.match(/~|\d+|[a-zA-Z]+|[^a-zA-Z0-9~]+/g) ?? [];
  const ta = tokenize(ra);
  const tb = tokenize(rb);
  const max = Math.max(ta.length, tb.length);

  for (let i = 0; i < max; i++) {
    const sa = ta[i];
    const sb = tb[i];
    if (sa === sb) continue;
    // Debian tilde sorts BEFORE end-of-string / anything else
    if (sa === '~') return -1;
    if (sb === '~') return 1;
    if (sa === undefined) return -1;
    if (sb === undefined) return 1;
    const aNum = /^\d+$/.test(sa);
    const bNum = /^\d+$/.test(sb);
    if (aNum && bNum) {
      const na = Number(sa);
      const nb = Number(sb);
      if (na !== nb) return na < nb ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? 1 : -1;
    } else if (sa !== sb) {
      return sa < sb ? -1 : 1;
    }
  }
  return 0;
}

export function compareEcosystemVersion(ecosystem: string, a: string, b: string): number {
  const eco = normalizeOsvEcosystem(ecosystem);
  if (eco === 'pypi') {
    return comparePep440Version(a, b);
  }
  if (eco === 'debian' || eco === 'ubuntu') {
    return compareDpkgVersion(a, b);
  }
  if (eco === 'npm' || eco === 'go' || eco === 'crates.io' || eco === 'nuget') {
    return compareSemver(a, b);
  }
  if (eco === 'alpine') {
    return compareNaturalVersion(a, b);
  }
  // Default (Maven, Red Hat, RubyGems, Packagist, etc.): SemVer if both parse cleanly, else natural
  return compareSemver(a, b);
}

/** Alias preserving plural naming (`compareEcosystemVersions`). */
export const compareEcosystemVersions = compareEcosystemVersion;

export type OsvVersionEvalStatus = 'affected' | 'not_affected' | 'unknown';

export interface OsvVersionEvalResult {
  affected: boolean;
  status: OsvVersionEvalStatus;
  unevaluated: boolean;
  reason?: string;
  fixedVersions: string[];
}

function isVersionParseableForRange(
  rangeType: string,
  ecosystem: string,
  version: string
): { ok: boolean; reason?: string } {
  const v = version.trim();
  if (!v) return { ok: false, reason: 'empty_version' };
  if (v === '0' || v === '*') return { ok: true };
  if (rangeType === 'SEMVER') {
    return parseSemverLoose(v) !== null
      ? { ok: true }
      : { ok: false, reason: `unparseable_semver:${v}` };
  }
  const eco = normalizeOsvEcosystem(ecosystem);
  if (!eco || !KNOWN_OSV_ECOSYSTEMS.has(eco)) {
    return { ok: false, reason: `unsupported_ecosystem:${ecosystem || 'empty'}` };
  }
  if (eco === 'pypi') {
    return parsePep440Version(v) !== null
      ? { ok: true }
      : { ok: false, reason: `unparseable_pep440:${v}` };
  }
  if (eco === 'debian' || eco === 'ubuntu') {
    return splitDpkgVersion(v) !== null
      ? { ok: true }
      : { ok: false, reason: `unparseable_dpkg:${v}` };
  }
  if (eco === 'npm' || eco === 'go' || eco === 'crates.io' || eco === 'nuget') {
    return parseSemverLoose(v) !== null
      ? { ok: true }
      : { ok: false, reason: `unparseable_semver:${v}` };
  }
  // Other known ecosystems (Maven, Alpine, Red Hat, RubyGems, Packagist, Pub, Hex):
  // require at least one ASCII digit so garbage strings never masquerade as valid versions
  return /\d/.test(v)
    ? { ok: true }
    : { ok: false, reason: `unparseable_version:${v}` };
}

/**
 * Evaluates a single OSV `affected[]` block against an installed package version.
 * Supports `versions[]` exact match AND `ranges[]` (`SEMVER` / `ECOSYSTEM`) event intervals.
 * For unsupported range types (e.g., `GIT` without a commit graph), unknown ecosystems, or
 * unparseable versions, returns explicit `status: 'unknown', unevaluated: true` rather than
 * silently returning a false-negative `not_affected`.
 */
export function isVersionAffectedByOsv(
  ecosystem: string,
  installedVersion: string,
  affectedEntry: Record<string, unknown>
): OsvVersionEvalResult {
  const cleanVer = installedVersion.trim();
  if (!cleanVer) {
    return {
      affected: false,
      status: 'unknown',
      unevaluated: true,
      reason: 'missing_installed_version',
      fixedVersions: [],
    };
  }

  const fixedVersions: string[] = [];
  let affected = false;
  let evaluatedSupportedRanges = 0;
  let parseFailureCount = 0;
  const unevaluatedReasons: string[] = [];

  const rangesRaw = asArr(affectedEntry.ranges);
  const versionsRaw = asArr(affectedEntry.versions);

  // 1. Collect all `fixed` versions and check `ranges[]`
  for (const rangeRaw of rangesRaw) {
    const range = asRec(rangeRaw);
    if (!range) continue;
    const rType = asStr(range.type).toUpperCase();
    if (rType !== 'SEMVER' && rType !== 'ECOSYSTEM') {
      unevaluatedReasons.push(`unsupported_range_type:${rType || 'UNKNOWN'}`);
      continue;
    }

    const installedCheck = isVersionParseableForRange(rType, ecosystem, cleanVer);
    if (!installedCheck.ok) {
      parseFailureCount++;
      unevaluatedReasons.push(installedCheck.reason ?? 'unparseable_installed_version');
      continue;
    }

    const events = asArr(range.events).map(asRec).filter((e): e is Record<string, unknown> => Boolean(e));
    if (events.length === 0) {
      unevaluatedReasons.push('empty_range_events');
      continue;
    }

    // Pre-validate event boundary versions so unparseable range bounds produce explicit `unknown`
    let rangeParseError: string | undefined;
    for (const ev of events) {
      for (const boundField of ['introduced', 'fixed', 'last_affected', 'limit'] as const) {
        const val = ev[boundField];
        if (typeof val === 'string') {
          const chk = isVersionParseableForRange(rType, ecosystem, val);
          if (!chk.ok) {
            rangeParseError = chk.reason ?? `unparseable_${boundField}:${val}`;
            break;
          }
        }
      }
      if (rangeParseError) break;
    }
    if (rangeParseError) {
      parseFailureCount++;
      unevaluatedReasons.push(rangeParseError);
      continue;
    }

    evaluatedSupportedRanges++;
    const cmp = (x: string, y: string) =>
      rType === 'SEMVER' ? compareSemver(x, y) : compareEcosystemVersion(ecosystem, x, y);

    let activeIntro: string | null = null;
    let rangeHit = false;

    for (const ev of events) {
      if (typeof ev.introduced === 'string') {
        activeIntro = ev.introduced.trim();
        // Start of a new open interval
        if (activeIntro === '0' || cmp(cleanVer, activeIntro) >= 0) {
          rangeHit = true;
        } else {
          rangeHit = false;
        }
      } else if (typeof ev.fixed === 'string') {
        const fixVer = ev.fixed.trim();
        if (fixVer) fixedVersions.push(fixVer);
        if (rangeHit && cmp(cleanVer, fixVer) < 0) {
          affected = true;
        }
        rangeHit = false;
        activeIntro = null;
      } else if (typeof ev.last_affected === 'string') {
        const lastAff = ev.last_affected.trim();
        if (rangeHit && cmp(cleanVer, lastAff) <= 0) {
          affected = true;
        }
        rangeHit = false;
        activeIntro = null;
      } else if (typeof ev.limit === 'string') {
        const lim = ev.limit.trim();
        if (lim === '*') {
          if (rangeHit) affected = true;
        } else if (rangeHit && cmp(cleanVer, lim) < 0) {
          affected = true;
        }
        rangeHit = false;
        activeIntro = null;
      }
    }

    // Unclosed interval (`introduced` with no `fixed`/`last_affected`/`limit`) -> zero-day / unpatched!
    if (rangeHit && activeIntro !== null) {
      affected = true;
    }
  }

  // 2. Exact `versions[]` list check (including PEP 440 normalized equality for PyPI)
  const normEco = normalizeOsvEcosystem(ecosystem);
  const installedPep440 = normEco === 'pypi' ? parsePep440Version(cleanVer) : null;
  if (!affected && versionsRaw.length > 0) {
    for (const vRaw of versionsRaw) {
      const candidate = asStr(vRaw);
      if (!candidate) continue;
      if (candidate === cleanVer) {
        affected = true;
        break;
      }
      if (installedPep440) {
        const candPep = parsePep440Version(candidate);
        if (candPep && comparePep440Parsed(installedPep440, candPep) === 0) {
          affected = true;
          break;
        }
      }
    }
  }

  // Keep only fixes strictly newer than installedVersion (deduplicated)
  const validFixes = [...new Set(fixedVersions)].filter((f) => {
    try {
      return compareEcosystemVersion(ecosystem, f, cleanVer) > 0;
    } catch {
      return true;
    }
  });

  if (affected) {
    return {
      affected: true,
      status: 'affected',
      unevaluated: false,
      fixedVersions: validFixes,
    };
  }

  // If no supported range/version list was cleanly evaluated, OR any supported range failed parsing
  // due to unknown ecosystem / unparseable version, return explicit `unknown` instead of false-negative `not_affected`!
  const hasEvaluatedVersionsList = versionsRaw.length > 0 && parseFailureCount === 0;
  if (
    parseFailureCount > 0 ||
    (evaluatedSupportedRanges === 0 && !hasEvaluatedVersionsList)
  ) {
    const reason =
      unevaluatedReasons.length > 0
        ? [...new Set(unevaluatedReasons)].join('; ')
        : 'no_evaluable_ranges_or_versions';
    return {
      affected: false,
      status: 'unknown',
      unevaluated: true,
      reason,
      fixedVersions: validFixes,
    };
  }

  return {
    affected: false,
    status: 'not_affected',
    unevaluated: false,
    fixedVersions: validFixes,
  };
}

function mapOsvSeverity(raw: unknown): Severity {
  const s = String(raw ?? '').trim().toUpperCase();
  if (s === 'CRITICAL') return 'CRITICAL';
  if (s === 'HIGH') return 'HIGH';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'MEDIUM';
  return 'LOW';
}

function extractOsvCvss(adv: Record<string, unknown>): { vector?: string; score?: number } {
  let bestVer = -1;
  let vector: string | undefined;
  for (const sRaw of asArr(adv.severity)) {
    const s = asRec(sRaw);
    const typ = asStr(s?.type).toUpperCase();
    const sc = asStr(s?.score);
    if (!sc) continue;
    const ver = typ === 'CVSS_V4' ? 4 : typ === 'CVSS_V3' ? 3 : typ === 'CVSS_V2' ? 2 : 0;
    if (ver > bestVer) {
      bestVer = ver;
      vector = sc;
    }
  }
  const dbSpec = asRec(adv.database_specific);
  const numScore = typeof dbSpec?.cvss_score === 'number' ? dbSpec.cvss_score : undefined;
  return { vector, score: numScore };
}

/**
 * Matches a list of SBOM NormalizedPackages against an array of offline OpenSSF OSV JSON advisories
 * in pure TypeScript (zero network calls, zero node:* imports).
 */
export function matchOsvAdvisories(
  packages: NormalizedPackage[],
  advisories: Array<Record<string, unknown>>,
  sourceFile = 'osv-offline'
): NormalizedVulnerability[] {
  if (packages.length === 0 || advisories.length === 0) return [];

  // Index packages by `(normalizedOsvEcosystem, normalizedName)` AND by versionless PURL prefix
  const byEcoName = new Map<string, NormalizedPackage[]>();
  const byVersionlessPurl = new Map<string, NormalizedPackage[]>();

  for (const pkg of packages) {
    const osvEco = normalizeOsvEcosystem(mapPurlEcosystemToOsv(pkg.ecosystem));
    const normName = normalizeOsvPkgName(osvEco, pkg.name);
    const key = `${osvEco}|${normName}`;
    const list = byEcoName.get(key);
    if (list) list.push(pkg);
    else byEcoName.set(key, [pkg]);

    // Versionless PURL index (e.g., `pkg:maven/org.apache.logging.log4j/log4j-core`)
    if (pkg.purl) {
      const atIdx = pkg.purl.lastIndexOf('@');
      const basePurl = atIdx > 0 ? pkg.purl.slice(0, atIdx) : pkg.purl;
      const pList = byVersionlessPurl.get(basePurl);
      if (pList) pList.push(pkg);
      else byVersionlessPurl.set(basePurl, [pkg]);
    }
  }

  const out: NormalizedVulnerability[] = [];
  const seenKey = new Set<string>();

  for (const adv of advisories) {
    if (adv.withdrawn) continue;
    const rawId = asStr(adv.id);
    if (!rawId) continue;

    const rawAliases = asArr(adv.aliases).map(asStr).filter(Boolean);
    const allIds = [rawId, ...rawAliases];
    const cve = allIds.find((id) => CVE_RE.test(id));
    const canonId = (cve ?? rawId).toUpperCase();
    const aliases = [...new Set(allIds.filter((a) => a.toUpperCase() !== canonId))];

    const { vector, score } = extractOsvCvss(adv);
    const dbSpec = asRec(adv.database_specific);
    const cwes = asArr(dbSpec?.cwe_ids)
      .map(asStr)
      .filter((c) => /^CWE-\d+$/i.test(c))
      .map((c) => c.toUpperCase());
    const sev = mapOsvSeverity(dbSpec?.severity);
    const summary = asStr(adv.summary) || asStr(adv.details) || undefined;

    for (const affRaw of asArr(adv.affected)) {
      const aff = asRec(affRaw);
      const pkgObj = asRec(aff?.package);
      if (!aff || !pkgObj) continue;

      const advEcoRaw = asStr(pkgObj.ecosystem);
      const advNameRaw = asStr(pkgObj.name);
      const advPurlRaw = asStr(pkgObj.purl);
      const normEco = normalizeOsvEcosystem(advEcoRaw);

      const candidates = new Set<NormalizedPackage>();
      if (advEcoRaw && advNameRaw) {
        const key = `${normEco}|${normalizeOsvPkgName(normEco, advNameRaw)}`;
        for (const p of byEcoName.get(key) ?? []) candidates.add(p);
      }
      if (advPurlRaw) {
        const normP = normalizePurl(advPurlRaw);
        const atIdx = normP.lastIndexOf('@');
        const baseP = atIdx > 0 ? normP.slice(0, atIdx) : normP;
        for (const p of byVersionlessPurl.get(baseP) ?? []) candidates.add(p);
      }

      for (const pkg of candidates) {
        const check = isVersionAffectedByOsv(advEcoRaw || pkg.ecosystem, pkg.version, aff);
        if (check.status === 'not_affected') continue;

        const dedup = `${canonId}|${pkg.id}`;
        if (seenKey.has(dedup)) continue;
        seenKey.add(dedup);

        const isUnknown = check.status === 'unknown';
        out.push({
          id: canonId,
          aliases,
          packageKey: pkg.id,
          packageName: pkg.name,
          installedVersion: pkg.version,
          fixedVersions: check.fixedVersions,
          vendorStatus: isUnknown ? 'unknown' : check.fixedVersions.length > 0 ? 'fixed' : 'affected',
          severity: sev,
          cvssScore: score,
          cvssVector: vector,
          cwes,
          vexStatus: isUnknown ? 'unknown' : 'affected',
          sourceFile,
          summary: isUnknown
            ? `${summary ? `${summary} ` : ''}[unevaluated_osv_range: ${check.reason ?? 'unknown'}]`
            : summary,
        });
      }
    }
  }

  return out;
}
