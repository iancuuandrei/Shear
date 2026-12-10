import type { CanonicalImageRef } from '../model/types.js';

const RUNTIME_SCHEME_RE = /^(?:docker-pullable|docker|containerd|cri-o|oci):\/\//i;
const DIGEST_SUFFIX_RE = /@((?:sha256|sha512):[a-fA-F0-9]{64,128})$/;

const DOCKER_HUB_ALIASES = new Set([
  'docker.io',
  'index.docker.io',
  'registry-1.docker.io',
  'registry.hub.docker.com',
]);

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function finalizeImageRef(
  raw: string,
  registry: string,
  repository: string,
  tag: string | undefined,
  digest: string | undefined
): CanonicalImageRef {
  let cleanRegistry = registry.trim().toLowerCase();
  let cleanRepo = repository.trim().replace(/^\/+|\/+$/g, '').toLowerCase();

  if (!cleanRegistry || DOCKER_HUB_ALIASES.has(cleanRegistry)) {
    cleanRegistry = 'docker.io';
  }
  if (cleanRegistry === 'docker.io' && cleanRepo && !cleanRepo.includes('/')) {
    cleanRepo = `library/${cleanRepo}`;
  }

  const cleanDigest = digest ? digest.trim().toLowerCase() : undefined;
  let cleanTag = tag !== undefined && tag !== '' ? tag.trim() : undefined;
  // Default tag rule: omit tag on digest-only refs (nginx@sha256:... does NOT imply :latest)
  if (!cleanTag && !cleanDigest) {
    cleanTag = 'latest';
  }

  const repoKey = `${cleanRegistry}/${cleanRepo}`;
  const canonicalTagKey = cleanTag ? `${repoKey}:${cleanTag}` : undefined;
  const canonicalDigestKey = cleanDigest ? `${repoKey}@${cleanDigest}` : undefined;
  const canonicalId = canonicalDigestKey ?? canonicalTagKey ?? repoKey;

  return {
    raw,
    registry: cleanRegistry,
    repository: cleanRepo,
    tag: cleanTag,
    digest: cleanDigest,
    repoKey,
    canonicalTagKey,
    canonicalDigestKey,
    canonicalId,
  };
}

/**
 * Parses an OCI Package URL (`pkg:oci/<name>@<digest>?repository_url=...&tag=...`)
 * into a canonical OCI image reference per purl-spec (`PURL-TYPES.rst#oci`).
 * Returns `null` if the input is not a `pkg:oci/` PURL.
 */
export function parseOciPurl(purl: string): CanonicalImageRef | null {
  const trimmed = purl.trim();
  if (!/^pkg:oci\//i.test(trimmed)) return null;

  // Strip optional subpath `#...`
  const hashIdx = trimmed.indexOf('#');
  const withoutSubpath = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;

  // Split query qualifiers `?k=v&...`
  const qIdx = withoutSubpath.indexOf('?');
  const mainPart = qIdx >= 0 ? withoutSubpath.slice(0, qIdx) : withoutSubpath;
  const queryPart = qIdx >= 0 ? withoutSubpath.slice(qIdx + 1) : '';

  const qualifiers = new Map<string, string>();
  if (queryPart) {
    for (const pair of queryPart.split('&')) {
      if (!pair) continue;
      const eq = pair.indexOf('=');
      if (eq < 0) continue;
      const k = safeDecodeURIComponent(pair.slice(0, eq)).toLowerCase();
      const v = safeDecodeURIComponent(pair.slice(eq + 1));
      qualifiers.set(k, v);
    }
  }

  // Extract <name> and optional @<version> from `pkg:oci/<name>@<version>`
  const body = mainPart.slice('pkg:oci/'.length);
  const atIdx = body.indexOf('@');
  const rawName = safeDecodeURIComponent(atIdx >= 0 ? body.slice(0, atIdx) : body).replace(/^\/+|\/+$/g, '');
  const rawVersion = atIdx >= 0 ? safeDecodeURIComponent(body.slice(atIdx + 1)) : '';

  let digest: string | undefined;
  let tag = qualifiers.get('tag');
  if (rawVersion) {
    if (/^(?:sha256|sha512):[a-fA-F0-9]{64,128}$/i.test(rawVersion)) {
      digest = rawVersion.toLowerCase();
    } else if (!tag) {
      tag = rawVersion;
    }
  }

  const repoUrl = qualifiers.get('repository_url')?.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  let reconstructed = rawName;
  if (repoUrl) {
    // Some producers omit the trailing image name from repository_url, while others include it.
    const lastSeg = repoUrl.split('/').pop()?.toLowerCase();
    if (rawName && lastSeg !== rawName.toLowerCase() && !rawName.includes('/')) {
      reconstructed = `${repoUrl}/${rawName}`;
    } else {
      reconstructed = repoUrl;
    }
  }

  if (tag) reconstructed += `:${tag}`;
  if (digest) reconstructed += `@${digest}`;

  const parsed = normalizeImageRef(reconstructed);
  return { ...parsed, raw: trimmed };
}

/**
 * Normalizes any Kubernetes container image reference, runtime `imageID`,
 * OCI registry string, or `pkg:oci/` PURL into canonical registry/repository/tag/digest keys.
 */
export function normalizeImageRef(raw: string): CanonicalImageRef {
  const trimmed = raw.trim();
  if (/^pkg:oci\//i.test(trimmed)) {
    const parsedOci = parseOciPurl(trimmed);
    if (parsedOci) return parsedOci;
  }

  let rest = trimmed.replace(RUNTIME_SCHEME_RE, '');

  // 1. Extract digest from rightmost `@sha256:...` or `@sha512:...`
  let digest: string | undefined;
  const digestMatch = DIGEST_SUFFIX_RE.exec(rest);
  if (digestMatch) {
    digest = digestMatch[1].toLowerCase();
    rest = rest.slice(0, digestMatch.index);
  }

  // 2. Extract tag ONLY if `:` appears after the last `/` (protects `localhost:5000/app`)
  let tag: string | undefined;
  const lastSlash = rest.lastIndexOf('/');
  const lastColon = rest.lastIndexOf(':');
  if (lastColon > lastSlash) {
    tag = rest.slice(lastColon + 1);
    rest = rest.slice(0, lastColon);
  }

  // 3. Split registry domain vs repository path
  const firstSlash = rest.indexOf('/');
  const firstSeg = firstSlash >= 0 ? rest.slice(0, firstSlash) : '';
  const hasExplicitRegistry =
    firstSlash !== -1 && (/[.:]/.test(firstSeg) || firstSeg.toLowerCase() === 'localhost');

  const registry = hasExplicitRegistry ? firstSeg : 'docker.io';
  const repository = hasExplicitRegistry ? rest.slice(firstSlash + 1) : rest;

  return finalizeImageRef(trimmed, registry, repository, tag, digest);
}

/**
 * Normalizes Git repository URLs across HTTPS, SSH (`git@host:org/repo.git`),
 * `ssh://`, and plain `host/org/repo` formats into lowercase `host/org/repo`.
 */
export function normalizeGitRepoUrl(raw: string): string {
  let s = raw.trim();
  if (!s) return '';

  // Strip query string / fragment
  s = s.replace(/[?#].*$/, '');

  // Handle SCP-style SSH URLs: git@github.com:Org/Repo.git -> github.com/Org/Repo.git
  const scpMatch = /^(?:[^@/\s]+@)?([a-zA-Z0-9.-]+):([^/].*)$/.exec(s);
  if (scpMatch && !/^[a-zA-Z]+:\/\//.test(s)) {
    s = `${scpMatch[1]}/${scpMatch[2]}`;
  } else {
    // Strip standard URL schemes and optional userinfo (e.g. https://token@github.com/...)
    s = s.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
    s = s.replace(/^[^@/]+@/, '');
  }

  // Normalize slashes, strip trailing .git and trailing /
  s = s.replace(/\/+/g, '/').replace(/\/+$/, '').replace(/\.git$/i, '').replace(/\/+$/, '');

  // Default bare `owner/repo` shorthand (2 segments, no dot in first segment) to github.com
  const parts = s.split('/');
  if (parts.length === 2 && !parts[0].includes('.') && !parts[0].includes(':')) {
    s = `github.com/${s}`;
  }

  return s.toLowerCase();
}

const TRANSIENT_PURL_QUALIFIERS = new Set([
  'arch',
  'distro',
  'upstream',
  'epoch',
  'repository_url',
  'download_url',
  'checksum',
  'file_name',
  'vcs_url',
]);

/**
 * Normalizes a Package URL (PURL) for canonical Plane-B deduplication and VEX matching:
 * - Lowercases scheme and ecosystem type (`pkg:<type>/...`)
 * - Lowercases namespace/name for case-insensitive ecosystems (npm, pypi, deb, apk, rpm, nuget, cargo, gem, composer)
 * - Applies PEP 503 name canonicalization for `pypi` (`[-_.]+` -> `-`)
 * - Strips transient qualifiers (or all qualifiers when `stripQualifiers` is true, default true)
 * - Handles `pkg:oci/` via `parseOciPurl()` for consistent OCI deduplication
 */
export function normalizePurl(raw: string, options?: { stripAllQualifiers?: boolean }): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';

  if (/^pkg:oci\//i.test(trimmed)) {
    const oci = parseOciPurl(trimmed);
    if (oci) {
      const name = oci.repository.split('/').pop() || oci.repository;
      const ver = oci.digest ? `@${oci.digest}` : oci.tag ? `@${oci.tag}` : '';
      return `pkg:oci/${name}${ver}?repository_url=${oci.repoKey}`;
    }
  }

  if (!trimmed.toLowerCase().startsWith('pkg:')) {
    return trimmed.toLowerCase();
  }

  const stripAll = options?.stripAllQualifiers ?? true;

  // Strip subpath `#...`
  const hashIdx = trimmed.indexOf('#');
  const noSubpath = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;

  // Split qualifiers `?k=v&...`
  const qIdx = noSubpath.indexOf('?');
  const main = qIdx >= 0 ? noSubpath.slice(0, qIdx) : noSubpath;
  const query = qIdx >= 0 ? noSubpath.slice(qIdx + 1) : '';

  const rest = main.slice(4); // after `pkg:`
  const slashIdx = rest.indexOf('/');
  if (slashIdx < 0) return `pkg:${rest.toLowerCase()}`;

  const rawType = rest.slice(0, slashIdx).toLowerCase();
  let pathAndVer = rest.slice(slashIdx + 1);

  // Separate version at last `@`
  const atIdx = pathAndVer.lastIndexOf('@');
  let pkgPath = atIdx >= 0 ? pathAndVer.slice(0, atIdx) : pathAndVer;
  const version = atIdx >= 0 ? safeDecodeURIComponent(pathAndVer.slice(atIdx + 1)) : '';

  // Decode percent-encoded namespace/name segments safely (e.g. %40scope in npm)
  const segments = pkgPath.split('/').filter(Boolean).map((seg) => safeDecodeURIComponent(seg));
  const caseInsensitiveTypes = new Set([
    'npm',
    'pypi',
    'deb',
    'apk',
    'rpm',
    'nuget',
    'cargo',
    'gem',
    'composer',
    'hex',
    'pub',
  ]);

  if (rawType === 'pypi' && segments.length > 0) {
    const last = segments.length - 1;
    segments[last] = segments[last].toLowerCase().replace(/[-_.]+/g, '-');
    for (let i = 0; i < last; i++) segments[i] = segments[i].toLowerCase();
  } else if (caseInsensitiveTypes.has(rawType)) {
    for (let i = 0; i < segments.length; i++) segments[i] = segments[i].toLowerCase();
  }

  // Re-encode `@` in npm scoped namespaces (`@scope` -> `%40scope`)
  const normalizedPath = segments
    .map((seg, idx) => (rawType === 'npm' && idx === 0 && seg.startsWith('@') ? `%40${seg.slice(1)}` : seg))
    .join('/');

  let result = `pkg:${rawType}/${normalizedPath}${version ? `@${version}` : ''}`;

  if (!stripAll && query) {
    const kept: Array<[string, string]> = [];
    for (const pair of query.split('&')) {
      const eq = pair.indexOf('=');
      if (eq < 0) continue;
      const k = safeDecodeURIComponent(pair.slice(0, eq)).toLowerCase();
      const v = safeDecodeURIComponent(pair.slice(eq + 1));
      if (!TRANSIENT_PURL_QUALIFIERS.has(k) && v) {
        kept.push([k, v]);
      }
    }
    if (kept.length > 0) {
      kept.sort((a, b) => a[0].localeCompare(b[0]));
      result += `?${kept.map(([k, v]) => `${k}=${v}`).join('&')}`;
    }
  }

  return result;
}
