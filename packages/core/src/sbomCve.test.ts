import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import type {
  RelateDriver,
  RelateQueryResult,
  SimulatedCutHints,
  WorkloadCveContext,
} from './model/types.js';
import { compileClusterGraph } from './engine/compiler.js';
import { ingestGraphToRelate, RelateAttackAnalyzer } from './cypher/engine.js';
import {
  normalizeGitRepoUrl,
  normalizeImageRef,
  normalizePurl,
  parseOciPurl,
} from './parser/imageRef.js';
import {
  parseSupplyChainInputs,
  sniffSupplyChainFormat,
} from './parser/sbomParser.js';
import {
  CURATED_CVE_INTEL,
  DEFAULT_OFFLINE_INTEL,
  OFFLINE_KEV_IDS,
  OFFLINE_KEV_META,
  OFFLINE_KEV_RANSOMWARE_IDS,
} from './data/offlineIntel.js';
import {
  classifyVulnerability,
  enrichAndClassifyVulnerabilities,
  isActionableAttackCve,
  isDosOnlyCvss,
  isVulnerabilitySuppressedOrNonRuntime,
  parseCvssVector,
  parseEpssCsv,
} from './intel/threatIntel.js';
import {
  compareSemver,
  isVersionAffectedByOsv,
  matchOsvAdvisories,
} from './intel/osvMatcher.js';
import {
  attachSupplyChainAndCves,
  matchWorkloadImagesToScans,
} from './engine/cveCompiler.js';
import {
  ingestSbomPlane,
  queryToxicReachableCves,
} from './cypher/sbomIngest.js';

const require = createRequire(import.meta.url);
const REPO_ROOT = path.resolve(process.cwd(), '..', '..');
const CORPORA_DIR = fs.existsSync(path.join(process.cwd(), 'benchmarks', 'corpora'))
  ? path.join(process.cwd(), 'benchmarks', 'corpora')
  : path.join(REPO_ROOT, 'benchmarks', 'corpora');

// Minimal self-contained in-memory @relate/relate@1.5.0 RelateDriver for core integration tests
interface NativeConn {
  query(cypher: string, params?: Record<string, unknown>): {
    columns: string[];
    rows: Record<string, unknown>[];
    consume(): { elapsedMs: number };
  };
  begin(): void;
  commit(): string | null;
  rollback(): void;
}

function createTestRelateDriver(): RelateDriver {
  const relate = require('@relate/relate') as {
    Database: { open(uri: string): { connect(): NativeConn } };
  };
  const db = relate.Database.open(':memory:');
  const conn = db.connect();

  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const res = params ? conn.query(cypher, params) : conn.query(cypher);
    const meta = res.consume();
    return { columns: res.columns, rows: res.rows, elapsedMs: meta.elapsedMs };
  };

  return {
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      const start = performance.now();
      conn.begin();
      try {
        for (const st of statements) exec(st.cypher, st.params);
        conn.commit();
      } catch (err) {
        conn.rollback();
        throw err;
      }
      return Number((performance.now() - start).toFixed(2));
    },
    async withSimulatedCuts<T>(
      cutIds: string[],
      fn: (q: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
      hints?: SimulatedCutHints
    ): Promise<T> {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      conn.begin();
      try {
        if (hints?.fromIds && hints.fromIds.length > 0) {
          exec(
            'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r',
            { fromIds: hints.fromIds, cutIds }
          );
        } else {
          exec('MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r', { cutIds });
        }
        return await fn(async (c, p) => exec(c, p));
      } finally {
        conn.rollback();
      }
    },
    async close() {
      // in-memory db cleaned up by GC
    },
  };
}

describe('Module 1: OCI / PURL / Git URL Normalization', () => {
  it('passes all 6 canonical OCI & pkg:oci normalization vectors (Blueprint Section 4.1)', () => {
    const v1 = normalizeImageRef('nginx');
    expect(v1.registry).toBe('docker.io');
    expect(v1.repository).toBe('library/nginx');
    expect(v1.tag).toBe('latest');
    expect(v1.digest).toBeUndefined();

    const v2 = normalizeImageRef('index.docker.io/library/nginx:1.25.3');
    expect(v2.registry).toBe('docker.io');
    expect(v2.repository).toBe('library/nginx');
    expect(v2.tag).toBe('1.25.3');
    expect(v2.canonicalTagKey).toBe('docker.io/library/nginx:1.25.3');

    const v3 = normalizeImageRef('localhost:5000/my-app');
    expect(v3.registry).toBe('localhost:5000');
    expect(v3.repository).toBe('my-app');
    expect(v3.tag).toBe('latest');

    const digestA = 'a'.repeat(64);
    const v4 = normalizeImageRef(`ghcr.io/Acme/API:V2@sha256:${digestA.toUpperCase()}`);
    expect(v4.registry).toBe('ghcr.io');
    expect(v4.repository).toBe('acme/api');
    expect(v4.tag).toBe('V2'); // case-preserved OCI tag
    expect(v4.digest).toBe(`sha256:${digestA}`);

    const digestB = 'b'.repeat(64);
    const v5 = normalizeImageRef(`docker-pullable://nginx@sha256:${digestB}`);
    expect(v5.registry).toBe('docker.io');
    expect(v5.repository).toBe('library/nginx');
    expect(v5.tag).toBeUndefined(); // digest-pinned does NOT invent :latest
    expect(v5.digest).toBe(`sha256:${digestB}`);

    const v6 = parseOciPurl(
      `pkg:oci/nginx@sha256%3A${digestB}?repository_url=docker.io%2Flibrary%2Fnginx&tag=1.25`
    );
    expect(v6).not.toBeNull();
    expect(v6!.registry).toBe('docker.io');
    expect(v6!.repository).toBe('library/nginx');
    expect(v6!.tag).toBe('1.25');
    expect(v6!.digest).toBe(`sha256:${digestB}`);
  });

  it('normalizes Git URLs and PURLs (PEP 503 PyPI, scoped npm, transient qualifiers)', () => {
    expect(normalizeGitRepoUrl('git@github.com:Acme/GitOps-Infra.git')).toBe('github.com/acme/gitops-infra');
    expect(normalizeGitRepoUrl('https://github.com/acme/gitops-infra/')).toBe('github.com/acme/gitops-infra');
    expect(normalizePurl('pkg:pypi/My_Package.Name@1.2.3?arch=x86_64')).toBe('pkg:pypi/my-package-name@1.2.3');
    expect(normalizePurl('pkg:deb/Debian/systemd@257.13?distro=Debian')).toBe('pkg:deb/debian/systemd@257.13');
  });
});

describe('Module 1: Genuine Offline CISA KEV & Curated Exploit Catalog (Resolution C5)', () => {
  it('embeds all genuine CC0-1.0 KEV entries without fabricating non-KEV CVEs', () => {
    const kevPath = path.join(CORPORA_DIR, 'cisa-kev', 'known_exploited_vulnerabilities.json');
    const rawKev = JSON.parse(fs.readFileSync(kevPath, 'utf8')) as {
      catalogVersion: string;
      vulnerabilities: Array<{ cveID: string; knownRansomwareCampaignUse: string }>;
    };

    expect(OFFLINE_KEV_META.catalogVersion).toBe(rawKev.catalogVersion);
    expect(OFFLINE_KEV_IDS.size).toBe(rawKev.vulnerabilities.length);
    expect(OFFLINE_KEV_IDS.size).toBeGreaterThanOrEqual(1800);

    // Non-KEV high-impact CVEs MUST NOT be fabricated into KEV!
    expect(OFFLINE_KEV_IDS.has('CVE-2025-1974')).toBe(false);
    expect(OFFLINE_KEV_IDS.has('CVE-2024-21626')).toBe(false);

    // Genuine KEV CVEs MUST be present
    for (const genuine of [
      'CVE-2021-44228',
      'CVE-2022-0185',
      'CVE-2023-44487',
      'CVE-2024-1086',
      'CVE-2025-24813',
      'CVE-2025-30066',
      'CVE-2025-30154',
      'CVE-2025-55182',
    ]) {
      expect(OFFLINE_KEV_IDS.has(genuine)).toBe(true);
    }
    expect(OFFLINE_KEV_RANSOMWARE_IDS.size).toBeGreaterThan(300);

    // Curated catalog catches non-KEV IngressNightmare & Leaky Vessels while marking HTTP/2 Rapid Reset DOS_ONLY
    expect(CURATED_CVE_INTEL.get('CVE-2025-1974')?.exploitClass).toBe('K8S_CLUSTER_NET_RCE');
    expect(CURATED_CVE_INTEL.get('CVE-2024-21626')?.exploitClass).toBe('CONTAINER_ESCAPE');
    expect(CURATED_CVE_INTEL.get('CVE-2023-44487')?.exploitClass).toBe('DOS_ONLY');
  });
});

describe('Module 1: Real Corpora Parsing (CycloneDX, SPDX, Trivy, Grype, OpenVEX, EPSS, OSV)', () => {
  it('parses all real CycloneDX/bom-examples SBOM & CISA VEX fixtures losslessly', () => {
    const cdxDir = path.join(CORPORA_DIR, 'cyclonedx-vex');
    const jsonFiles: string[] = [];
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const full = path.join(d, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.name.endsWith('.json')) jsonFiles.push(full);
      }
    };
    walk(cdxDir);
    expect(jsonFiles.length).toBeGreaterThanOrEqual(15);

    const inputs = jsonFiles.map((fp) => ({
      filename: path.relative(cdxDir, fp).replace(/\\/g, '/'),
      content: fs.readFileSync(fp, 'utf8'),
    }));

    for (const inp of inputs) {
      expect(sniffSupplyChainFormat(inp)).toBe('cyclonedx');
    }

    const bundle = parseSupplyChainInputs(inputs);
    expect(bundle.warnings).toHaveLength(0);
    // 4 real SBOM apps (cern-lhc, dropwizard, juice-shop, laravel) + bom-1/bom-2 fixtures
    expect(bundle.scans.length).toBeGreaterThanOrEqual(4);
    const totalPkgs = bundle.scans.reduce((acc, s) => acc + s.packages.length, 0);
    expect(totalPkgs).toBeGreaterThan(500);
    // CISA VEX Use Cases 1-8 emit structured VEX assertions including not_affected / fixed / affected
    expect(bundle.vexOverlays.length).toBeGreaterThanOrEqual(10);
    expect(bundle.vexOverlays.some((v) => v.status === 'not_affected')).toBe(true);
    expect(bundle.vexOverlays.some((v) => v.status === 'fixed')).toBe(true);
  });

  it('achieves 75/75 (100.0%) faithful VEX suppression on real steven1518/vex-bench corpus', () => {
    const vexBenchPath = path.join(CORPORA_DIR, 'vex-bench', 'vex_bench.jsonl');
    const records = fs
      .readFileSync(vexBenchPath, 'utf8')
      .trim()
      .split(/\r?\n/)
      .map((line) =>
        JSON.parse(line) as {
          task_id: string;
          cve_id: string;
          ground_truth: 'exploitable' | 'not_exploitable';
          ground_truth_category: string;
          metadata: { language: string };
        }
      );

    expect(records).toHaveLength(75);

    // Construct a real CycloneDX v1.6 SBOM + VEX overlay directly from the 75 labeled records
    const components = records.map((r) => {
      const eco = r.metadata.language === 'java' ? 'maven' : r.metadata.language === 'python' ? 'pypi' : 'golang';
      const purl = `pkg:${eco}/vexbench/${r.task_id.toLowerCase()}@1.0.0`;
      return {
        type: 'library',
        'bom-ref': purl,
        name: r.task_id.toLowerCase(),
        version: '1.0.0',
        purl,
      };
    });

    const sbomInput = {
      filename: 'vex-bench-sbom.cdx.json',
      content: JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        metadata: {
          component: {
            type: 'container',
            'bom-ref': 'root-vex-bench',
            name: 'ghcr.io/kubecut/vex-bench:v1',
          },
        },
        components,
        vulnerabilities: records.map((r, idx) => ({
          id: r.cve_id,
          ratings: [{ method: 'CVSSv31', score: 9.8, severity: 'critical', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
          cwes: [502],
          affects: [{ ref: components[idx]['bom-ref'] }],
        })),
      }),
    };

    const vexOverlayInput = {
      filename: 'vex-bench-overlay.cdx.json',
      content: JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        metadata: {
          component: {
            type: 'container',
            'bom-ref': 'root-vex-bench',
            name: 'ghcr.io/kubecut/vex-bench:v1',
          },
        },
        vulnerabilities: records.map((r, idx) => ({
          id: r.cve_id,
          analysis:
            r.ground_truth === 'not_exploitable'
              ? { state: 'not_affected', justification: r.ground_truth_category }
              : { state: 'exploitable' },
          affects: [{ ref: components[idx]['bom-ref'] }],
        })),
      }),
    };

    const bundle = parseSupplyChainInputs([sbomInput, vexOverlayInput]);
    enrichAndClassifyVulnerabilities(bundle);

    expect(bundle.scans).toHaveLength(1);
    const vulns = bundle.scans[0].vulnerabilities;
    expect(vulns).toHaveLength(75);

    let suppressedCorrect = 0;
    let retainedCorrect = 0;
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const v = vulns[i];
      const isSuppressed = isVulnerabilitySuppressedOrNonRuntime(v);
      if (rec.ground_truth === 'not_exploitable') {
        expect(isSuppressed).toBe(true);
        expect(v.vexStatus).toBe('not_affected');
        suppressedCorrect++;
      } else {
        expect(isSuppressed).toBe(false);
        expect(v.vexStatus).toBe('exploitable');
        retainedCorrect++;
      }
    }

    expect(suppressedCorrect).toBe(53);
    expect(retainedCorrect).toBe(22);
    expect(suppressedCorrect + retainedCorrect).toBe(75);
  });

  it('parses real Bank of Anthos CycloneDX, SPDX 2.3, Trivy JSON v2, and Grype JSON snapshots', () => {
    const snapDir = path.join(CORPORA_DIR, 'sbom-snapshots');
    const loadGz = (name: string) => ({
      filename: name.replace(/\.gz$/, ''),
      content: zlib.gunzipSync(fs.readFileSync(path.join(snapDir, name))).toString('utf8'),
    });

    const cdx = loadGz('boa-frontend.cdx.json.gz');
    const spdx = loadGz('boa-frontend.spdx.json.gz');
    const trivy = loadGz('boa-frontend.trivy.json.gz');
    const grype = loadGz('boa-frontend.grype.json.gz');

    expect(sniffSupplyChainFormat(cdx)).toBe('cyclonedx');
    expect(sniffSupplyChainFormat(spdx)).toBe('spdx');
    expect(sniffSupplyChainFormat(trivy)).toBe('trivy-json');
    expect(sniffSupplyChainFormat(grype)).toBe('grype-json');

    const bundle = parseSupplyChainInputs([cdx, spdx, trivy, grype]);
    expect(bundle.scans).toHaveLength(4);

    // Every scan (including Trivy SBOM-mode via stem/PURL inheritance!) resolves to boa-frontend:v0.6.11
    for (const scan of bundle.scans) {
      expect(scan.imageRefs.length).toBeGreaterThan(0);
      expect(scan.imageRefs[0].repoKey).toBe(
        'us-central1-docker.pkg.dev/bank-of-anthos-ci/bank-of-anthos/frontend'
      );
      expect(scan.imageRefs[0].tag).toBe('v0.6.11');
    }

    const trivyScan = bundle.scans.find((s) => s.format === 'trivy-json')!;
    const grypeScan = bundle.scans.find((s) => s.format === 'grype-json')!;
    expect(trivyScan.vulnerabilities.length).toBeGreaterThan(50);
    expect(grypeScan.vulnerabilities.length).toBeGreaterThan(100);
  });

  it('handles SPDX inverse relationships, DEV/BUILD exclusion, OpenVEX, EPSS CSV, and offline OSV range matching', () => {
    const spdxDoc = {
      spdxVersion: 'SPDX-2.3',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: 'acme/api:1.0.0',
      packages: [
        {
          SPDXID: 'SPDXRef-Img',
          name: 'ghcr.io/acme/api',
          versionInfo: '1.0.0',
          primaryPackagePurpose: 'CONTAINER',
        },
        {
          SPDXID: 'SPDXRef-Log4j',
          name: 'org.apache.logging.log4j:log4j-core',
          versionInfo: '2.14.1',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
            },
          ],
        },
        {
          SPDXID: 'SPDXRef-Junit',
          name: 'junit:junit',
          versionInfo: '4.12',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:maven/junit/junit@4.12',
            },
          ],
        },
      ],
      relationships: [
        { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Img' },
        // Inverse runtime relationship: Log4j is CONTAINED_BY Img
        { spdxElementId: 'SPDXRef-Log4j', relationshipType: 'CONTAINED_BY', relatedSpdxElement: 'SPDXRef-Img' },
        // Dev-only dependency: Junit is DEV_DEPENDENCY_OF Img
        { spdxElementId: 'SPDXRef-Junit', relationshipType: 'DEV_DEPENDENCY_OF', relatedSpdxElement: 'SPDXRef-Img' },
      ],
    };

    const osvAdvisory = {
      schema_version: '1.6.0',
      id: 'GHSA-jfh8-c2jp-5v3q',
      aliases: ['CVE-2021-44228'],
      summary: 'Apache Log4j2 JNDI RCE',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }],
      database_specific: { severity: 'CRITICAL', cwe_ids: ['CWE-502', 'CWE-917'] },
      affected: [
        {
          package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core' },
          ranges: [
            {
              type: 'ECOSYSTEM',
              events: [{ introduced: '2.0-beta9' }, { fixed: '2.17.1' }],
            },
          ],
        },
      ],
    };

    const epssCsv = [
      '#model_version:v2025.03.14,score_date:2026-11-30T00:00:00Z',
      'cve,epss,percentile',
      'CVE-2021-44228,0.97565,0.99998',
      'CVE-1999-0001,0.00123,0.10000',
    ].join('\n');

    const openVex = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      statements: [
        {
          vulnerability: { name: 'CVE-2020-15250' },
          products: [
            {
              '@id': 'ghcr.io/acme/api:1.0.0',
              subcomponents: [{ '@id': 'pkg:maven/junit/junit@4.12' }],
            },
          ],
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    };

    // Verify SemVer & OSV range helper directly
    expect(compareSemver('2.14.1', '2.17.1')).toBe(-1);
    expect(compareSemver('2.17.1-rc1', '2.17.1')).toBe(-1);
    const rangeCheck = isVersionAffectedByOsv('Maven', '2.14.1', osvAdvisory.affected[0]);
    expect(rangeCheck.affected).toBe(true);
    expect(rangeCheck.fixedVersions).toContain('2.17.1');

    // Verify standalone EPSS CSV streaming filter
    const filteredEpss = parseEpssCsv(epssCsv, new Set(['CVE-2021-44228']));
    expect(filteredEpss.size).toBe(1);
    expect(filteredEpss.get('CVE-2021-44228')?.epss).toBeCloseTo(0.97565, 5);

    const bundle = parseSupplyChainInputs([
      { filename: 'api.spdx.json', content: JSON.stringify(spdxDoc) },
      { filename: 'osv-log4j.json', content: JSON.stringify(osvAdvisory) },
      { filename: 'epss.csv', content: epssCsv },
      { filename: 'junit.openvex.json', content: JSON.stringify(openVex) },
    ]);
    enrichAndClassifyVulnerabilities(bundle);

    expect(bundle.scans).toHaveLength(1);
    const spdxScan = bundle.scans[0];
    const log4jPkg = spdxScan.packages.find((p) => p.name.includes('log4j-core'))!;
    const junitPkg = spdxScan.packages.find((p) => p.name.includes('junit'))!;
    expect(log4jPkg.runtimeScope).toBe('runtime');
    expect(junitPkg.runtimeScope).toBe('dev');

    // OSV offline matcher attached CVE-2021-44228 (canonicalized from GHSA!) with EPSS & KEV
    expect(spdxScan.vulnerabilities).toHaveLength(1);
    const v = spdxScan.vulnerabilities[0];
    expect(v.id).toBe('CVE-2021-44228');
    expect(v.inKev).toBe(true);
    expect(v.epssScore).toBeCloseTo(0.97565, 5);
    expect(v.fixedVersions).toContain('2.17.1');
    expect(v.exploitClass).toBe('REMOTE_RCE');

    // Direct OSV matcher returns empty for patched version 2.17.1
    const patchedHits = matchOsvAdvisories(
      [{ ...log4jPkg, version: '2.17.1', purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1' }],
      [osvAdvisory]
    );
    expect(patchedHits).toHaveLength(0);
  });
});

describe('Module 1: Exploitability Classifier, DoS Filtering & 4-Tier OCI Matching', () => {
  it('filters CVSS v3.1 & v4.0 DoS-only CVEs (incl. KEV CVE-2023-44487) and catches non-KEV CVE-2025-1974 & CVE-2024-21626', () => {
    expect(isDosOnlyCvss(parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H'))).toBe(true);
    expect(
      isDosOnlyCvss(parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N'))
    ).toBe(true);
    expect(isDosOnlyCvss(parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'))).toBe(false);

    // KEV DoS-only CVE-2023-44487 MUST classify DOS_ONLY and NOT be actionable on :ATTACK plane
    const rapidReset = {
      id: 'CVE-2023-44487',
      aliases: [],
      packageKey: 'pkg:golang/golang.org/x/net@0.15.0',
      packageName: 'golang.org/x/net',
      installedVersion: '0.15.0',
      fixedVersions: ['0.17.0'],
      vendorStatus: 'fixed' as const,
      severity: 'HIGH' as const,
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      cwes: ['CWE-400'],
      vexStatus: 'affected' as const,
      inKev: true,
      sourceFile: 'trivy.json',
    };
    const clsDos = classifyVulnerability(rapidReset, undefined, DEFAULT_OFFLINE_INTEL);
    expect(clsDos).toBe('DOS_ONLY');
    expect(isActionableAttackCve({ ...rapidReset, exploitClass: clsDos })).toBe(false);

    // Non-KEV CVE-2025-1974 (IngressNightmare) MUST classify K8S_CLUSTER_NET_RCE
    const ingressNightmare = {
      ...rapidReset,
      id: 'CVE-2025-1974',
      packageKey: 'pkg:golang/k8s.io/ingress-nginx@1.11.4',
      packageName: 'ingress-nginx',
      installedVersion: '1.11.4',
      fixedVersions: ['1.11.5'],
      severity: 'CRITICAL' as const,
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cwes: ['CWE-20'],
      inKev: false,
    };
    const clsIng = classifyVulnerability(ingressNightmare, undefined, DEFAULT_OFFLINE_INTEL);
    expect(clsIng).toBe('K8S_CLUSTER_NET_RCE');
    expect(isActionableAttackCve({ ...ingressNightmare, exploitClass: clsIng })).toBe(true);

    // Non-KEV CVE-2024-21626 (runc Leaky Vessels) MUST classify CONTAINER_ESCAPE
    const runcEscape = {
      ...rapidReset,
      id: 'CVE-2024-21626',
      packageKey: 'pkg:golang/github.com/opencontainers/runc@1.1.11',
      packageName: 'runc',
      installedVersion: '1.1.11',
      fixedVersions: ['1.1.12'],
      severity: 'HIGH' as const,
      cvssScore: 8.6,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H',
      cwes: ['CWE-403'],
      inKev: false,
    };
    const clsRunc = classifyVulnerability(runcEscape, undefined, DEFAULT_OFFLINE_INTEL);
    expect(clsRunc).toBe('CONTAINER_ESCAPE');
    expect(isActionableAttackCve({ ...runcEscape, exploitClass: clsRunc })).toBe(true);
  });

  it('never false-matches mismatched explicit image tags in 4-tier OCI matching', () => {
    const warnings: string[] = [];
    const scanV12 = {
      format: 'trivy-json' as const,
      sourceFile: 'app-1.2.trivy.json',
      imageRefs: [normalizeImageRef('ghcr.io/acme/api:1.2.0')],
      packages: [],
      dependencies: [],
      vulnerabilities: [],
      suppressedCount: 0,
    };

    const mismatch = matchWorkloadImagesToScans(
      {
        id: 'wl:prod/deployment/api',
        namespace: 'prod',
        kind: 'Deployment',
        name: 'api',
        images: ['ghcr.io/acme/api:1.3.0'],
      },
      [scanV12],
      warnings
    );
    expect(mismatch).toHaveLength(0);

    const exactTag = matchWorkloadImagesToScans(
      {
        id: 'wl:prod/deployment/api',
        namespace: 'prod',
        kind: 'Deployment',
        name: 'api',
        images: ['ghcr.io/acme/api:1.2.0'],
      },
      [scanV12],
      warnings
    );
    expect(exactTag).toHaveLength(1);
    expect(exactTag[0].matchTier).toBe(2);
  });
});

describe('Module 1: End-to-End Relate 1.5.0 Dual-Plane Ingestion, Resolution C2 & Zero-Day Virtual Patching', () => {
  const clusterYaml = `
apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: payments-sa
  namespace: prod
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: payments-admin-binding
subjects:
  - kind: ServiceAccount
    name: payments-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: payments-api
    spec:
      serviceAccountName: payments-sa
      containers:
        - name: api
          image: ghcr.io/acme/payments:2.4.1
---
apiVersion: v1
kind: Service
metadata:
  name: payments-svc
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: payments-api
  ports:
    - port: 80
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ingress-nginx-controller
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: ingress-nginx
    spec:
      serviceAccountName: payments-sa
      containers:
        - name: controller
          image: registry.k8s.io/ingress-nginx/controller:v1.11.4
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: safe-worker
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: safe-worker
    spec:
      automountServiceAccountToken: false
      containers:
        - name: worker
          image: ghcr.io/acme/safe-worker:1.0.0
`;

  it('enforces Resolution C1 (:SbomEntity isolation), Resolution C2 (toxicCombinations 1 -> 0 after pkg-upgrade), CVE-2025-1974 NetPol virtual patch, and queryToxicReachableCves', async () => {
    const compiled = compileClusterGraph('cve-e2e', [{ filename: 'cluster.yaml', content: clusterYaml }]);
    const paymentsId = 'wl:prod/deployment/payments-api';
    const ingressId = 'wl:prod/deployment/ingress-nginx-controller';
    const safeId = 'wl:prod/deployment/safe-worker';

    const trivyPayments = {
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/payments:2.4.1',
      ArtifactType: 'container_image',
      Metadata: { RepoTags: ['ghcr.io/acme/payments:2.4.1'] },
      Results: [
        {
          Target: 'app/pom.xml',
          Class: 'lang-pkgs',
          Type: 'jar',
          Packages: [
            {
              ID: 'log4j-core@2.14.1',
              Name: 'log4j-core',
              Version: '2.14.1',
              Identifier: { PURL: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' },
              Relationship: 'direct',
            },
            {
              ID: 'golang.org/x/net@0.15.0',
              Name: 'golang.org/x/net',
              Version: '0.15.0',
              Identifier: { PURL: 'pkg:golang/golang.org/x/net@0.15.0' },
              Relationship: 'direct',
            },
            {
              ID: 'junit@4.12',
              Name: 'junit',
              Version: '4.12',
              Identifier: { PURL: 'pkg:maven/junit/junit@4.12' },
              Relationship: 'direct',
              Dev: true,
            },
          ],
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2021-44228',
              PkgID: 'log4j-core@2.14.1',
              PkgName: 'log4j-core',
              PkgIdentifier: { PURL: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' },
              InstalledVersion: '2.14.1',
              FixedVersion: '2.17.1',
              Status: 'fixed',
              Severity: 'CRITICAL',
              CweIDs: ['CWE-502', 'CWE-917'],
              CVSS: { nvd: { V3Score: 10.0, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' } },
            },
            {
              // KEV DoS-only CVE MUST emit 0 :ATTACK edges!
              VulnerabilityID: 'CVE-2023-44487',
              PkgID: 'golang.org/x/net@0.15.0',
              PkgName: 'golang.org/x/net',
              PkgIdentifier: { PURL: 'pkg:golang/golang.org/x/net@0.15.0' },
              InstalledVersion: '0.15.0',
              FixedVersion: '0.17.0',
              Status: 'fixed',
              Severity: 'HIGH',
              CweIDs: ['CWE-400'],
              CVSS: { nvd: { V3Score: 7.5, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' } },
            },
            {
              // Dev-only package CVE MUST emit 0 :ATTACK edges!
              VulnerabilityID: 'CVE-2020-15250',
              PkgID: 'junit@4.12',
              PkgName: 'junit',
              PkgIdentifier: { PURL: 'pkg:maven/junit/junit@4.12' },
              InstalledVersion: '4.12',
              FixedVersion: '4.13.1',
              Status: 'fixed',
              Severity: 'CRITICAL',
              CweIDs: ['CWE-502'],
              CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
            },
          ],
        },
      ],
    };

    const trivyIngress = {
      SchemaVersion: 2,
      ArtifactName: 'registry.k8s.io/ingress-nginx/controller:v1.11.4',
      ArtifactType: 'container_image',
      Metadata: { RepoTags: ['registry.k8s.io/ingress-nginx/controller:v1.11.4'] },
      Results: [
        {
          Target: 'ingress-nginx',
          Class: 'lang-pkgs',
          Type: 'gobinary',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2025-1974',
              PkgID: 'ingress-nginx@1.11.4',
              PkgName: 'ingress-nginx',
              PkgIdentifier: { PURL: 'pkg:golang/k8s.io/ingress-nginx@1.11.4' },
              InstalledVersion: '1.11.4',
              FixedVersion: '', // Zero-day / unpatched -> virtual patch NetPol :8443!
              Status: 'affected',
              Severity: 'CRITICAL',
              CweIDs: ['CWE-20'],
              CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
            },
          ],
        },
      ],
    };

    // Unreachable safe-worker with 10 noisy CVEs to verify alert reduction in Relate
    const trivySafe = {
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/safe-worker:1.0.0',
      ArtifactType: 'container_image',
      Metadata: { RepoTags: ['ghcr.io/acme/safe-worker:1.0.0'] },
      Results: [
        {
          Target: 'app',
          Class: 'lang-pkgs',
          Type: 'npm',
          Vulnerabilities: Array.from({ length: 10 }, (_, idx) => ({
            VulnerabilityID: `CVE-2024-9000${idx}`,
            PkgID: `lib-${idx}@1.0.0`,
            PkgName: `lib-${idx}`,
            PkgIdentifier: { PURL: `pkg:npm/lib-${idx}@1.0.0` },
            InstalledVersion: '1.0.0',
            FixedVersion: '1.0.1',
            Status: 'fixed',
            Severity: 'HIGH',
            CVSS: { nvd: { V3Score: 8.1, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
          })),
        },
      ],
    };

    const bundle = parseSupplyChainInputs([
      { filename: 'payments.trivy.json', content: JSON.stringify(trivyPayments) },
      { filename: 'ingress.trivy.json', content: JSON.stringify(trivyIngress) },
      { filename: 'safe.trivy.json', content: JSON.stringify(trivySafe) },
    ]);

    const workloadContexts = new Map<string, WorkloadCveContext>([
      [
        paymentsId,
        {
          workloadId: paymentsId,
          namespace: 'prod',
          kind: 'Deployment',
          name: 'payments-api',
          hasPublicIngress: true,
          webhookPort8443Isolated: false,
          hasSeccompRuntimeDefault: false,
          dropsAllCaps: false,
          runsAsNonRoot: false,
          imdsv2HopLimit1: true,
          images: ['ghcr.io/acme/payments:2.4.1'],
        },
      ],
      [
        ingressId,
        {
          workloadId: ingressId,
          namespace: 'prod',
          kind: 'Deployment',
          name: 'ingress-nginx-controller',
          hasPublicIngress: false,
          webhookPort8443Isolated: false,
          hasSeccompRuntimeDefault: false,
          dropsAllCaps: false,
          runsAsNonRoot: false,
          imdsv2HopLimit1: true,
          images: ['registry.k8s.io/ingress-nginx/controller:v1.11.4'],
        },
      ],
      [
        safeId,
        {
          workloadId: safeId,
          namespace: 'prod',
          kind: 'Deployment',
          name: 'safe-worker',
          hasPublicIngress: false,
          webhookPort8443Isolated: true,
          hasSeccompRuntimeDefault: true,
          dropsAllCaps: true,
          runsAsNonRoot: true,
          imdsv2HopLimit1: true,
          images: ['ghcr.io/acme/safe-worker:1.0.0'],
        },
      ],
    ]);

    const enriched = attachSupplyChainAndCves(compiled, bundle, {
      exposureModel: 'cve-gated',
      workloadContexts,
    });

    // Assert Resolution C2 on compiled node
    const pNode = enriched.nodes.find((n) => n.id === paymentsId)!;
    expect(pNode.internetExposed).toBe(false);
    expect(pNode.metadata.hasPublicIngress).toBe(true);

    // Assert CVE-2023-44487 (DoS-only KEV) and dev-only junit emitted ZERO :ATTACK edges
    expect(enriched.edges.some((e) => e.cveId === 'CVE-2023-44487')).toBe(false);
    expect(enriched.edges.some((e) => e.cveId === 'CVE-2020-15250')).toBe(false);

    // Assert CVE-2021-44228 RCE edge & CVE-2025-1974 cluster-webhook NetPol virtual patch gate exist
    const log4jEdge = enriched.edges.find((e) => e.kind === 'CVE_EXPLOIT_RCE' && e.cveId === 'CVE-2021-44228')!;
    expect(log4jEdge).toBeDefined();
    expect(log4jEdge.cutId).toContain('pkg-upgrade:');
    expect(log4jEdge.remediable).toBe(true);

    const ingressZeroDayEdge = enriched.edges.find(
      (e) => e.kind === 'CVE_CLUSTER_NETWORK_RCE' && e.cveId === 'CVE-2025-1974'
    )!;
    expect(ingressZeroDayEdge).toBeDefined();
    expect(ingressZeroDayEdge.remediable).toBe(false); // Zero-day -> unpatchable!

    const netpolVirtualPatchEdge = enriched.edges.find(
      (e) => e.cutId === 'vpatch:netpol:prod/ingress-nginx-controller:8443'
    )!;
    expect(netpolVirtualPatchEdge).toBeDefined();
    expect(netpolVirtualPatchEdge.remediable).toBe(true);
    expect(netpolVirtualPatchEdge.isVirtualPatch).toBe(true);

    // Real @relate/relate@1.5.0 dual-plane ingest + audit + counterfactual cut verification!
    const driver = createTestRelateDriver();
    await ingestGraphToRelate(driver, enriched, { includeFulltext: false });
    const sbomIngestRes = await ingestSbomPlane(driver, enriched.sbomGraph!);
    expect(sbomIngestRes.nodesWritten).toBeGreaterThan(15);
    expect(sbomIngestRes.edgesWritten).toBeGreaterThan(20);

    // Resolution C1 verification in live Relate: ZERO :SbomEntity nodes carry :Asset or :ATTACK!
    const pollutionRes = await driver.query(
      'MATCH (s:SbomEntity) WHERE s:Asset RETURN count(s) AS badNodes'
    );
    expect(Number(pollutionRes.rows[0]?.badNodes ?? 0)).toBe(0);
    const attackLeakRes = await driver.query(
      'MATCH (:SbomEntity)-[r:ATTACK]-() RETURN count(r) AS badEdges'
    );
    expect(Number(attackLeakRes.rows[0]?.badEdges ?? 0)).toBe(0);

    // Resolution C2 live MVCC proof: cutting `pkg-upgrade:` drops toxicCombinations 1 -> 0!
    const analyzer = new RelateAttackAnalyzer(driver, enriched);
    const beforeAudit = await analyzer.runAudit({ computeMinimalCut: false });
    expect(beforeAudit.summary.toxicCombinations).toBe(1);

    const afterPkgUpgrade = await analyzer.runAudit({
      cutIds: [log4jEdge.cutId],
      computeMinimalCut: false,
    });
    expect(afterPkgUpgrade.summary.toxicCombinations).toBe(0);

    // Live Relate Plane-B reverse-anchored CVE-to-Tier-Zero reachability query!
    const cveReport = await queryToxicReachableCves(driver, { minEpss: 0.1, minCvss: 7.0 });
    expect(cveReport.totalRawFindings).toBe(14);
    expect(cveReport.reachableTierZeroCves.some((c) => c.cveId === 'CVE-2021-44228')).toBe(true);
    expect(cveReport.reachableTierZeroCves.some((c) => c.cveId === 'CVE-2025-1974')).toBe(true);
    // DoS-only KEV, dev-only junit, and unreachable safe-worker CVEs MUST NOT appear!
    expect(cveReport.reachableTierZeroCves.some((c) => c.cveId === 'CVE-2023-44487')).toBe(false);
    expect(cveReport.reachableTierZeroCves.some((c) => c.cveId === 'CVE-2020-15250')).toBe(false);
    expect(cveReport.reachableTierZeroCves.some((c) => c.workloadId === safeId)).toBe(false);
    // Forward escalation chain order check: [workload, ..., tz:cluster-admin]
    const log4jReach = cveReport.reachableTierZeroCves.find((c) => c.cveId === 'CVE-2021-44228')!;
    expect(log4jReach.escalationChain[0]).toBe(paymentsId);
    expect(log4jReach.escalationChain[log4jReach.escalationChain.length - 1]).toBe('tz:cluster-admin');
    expect(cveReport.alertReductionPct).toBeGreaterThanOrEqual(85);

    // Verify :SbomMeta O(1) parity against 4-hop Cypher count + lean :Package node property count + legacy fallback
    const metaCheck = await driver.query(
      'MATCH (m:SbomMeta) RETURN m.totalFindings AS tf, m.vexSuppressed AS vs, m.images AS im, m.packages AS pk, m.cves AS cv'
    );
    expect(metaCheck.rows).toHaveLength(1);
    expect(Number(metaCheck.rows[0].tf)).toBe(14);
    expect(Number(metaCheck.rows[0].im)).toBe(3);

    const leanPkgCheck = await driver.query(
      'MATCH (p:SbomEntity:Package) RETURN keys(p) AS k LIMIT 1'
    );
    const pkgKeys = (leanPkgCheck.rows[0]?.k as string[]) ?? [];
    expect(pkgKeys.length).toBe(5);
    expect(pkgKeys).not.toContain('metadataJson');
    expect(pkgKeys).not.toContain('cveId');

    // Delete :SbomMeta to verify graceful fallback to 4-hop querySbomTotalFindings on legacy .rl stores
    await driver.query('MATCH (m:SbomMeta) DELETE m');
    const fallbackReport = await queryToxicReachableCves(driver, { minEpss: 0.1, minCvss: 7.0 });
    expect(fallbackReport.totalRawFindings).toBe(14);
    expect(fallbackReport.reachableTierZeroCves.length).toBe(cveReport.reachableTierZeroCves.length);
  });

  it('catches non-KEV CVE-2024-21626 container escape via RuntimeGate and respects seccomp hardening on CVE-2024-1086', () => {
    const podYaml = `
apiVersion: v1
kind: Pod
metadata:
  name: app-pod
  namespace: default
spec:
  automountServiceAccountToken: false
  containers:
    - name: app
      image: ghcr.io/acme/runc-test:1.0
`;
    const trivyEscape = {
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/runc-test:1.0',
      ArtifactType: 'container_image',
      Metadata: { RepoTags: ['ghcr.io/acme/runc-test:1.0'] },
      Results: [
        {
          Target: 'runtime',
          Class: 'os-pkgs',
          Type: 'debian',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2024-21626',
              PkgID: 'runc@1.1.11',
              PkgName: 'runc',
              InstalledVersion: '1.1.11',
              FixedVersion: '',
              Status: 'affected',
              Severity: 'HIGH',
              CweIDs: ['CWE-403'],
              CVSS: { nvd: { V3Score: 8.6, V3Vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H' } },
            },
            {
              VulnerabilityID: 'CVE-2024-1086',
              PkgID: 'linux-kernel@6.1.0',
              PkgName: 'linux-kernel',
              InstalledVersion: '6.1.0',
              FixedVersion: '',
              Status: 'affected',
              Severity: 'HIGH',
              CweIDs: ['CWE-416'],
              CVSS: { nvd: { V3Score: 7.8, V3Vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' } },
            },
          ],
        },
      ],
    };

    const podId = 'wl:default/pod/app-pod';
    const baseCtx: WorkloadCveContext = {
      workloadId: podId,
      namespace: 'default',
      kind: 'Pod',
      name: 'app-pod',
      hasPublicIngress: false,
      webhookPort8443Isolated: true,
      hasSeccompRuntimeDefault: false,
      dropsAllCaps: false,
      runsAsNonRoot: false,
      imdsv2HopLimit1: true,
      images: ['ghcr.io/acme/runc-test:1.0'],
    };

    // Unhardened pod: catches BOTH CVE-2024-21626 (non-KEV) and CVE-2024-1086 (KEV) with virtual-patch RuntimeGate
    const compiled1 = compileClusterGraph('esc-unhardened', [{ filename: 'pod.yaml', content: podYaml }]);
    const bundle1 = parseSupplyChainInputs([{ filename: 'esc.trivy.json', content: JSON.stringify(trivyEscape) }]);
    const out1 = attachSupplyChainAndCves(compiled1, bundle1, {
      workloadContexts: new Map([[podId, baseCtx]]),
    });
    expect(out1.edges.some((e) => e.kind === 'CVE_CONTAINER_ESCAPE' && e.cveId === 'CVE-2024-21626')).toBe(true);
    expect(out1.edges.some((e) => e.kind === 'CVE_CONTAINER_ESCAPE' && e.cveId === 'CVE-2024-1086')).toBe(true);
    expect(out1.edges.some((e) => e.kind === 'RUNTIME_MAC_BYPASS' && e.isVirtualPatch)).toBe(true);

    // Hardened pod (seccomp RuntimeDefault + drop ALL + runAsNonRoot): mitigates CVE-2024-1086 (seccompMitigable=true)
    // while still flagging non-seccomp-mitigable CVE-2024-21626 (runc fd leak)!
    const compiled2 = compileClusterGraph('esc-hardened', [{ filename: 'pod.yaml', content: podYaml }]);
    const bundle2 = parseSupplyChainInputs([{ filename: 'esc.trivy.json', content: JSON.stringify(trivyEscape) }]);
    const out2 = attachSupplyChainAndCves(compiled2, bundle2, {
      workloadContexts: new Map([
        [
          podId,
          {
            ...baseCtx,
            hasSeccompRuntimeDefault: true,
            dropsAllCaps: true,
            runsAsNonRoot: true,
          },
        ],
      ]),
    });
    expect(out2.edges.some((e) => e.kind === 'CVE_CONTAINER_ESCAPE' && e.cveId === 'CVE-2024-1086')).toBe(false);
    expect(out2.edges.some((e) => e.kind === 'CVE_CONTAINER_ESCAPE' && e.cveId === 'CVE-2024-21626')).toBe(true);
  });

  it('parses trivy-sbom-fixtures, trivy-k8s Tier-3 workloadHint, Grype GHSA->CVE alias canonicalization, and Tier-1/4 OCI matching', () => {
    const fixDir = path.join(CORPORA_DIR, 'trivy-sbom-fixtures');
    const cdxCentos = fs.readFileSync(path.join(fixDir, 'centos-7-cyclonedx.json'), 'utf8');
    const spdxCentos = fs.readFileSync(path.join(fixDir, 'centos-7-spdx.json'), 'utf8');
    const cdxFluentd = fs.readFileSync(path.join(fixDir, 'fluentd-multiple-lockfiles-cyclonedx.json'), 'utf8');

    const fixBundle = parseSupplyChainInputs([
      { filename: 'centos-7-cyclonedx.json', content: cdxCentos },
      { filename: 'centos-7-spdx.json', content: spdxCentos },
      { filename: 'fluentd-multiple-lockfiles-cyclonedx.json', content: cdxFluentd },
    ]);
    expect(fixBundle.scans).toHaveLength(3);
    expect(fixBundle.scans.every((s) => s.packages.length > 0)).toBe(true);

    // Trivy K8s JSON + Grype GHSA -> CVE canonicalization + ignoredMatches
    const trivyK8s = {
      ClusterName: 'prod-eks',
      Resources: [
        {
          Namespace: 'payments',
          Kind: 'Deployment',
          Name: 'checkout',
          Results: [
            {
              Target: 'app',
              Class: 'lang-pkgs',
              Type: 'npm',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'CVE-2025-55182',
                  PkgID: 'react-server-dom@19.0.0',
                  PkgName: 'react-server-dom',
                  InstalledVersion: '19.0.0',
                  FixedVersion: '19.0.1',
                  Status: 'fixed',
                  Severity: 'CRITICAL',
                  CVSS: { nvd: { V3Score: 10.0, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' } },
                },
              ],
            },
          ],
        },
      ],
    };

    const digestHex = 'c'.repeat(64);
    const grypeAliasDoc = {
      descriptor: { name: 'grype', version: '0.122.1' },
      source: {
        type: 'image',
        target: {
          userInput: 'ghcr.io/acme/java-svc:latest',
          repoDigests: [`ghcr.io/acme/java-svc@sha256:${digestHex}`],
          tags: ['ghcr.io/acme/java-svc:latest'],
        },
      },
      matches: [
        {
          vulnerability: {
            id: 'GHSA-jfh8-c2jp-5v3q',
            severity: 'Critical',
            fix: { versions: ['2.17.1'], state: 'fixed' },
            cvss: [],
          },
          relatedVulnerabilities: [
            {
              id: 'CVE-2021-44228',
              cvss: [
                {
                  version: '3.1',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                  metrics: { baseScore: 10.0 },
                },
              ],
            },
          ],
          artifact: {
            name: 'log4j-core',
            version: '2.14.1',
            type: 'java-archive',
            purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
          },
        },
      ],
      ignoredMatches: [{ vulnerability: { id: 'CVE-2020-0001' } }],
    };

    expect(sniffSupplyChainFormat({ filename: 'k8s.json', content: JSON.stringify(trivyK8s) })).toBe('trivy-k8s');
    const b2 = parseSupplyChainInputs([
      { filename: 'k8s.json', content: JSON.stringify(trivyK8s) },
      { filename: 'grype.json', content: JSON.stringify(grypeAliasDoc) },
    ]);
    enrichAndClassifyVulnerabilities(b2);

    const grypeScan = b2.scans.find((s) => s.format === 'grype-json')!;
    expect(grypeScan.suppressedCount).toBe(1);
    expect(grypeScan.vulnerabilities[0].id).toBe('CVE-2021-44228'); // canonicalized from GHSA!
    expect(grypeScan.vulnerabilities[0].aliases).toContain('GHSA-jfh8-c2jp-5v3q');
    expect(grypeScan.vulnerabilities[0].inKev).toBe(true);
    expect(grypeScan.vulnerabilities[0].cvssScore).toBe(10.0);

    // Tier 1 digest match vs Tier 3 workloadHint vs Tier 4 :latest warning
    const warnings: string[] = [];
    const tier1 = matchWorkloadImagesToScans(
      {
        id: 'wl:default/deployment/java-svc',
        namespace: 'default',
        kind: 'Deployment',
        name: 'java-svc',
        images: [`ghcr.io/acme/java-svc@sha256:${digestHex}`],
      },
      [grypeScan],
      warnings
    );
    expect(tier1[0].matchTier).toBe(1);
    expect(tier1[0].confidence).toBe(1.0);

    const k8sScan = b2.scans.find((s) => s.format === 'trivy-k8s')!;
    const tier3 = matchWorkloadImagesToScans(
      {
        id: 'wl:payments/deployment/checkout',
        namespace: 'payments',
        kind: 'Deployment',
        name: 'checkout',
        images: ['ghcr.io/acme/unmatched-tag:v9'],
      },
      [k8sScan],
      warnings
    );
    expect(tier3[0].matchTier).toBe(3);

    const tier4 = matchWorkloadImagesToScans(
      {
        id: 'wl:default/deployment/java-latest',
        namespace: 'default',
        kind: 'Deployment',
        name: 'java-latest',
        images: ['ghcr.io/acme/java-svc:latest'],
      },
      [grypeScan],
      warnings
    );
    expect(tier4[0].matchTier).toBe(4);
    expect(warnings.some((w) => w.includes('mutable :latest'))).toBe(true);
  });

  it('proves Zero-Day Virtual Patching in live Relate Safe-CELF (remediable: false forces adjacent cuts to 0% Tier Zero exposure)', async () => {
    const yaml = `
apiVersion: v1
kind: Namespace
metadata: { name: dmz }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: edge-sa, namespace: dmz }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: edge-admin }
subjects: [{ kind: ServiceAccount, name: edge-sa, namespace: dmz }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: edge-gw, namespace: dmz }
spec:
  template:
    metadata: { labels: { app: edge-gw } }
    spec:
      serviceAccountName: edge-sa
      containers: [{ name: gw, image: ghcr.io/acme/edge-gw:3.0.0 }]
---
apiVersion: v1
kind: Service
metadata: { name: edge-lb, namespace: dmz }
spec:
  type: LoadBalancer
  selector: { app: edge-gw }
  ports: [{ port: 443 }]
`;
    const trivyZeroDay = {
      SchemaVersion: 2,
      ArtifactName: 'ghcr.io/acme/edge-gw:3.0.0',
      ArtifactType: 'container_image',
      Metadata: { RepoTags: ['ghcr.io/acme/edge-gw:3.0.0'] },
      Results: [
        {
          Target: 'edge-gw',
          Class: 'lang-pkgs',
          Type: 'jar',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2026-99999',
              PkgID: 'edge-lib@3.0.0',
              PkgName: 'edge-lib',
              InstalledVersion: '3.0.0',
              FixedVersion: '', // Zero-day: NO patch available!
              Status: 'affected',
              Severity: 'CRITICAL',
              CweIDs: ['CWE-502'],
              CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
            },
          ],
        },
      ],
    };

    const wlId = 'wl:dmz/deployment/edge-gw';
    const compiled = compileClusterGraph('zeroday-vp', [{ filename: 'dmz.yaml', content: yaml }]);
    const bundle = parseSupplyChainInputs([
      { filename: 'edge.trivy.json', content: JSON.stringify(trivyZeroDay) },
    ]);
    const enriched = attachSupplyChainAndCves(compiled, bundle, {
      exposureModel: 'cve-gated',
      workloadContexts: new Map([
        [
          wlId,
          {
            workloadId: wlId,
            namespace: 'dmz',
            kind: 'Deployment',
            name: 'edge-gw',
            hasPublicIngress: true,
            webhookPort8443Isolated: true,
            hasSeccompRuntimeDefault: true,
            dropsAllCaps: true,
            runsAsNonRoot: true,
            imdsv2HopLimit1: true,
            images: ['ghcr.io/acme/edge-gw:3.0.0'],
          },
        ],
      ]),
    });

    const zeroDayEdge = enriched.edges.find((e) => e.cveId === 'CVE-2026-99999')!;
    expect(zeroDayEdge.remediable).toBe(false);
    expect(zeroDayEdge.patchAvailable).toBe(false);

    const driver = createTestRelateDriver();
    await ingestGraphToRelate(driver, enriched, { includeFulltext: false });
    const analyzer = new RelateAttackAnalyzer(driver, enriched);
    const audit = await analyzer.runAudit({ computeMinimalCut: true });

    expect(audit.summary.toxicCombinations).toBe(1);
    expect(audit.minimalCutPlan.length).toBeGreaterThanOrEqual(1);
    // Safe-CELF MUST NOT attempt to cut the unpatchable zero-day edge, and MUST reach 0% exposure!
    expect(audit.minimalCutPlan.some((s) => s.cutId.startsWith('zeroday:'))).toBe(false);
    expect(audit.minimalCutPlan[audit.minimalCutPlan.length - 1].exposurePctAfter).toBe(0);
    expect(audit.minimalCutPlan[audit.minimalCutPlan.length - 1].pathsRemainingAfter).toBe(0);
  });
});
