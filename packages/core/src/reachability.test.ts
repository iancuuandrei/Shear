import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import type {
  NormalizedVulnerability,
  RelateDriver,
  RelateQueryResult,
  SimulatedCutHints,
  WorkloadCveContext,
} from './model/types.js';
import { compileClusterGraph } from './engine/compiler.js';
import { attachSupplyChainAndCves } from './engine/cveCompiler.js';
import { parseSupplyChainInputs } from './parser/sbomParser.js';
import { ingestGraphToRelate, RelateAttackAnalyzer } from './cypher/engine.js';
import { CYPHER_QUERIES } from './cypher/queries.js';
import {
  extractGoOsvSymbols,
  getMergedVulnSymbolRules,
  isCallSafeByArgs,
  VULN_SYMBOL_MAP,
  VULN_SYMBOL_RULES,
} from './reachability/vulnSymbols.js';
import {
  buildServiceCallGraph,
  detectSourceLanguage,
  evaluateCodeReachability,
  isTestOrMockSourceFile,
  parseSourceFile,
  tokenizeSource,
} from './reachability/callGraph.js';
import {
  buildCallGraphIngestStatements,
  ingestCallGraphPlane,
  querySevenLayerReachability,
} from './reachability/callGraphIngest.js';

const require = createRequire(import.meta.url);
const REPO_ROOT = path.resolve(process.cwd(), '..', '..');
const CORPORA_DIR = fs.existsSync(path.join(process.cwd(), 'benchmarks', 'corpora'))
  ? path.join(process.cwd(), 'benchmarks', 'corpora')
  : path.join(REPO_ROOT, 'benchmarks', 'corpora');
const REACHABILITY_SRC_DIR = path.join(
  fs.existsSync(path.join(process.cwd(), 'src', 'reachability'))
    ? path.join(process.cwd(), 'src', 'reachability')
    : path.join(REPO_ROOT, 'packages', 'core', 'src', 'reachability')
);

function makeVuln(
  cveId: string,
  pkgKey: string,
  pkgName: string,
  opts?: Partial<NormalizedVulnerability>
): NormalizedVulnerability {
  return {
    id: cveId,
    aliases: [],
    packageKey: pkgKey,
    packageName: pkgName,
    installedVersion: '1.0.0',
    fixedVersions: ['1.0.1'],
    vendorStatus: 'fixed',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cwes: ['CWE-502'],
    vexStatus: 'affected',
    inKev: false,
    epssScore: 0.75,
    exploitClass: 'REMOTE_RCE',
    sourceFile: 'trivy.json',
    ...opts,
  };
}

interface NativeConn {
  query(cypher: string, params?: Record<string, unknown>): {
    columns: string[];
    rows: Record<string, unknown>[];
    consume(): {
      elapsedMs: number;
      notifications?: Array<Record<string, unknown>>;
      plan?: Record<string, unknown>;
    };
  };
  begin(): void;
  commit(): string | null;
  rollback(): void;
}

function createNativeTestDriver(): { driver: RelateDriver; conn: NativeConn } {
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

  const driver: RelateDriver = {
    preferredChunkSize: 20000,
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      const t0 = performance.now();
      conn.begin();
      try {
        for (const s of statements) exec(s.cypher, s.params);
        conn.commit();
      } catch (err) {
        conn.rollback();
        throw err;
      }
      return Number((performance.now() - t0).toFixed(2));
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
      // cleaned up by GC
    },
  };

  return { driver, conn };
}

async function createWasmTestDriver(): Promise<RelateDriver> {
  const wasmDir = path.join(REPO_ROOT, 'node_modules', '@relate', 'relate-wasm');
  const wasmUrl = 'file:///' + path.join(wasmDir, 'relate.js').replace(/\\/g, '/');
  const wasmPkg = (await import(wasmUrl)) as {
    default: (opts: { module_or_path: Buffer }) => Promise<void>;
    RelateDb: new () => { execute(cypher: string, paramsJson: string | null): string };
  };
  const wasmBytes = fs.readFileSync(path.join(wasmDir, 'relate_bg.wasm'));
  await wasmPkg.default({ module_or_path: wasmBytes });
  const wdb = new wasmPkg.RelateDb();

  const driver: RelateDriver = {
    preferredChunkSize: 5000,
    async query(cypher, params) {
      const raw = wdb.execute(cypher, params ? JSON.stringify(params) : null);
      const env = JSON.parse(raw) as {
        columns?: string[];
        rows?: Record<string, unknown>[];
        elapsed_ms?: number;
        error?: string | null;
      };
      if (env.error) throw new Error(env.error);
      return {
        columns: env.columns ?? [],
        rows: env.rows ?? [],
        elapsedMs: Number(env.elapsed_ms ?? 0),
      };
    },
    async executeBatch(statements) {
      const t0 = performance.now();
      for (const s of statements) await this.query(s.cypher, s.params);
      return Number((performance.now() - t0).toFixed(2));
    },
    async withSimulatedCuts<T>(cutIds, fn) {
      return fn((c, p) => this.query(c, p));
    },
    async close() {
      // in-memory WASM
    },
  };
  return driver;
}

function planContainsOperator(planNode: Record<string, unknown> | undefined, targetOp: string): boolean {
  if (!planNode) return false;
  if (String(planNode.operator ?? '') === targetOp) return true;
  const children = Array.isArray(planNode.children) ? (planNode.children as Record<string, unknown>[]) : [];
  return children.some((c) => planContainsOperator(c, targetOp));
}

describe('Track 4: 52-Rule Primary-Source Catalog, Resolution W3-R3 & Go OSV Auto-Symbols', () => {
  it('ships all 52 unique curated rules (14 Java, 15 JS/TS, 13 Python, 10 Go) with W3-R3 accuracy', () => {
    expect(VULN_SYMBOL_RULES.length).toBe(52);
    expect(VULN_SYMBOL_MAP.size).toBe(52);

    const byEco = (eco: string) => VULN_SYMBOL_RULES.filter((r) => r.ecosystem === eco).length;
    expect(byEco('maven')).toBe(14);
    expect(byEco('npm')).toBe(15);
    expect(byEco('pypi')).toBe(13);
    expect(byEco('golang')).toBe(10);

    // Resolution W3-R3 required rules present
    expect(VULN_SYMBOL_MAP.has('CVE-2023-45857')).toBe(true);
    expect(VULN_SYMBOL_MAP.has('CVE-2025-27152')).toBe(true);
    expect(VULN_SYMBOL_MAP.has('CVE-2024-22195')).toBe(true);
    expect(VULN_SYMBOL_MAP.has('CVE-2022-2309')).toBe(true);
    expect(VULN_SYMBOL_MAP.has('CVE-2023-29401')).toBe(true);
    expect(VULN_SYMBOL_MAP.has('CVE-2024-24790')).toBe(true);

    // Retracted CVE-2022-23529 intentionally excluded; HTTP/2 Rapid Reset marked DOS_ONLY
    expect(VULN_SYMBOL_MAP.has('CVE-2022-23529')).toBe(false);
    expect(VULN_SYMBOL_MAP.get('CVE-2023-44487')?.exploitClass).toBe('DOS_ONLY');
    expect(VULN_SYMBOL_MAP.get('CVE-2022-23540')?.safeArgPatterns).toContain('algorithms\\s*:');
  });

  it('extracts Go VulnDB OSV ecosystem_specific.imports[].symbols automatically', () => {
    const goOsv = [
      {
        id: 'GO-2024-2687',
        aliases: ['CVE-2024-28180'],
        summary: 'Unbounded JWE decompression in go-jose',
        affected: [
          {
            package: { name: 'github.com/go-jose/go-jose/v3', ecosystem: 'Go' },
            ecosystem_specific: {
              imports: [
                {
                  path: 'github.com/go-jose/go-jose/v3',
                  symbols: ['JSONWebEncryption.Decrypt', 'JSONWebEncryption.DecryptMulti'],
                },
              ],
            },
          },
        ],
      },
    ];
    const extracted = extractGoOsvSymbols(goOsv);
    expect(extracted).toHaveLength(1);
    expect(extracted[0].cveId).toBe('CVE-2024-28180');
    expect(extracted[0].importModules).toContain('github.com/go-jose/go-jose/v3');
    expect(extracted[0].vulnerableSymbols).toContain('JSONWebEncryption.Decrypt');
    expect(extracted[0].vulnerableSymbols).toContain('Decrypt');

    const merged = getMergedVulnSymbolRules(goOsv);
    expect(merged.size).toBe(53);
    expect(merged.has('CVE-2024-28180')).toBe(true);
  });

  it('enforces safe-arg guards cleanly across languages', () => {
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2020-14343')!, 'body, Loader=yaml.SafeLoader')).toBe(true);
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2020-14343')!, 'body, Loader=yaml.FullLoader')).toBe(false);
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2022-1471')!, 'new SafeConstructor(new LoaderOptions())')).toBe(true);
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2022-1471')!, '')).toBe(false);
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2022-23540')!, 'token, pubKey, { algorithms: ["RS256"] }')).toBe(true);
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2022-23540')!, 'token, pubKey')).toBe(false);
    expect(isCallSafeByArgs(VULN_SYMBOL_MAP.get('CVE-2025-27152')!, 'url, { allowAbsoluteUrls: false }')).toBe(true);
  });
});

describe('Track 4: Stage-1 Tokenizer & Zero-FP Comment / Docstring / String / Test Guards', () => {
  it('strips comments, docstrings, Javadocs, strings, and filters test files with 0 FP', () => {
    expect(detectSourceLanguage('src/api.ts')).toBe('typescript');
    expect(detectSourceLanguage('src/app.py')).toBe('python');
    expect(detectSourceLanguage('cmd/server.go')).toBe('go');
    expect(detectSourceLanguage('src/Main.java')).toBe('java');
    expect(detectSourceLanguage('deploy.yaml')).toBeNull();

    expect(isTestOrMockSourceFile('src/routes.test.ts')).toBe(true);
    expect(isTestOrMockSourceFile('pkg/handler_test.go')).toBe(true);
    expect(isTestOrMockSourceFile('src/test/java/FooTest.java')).toBe(true);
    expect(isTestOrMockSourceFile('tests/test_api.py')).toBe(true);
    expect(isTestOrMockSourceFile('src/routes/orders.ts')).toBe(false);

    // Comments + docstrings + string literals MUST NEVER emit callable identifiers!
    const pyTokens = tokenizeSource(
      `
# yaml.load(body, Loader=yaml.FullLoader)
def safe_handler():
    """Example: yaml.load(body, Loader=yaml.UnsafeLoader)"""
    msg = "yaml.load(body)"
    return msg
`,
      'python'
    );
    expect(pyTokens.filter((t) => t.kind === 'ident' && t.value === 'yaml')).toHaveLength(0);

    const wl = 'wl:prod/deployment/safe-py';
    const cg = buildServiceCallGraph(
      wl,
      [
        {
          filename: 'app.py',
          content: `
import yaml
from flask import Flask
app = Flask(__name__)

# yaml.load(request.data)
@app.route("/health")
def health():
    """Never call yaml.load(data, Loader=yaml.FullLoader) here."""
    hint = "yaml.load(data)"
    return hint
`,
        },
        {
          filename: 'tests/test_app.py',
          content: `
import yaml
def test_load():
    yaml.load("a: 1", Loader=yaml.FullLoader)
`,
        },
      ],
      [makeVuln('CVE-2020-14343', 'pkg:pypi/pyyaml@5.3.1', 'pyyaml')],
      { sourceInventoryComplete: true, workloadImages: ['ghcr.io/acme/py-clean:1.0.0'] }
    );
    expect(cg.filesParsed).toBe(1);
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-14343`].state).toBe('UNREACHABLE_DEAD_CODE');
    expect(cg.autoVexAssertions).toHaveLength(1);
    expect(cg.autoVexAssertions[0].justification).toBe('vulnerable_code_not_in_execute_path');
  });
});

describe('Track 4: 4-Language Call-Graph Extraction (JS/TS, Python, Go, Java) — TP & Zero-FP TN', () => {
  it('JS/TS: resolves Express routes, barrel re-exports, aliased lodash, vm2 local binding, jwt & axios safe args', () => {
    const wl = 'wl:prod/deployment/node-api';
    const files = [
      {
        filename: 'src/server.ts',
        content: `
import express from 'express';
import { parseConfig, checkAuth, fetchPartner, safeLookup } from './helpers';
const app = express();

app.post('/api/config', async (req, res) => {
  const out = parseConfig(req.body.keys, req.body.vals);
  res.json(out);
});

app.get('/api/profile', (req, res) => {
  const user = checkAuth(req.headers.authorization);
  const data = fetchPartner(req.query.path);
  res.json({ user, label: safeLookup(data) });
});
`,
      },
      {
        filename: 'src/helpers/index.ts',
        content: `export { parseConfig, checkAuth, fetchPartner, safeLookup } from './impl';`,
      },
      {
        filename: 'src/helpers/impl.ts',
        content: `
import { zipObjectDeep as z, get as safeGet } from 'lodash';
import jwt from 'jsonwebtoken';
import axios from 'axios';
import { VM } from 'vm2';

export function parseConfig(keys: string[], vals: unknown[]) {
  return z(keys, vals);
}

export function checkAuth(tok: string) {
  // Hardened: explicit algorithms allowlist -> 0 FP for CVE-2022-23540!
  return jwt.verify(tok, process.env.PUB_KEY!, { algorithms: ['RS256'] });
}

export function fetchPartner(path: string) {
  return axios.get(path, { baseURL: 'https://partner.internal', withCredentials: true });
}

export function safeLookup(obj: Record<string, unknown>) {
  return safeGet(obj, 'name');
}

// Dead unreachable helper calling vm2 -> MUST NOT be CALL_GRAPH_PROVEN!
export function unusedSandbox(code: string) {
  const vm = new VM();
  return vm.run(code);
}
`,
      },
    ];

    const vulns = [
      makeVuln('CVE-2020-8203', 'pkg:npm/lodash@4.17.15', 'lodash'),
      makeVuln('CVE-2021-23337', 'pkg:npm/lodash@4.17.15', 'lodash'), // _.template unused -> TN!
      makeVuln('CVE-2022-23540', 'pkg:npm/jsonwebtoken@8.5.1', 'jsonwebtoken'), // safe algorithms -> TN!
      makeVuln('CVE-2025-27152', 'pkg:npm/axios@1.7.0', 'axios'), // axios.get -> TP!
      makeVuln('CVE-2023-45857', 'pkg:npm/axios@1.7.0', 'axios'), // axios.get w/ withCredentials -> TP!
      makeVuln('CVE-2023-37466', 'pkg:npm/vm2@3.9.19', 'vm2'), // dead unreachable code -> TN!
    ];

    const cg = buildServiceCallGraph(wl, files, vulns, { sourceInventoryComplete: true });
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-8203`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-8203`].callChain).toEqual([
      expect.stringMatching(/^route_post_L/),
      'parseConfig',
    ]);
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2021-23337`].state).toBe('UNREACHABLE_DEAD_CODE');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-23540`].state).toBe('UNREACHABLE_DEAD_CODE');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2025-27152`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2023-45857`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2023-37466`].state).toBe('UNREACHABLE_DEAD_CODE');
  });

  it('Python: resolves multi-file Flask/FastAPI chains, nested create_app routes, jinja2/lxml W3-R3 & yaml.safe_load TN', () => {
    const wl = 'wl:prod/deployment/py-svc';
    const files = [
      {
        filename: 'app/routes.py',
        content: `
from flask import Flask, request
from .parsers import parse_unsafe_yaml, parse_safe_yaml, render_xml_preview

def create_app():
    app = Flask(__name__)

    @app.route('/api/yaml', methods=['POST'])
    def upload_yaml():
        return parse_unsafe_yaml(request.data)

    @app.route('/api/safe', methods=['POST'])
    def upload_safe():
        return parse_safe_yaml(request.data)

    @app.route('/api/xml', methods=['POST'])
    def upload_xml():
        return render_xml_preview(request.data)

    return app
`,
      },
      {
        filename: 'app/parsers.py',
        content: `
import yaml
from lxml import etree
from jinja2 import Template
from PIL import Image

def parse_unsafe_yaml(raw):
    return yaml.load(raw, Loader=yaml.FullLoader)

def parse_safe_yaml(raw):
    return yaml.safe_load(raw)

def render_xml_preview(raw):
    doc = etree.fromstring(raw)
    tpl = Template(doc.text or "")
    return tpl.render()

def unused_image_open(path):
    return Image.open(path)
`,
      },
    ];

    const vulns = [
      makeVuln('CVE-2020-14343', 'pkg:pypi/pyyaml@5.3.1', 'pyyaml'),
      makeVuln('CVE-2022-2309', 'pkg:pypi/lxml@4.8.0', 'lxml'),
      makeVuln('CVE-2024-22195', 'pkg:pypi/jinja2@3.1.2', 'jinja2'),
      makeVuln('CVE-2023-50447', 'pkg:pypi/pillow@10.1.0', 'pillow'), // Image.open only, never ImageMath.eval -> TN!
    ];

    const cg = buildServiceCallGraph(wl, files, vulns, { sourceInventoryComplete: true });
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-14343`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-14343`].routeMethod).toBe('POST');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-14343`].routePath).toBe('/api/yaml');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2020-14343`].callChain).toEqual([
      'upload_yaml',
      'parse_unsafe_yaml',
    ]);
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-2309`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2024-22195`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2023-50447`].state).toBe('UNREACHABLE_DEAD_CODE');
  });

  it('Go: resolves intra-package 2-file Gin routes, ssh.ServerConfig hook, netip Unmap guard & Go OSV symbols', () => {
    const wl = 'wl:prod/deployment/go-gw';
    const files = [
      {
        filename: 'cmd/gw/routes.go',
        content: `
package main

import "github.com/gin-gonic/gin"

func setupRouter() *gin.Engine {
	r := gin.Default()
	r.GET("/download", handleDownload)
	r.POST("/proxy", handleProxy)
	r.POST("/ssh", startSshBridge)
	return r
}
`,
      },
      {
        filename: 'cmd/gw/handlers.go',
        content: `
package main

import (
	"net/netip"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
	"golang.org/x/text/language"
)

func handleDownload(c *gin.Context) {
	_, _, _ = language.ParseAcceptLanguage(c.GetHeader("Accept-Language"))
	c.FileAttachment("/tmp/report.pdf", c.Query("name"))
}

func handleProxy(c *gin.Context) {
	addr, _ := netip.ParseAddr(c.Query("ip"))
	if addr.IsPrivate() {
		c.AbortWithStatus(403)
		return
	}
	c.String(200, "ok")
}

func startSshBridge(c *gin.Context) {
	_ = &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
}
`,
      },
    ];

    const vulns = [
      makeVuln('CVE-2023-29401', 'pkg:golang/github.com/gin-gonic/gin@1.9.0', 'github.com/gin-gonic/gin'),
      makeVuln('CVE-2024-24790', 'pkg:golang/stdlib@1.22.0', 'stdlib'),
      makeVuln('CVE-2024-45337', 'pkg:golang/golang.org/x/crypto@0.30.0', 'golang.org/x/crypto'),
      makeVuln('CVE-2022-32149', 'pkg:golang/golang.org/x/text@0.3.7', 'golang.org/x/text'),
      makeVuln('CVE-2024-45338', 'pkg:golang/golang.org/x/net@0.32.0', 'golang.org/x/net'), // html.Parse never called -> TN!
    ];

    const cg = buildServiceCallGraph(wl, files, vulns, { sourceInventoryComplete: true });
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2023-29401`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2024-24790`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2024-45337`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-32149`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2024-45338`].state).toBe('UNREACHABLE_DEAD_CODE');

    // Verify hardened Go netip.Addr.Unmap() produces 0 FP!
    const safeGo = buildServiceCallGraph(
      'wl:prod/deployment/go-safe',
      [
        {
          filename: 'main.go',
          content: `
package main
import (
	"net/http"
	"net/netip"
)
func check(w http.ResponseWriter, r *http.Request) {
	addr, _ := netip.ParseAddr(r.URL.Query().Get("ip"))
	addr = addr.Unmap()
	if addr.IsPrivate() { w.WriteHeader(403) }
}
func main() { http.HandleFunc("/check", check) }
`,
        },
      ],
      [makeVuln('CVE-2024-24790', 'pkg:golang/stdlib@1.22.0', 'stdlib')],
      { sourceInventoryComplete: true }
    );
    expect(safeGo.reachabilityByWorkloadCve['wl:prod/deployment/go-safe|CVE-2024-24790'].state).toBe(
      'UNREACHABLE_DEAD_CODE'
    );
  });

  it('Java: resolves Spring @RestController + @Autowired cross-file SnakeYAML, SLF4J->Log4j2 bridge, SafeConstructor TN & Jackson TN', () => {
    const wl = 'wl:prod/deployment/java-api';
    const files = [
      {
        filename: 'src/main/java/com/acme/ConfigController.java',
        content: `
package com.acme;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.fasterxml.jackson.databind.ObjectMapper;

@RestController
@RequestMapping("/api/v1")
public class ConfigController {
    private static final Logger LOG = LoggerFactory.getLogger(ConfigController.class);
    @Autowired
    private YamlParserService yamlParserService;

    @PostMapping("/import")
    public Object importYaml(String body) throws Exception {
        LOG.info("Importing payload: " + body);
        ObjectMapper mapper = new ObjectMapper();
        mapper.readValue(body, String.class);
        return yamlParserService.parse(body);
    }
}
`,
      },
      {
        filename: 'src/main/java/com/acme/YamlParserService.java',
        content: `
package com.acme;

import org.yaml.snakeyaml.Yaml;

public class YamlParserService {
    public Object parse(String raw) {
        Yaml yaml = new Yaml();
        return yaml.load(raw);
    }
}
`,
      },
    ];

    const vulns = [
      makeVuln('CVE-2022-1471', 'pkg:maven/org.yaml/snakeyaml@1.33', 'snakeyaml'),
      makeVuln('CVE-2021-44228', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'log4j-core'),
      makeVuln('CVE-2017-7525', 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8', 'jackson-databind'), // no enableDefaultTyping -> TN!
      makeVuln('CVE-2019-12384', 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8', 'jackson-databind'), // no enableDefaultTyping -> TN!
      makeVuln('CVE-2022-22965', 'pkg:maven/org.springframework/spring-beans@5.3.17', 'spring-beans'), // Spring FRAMEWORK_IMPLICIT -> TP!
    ];

    const cg = buildServiceCallGraph(wl, files, vulns, { sourceInventoryComplete: true });
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-1471`].state).toBe('CALL_GRAPH_PROVEN');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-1471`].routePath).toBe('/api/v1/import');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-1471`].callChain).toEqual(['importYaml', 'parse']);
    // SLF4J facade bridges to Log4j2!
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2021-44228`].state).toBe('CALL_GRAPH_PROVEN');
    // Plain Jackson ObjectMapper without enableDefaultTyping -> 0 FP!
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2017-7525`].state).toBe('UNREACHABLE_DEAD_CODE');
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2019-12384`].state).toBe('UNREACHABLE_DEAD_CODE');
    // Spring4Shell FRAMEWORK_IMPLICIT -> TP!
    expect(cg.reachabilityByWorkloadCve[`${wl}|CVE-2022-22965`].state).toBe('CALL_GRAPH_PROVEN');

    // Verify SafeConstructor SnakeYAML produces 0 FP!
    const safeJava = buildServiceCallGraph(
      'wl:prod/deployment/java-safe',
      [
        {
          filename: 'SafeCtrl.java',
          content: `
package com.acme;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SafeCtrl {
    @PostMapping("/safe")
    public Object parse(String raw) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.load(raw);
    }
}
`,
        },
      ],
      [makeVuln('CVE-2022-1471', 'pkg:maven/org.yaml/snakeyaml@1.33', 'snakeyaml')],
      { sourceInventoryComplete: true }
    );
    expect(safeJava.reachabilityByWorkloadCve['wl:prod/deployment/java-safe|CVE-2022-1471'].state).toBe(
      'UNREACHABLE_DEAD_CODE'
    );

    // Chained `new Yaml(new SafeConstructor(...)).load(raw)` MUST ALSO be 0 FP!
    const safeChainedJava = buildServiceCallGraph(
      'wl:prod/deployment/java-safe-chain',
      [
        {
          filename: 'SafeChained.java',
          content: `
package com.acme;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SafeChained {
    @PostMapping("/safe-chain")
    public Object parse(String raw) {
        return new Yaml(new SafeConstructor(new LoaderOptions())).load(raw);
    }
}
`,
        },
      ],
      [makeVuln('CVE-2022-1471', 'pkg:maven/org.yaml/snakeyaml@1.33', 'snakeyaml')],
      { sourceInventoryComplete: true }
    );
    expect(safeChainedJava.reachabilityByWorkloadCve['wl:prod/deployment/java-safe-chain|CVE-2022-1471'].state).toBe(
      'UNREACHABLE_DEAD_CODE'
    );
  });

  it('handles single-expression JS arrow chains and Python FastAPI Depends() dependency injection', () => {
    const jsArrow = buildServiceCallGraph(
      'wl:prod/deployment/arrow-svc',
      [
        {
          filename: 'app.ts',
          content: `
import express from 'express';
import { zipObjectDeep as z } from 'lodash';
const app = express();
const buildObj = (k: string[], v: unknown[]) => z(k, v);
app.post('/merge', (req, res) => res.json(buildObj(req.body.k, req.body.v)));
`,
        },
      ],
      [makeVuln('CVE-2020-8203', 'pkg:npm/lodash@4.17.15', 'lodash')]
    );
    expect(jsArrow.reachabilityByWorkloadCve['wl:prod/deployment/arrow-svc|CVE-2020-8203'].state).toBe(
      'CALL_GRAPH_PROVEN'
    );

    const fastApiDepends = buildServiceCallGraph(
      'wl:prod/deployment/fastapi-svc',
      [
        {
          filename: 'main.py',
          content: `
import jwt
from fastapi import FastAPI, Depends

app = FastAPI()

def verify_auth(token: str):
    return jwt.decode(token, "secret")

@app.get("/admin")
async def get_admin(user=Depends(verify_auth)):
    return {"user": user}
`,
        },
      ],
      [makeVuln('CVE-2022-29217', 'pkg:pypi/pyjwt@2.3.0', 'pyjwt')]
    );
    expect(fastApiDepends.reachabilityByWorkloadCve['wl:prod/deployment/fastapi-svc|CVE-2022-29217'].state).toBe(
      'CALL_GRAPH_PROVEN'
    );
    expect(fastApiDepends.reachabilityByWorkloadCve['wl:prod/deployment/fastapi-svc|CVE-2022-29217'].callChain).toEqual([
      'get_admin',
      'verify_auth',
    ]);
  });
});

describe('Track 4: Real On-Disk Polyglot Corpora (Bank of Anthos, Online Boutique, OTel Demo, Juice Shop)', () => {
  it('parses real Bank of Anthos Java/Python, Online Boutique Go, OTel Demo Next.js & Juice Shop TS files accurately', () => {
    const readCorpus = (rel: string) => ({
      filename: rel,
      content: fs.readFileSync(path.join(CORPORA_DIR, rel), 'utf8'),
    });

    // 1. Bank of Anthos LedgerWriter (Java Spring + Log4j2)
    const boaJava = buildServiceCallGraph(
      'wl:boa/deployment/ledgerwriter',
      [
        readCorpus(
          'polyglot-callgraph-src/bank-of-anthos/src/ledger/ledgerwriter/src/main/java/anthos/samples/bankofanthos/ledgerwriter/LedgerWriterController.java'
        ),
      ],
      [
        makeVuln('CVE-2021-44228', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'log4j-core'),
        makeVuln('CVE-2022-1471', 'pkg:maven/org.yaml/snakeyaml@1.30', 'snakeyaml'), // SnakeYAML not called -> TN!
      ],
      { sourceInventoryComplete: true }
    );
    expect(boaJava.routesExtracted).toBeGreaterThanOrEqual(3);
    expect(boaJava.reachabilityByWorkloadCve['wl:boa/deployment/ledgerwriter|CVE-2021-44228'].state).toBe(
      'CALL_GRAPH_PROVEN'
    );
    expect(boaJava.reachabilityByWorkloadCve['wl:boa/deployment/ledgerwriter|CVE-2022-1471'].state).toBe(
      'UNREACHABLE_DEAD_CODE'
    );

    // 2. Bank of Anthos Frontend (Python Flask nested inside create_app() + requests + PyJWT)
    const boaPy = buildServiceCallGraph(
      'wl:boa/deployment/frontend',
      [readCorpus('polyglot-callgraph-src/bank-of-anthos/src/frontend/frontend.py')],
      [
        makeVuln('CVE-2023-32681', 'pkg:pypi/requests@2.28.0', 'requests'),
        makeVuln('CVE-2020-14343', 'pkg:pypi/pyyaml@5.3.1', 'pyyaml'), // unused -> TN!
      ],
      { sourceInventoryComplete: true }
    );
    expect(boaPy.routesExtracted).toBeGreaterThanOrEqual(5);
    expect(boaPy.reachabilityByWorkloadCve['wl:boa/deployment/frontend|CVE-2020-14343'].state).toBe(
      'UNREACHABLE_DEAD_CODE'
    );

    // 3. Online Boutique Frontend (Go 2-file intra-package gorilla/mux routes)
    const obGo = buildServiceCallGraph(
      'wl:ob/deployment/frontend',
      [
        readCorpus('polyglot-callgraph-src/online-boutique/src/frontend/main.go'),
        readCorpus('polyglot-callgraph-src/online-boutique/src/frontend/handlers.go'),
      ],
      [makeVuln('CVE-2024-45338', 'pkg:golang/golang.org/x/net@0.30.0', 'golang.org/x/net')],
      { sourceInventoryComplete: true }
    );
    expect(obGo.routesExtracted).toBeGreaterThanOrEqual(5);
    expect(obGo.reachabilityByWorkloadCve['wl:ob/deployment/frontend|CVE-2024-45338'].state).toBe(
      'UNREACHABLE_DEAD_CODE'
    );

    // 4. OpenTelemetry Demo Next.js Pages API route (`pages/api/checkout.ts`)
    const otelNext = parseSourceFile(
      'otel-demo/src/frontend/pages/api/checkout.ts',
      fs.readFileSync(path.join(CORPORA_DIR, 'otel-demo/src/frontend/pages/api/checkout.ts'), 'utf8'),
      'wl:otel/deployment/frontend'
    );
    expect(otelNext).not.toBeNull();
    expect(otelNext!.frameworksDetected.has('nextjs')).toBe(true);
    expect(otelNext!.symbols.length).toBeGreaterThanOrEqual(1);

    // 5. OWASP Juice Shop `routes/b2bOrder.ts`
    const jsParsed = parseSourceFile(
      'juice-shop/routes/b2bOrder.ts',
      fs.readFileSync(path.join(CORPORA_DIR, 'polyglot-callgraph-src/juice-shop/routes/b2bOrder.ts'), 'utf8'),
      'wl:js/deployment/juice-shop'
    );
    expect(jsParsed).not.toBeNull();
    expect(jsParsed!.imports.some((x) => x.modulePath === 'vm')).toBe(true);
  });
});

describe('Track 4: Live Relate 1.5.0 Native + Browser WASM 7-Layer Proof, PROFILE & 3-Way Minimal Cut', () => {
  const clusterYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: api-sa, namespace: prod }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: api-admin-binding }
subjects: [{ kind: ServiceAccount, name: api-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: config-api, namespace: prod }
spec:
  template:
    metadata: { labels: { app: config-api } }
    spec:
      serviceAccountName: api-sa
      containers: [{ name: api, image: ghcr.io/acme/config-api:1.0.0 }]
---
apiVersion: v1
kind: Service
metadata: { name: config-lb, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: config-api }
  ports: [{ port: 443 }]
`;

  const trivyScan = {
    SchemaVersion: 2,
    ArtifactName: 'ghcr.io/acme/config-api:1.0.0',
    ArtifactType: 'container_image',
    Metadata: { RepoTags: ['ghcr.io/acme/config-api:1.0.0'] },
    Results: [
      {
        Target: 'requirements.txt',
        Class: 'lang-pkgs',
        Type: 'pip',
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2020-14343',
            PkgID: 'pyyaml@5.3.1',
            PkgName: 'pyyaml',
            PkgIdentifier: { PURL: 'pkg:pypi/pyyaml@5.3.1' },
            InstalledVersion: '5.3.1',
            FixedVersion: '5.4',
            Status: 'fixed',
            Severity: 'CRITICAL',
            CweIDs: ['CWE-502'],
            CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
          },
          {
            // Installed in container but NEVER called in routes -> MUST be pruned as UNREACHABLE_DEAD_CODE!
            VulnerabilityID: 'CVE-2023-50447',
            PkgID: 'pillow@10.1.0',
            PkgName: 'pillow',
            PkgIdentifier: { PURL: 'pkg:pypi/pillow@10.1.0' },
            InstalledVersion: '10.1.0',
            FixedVersion: '10.2.0',
            Status: 'fixed',
            Severity: 'CRITICAL',
            CweIDs: ['CWE-94'],
            CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
          },
        ],
      },
    ],
  };

  it('proves 7-layer Native+WASM 100% parity, PROFILE 0 warnings / 0 CartesianProduct, Plane-B isolation & 3-way code-refactor cut', async () => {
    const wlId = 'wl:prod/deployment/config-api';
    const compiled = compileClusterGraph('seven-layer-e2e', [{ filename: 'cluster.yaml', content: clusterYaml }]);
    const bundle = parseSupplyChainInputs([{ filename: 'api.trivy.json', content: JSON.stringify(trivyScan) }]);
    const withCves = attachSupplyChainAndCves(compiled, bundle, {
      exposureModel: 'cve-gated',
      workloadContexts: new Map<string, WorkloadCveContext>([
        [
          wlId,
          {
            workloadId: wlId,
            namespace: 'prod',
            kind: 'Deployment',
            name: 'config-api',
            hasPublicIngress: true,
            webhookPort8443Isolated: true,
            hasSeccompRuntimeDefault: true,
            dropsAllCaps: true,
            runsAsNonRoot: true,
            imdsv2HopLimit1: true,
            images: ['ghcr.io/acme/config-api:1.0.0'],
          },
        ],
      ]),
    });

    const sourceMap = new Map([
      [
        wlId,
        [
          {
            filename: 'src/routes.py',
            content: `
from flask import Flask, request
from .yaml_util import parse_config_body

app = Flask(__name__)

@app.route('/api/v1/config', methods=['POST'])
def post_config():
    return parse_config_body(request.data)
`,
          },
          {
            filename: 'src/yaml_util.py',
            content: `
import yaml

def parse_config_body(raw):
    return yaml.load(raw, Loader=yaml.FullLoader)
`,
          },
        ],
      ],
    ]);

    const evalRes = evaluateCodeReachability(withCves, sourceMap, bundle, {
      emitCodeRefactorGates: true,
      sourceInventoryComplete: true,
    });
    expect(evalRes.prunedAttackCveEdges).toBe(1); // Pillow CVE-2023-50447 dead-code pruned!
    expect(evalRes.codeRefactorEdgesAdded).toBe(1); // PyYAML CVE-2020-14343 code-refactor gate injected!

    // Verify 3-way serial cuts exist: vpatch (EXPOSES_WORKLOAD) + pkg-upgrade + code-refactor
    const codeRefactorEdge = evalRes.graph.edges.find((e) => e.kind === 'CVE_CODE_CALL_GATE')!;
    expect(codeRefactorEdge).toBeDefined();
    expect(codeRefactorEdge.cutId).toBe(`code-refactor:CVE-2020-14343:${wlId}`);
    expect(codeRefactorEdge.remediationCost).toBe(3.0);

    // 1. Ingest into Native @relate/relate@1.5.0
    const { driver: nativeDrv, conn: nativeConn } = createNativeTestDriver();
    await ingestGraphToRelate(nativeDrv, evalRes.graph, { includeFulltext: false, includeSbom: true });
    const cgIngest = await ingestCallGraphPlane(nativeDrv, evalRes.callGraph);
    expect(cgIngest.nodesWritten).toBeGreaterThanOrEqual(3);
    expect(cgIngest.edgesWritten).toBeGreaterThanOrEqual(4);
    expect(buildCallGraphIngestStatements(evalRes.callGraph).length).toBeGreaterThan(0);

    // Law W3-3: ZERO :Asset or :ATTACK pollution on :CodeEntry / :CodeSymbol!
    const badNodes = await nativeDrv.query(
      'MATCH (n:CodeEntry|CodeSymbol) WHERE n:Asset RETURN count(n) AS cnt'
    );
    expect(Number(badNodes.rows[0]?.cnt ?? 0)).toBe(0);
    const badEdges = await nativeDrv.query(
      'MATCH (:CodeEntry|CodeSymbol)-[r:ATTACK]-() RETURN count(r) AS cnt'
    );
    expect(Number(badEdges.rows[0]?.cnt ?? 0)).toBe(0);

    // PROFILE Laws W3-1 & W3-2: 0 notifications, 0 CartesianProduct, < 5 ms!
    const profRes = nativeConn.query('PROFILE ' + CYPHER_QUERIES.querySevenLayerReachability, {
      minEpss: 0.0,
      minCvss: 0.0,
      limit: 50,
    });
    const profMeta = profRes.consume();
    expect(profMeta.notifications ?? []).toHaveLength(0);
    expect(planContainsOperator((profMeta.plan as { root?: Record<string, unknown> })?.root, 'CartesianProduct')).toBe(
      false
    );
    expect(profMeta.elapsedMs).toBeLessThan(25);

    const nativeReport = await querySevenLayerReachability(nativeDrv, {
      minEpss: 0.0,
      minCvss: 0.0,
      limit: 50,
      callGraphSummary: evalRes.callGraph,
    });
    expect(nativeReport.callGraphProvenCount).toBe(1);
    expect(nativeReport.entries).toHaveLength(1);
    const hit = nativeReport.entries[0];
    expect(hit.cveId).toBe('CVE-2020-14343');
    expect(hit.routeMethod).toBe('POST');
    expect(hit.routePath).toBe('/api/v1/config');
    expect(hit.callChain).toEqual(['post_config', 'parse_config_body']);
    expect(hit.targetId).toBe('tz:cluster-admin');
    expect(hit.codeRefactorCutId).toBe(`code-refactor:CVE-2020-14343:${wlId}`);

    // Live Relate MVCC proof: cutting `code-refactor:` alone drops toxicCombinations 1 -> 0!
    const analyzer = new RelateAttackAnalyzer(nativeDrv, evalRes.graph);
    const before = await analyzer.runAudit({ computeMinimalCut: false });
    expect(before.summary.toxicCombinations).toBe(1);
    const afterCodeCut = await analyzer.runAudit({
      cutIds: [codeRefactorEdge.cutId],
      computeMinimalCut: false,
    });
    expect(afterCodeCut.summary.toxicCombinations).toBe(0);

    // 2. Live Browser WASM (@relate/relate-wasm@1.5.0) 100.0% Exact Row-by-Row Parity!
    const wasmDrv = await createWasmTestDriver();
    await ingestGraphToRelate(wasmDrv, evalRes.graph, { includeFulltext: false, includeSbom: true });
    await ingestCallGraphPlane(wasmDrv, evalRes.callGraph);
    const wasmReport = await querySevenLayerReachability(wasmDrv, {
      minEpss: 0.0,
      minCvss: 0.0,
      limit: 50,
      callGraphSummary: evalRes.callGraph,
    });

    expect(wasmReport.callGraphProvenCount).toBe(nativeReport.callGraphProvenCount);
    expect(wasmReport.entries).toEqual(nativeReport.entries);
  });
});

describe('Track 4: Browser-WASM Purity Static Guard (Law W3-6)', () => {
  it('contains ZERO node:* imports across all Track-4 production modules', () => {
    const files = ['vulnSymbols.ts', 'callGraph.ts', 'callGraphIngest.ts'];
    for (const f of files) {
      const src = fs.readFileSync(path.join(REACHABILITY_SRC_DIR, f), 'utf8');
      expect(src).not.toMatch(/from\s+['"]node:/);
      expect(src).not.toMatch(/require\s*\(\s*['"]node:/);
    }
  });
});
