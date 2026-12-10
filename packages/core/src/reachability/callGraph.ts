import type {
  CallSite,
  CodeReachabilityState,
  CompiledGraph,
  CoverageState,
  DynamicBarrierFinding,
  EvidenceQuality,
  FunctionSymbolDef,
  GraphEdge,
  GraphNode,
  NormalizedPackage,
  NormalizedVulnerability,
  ReachabilityEvidenceSource,
  RouteEntrySite,
  SbomEdge,
  SbomNode,
  ServiceCallGraphSummary,
  SourceLanguage,
  SupplyChainBundle,
  VexAssertion,
  VexProductScope,
  VulnSymbolRule,
} from '../model/types.js';
import type { SourceInput } from '../parser/k8sParser.js';
import { normalizeImageRef, normalizePurl } from '../parser/imageRef.js';
import {
  getMergedVulnSymbolRules,
  isCallSafeByArgs,
  VULN_RULE_MATCH_HINTS,
} from './vulnSymbols.js';
import {
  isExternalReachabilityInput,
  parseExternalReachabilityInputs,
} from './externalReachability.js';

export * from './externalReachability.js';

export type SourceTokenKind = 'ident' | 'string' | 'number' | 'punct' | 'newline';

export interface SourceToken {
  kind: SourceTokenKind;
  value: string;
  line: number;
  indent?: number;
}

export interface ImportedBinding {
  localAlias: string;
  modulePath: string;
  importedSymbol?: string;
  isRelative: boolean;
  line: number;
}

export interface InternalCallSite extends CallSite {
  receiver?: string;
  methodName: string;
  isConstructor?: boolean;
  argSnippet: string;
  localTypeModule?: string;
  localTypeSymbol?: string;
  localSafeReason?: string;
}

export interface ParsedSourceFile {
  filePath: string;
  language: SourceLanguage;
  workloadId: string;
  packageName?: string;
  imports: ImportedBinding[];
  wildcardImportModules: string[];
  reExports: Array<{ fromModule: string; exportedName: string; localName: string }>;
  routes: RouteEntrySite[];
  symbols: FunctionSymbolDef[];
  callsBySymbolId: Map<string, InternalCallSite[]>;
  frameworksDetected: Set<string>;
  rawContent: string;
}

export interface CallGraphBuildManifest {
  imageDigest?: string;
  expectedSourceFiles?: string[];
  entrypointsDeclared?: boolean;
  complete?: boolean;
}

export interface BuildServiceCallGraphOptions {
  osvAdvisories?: Array<Record<string, unknown>>;
  installedPackages?: NormalizedPackage[];
  /** Optional external compiler/runtime reachability inputs (SCIP binary/JSON, govulncheck -json, runtime traces). */
  externalInputs?: SourceInput[];
  /** Optional convenience SCIP index input (string content or SourceInput). */
  scipIndex?: SourceInput | string;
  /** Optional convenience Go govulncheck JSON/NDJSON input. */
  govulncheck?: SourceInput | string;
  /** Optional convenience runtime symbol trace input. */
  runtimeTrace?: SourceInput | string;
  /** Optional canonical image/artifact refs bound to this workload (from K8s manifest or SBOM). */
  workloadImages?: string[];
  /** Explicit attestation that the supplied source files cover all executable code for this workload. */
  sourceInventoryComplete?: boolean;
  /** Optional build/artifact inventory binding source files and entrypoints to the workload image. */
  buildManifest?: CallGraphBuildManifest;
  /** Optional explicit reverse-BFS hop budget (default: unbounded). Exceeding it marks the finding uncertain rather than dead code. */
  maxCallDepth?: number;
  /** Optional explicit reverse-BFS visited-node budget (default: unbounded). Exceeding it marks the finding uncertain rather than dead code. */
  maxVisitedNodes?: number;
}

export type CallGraphAnalysisOptions = BuildServiceCallGraphOptions;

export interface EvaluateCodeReachabilityOptions {
  emitCodeRefactorGates?: boolean;
  osvAdvisories?: Array<Record<string, unknown>>;
  /** Optional external reachability inputs applied across workloads (or filtered by workloadId). */
  externalInputs?: SourceInput[];
  /** Optional convenience SCIP index input. */
  scipIndex?: SourceInput | string;
  /** Optional convenience Go govulncheck JSON/NDJSON input. */
  govulncheck?: SourceInput | string;
  /** Optional convenience runtime symbol trace input. */
  runtimeTrace?: SourceInput | string;
  /** Optional per-workload external reachability inputs. */
  workloadExternalMap?: Map<string, SourceInput[]>;
  /** Explicit attestation that supplied source files cover all executable code for the scanned workloads. */
  sourceInventoryComplete?: boolean;
  /** Optional build/artifact inventory binding source files and entrypoints to the workload image. */
  buildManifest?: CallGraphBuildManifest;
  /** Optional explicit reverse-BFS hop budget (default: unbounded). */
  maxCallDepth?: number;
  /** Optional explicit reverse-BFS visited-node budget (default: unbounded). */
  maxVisitedNodes?: number;
}

const JS_REGEX_PREV_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'typeof',
  'in',
  'of',
  'else',
  'do',
  'yield',
  'await',
  'new',
]);

const JS_REGEX_PREV_PUNCTS = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '=',
  '!',
  '?',
  '&',
  '|',
  '=>',
  '~',
  '+',
  '-',
  '*',
  '%',
  '<',
  '>',
]);

const CONTROL_KEYWORDS = new Set([
  'if',
  'else',
  'for',
  'while',
  'switch',
  'catch',
  'try',
  'finally',
  'return',
  'throw',
  'typeof',
  'instanceof',
  'delete',
  'void',
  'await',
  'async',
  'export',
  'import',
  'from',
  'class',
  'function',
  'const',
  'let',
  'var',
  'def',
  'lambda',
  'elif',
  'except',
  'with',
  'as',
  'pass',
  'yield',
  'assert',
  'print',
  'func',
  'defer',
  'go',
  'select',
  'range',
  'type',
  'struct',
  'interface',
  'map',
  'chan',
  'package',
  'public',
  'private',
  'protected',
  'static',
  'final',
  'synchronized',
  'abstract',
  'native',
  'extends',
  'implements',
  'throws',
  'super',
  'this',
]);

function normalizeSlashPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Detects supported application source language by file extension.
 */
export function detectSourceLanguage(filePath: string): SourceLanguage | null {
  const clean = normalizeSlashPath(filePath).toLowerCase();
  if (/\.(?:ts|tsx|mts|cts)$/.test(clean) && !clean.endsWith('.d.ts')) return 'typescript';
  if (/\.(?:js|jsx|mjs|cjs)$/.test(clean)) return 'javascript';
  if (clean.endsWith('.py')) return 'python';
  if (clean.endsWith('.go')) return 'go';
  if (clean.endsWith('.java')) return 'java';
  return null;
}

/**
 * Filters out unit test, fixture, mock, and benchmark-test files to prevent false reachability.
 */
export function isTestOrMockSourceFile(filePath: string): boolean {
  const clean = normalizeSlashPath(filePath);
  if (/(?:^|\/)(?:test|tests|__tests__|spec|specs|mocks|__mocks__|fixtures|testdata|e2e)\//i.test(clean)) {
    return true;
  }
  const base = clean.slice(clean.lastIndexOf('/') + 1);
  if (/\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(base)) return true;
  if (/_test\.go$/i.test(base)) return true;
  if (/(?:Test|Tests|IT)\.java$/.test(base)) return true;
  if (/^test_.*\.py$|_test\.py$/i.test(base)) return true;
  return false;
}

function isIdentStart(ch: number): boolean {
  return (
    (ch >= 65 && ch <= 90) ||
    (ch >= 97 && ch <= 122) ||
    ch === 95 ||
    ch === 36
  );
}

function isIdentPart(ch: number): boolean {
  return isIdentStart(ch) || (ch >= 48 && ch <= 57);
}

function isDigit(ch: number): boolean {
  return ch >= 48 && ch <= 57;
}

/**
 * Stage 1: Deterministic O(N) comment-, docstring-, and string-aware tokenizer for JS/TS, Python, Go, and Java.
 * - Strips all `//`, `/* ... *\/`, and `#` comments (0 tokens emitted -> 0 false positives!).
 * - Emits string literals, Python triple-quoted docstrings, Go raw strings, and Java text blocks strictly as
 *   `kind: 'string'` (never `ident`), while still tokenizing nested `${...}` JS/TS template interpolations.
 * - Preserves exact 1-based `line` numbers and Python logical-line `indent` widths.
 */
export function tokenizeSource(content: string, language: SourceLanguage): SourceToken[] {
  const tokens: SourceToken[] = [];
  const len = content.length;
  const isPython = language === 'python';
  const isJs = language === 'javascript' || language === 'typescript';
  const isGo = language === 'go';
  const isJava = language === 'java';

  let i = 0;
  let line = 1;
  let parenDepth = 0;
  let atLineStart = true;

  // Stack for JS/TS template literal `${ ... }` interpolation brace depths
  const templateBraceStack: number[] = [];
  let braceDepth = 0;

  const measureIndent = (pos: number): { indent: number; nextPos: number; isBlankOrComment: boolean } => {
    let p = pos;
    let indent = 0;
    while (p < len) {
      const c = content.charCodeAt(p);
      if (c === 32) {
        indent++;
        p++;
      } else if (c === 9) {
        indent += 4;
        p++;
      } else {
        break;
      }
    }
    if (p >= len) return { indent, nextPos: p, isBlankOrComment: true };
    const ch = content.charCodeAt(p);
    if (ch === 10 || ch === 13) return { indent, nextPos: p, isBlankOrComment: true };
    if (isPython && ch === 35) return { indent, nextPos: p, isBlankOrComment: true };
    return { indent, nextPos: p, isBlankOrComment: false };
  };

  const lastSignificantToken = (): SourceToken | null => {
    for (let k = tokens.length - 1; k >= 0; k--) {
      if (tokens[k].kind !== 'newline') return tokens[k];
    }
    return null;
  };

  const scanTemplateChunk = (): void => {
    const startLine = line;
    let buf = '';
    while (i < len) {
      const ch = content[i];
      if (ch === '\\' && i + 1 < len) {
        if (content[i + 1] === '\n') line++;
        buf += content[i + 1];
        i += 2;
        continue;
      }
      if (ch === '`') {
        i++;
        tokens.push({ kind: 'string', value: buf, line: startLine });
        return;
      }
      if (ch === '$' && content[i + 1] === '{') {
        tokens.push({ kind: 'string', value: buf, line: startLine });
        i += 2;
        braceDepth++;
        templateBraceStack.push(braceDepth);
        tokens.push({ kind: 'punct', value: '${', line });
        return;
      }
      if (ch === '\n') line++;
      buf += ch;
      i++;
    }
    tokens.push({ kind: 'string', value: buf, line: startLine });
  };

  while (i < len) {
    if (atLineStart && isPython && parenDepth === 0) {
      const m = measureIndent(i);
      if (!m.isBlankOrComment) {
        tokens.push({ kind: 'newline', value: '\n', line, indent: m.indent });
      }
      i = m.nextPos;
      atLineStart = false;
      if (i >= len) break;
    }

    const ch = content[i];
    const code = content.charCodeAt(i);

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i++;
      continue;
    }

    // Python backslash line continuation
    if (isPython && ch === '\\') {
      let j = i + 1;
      while (j < len && (content[j] === ' ' || content[j] === '\t' || content[j] === '\r')) j++;
      if (j < len && content[j] === '\n') {
        line++;
        i = j + 1;
        continue;
      }
    }

    // Newline
    if (ch === '\n') {
      line++;
      i++;
      atLineStart = true;
      continue;
    }

    atLineStart = false;

    // Python `#` comment
    if (isPython && ch === '#') {
      while (i < len && content[i] !== '\n') i++;
      continue;
    }

    // C-style `//` and `/* ... */` comments
    if (!isPython && ch === '/' && i + 1 < len) {
      const next = content[i + 1];
      if (next === '/') {
        i += 2;
        while (i < len && content[i] !== '\n') i++;
        continue;
      }
      if (next === '*') {
        i += 2;
        while (i < len) {
          if (content[i] === '\n') line++;
          if (content[i] === '*' && content[i + 1] === '/') {
            i += 2;
            break;
          }
          i++;
        }
        continue;
      }
      // JS/TS regex literal `/.../`
      if (isJs) {
        const prev = lastSignificantToken();
        const canStartRegex =
          !prev ||
          (prev.kind === 'punct' && JS_REGEX_PREV_PUNCTS.has(prev.value)) ||
          (prev.kind === 'ident' && JS_REGEX_PREV_KEYWORDS.has(prev.value));
        if (canStartRegex) {
          const startLine = line;
          let j = i + 1;
          let inClass = false;
          let closed = false;
          while (j < len && content[j] !== '\n') {
            if (content[j] === '\\') {
              j += 2;
              continue;
            }
            if (content[j] === '[') inClass = true;
            else if (content[j] === ']') inClass = false;
            else if (content[j] === '/' && !inClass) {
              j++;
              while (j < len && /[a-z]/i.test(content[j])) j++;
              closed = true;
              break;
            }
            j++;
          }
          if (closed) {
            tokens.push({ kind: 'string', value: content.slice(i, j), line: startLine });
            i = j;
            continue;
          }
        }
      }
    }

    // Python prefixed strings (`r"..."`, `f"..."`, `b"..."`, `u"..."`, `fr"""..."""`, etc.)
    if (isPython && /[rRbBfFuU]/.test(ch)) {
      let p = i;
      while (p < len && p - i < 2 && /[rRbBfFuU]/.test(content[p])) p++;
      if (p < len && (content[p] === '"' || content[p] === "'")) {
        const quote = content[p];
        const startLine = line;
        if (content[p + 1] === quote && content[p + 2] === quote) {
          i = p + 3;
          let buf = '';
          while (i < len) {
            if (content[i] === '\\' && i + 1 < len) {
              if (content[i + 1] === '\n') line++;
              buf += content[i + 1];
              i += 2;
              continue;
            }
            if (content[i] === quote && content[i + 1] === quote && content[i + 2] === quote) {
              i += 3;
              break;
            }
            if (content[i] === '\n') line++;
            buf += content[i];
            i++;
          }
          tokens.push({ kind: 'string', value: buf, line: startLine });
          continue;
        }
        i = p + 1;
        let buf = '';
        while (i < len && content[i] !== '\n') {
          if (content[i] === '\\' && i + 1 < len) {
            buf += content[i + 1];
            i += 2;
            continue;
          }
          if (content[i] === quote) {
            i++;
            break;
          }
          buf += content[i];
          i++;
        }
        tokens.push({ kind: 'string', value: buf, line: startLine });
        continue;
      }
    }

    // String literals: triple-quoted (Python / Java text blocks), single, double, backtick
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const startLine = line;
      if ((isPython || (isJava && quote === '"')) && content[i + 1] === quote && content[i + 2] === quote) {
        i += 3;
        let buf = '';
        while (i < len) {
          if (content[i] === '\\' && i + 1 < len) {
            if (content[i + 1] === '\n') line++;
            buf += content[i + 1];
            i += 2;
            continue;
          }
          if (content[i] === quote && content[i + 1] === quote && content[i + 2] === quote) {
            i += 3;
            break;
          }
          if (content[i] === '\n') line++;
          buf += content[i];
          i++;
        }
        tokens.push({ kind: 'string', value: buf, line: startLine });
        continue;
      }
      i++;
      let buf = '';
      while (i < len && content[i] !== '\n') {
        if (content[i] === '\\' && i + 1 < len) {
          buf += content[i + 1];
          i += 2;
          continue;
        }
        if (content[i] === quote) {
          i++;
          break;
        }
        buf += content[i];
        i++;
      }
      tokens.push({ kind: 'string', value: buf, line: startLine });
      continue;
    }

    if (ch === '`') {
      if (isGo) {
        const startLine = line;
        i++;
        let buf = '';
        while (i < len && content[i] !== '`') {
          if (content[i] === '\n') line++;
          buf += content[i];
          i++;
        }
        if (i < len) i++;
        tokens.push({ kind: 'string', value: buf, line: startLine });
        continue;
      }
      if (isJs) {
        i++;
        scanTemplateChunk();
        continue;
      }
    }

    // Identifiers
    if (isIdentStart(code)) {
      const start = i;
      i++;
      while (i < len && isIdentPart(content.charCodeAt(i))) i++;
      tokens.push({ kind: 'ident', value: content.slice(start, i), line });
      continue;
    }

    // Numbers
    if (isDigit(code)) {
      const start = i;
      i++;
      while (i < len && (isDigit(content.charCodeAt(i)) || content[i] === '.' || content[i] === '_' || /[xXa-fA-FeE]/.test(content[i]))) {
        i++;
      }
      tokens.push({ kind: 'number', value: content.slice(start, i), line });
      continue;
    }

    // Multi-char punctuation
    if (ch === '=' && content[i + 1] === '>') {
      tokens.push({ kind: 'punct', value: '=>', line });
      i += 2;
      continue;
    }
    if (ch === ':' && content[i + 1] === '=') {
      tokens.push({ kind: 'punct', value: ':=', line });
      i += 2;
      continue;
    }
    if ((ch === ':' && content[i + 1] === ':') || (ch === '?' && content[i + 1] === '.')) {
      tokens.push({ kind: 'punct', value: content.slice(i, i + 2), line });
      i += 2;
      continue;
    }

    // Single-char punctuation & nesting depth tracking
    if (ch === '(' || ch === '[') {
      parenDepth++;
      tokens.push({ kind: 'punct', value: ch, line });
      i++;
      continue;
    }
    if (ch === ')' || ch === ']') {
      parenDepth = Math.max(0, parenDepth - 1);
      tokens.push({ kind: 'punct', value: ch, line });
      i++;
      continue;
    }
    if (ch === '{') {
      braceDepth++;
      if (isPython) parenDepth++;
      tokens.push({ kind: 'punct', value: ch, line });
      i++;
      continue;
    }
    if (ch === '}') {
      if (isJs && templateBraceStack.length > 0 && templateBraceStack[templateBraceStack.length - 1] === braceDepth) {
        templateBraceStack.pop();
        braceDepth = Math.max(0, braceDepth - 1);
        tokens.push({ kind: 'punct', value: '}', line });
        i++;
        scanTemplateChunk();
        continue;
      }
      braceDepth = Math.max(0, braceDepth - 1);
      if (isPython) parenDepth = Math.max(0, parenDepth - 1);
      tokens.push({ kind: 'punct', value: ch, line });
      i++;
      continue;
    }

    tokens.push({ kind: 'punct', value: ch, line });
    i++;
  }

  return tokens;
}

/**
 * Finds the matching closing delimiter index (`)`, `]`, `}`) starting at `openIdx`.
 */
function findMatchingClose(tokens: SourceToken[], openIdx: number, openChar: string, closeChar: string): number {
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'punct') {
      if (t.value === openChar || (openChar === '{' && t.value === '${')) depth++;
      else if (t.value === closeChar) {
        depth--;
        if (depth === 0) return i;
      }
    }
  }
  return tokens.length - 1;
}

/**
 * Reconstructs a concise trimmed argument snippet (max 220 chars) inside `( ... )` for safe-arg evaluation.
 */
function buildArgSnippet(tokens: SourceToken[], openParenIdx: number, closeParenIdx: number): string {
  const parts: string[] = [];
  let charLen = 0;
  for (let i = openParenIdx + 1; i < closeParenIdx && charLen < 220; i++) {
    const t = tokens[i];
    if (t.kind === 'newline') continue;
    const piece = t.kind === 'string' ? `"${t.value}"` : t.value;
    parts.push(piece);
    charLen += piece.length + 1;
  }
  return parts.join(' ').replace(/\s*([.,()[\]{}:])\s*/g, '$1').replace(/,/g, ', ').slice(0, 220);
}

/**
 * Splits top-level comma-separated argument token ranges inside `( ... )`.
 */
function splitTopLevelArgs(tokens: SourceToken[], openParenIdx: number, closeParenIdx: number): Array<[number, number]> {
  const args: Array<[number, number]> = [];
  let depth = 0;
  let start = openParenIdx + 1;
  for (let i = openParenIdx + 1; i < closeParenIdx; i++) {
    const t = tokens[i];
    if (t.kind === 'punct') {
      if (t.value === '(' || t.value === '[' || t.value === '{' || t.value === '${') depth++;
      else if (t.value === ')' || t.value === ']' || t.value === '}') depth = Math.max(0, depth - 1);
      else if (t.value === ',' && depth === 0) {
        args.push([start, i]);
        start = i + 1;
      }
    }
  }
  if (start < closeParenIdx) {
    args.push([start, closeParenIdx]);
  }
  return args;
}

function makeSymbolId(workloadId: string, filePath: string, qualifiedName: string): string {
  return `sym:${workloadId}:${normalizeSlashPath(filePath)}:${qualifiedName}`;
}

function makeRouteId(workloadId: string, method: string, routePath: string, line: number): string {
  return `route:${workloadId}:${method.toUpperCase()}:${routePath || '/'}#L${line}`;
}

function addCallToMap(
  map: Map<string, InternalCallSite[]>,
  symId: string,
  call: InternalCallSite
): void {
  let arr = map.get(symId);
  if (!arr) {
    arr = [];
    map.set(symId, arr);
  }
  arr.push(call);
}

/**
 * Extracts a backwards dotted identifier chain ending at `endIdx` (e.g. `a.b.c`).
 */
function extractDottedChainBefore(tokens: SourceToken[], endIdx: number): { chain: string[]; startIdx: number } {
  const chain: string[] = [];
  let idx = endIdx;
  while (idx >= 0) {
    const t = tokens[idx];
    if (t.kind === 'ident') {
      chain.unshift(t.value);
      if (idx - 2 >= 0 && tokens[idx - 1].kind === 'punct' && (tokens[idx - 1].value === '.' || tokens[idx - 1].value === '?.')) {
        idx -= 2;
        continue;
      }
      return { chain, startIdx: idx };
    }
    break;
  }
  return { chain, startIdx: endIdx };
}

// ============================================================================
// Language Extractor 1: JavaScript / TypeScript
// ============================================================================

function parseJsTsSource(
  filePath: string,
  content: string,
  workloadId: string,
  language: 'javascript' | 'typescript'
): ParsedSourceFile {
  const normPath = normalizeSlashPath(filePath);
  const tokens = tokenizeSource(content, language).filter((t) => t.kind !== 'newline');
  const imports: ImportedBinding[] = [];
  const reExports: Array<{ fromModule: string; exportedName: string; localName: string }> = [];
  const routes: RouteEntrySite[] = [];
  const symbols: FunctionSymbolDef[] = [];
  const symbolById = new Map<string, FunctionSymbolDef>();
  const callsBySymbolId = new Map<string, InternalCallSite[]>();
  const frameworksDetected = new Set<string>();
  const localBindings = new Map<string, { modulePath: string; symbol: string; safeReason?: string }>();

  const isNextAppRoute = /(?:^|\/)app\/.*\/route\.[cm]?[jt]sx?$/i.test(normPath);
  const isNextPagesApi = /(?:^|\/)pages\/api\/.*\.[cm]?[jt]sx?$/i.test(normPath);
  const isNextMiddleware = /(?:^|\/)middleware\.[cm]?[jt]sx?$/i.test(normPath);
  if (isNextAppRoute || isNextPagesApi || isNextMiddleware) {
    frameworksDetected.add('nextjs');
  }

  const registerSymbol = (
    name: string,
    qualifiedName: string,
    line: number,
    isRouteHandler = false,
    exported = false
  ): FunctionSymbolDef => {
    const id = makeSymbolId(workloadId, normPath, qualifiedName);
    const existing = symbolById.get(id);
    if (existing) {
      existing.isRouteHandler = existing.isRouteHandler || isRouteHandler;
      existing.exported = existing.exported || exported;
      return existing;
    }
    const def: FunctionSymbolDef = {
      id,
      workloadId,
      name,
      qualifiedName,
      filePath: normPath,
      line,
      language,
      isRouteHandler,
      exported,
    };
    symbols.push(def);
    symbolById.set(id, def);
    return def;
  };

  // Module-level synthetic symbol for top-level route wiring & module initialization
  const moduleSym = registerSymbol('<module>', '<module>', 1, false, false);

  // Pass 1: Extract ES imports, TypeScript `import x = require('m')`, CommonJS `require('m')`, and re-exports
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];

    // `import ...`
    if (t.kind === 'ident' && t.value === 'import') {
      const next = tokens[i + 1];
      if (!next) continue;
      // Side-effect import `import 'mod'`
      if (next.kind === 'string') {
        imports.push({
          localAlias: '',
          modulePath: next.value,
          importedSymbol: '*',
          isRelative: next.value.startsWith('.'),
          line: t.line,
        });
        continue;
      }
      // TS `import vm = require('vm')`
      if (
        next.kind === 'ident' &&
        tokens[i + 2]?.value === '=' &&
        tokens[i + 3]?.value === 'require' &&
        tokens[i + 4]?.value === '(' &&
        tokens[i + 5]?.kind === 'string'
      ) {
        const mod = tokens[i + 5].value;
        imports.push({
          localAlias: next.value,
          modulePath: mod,
          importedSymbol: '*',
          isRelative: mod.startsWith('.'),
          line: t.line,
        });
        continue;
      }
      // Standard ES import: locate `from 'mod'`
      let fromIdx = -1;
      for (let j = i + 1; j < Math.min(tokens.length, i + 80); j++) {
        if (tokens[j].kind === 'ident' && tokens[j].value === 'from' && tokens[j + 1]?.kind === 'string') {
          fromIdx = j;
          break;
        }
        if (tokens[j].value === ';') break;
      }
      if (fromIdx > 0) {
        const mod = tokens[fromIdx + 1].value;
        const isRel = mod.startsWith('.');
        let p = i + 1;
        if (tokens[p]?.value === 'type') p++;
        while (p < fromIdx) {
          if (tokens[p].value === '*' && tokens[p + 1]?.value === 'as' && tokens[p + 2]?.kind === 'ident') {
            imports.push({ localAlias: tokens[p + 2].value, modulePath: mod, importedSymbol: '*', isRelative: isRel, line: t.line });
            p += 3;
          } else if (tokens[p].value === '{') {
            const closeB = findMatchingClose(tokens, p, '{', '}');
            let q = p + 1;
            while (q < closeB) {
              if (tokens[q].value === 'type') { q++; continue; }
              if (tokens[q].kind === 'ident') {
                const orig = tokens[q].value;
                if (tokens[q + 1]?.value === 'as' && tokens[q + 2]?.kind === 'ident') {
                  imports.push({ localAlias: tokens[q + 2].value, modulePath: mod, importedSymbol: orig, isRelative: isRel, line: t.line });
                  q += 3;
                } else {
                  imports.push({ localAlias: orig, modulePath: mod, importedSymbol: orig, isRelative: isRel, line: t.line });
                  q++;
                }
              } else {
                q++;
              }
            }
            p = closeB + 1;
          } else if (tokens[p].kind === 'ident') {
            imports.push({ localAlias: tokens[p].value, modulePath: mod, importedSymbol: 'default', isRelative: isRel, line: t.line });
            p++;
          } else {
            p++;
          }
        }
      }
    }

    // Barrel re-exports: `export { a, b as c } from './sub'` or `export * from './sub'`
    if (t.kind === 'ident' && t.value === 'export') {
      let fromIdx = -1;
      for (let j = i + 1; j < Math.min(tokens.length, i + 60); j++) {
        if (tokens[j].kind === 'ident' && tokens[j].value === 'from' && tokens[j + 1]?.kind === 'string') {
          fromIdx = j;
          break;
        }
        if (tokens[j].value === ';' || tokens[j].value === '=') break;
      }
      if (fromIdx > 0) {
        const mod = tokens[fromIdx + 1].value;
        if (tokens[i + 1]?.value === '*') {
          reExports.push({ fromModule: mod, exportedName: '*', localName: '*' });
        } else if (tokens[i + 1]?.value === '{') {
          const closeB = findMatchingClose(tokens, i + 1, '{', '}');
          let q = i + 2;
          while (q < closeB) {
            if (tokens[q].kind === 'ident') {
              const orig = tokens[q].value;
              if (tokens[q + 1]?.value === 'as' && tokens[q + 2]?.kind === 'ident') {
                reExports.push({ fromModule: mod, exportedName: tokens[q + 2].value, localName: orig });
                q += 3;
              } else {
                reExports.push({ fromModule: mod, exportedName: orig, localName: orig });
                q++;
              }
            } else {
              q++;
            }
          }
        }
      }
    }

    // CommonJS `const x = require('mod')` / `const { a, b: c } = require('mod')`
    if (t.kind === 'ident' && t.value === 'require' && tokens[i + 1]?.value === '(' && tokens[i + 2]?.kind === 'string') {
      const mod = tokens[i + 2].value;
      const isRel = mod.startsWith('.');
      // Look backwards for `=`
      if (tokens[i - 1]?.value === '=') {
        const lhs = tokens[i - 2];
        if (lhs?.kind === 'ident') {
          imports.push({ localAlias: lhs.value, modulePath: mod, importedSymbol: '*', isRelative: isRel, line: t.line });
        } else if (lhs?.value === '}') {
          // Find matching `{`
          let depth = 0;
          let openB = -1;
          for (let j = i - 2; j >= 0; j--) {
            if (tokens[j].value === '}') depth++;
            else if (tokens[j].value === '{') {
              depth--;
              if (depth === 0) { openB = j; break; }
            }
          }
          if (openB >= 0) {
            let q = openB + 1;
            while (q < i - 2) {
              if (tokens[q].kind === 'ident') {
                const orig = tokens[q].value;
                if (tokens[q + 1]?.value === ':' && tokens[q + 2]?.kind === 'ident') {
                  imports.push({ localAlias: tokens[q + 2].value, modulePath: mod, importedSymbol: orig, isRelative: isRel, line: t.line });
                  q += 3;
                } else {
                  imports.push({ localAlias: orig, modulePath: mod, importedSymbol: orig, isRelative: isRel, line: t.line });
                  q++;
                }
              } else {
                q++;
              }
            }
          }
        }
      }
    }
  }

  for (const imp of imports) {
    if (imp.modulePath === 'express') frameworksDetected.add('express');
    if (imp.modulePath === 'fastify') frameworksDetected.add('fastify');
    if (imp.modulePath.startsWith('next')) frameworksDetected.add('nextjs');
  }

  const importByAlias = new Map<string, ImportedBinding>();
  for (const imp of imports) {
    if (imp.localAlias) importByAlias.set(imp.localAlias, imp);
  }

  // Pass 2: Brace-depth structural scan for functions, classes, local bindings, Express/Next routes, and calls
  const scopeStack: Array<{ braceDepth: number; sym: FunctionSymbolDef; className?: string }> = [];
  let braceDepth = 0;
  let currentClass: { name: string; braceDepth: number } | null = null;
  let pendingExport = false;
  let pendingDefaultExport = false;

  const currentSymbol = (): FunctionSymbolDef =>
    scopeStack.length > 0 ? scopeStack[scopeStack.length - 1].sym : moduleSym;

  const inferNextRoutePath = (): string => {
    const appMatch = /(?:^|\/)app(\/.*)\/route\.[cm]?[jt]sx?$/i.exec(normPath);
    if (appMatch) return appMatch[1] || '/';
    const pagesMatch = /(?:^|\/)pages(\/api\/.*)\.[cm]?[jt]sx?$/i.exec(normPath);
    if (pagesMatch) {
      return pagesMatch[1].replace(/\/index\.[cm]?[jt]sx?$/i, '').replace(/\.[cm]?[jt]sx?$/i, '') || '/api';
    }
    if (isNextMiddleware) return '/*';
    return '/';
  };

  const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'all', 'use']);
  const NEXT_HTTP_EXPORTS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']);

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];

    if (t.kind === 'punct' && (t.value === '{' || t.value === '${')) {
      braceDepth++;
      continue;
    }
    if (t.kind === 'punct' && t.value === '}') {
      while (scopeStack.length > 0 && scopeStack[scopeStack.length - 1].braceDepth === braceDepth) {
        scopeStack.pop();
      }
      if (currentClass && currentClass.braceDepth === braceDepth) {
        currentClass = null;
      }
      braceDepth = Math.max(0, braceDepth - 1);
      continue;
    }

    if (t.kind === 'ident' && t.value === 'export') {
      pendingExport = true;
      if (tokens[i + 1]?.value === 'default') {
        pendingDefaultExport = true;
        // Handle `export default handlerName`
        const target = tokens[i + 2];
        if (target?.kind === 'ident' && target.value !== 'function' && target.value !== 'async' && target.value !== 'class') {
          if (isNextPagesApi) {
            const existing = symbols.find((s) => s.name === target.value);
            if (existing) {
              existing.isRouteHandler = true;
              existing.exported = true;
              routes.push({
                id: makeRouteId(workloadId, 'ALL', inferNextRoutePath(), target.line),
                workloadId,
                method: 'ALL',
                routePath: inferNextRoutePath(),
                handlerSymbolId: existing.id,
                handlerName: existing.name,
                filePath: normPath,
                line: target.line,
                language,
              });
            }
          }
        }
      }
      continue;
    }

    // Class declaration: `class Foo {`
    if (t.kind === 'ident' && t.value === 'class' && tokens[i + 1]?.kind === 'ident') {
      const clsName = tokens[i + 1].value;
      for (let j = i + 2; j < Math.min(tokens.length, i + 12); j++) {
        if (tokens[j].value === '{') {
          currentClass = { name: clsName, braceDepth: braceDepth + 1 };
          break;
        }
      }
      pendingExport = false;
      pendingDefaultExport = false;
      continue;
    }

    // Local constructor/client bindings: `const vm = new VM(...)` or `const client = axios.create(...)`
    if (
      t.kind === 'ident' &&
      (t.value === 'const' || t.value === 'let' || t.value === 'var') &&
      tokens[i + 1]?.kind === 'ident' &&
      tokens[i + 2]?.value === '='
    ) {
      const varName = tokens[i + 1].value;
      if (tokens[i + 3]?.value === 'new' && tokens[i + 4]?.kind === 'ident') {
        const cls = tokens[i + 4].value;
        const imp = importByAlias.get(cls);
        if (imp) {
          let safeReason: string | undefined;
          if (tokens[i + 5]?.value === '(') {
            const closeP = findMatchingClose(tokens, i + 5, '(', ')');
            safeReason = buildArgSnippet(tokens, i + 5, closeP);
          }
          localBindings.set(varName, {
            modulePath: imp.modulePath,
            symbol: imp.importedSymbol && imp.importedSymbol !== '*' && imp.importedSymbol !== 'default' ? imp.importedSymbol : cls,
            safeReason,
          });
        }
      } else if (
        tokens[i + 3]?.kind === 'ident' &&
        tokens[i + 4]?.value === '.' &&
        tokens[i + 5]?.kind === 'ident' &&
        tokens[i + 6]?.value === '('
      ) {
        const imp = importByAlias.get(tokens[i + 3].value);
        if (imp) {
          const closeP = findMatchingClose(tokens, i + 6, '(', ')');
          const argSnip = buildArgSnippet(tokens, i + 6, closeP);
          localBindings.set(varName, {
            modulePath: imp.modulePath,
            symbol: tokens[i + 3].value,
            safeReason: argSnip,
          });
        }
      }
    }

    // Named function declaration: `[export [default]] [async] function name(...) {`
    if (t.kind === 'ident' && t.value === 'function') {
      const isDefaultAnon = tokens[i + 1]?.value === '(';
      const fnName = isDefaultAnon ? 'default' : tokens[i + 1]?.kind === 'ident' ? tokens[i + 1].value : '';
      const openP = isDefaultAnon ? i + 1 : i + 2;
      if (fnName && tokens[openP]?.value === '(') {
        const closeP = findMatchingClose(tokens, openP, '(', ')');
        // Find opening `{` (skip optional TypeScript return type `: Promise<void>`)
        let openB = -1;
        for (let j = closeP + 1; j < Math.min(tokens.length, closeP + 20); j++) {
          if (tokens[j].value === '{') { openB = j; break; }
          if (tokens[j].value === ';') break;
        }
        if (openB > 0) {
          const qName = currentClass ? `${currentClass.name}.${fnName}` : fnName;
          const isNextHandler =
            (isNextAppRoute && pendingExport && NEXT_HTTP_EXPORTS.has(fnName)) ||
            (isNextPagesApi && pendingDefaultExport) ||
            (isNextMiddleware && fnName === 'middleware');
          const sym = registerSymbol(fnName, qName, t.line, isNextHandler, pendingExport || pendingDefaultExport);
          if (isNextHandler) {
            const m = isNextAppRoute && NEXT_HTTP_EXPORTS.has(fnName) ? fnName : 'ALL';
            routes.push({
              id: makeRouteId(workloadId, m, inferNextRoutePath(), t.line),
              workloadId,
              method: m,
              routePath: inferNextRoutePath(),
              handlerSymbolId: sym.id,
              handlerName: sym.name,
              filePath: normPath,
              line: t.line,
              language,
            });
          }
          scopeStack.push({ braceDepth: braceDepth + 1, sym });
          pendingExport = false;
          pendingDefaultExport = false;
          continue;
        }
      }
    }

    // Arrow function assigned to variable: `[export] const name = [async] (...) => {`
    if (
      t.kind === 'ident' &&
      (t.value === 'const' || t.value === 'let' || t.value === 'var') &&
      tokens[i + 1]?.kind === 'ident' &&
      tokens[i + 2]?.value === '='
    ) {
      const fnName = tokens[i + 1].value;
      let p = i + 3;
      if (tokens[p]?.value === 'async') p++;
      if (tokens[p]?.value === '(') {
        const closeP = findMatchingClose(tokens, p, '(', ')');
        let arrowIdx = -1;
        for (let j = closeP + 1; j < Math.min(tokens.length, closeP + 18); j++) {
          if (tokens[j].value === '=>') { arrowIdx = j; break; }
          if (tokens[j].value === ';') break;
        }
        if (arrowIdx > 0 && tokens[arrowIdx + 1]?.value === '{') {
          const isNextHandler =
            (isNextAppRoute && pendingExport && NEXT_HTTP_EXPORTS.has(fnName)) ||
            (isNextMiddleware && fnName === 'middleware');
          const sym = registerSymbol(fnName, fnName, t.line, isNextHandler, pendingExport);
          if (isNextHandler) {
            const m = NEXT_HTTP_EXPORTS.has(fnName) ? fnName : 'ALL';
            routes.push({
              id: makeRouteId(workloadId, m, inferNextRoutePath(), t.line),
              workloadId,
              method: m,
              routePath: inferNextRoutePath(),
              handlerSymbolId: sym.id,
              handlerName: sym.name,
              filePath: normPath,
              line: t.line,
              language,
            });
          }
          // Advance loop so `{` increments braceDepth naturally; push expected braceDepth
          scopeStack.push({ braceDepth: braceDepth + 1, sym });
          pendingExport = false;
          pendingDefaultExport = false;
          i = arrowIdx; // next token is `{`
          continue;
        } else if (arrowIdx > 0 && tokens[arrowIdx + 1]) {
          // Single-expression arrow function without braces: `const f = (x) => z(x);`
          const sym = registerSymbol(fnName, fnName, t.line, false, pendingExport);
          let endExpr = arrowIdx + 1;
          let pDepth = 0;
          const exprLine = tokens[arrowIdx + 1].line;
          while (endExpr < tokens.length) {
            const tk = tokens[endExpr];
            if (tk.value === '(' || tk.value === '[' || tk.value === '{') pDepth++;
            else if (tk.value === ')' || tk.value === ']' || tk.value === '}') {
              if (pDepth === 0) break;
              pDepth--;
            } else if (pDepth === 0 && (tk.value === ';' || (endExpr > arrowIdx + 1 && tk.line > exprLine && (tk.value === 'const' || tk.value === 'let' || tk.value === 'var' || tk.value === 'function' || tk.value === 'export')))) {
              break;
            }
            endExpr++;
          }
          extractInlineJsCalls(
            tokens,
            arrowIdx + 1,
            endExpr,
            sym.id,
            normPath,
            importByAlias,
            localBindings,
            callsBySymbolId
          );
          pendingExport = false;
          pendingDefaultExport = false;
          i = Math.max(i, endExpr - 1);
          continue;
        }
      }
    }

    // Class method: `methodName(...) {` inside class body
    if (
      currentClass &&
      braceDepth === currentClass.braceDepth &&
      t.kind === 'ident' &&
      !CONTROL_KEYWORDS.has(t.value) &&
      tokens[i + 1]?.value === '('
    ) {
      const closeP = findMatchingClose(tokens, i + 1, '(', ')');
      let openB = -1;
      for (let j = closeP + 1; j < Math.min(tokens.length, closeP + 15); j++) {
        if (tokens[j].value === '{') { openB = j; break; }
        if (tokens[j].value === ';' || tokens[j].value === '=') break;
      }
      if (openB > 0) {
        const qName = `${currentClass.name}.${t.value}`;
        const sym = registerSymbol(t.value, qName, t.line, false, true);
        scopeStack.push({ braceDepth: braceDepth + 1, sym, className: currentClass.name });
        i = openB - 1;
        continue;
      }
    }

    // Call expression: `<chain>(...)` or `new <chain>(...)`
    if (t.kind === 'punct' && t.value === '(' && i > 0 && tokens[i - 1]?.kind === 'ident') {
      const prevIdent = tokens[i - 1].value;
      if (CONTROL_KEYWORDS.has(prevIdent)) continue;
      const { chain, startIdx } = extractDottedChainBefore(tokens, i - 1);
      if (chain.length === 0) continue;
      // Skip function/method declarations (`function foo(...)`)
      if (startIdx > 0 && (tokens[startIdx - 1].value === 'function' || tokens[startIdx - 1].value === 'class')) {
        continue;
      }
      const isCtor = startIdx > 0 && tokens[startIdx - 1].value === 'new';
      const closeP = findMatchingClose(tokens, i, '(', ')');
      const argSnippet = buildArgSnippet(tokens, i, closeP);
      const methodName = chain[chain.length - 1];
      const receiver = chain.length > 1 ? chain[0] : undefined;

      // Express / Fastify / Koa route registration: `app.post('/path', ...handlers)`
      if (receiver && HTTP_METHODS.has(methodName.toLowerCase()) && !isCtor) {
        const args = splitTopLevelArgs(tokens, i, closeP);
        if (args.length >= 2 && tokens[args[0][0]]?.kind === 'string') {
          const routePath = tokens[args[0][0]].value;
          const httpMethod = methodName.toUpperCase();
          frameworksDetected.add('express');
          for (let ai = 1; ai < args.length; ai++) {
            const [aStart, aEnd] = args[ai];
            // Check inline arrow / anonymous callback `(req, res) => { ... }` or `(req, res) => expr` or `function(...) { ... }`
            let inlineBodyOpen = -1;
            let inlineExprArrow = -1;
            for (let j = aStart; j < aEnd; j++) {
              if (tokens[j].value === '=>') {
                if (tokens[j + 1]?.value === '{') {
                  inlineBodyOpen = j + 1;
                } else {
                  inlineExprArrow = j + 1;
                }
                break;
              }
              if (tokens[j].value === 'function') {
                for (let k = j + 1; k < aEnd; k++) {
                  if (tokens[k].value === '{') { inlineBodyOpen = k; break; }
                }
                if (inlineBodyOpen >= 0) break;
              }
            }
            if (inlineBodyOpen >= 0 || inlineExprArrow >= 0) {
              const anonName = `route_${httpMethod.toLowerCase()}_L${tokens[aStart].line}`;
              const anonSym = registerSymbol(anonName, anonName, tokens[aStart].line, true, false);
              routes.push({
                id: makeRouteId(workloadId, httpMethod, routePath, t.line),
                workloadId,
                method: httpMethod,
                routePath,
                handlerSymbolId: anonSym.id,
                handlerName: anonSym.name,
                filePath: normPath,
                line: t.line,
                language,
              });
              const scanStart = inlineBodyOpen >= 0 ? inlineBodyOpen + 1 : inlineExprArrow;
              const scanEnd = inlineBodyOpen >= 0 ? findMatchingClose(tokens, inlineBodyOpen, '{', '}') : aEnd;
              extractInlineJsCalls(
                tokens,
                scanStart,
                scanEnd,
                anonSym.id,
                normPath,
                importByAlias,
                localBindings,
                callsBySymbolId
              );
            } else {
              // Named handler or factory `handleUpload`, `ctrl.handle`, or `b2bOrder()`
              const hTok = tokens[aStart];
              if (hTok?.kind === 'ident') {
                let hName = hTok.value;
                // If `ctrl.handle`, grab last ident before `(` or end
                let p = aStart;
                while (p + 2 < aEnd && tokens[p + 1].value === '.' && tokens[p + 2].kind === 'ident') {
                  hName = tokens[p + 2].value;
                  p += 2;
                }
                const targetSym =
                  symbols.find((s) => s.name === hName) ??
                  registerSymbol(hName, hName, hTok.line, true, false);
                targetSym.isRouteHandler = true;
                routes.push({
                  id: makeRouteId(workloadId, httpMethod, routePath, t.line),
                  workloadId,
                  method: httpMethod,
                  routePath,
                  handlerSymbolId: targetSym.id,
                  handlerName: targetSym.name,
                  filePath: normPath,
                  line: t.line,
                  language,
                });
                // Also record a call edge if `hName` comes from an imported module (cross-file handler!)
                if (importByAlias.has(hTok.value)) {
                  const imp = importByAlias.get(hTok.value)!;
                  addCallToMap(callsBySymbolId, targetSym.id, {
                    callerSymbolId: targetSym.id,
                    calleeName: hName,
                    importedModule: imp.modulePath,
                    rawExpr: `${hName}()`,
                    filePath: normPath,
                    line: t.line,
                    receiver: hTok.value !== hName ? hTok.value : undefined,
                    methodName: hName,
                    argSnippet: '',
                  });
                }
              }
            }
          }
          continue;
        }
      }

      // Record normal / constructor call site under current active symbol
      const caller = currentSymbol();
      const rawExpr = `${isCtor ? 'new ' : ''}${chain.join('.')}(${argSnippet.slice(0, 80)})`;
      const imp = receiver ? importByAlias.get(receiver) : importByAlias.get(methodName);
      const localBind = receiver ? localBindings.get(receiver) : undefined;
      addCallToMap(callsBySymbolId, caller.id, {
        callerSymbolId: caller.id,
        calleeName: chain.join('.'),
        importedModule: imp?.modulePath ?? localBind?.modulePath,
        rawExpr,
        filePath: normPath,
        line: tokens[i - 1].line,
        receiver,
        methodName,
        isConstructor: isCtor,
        argSnippet,
        localTypeModule: localBind?.modulePath,
        localTypeSymbol: localBind?.symbol,
        localSafeReason: localBind?.safeReason,
      });
    }
  }

  return {
    filePath: normPath,
    language,
    workloadId,
    imports,
    wildcardImportModules: [],
    reExports,
    routes,
    symbols,
    callsBySymbolId,
    frameworksDetected,
    rawContent: content,
  };
}

function extractInlineJsCalls(
  tokens: SourceToken[],
  startIdx: number,
  endIdx: number,
  ownerSymId: string,
  normPath: string,
  importByAlias: Map<string, ImportedBinding>,
  localBindings: Map<string, { modulePath: string; symbol: string; safeReason?: string }>,
  callsBySymbolId: Map<string, InternalCallSite[]>
): void {
  const localInlineBindings = new Map(localBindings);
  for (let i = startIdx; i < endIdx; i++) {
    const t = tokens[i];
    if (
      t.kind === 'ident' &&
      (t.value === 'const' || t.value === 'let' || t.value === 'var') &&
      tokens[i + 1]?.kind === 'ident' &&
      tokens[i + 2]?.value === '=' &&
      tokens[i + 3]?.value === 'new' &&
      tokens[i + 4]?.kind === 'ident'
    ) {
      const imp = importByAlias.get(tokens[i + 4].value);
      if (imp) {
        localInlineBindings.set(tokens[i + 1].value, {
          modulePath: imp.modulePath,
          symbol: imp.importedSymbol && imp.importedSymbol !== '*' && imp.importedSymbol !== 'default' ? imp.importedSymbol : tokens[i + 4].value,
        });
      }
    }
    if (t.kind === 'punct' && t.value === '(' && i > startIdx && tokens[i - 1]?.kind === 'ident') {
      const prev = tokens[i - 1].value;
      if (CONTROL_KEYWORDS.has(prev)) continue;
      const { chain, startIdx: cStart } = extractDottedChainBefore(tokens, i - 1);
      if (chain.length === 0) continue;
      const isCtor = cStart > startIdx && tokens[cStart - 1]?.value === 'new';
      const closeP = Math.min(endIdx, findMatchingClose(tokens, i, '(', ')'));
      const argSnippet = buildArgSnippet(tokens, i, closeP);
      const methodName = chain[chain.length - 1];
      const receiver = chain.length > 1 ? chain[0] : undefined;
      const imp = receiver ? importByAlias.get(receiver) : importByAlias.get(methodName);
      const localBind = receiver ? localInlineBindings.get(receiver) : undefined;
      addCallToMap(callsBySymbolId, ownerSymId, {
        callerSymbolId: ownerSymId,
        calleeName: chain.join('.'),
        importedModule: imp?.modulePath ?? localBind?.modulePath,
        rawExpr: `${isCtor ? 'new ' : ''}${chain.join('.')}(${argSnippet.slice(0, 80)})`,
        filePath: normPath,
        line: tokens[i - 1].line,
        receiver,
        methodName,
        isConstructor: isCtor,
        argSnippet,
        localTypeModule: localBind?.modulePath,
        localTypeSymbol: localBind?.symbol,
        localSafeReason: localBind?.safeReason,
      });
    }
  }
}

// ============================================================================
// Language Extractor 2: Python
// ============================================================================

function parsePythonSource(filePath: string, content: string, workloadId: string): ParsedSourceFile {
  const normPath = normalizeSlashPath(filePath);
  const tokens = tokenizeSource(content, 'python');
  const imports: ImportedBinding[] = [];
  const routes: RouteEntrySite[] = [];
  const symbols: FunctionSymbolDef[] = [];
  const symbolById = new Map<string, FunctionSymbolDef>();
  const callsBySymbolId = new Map<string, InternalCallSite[]>();
  const frameworksDetected = new Set<string>();
  const localBindings = new Map<string, { modulePath: string; symbol: string; safeReason?: string }>();

  const registerSymbol = (
    name: string,
    qualifiedName: string,
    line: number,
    isRouteHandler = false
  ): FunctionSymbolDef => {
    const id = makeSymbolId(workloadId, normPath, qualifiedName);
    const existing = symbolById.get(id);
    if (existing) {
      existing.isRouteHandler = existing.isRouteHandler || isRouteHandler;
      return existing;
    }
    const def: FunctionSymbolDef = {
      id,
      workloadId,
      name,
      qualifiedName,
      filePath: normPath,
      line,
      language: 'python',
      isRouteHandler,
      exported: !name.startsWith('_'),
    };
    symbols.push(def);
    symbolById.set(id, def);
    return def;
  };

  const moduleSym = registerSymbol('<module>', '<module>', 1, false);

  // Split tokens into logical lines using `newline` markers
  const logicalLines: Array<{ indent: number; line: number; toks: SourceToken[] }> = [];
  let curLine: { indent: number; line: number; toks: SourceToken[] } | null = null;
  for (const tk of tokens) {
    if (tk.kind === 'newline') {
      curLine = { indent: tk.indent ?? 0, line: tk.line, toks: [] };
      logicalLines.push(curLine);
    } else {
      if (!curLine) {
        curLine = { indent: 0, line: tk.line, toks: [] };
        logicalLines.push(curLine);
      }
      curLine.toks.push(tk);
    }
  }

  const importByAlias = new Map<string, ImportedBinding>();

  // Pass 1: Imports
  for (const ll of logicalLines) {
    const toks = ll.toks;
    if (toks.length === 0) continue;

    // `import a.b as c, d`
    if (toks[0].kind === 'ident' && toks[0].value === 'import') {
      let p = 1;
      while (p < toks.length) {
        if (toks[p].kind === 'ident') {
          const parts = [toks[p].value];
          p++;
          while (p + 1 < toks.length && toks[p].value === '.' && toks[p + 1].kind === 'ident') {
            parts.push(toks[p + 1].value);
            p += 2;
          }
          const modPath = parts.join('.');
          let alias = parts[0];
          if (toks[p]?.value === 'as' && toks[p + 1]?.kind === 'ident') {
            alias = toks[p + 1].value;
            p += 2;
          }
          const b: ImportedBinding = {
            localAlias: alias,
            modulePath: modPath,
            importedSymbol: '*',
            isRelative: false,
            line: ll.line,
          };
          imports.push(b);
          importByAlias.set(alias, b);
        } else {
          p++;
        }
      }
    }

    // `from pkg.sub import x as y, z`
    if (toks[0].kind === 'ident' && toks[0].value === 'from') {
      let p = 1;
      let dots = '';
      while (p < toks.length && toks[p].value === '.') {
        dots += '.';
        p++;
      }
      const modParts: string[] = [];
      while (p < toks.length && !(toks[p].kind === 'ident' && toks[p].value === 'import')) {
        if (toks[p].kind === 'ident') modParts.push(toks[p].value);
        p++;
      }
      const modBase = dots + modParts.join('.');
      if (toks[p]?.value === 'import') {
        p++;
        while (p < toks.length) {
          if (toks[p].value === '(' || toks[p].value === ')' || toks[p].value === ',') { p++; continue; }
          if (toks[p].value === '*') {
            imports.push({ localAlias: '*', modulePath: modBase, importedSymbol: '*', isRelative: dots.length > 0, line: ll.line });
            p++;
            continue;
          }
          if (toks[p].kind === 'ident') {
            const orig = toks[p].value;
            let alias = orig;
            if (toks[p + 1]?.value === 'as' && toks[p + 2]?.kind === 'ident') {
              alias = toks[p + 2].value;
              p += 3;
            } else {
              p++;
            }
            const subModPath = modBase && !dots ? `${modBase}.${orig}` : modBase;
            // For Python relative module imports like `from . import views` or `from .. import views as v`,
            // preserve `.views` / `..views` so cross-file lookup resolves sibling `views.py` directly.
            const effectiveModPath =
              dots.length > 0 && modParts.length === 0 ? `${dots}${orig}` : modBase || orig;
            const b: ImportedBinding = {
              localAlias: alias,
              modulePath: effectiveModPath,
              importedSymbol: dots.length > 0 && modParts.length === 0 ? '*' : orig,
              isRelative: dots.length > 0,
              line: ll.line,
            };
            imports.push(b);
            importByAlias.set(alias, b);
            // Also record submodule path hint when `from PIL import ImageMath` / `from lxml import etree`
            if (!dots && modBase && (orig === 'etree' || orig === 'html' || orig === 'ImageMath' || orig === 'pkcs12' || orig === 'clean')) {
              b.modulePath = subModPath;
              b.importedSymbol = '*';
            }
          } else {
            p++;
          }
        }
      }
    }
  }

  for (const imp of imports) {
    if (imp.modulePath.startsWith('flask')) frameworksDetected.add('flask');
    if (imp.modulePath.startsWith('fastapi') || imp.modulePath.startsWith('starlette')) frameworksDetected.add('fastapi');
    if (imp.modulePath.startsWith('django')) frameworksDetected.add('django');
    if (imp.modulePath.startsWith('grpc')) frameworksDetected.add('grpc');
  }

  // Pass 2: Indent-stack function/class/decorator extraction and calls
  const indentStack: Array<{ indent: number; sym: FunctionSymbolDef; className?: string; isServicer?: boolean }> = [];
  let pendingDecorators: Array<{ indent: number; line: number; toks: SourceToken[] }> = [];

  const activeSymbol = (): FunctionSymbolDef =>
    indentStack.length > 0 ? indentStack[indentStack.length - 1].sym : moduleSym;
  const activeClass = (): { className: string; isServicer: boolean } | null => {
    for (let k = indentStack.length - 1; k >= 0; k--) {
      if (indentStack[k].className) {
        return { className: indentStack[k].className!, isServicer: Boolean(indentStack[k].isServicer) };
      }
    }
    return null;
  };

  const ROUTE_DEC_METHODS = new Set(['route', 'get', 'post', 'put', 'delete', 'patch', 'api_route', 'websocket']);

  for (const ll of logicalLines) {
    const toks = ll.toks;
    if (toks.length === 0) continue;

    // Pop indent frames no longer enclosing this line
    while (indentStack.length > 0 && ll.indent <= indentStack[indentStack.length - 1].indent) {
      indentStack.pop();
    }

    // Decorator line: `@app.route('/path', methods=['POST'])`
    if (toks[0].kind === 'punct' && toks[0].value === '@') {
      pendingDecorators.push({ indent: ll.indent, line: ll.line, toks });
      continue;
    }

    // Class declaration: `class Foo(BarServicer):`
    if (toks[0].kind === 'ident' && toks[0].value === 'class' && toks[1]?.kind === 'ident') {
      const clsName = toks[1].value;
      const isServicer =
        /Servicer$/.test(clsName) ||
        toks.some((x) => x.kind === 'ident' && /Servicer$/.test(x.value));
      const clsSym = registerSymbol(clsName, clsName, ll.line, false);
      indentStack.push({ indent: ll.indent, sym: clsSym, className: clsName, isServicer });
      pendingDecorators = [];
      continue;
    }

    // Function declaration: `[async] def name(...):`
    const isAsyncDef = toks[0].value === 'async' && toks[1]?.value === 'def';
    const isDef = toks[0].value === 'def' || isAsyncDef;
    if (isDef) {
      const nameIdx = isAsyncDef ? 2 : 1;
      const fnName = toks[nameIdx]?.kind === 'ident' ? toks[nameIdx].value : '';
      if (fnName) {
        const cls = activeClass();
        const qName = cls ? `${cls.className}.${fnName}` : fnName;
        let isRoute = false;
        const foundRoutes: Array<{ method: string; path: string; line: number }> = [];

        // Inspect matching decorators at same indent
        for (const dec of pendingDecorators) {
          if (dec.indent !== ll.indent) continue;
          const dToks = dec.toks;
          const openP = dToks.findIndex((x) => x.value === '(');
          if (openP > 1) {
            const decMethod = dToks[openP - 1]?.kind === 'ident' ? dToks[openP - 1].value.toLowerCase() : '';
            if (ROUTE_DEC_METHODS.has(decMethod)) {
              const closeP = findMatchingClose(dToks, openP, '(', ')');
              const args = splitTopLevelArgs(dToks, openP, closeP);
              const routePath = args.length > 0 && dToks[args[0][0]]?.kind === 'string' ? dToks[args[0][0]].value : '/';
              let httpMethod = decMethod === 'route' || decMethod === 'api_route' ? 'GET' : decMethod.toUpperCase();
              // Look for `methods=['POST']`
              for (let k = openP + 1; k < closeP; k++) {
                if (dToks[k].value === 'methods') {
                  for (let m = k + 1; m < closeP; m++) {
                    if (dToks[m].kind === 'string') {
                      httpMethod = dToks[m].value.toUpperCase();
                      break;
                    }
                  }
                }
              }
              isRoute = true;
              foundRoutes.push({ method: httpMethod, path: routePath, line: dec.line });
            }
          }
        }

        // gRPC Servicer method check: `(self, request, context)`
        if (!isRoute && cls?.isServicer && !fnName.startsWith('_')) {
          const paramNames = toks.slice(nameIdx + 1).filter((x) => x.kind === 'ident').map((x) => x.value);
          if (paramNames.includes('request') && paramNames.includes('context')) {
            isRoute = true;
            foundRoutes.push({ method: 'RPC', path: `${cls.className}/${fnName}`, line: ll.line });
          }
        }

        const sym = registerSymbol(fnName, qName, ll.line, isRoute);
        // Capture FastAPI `Depends(dep_fn)` calls inside route signature parameters
        for (let k = nameIdx + 1; k + 3 < toks.length; k++) {
          if (toks[k].kind === 'ident' && toks[k].value === 'Depends' && toks[k + 1]?.value === '(' && toks[k + 2]?.kind === 'ident') {
            const depName = toks[k + 2].value;
            const depImp = importByAlias.get(depName);
            addCallToMap(callsBySymbolId, sym.id, {
              callerSymbolId: sym.id,
              calleeName: depName,
              importedModule: depImp?.modulePath,
              rawExpr: `Depends(${depName})`,
              filePath: normPath,
              line: toks[k].line,
              methodName: depName,
              argSnippet: '',
            });
          }
        }
        for (const fr of foundRoutes) {
          routes.push({
            id: makeRouteId(workloadId, fr.method, fr.path, fr.line),
            workloadId,
            method: fr.method,
            routePath: fr.path,
            handlerSymbolId: sym.id,
            handlerName: sym.name,
            filePath: normPath,
            line: fr.line,
            language: 'python',
          });
        }
        indentStack.push({ indent: ll.indent, sym });
        pendingDecorators = [];
        continue;
      }
    }

    pendingDecorators = [];

    // Local instantiation binding: `http = urllib3.PoolManager(...)` / `env = Environment(...)`
    if (toks.length >= 4 && toks[0].kind === 'ident' && toks[1].value === '=') {
      const varName = toks[0].value;
      const openP = toks.findIndex((x, idx) => idx >= 3 && x.value === '(');
      if (openP > 2) {
        const { chain } = extractDottedChainBefore(toks, openP - 1);
        if (chain.length > 0) {
          const imp = importByAlias.get(chain[0]);
          if (imp) {
            const closeP = findMatchingClose(toks, openP, '(', ')');
            const argSnip = buildArgSnippet(toks, openP, closeP);
            localBindings.set(varName, {
              modulePath: imp.modulePath,
              symbol: chain[chain.length - 1],
              safeReason: argSnip,
            });
          }
        }
      }
    }

    // Scan call expressions on this line
    const caller = activeSymbol();
    for (let i = 1; i < toks.length; i++) {
      if (toks[i].kind === 'punct' && toks[i].value === '(' && toks[i - 1].kind === 'ident') {
        const prev = toks[i - 1].value;
        if (CONTROL_KEYWORDS.has(prev)) continue;
        const { chain } = extractDottedChainBefore(toks, i - 1);
        if (chain.length === 0) continue;
        const closeP = findMatchingClose(toks, i, '(', ')');
        const argSnippet = buildArgSnippet(toks, i, closeP);
        const methodName = chain[chain.length - 1];
        const receiver = chain.length > 1 ? chain[0] : undefined;

        // Django URL routing: `path('route/', views.handler)` / `re_path(...)`
        if ((methodName === 'path' || methodName === 're_path') && !receiver) {
          const args = splitTopLevelArgs(toks, i, closeP);
          if (args.length >= 2 && toks[args[0][0]]?.kind === 'string') {
            const routePath = '/' + toks[args[0][0]].value.replace(/^\/+/, '');
            const [hStart, hEnd] = args[1];
            let hName = '';
            for (let k = hEnd - 1; k >= hStart; k--) {
              if (toks[k].kind === 'ident') { hName = toks[k].value; break; }
            }
            if (hName) {
              frameworksDetected.add('django');
              const targetSym =
                symbols.find((s) => s.name === hName) ??
                registerSymbol(hName, hName, ll.line, true);
              targetSym.isRouteHandler = true;
              routes.push({
                id: makeRouteId(workloadId, 'ALL', routePath, ll.line),
                workloadId,
                method: 'ALL',
                routePath,
                handlerSymbolId: targetSym.id,
                handlerName: targetSym.name,
                filePath: normPath,
                line: ll.line,
                language: 'python',
              });
            }
          }
        }

        const imp = receiver ? importByAlias.get(receiver) : importByAlias.get(methodName);
        const localBind = receiver ? localBindings.get(receiver) : undefined;
        addCallToMap(callsBySymbolId, caller.id, {
          callerSymbolId: caller.id,
          calleeName: chain.join('.'),
          importedModule: imp?.modulePath ?? localBind?.modulePath,
          rawExpr: `${chain.join('.')}(${argSnippet.slice(0, 80)})`,
          filePath: normPath,
          line: toks[i - 1].line,
          receiver,
          methodName,
          argSnippet,
          localTypeModule: localBind?.modulePath,
          localTypeSymbol: localBind?.symbol,
          localSafeReason: localBind?.safeReason,
        });
      }
    }
  }

  return {
    filePath: normPath,
    language: 'python',
    workloadId,
    imports,
    wildcardImportModules: [],
    reExports: [],
    routes,
    symbols,
    callsBySymbolId,
    frameworksDetected,
    rawContent: content,
  };
}

// ============================================================================
// Language Extractor 3: Go
// ============================================================================

function defaultGoAlias(importPath: string): string {
  const parts = importPath.split('/').filter(Boolean);
  if (parts.length === 0) return importPath;
  let last = parts[parts.length - 1];
  // Strip Go major-version suffix `/v2`, `/v3`, `/v5`, etc.
  if (/^v\d+$/.test(last) && parts.length >= 2) {
    last = parts[parts.length - 2];
  }
  // Handle `gopkg.in/yaml.v3` -> `yaml`
  const dotV = /^([a-zA-Z0-9_]+)\.v\d+$/.exec(last);
  if (dotV) return dotV[1];
  // Strip `go-` prefix convention if hyphenated (e.g. `go-yaml` -> `yaml`)
  const hyph = last.lastIndexOf('-');
  if (hyph >= 0 && hyph < last.length - 1) return last.slice(hyph + 1);
  return last;
}

function parseGoSource(filePath: string, content: string, workloadId: string): ParsedSourceFile {
  const normPath = normalizeSlashPath(filePath);
  const tokens = tokenizeSource(content, 'go').filter((t) => t.kind !== 'newline');
  const imports: ImportedBinding[] = [];
  const routes: RouteEntrySite[] = [];
  const symbols: FunctionSymbolDef[] = [];
  const symbolById = new Map<string, FunctionSymbolDef>();
  const callsBySymbolId = new Map<string, InternalCallSite[]>();
  const frameworksDetected = new Set<string>();
  let packageName = '';

  const registerSymbol = (
    name: string,
    qualifiedName: string,
    line: number,
    isRouteHandler = false
  ): FunctionSymbolDef => {
    const id = makeSymbolId(workloadId, normPath, qualifiedName);
    const existing = symbolById.get(id);
    if (existing) {
      existing.isRouteHandler = existing.isRouteHandler || isRouteHandler;
      return existing;
    }
    const def: FunctionSymbolDef = {
      id,
      workloadId,
      name,
      qualifiedName,
      filePath: normPath,
      line,
      language: 'go',
      isRouteHandler,
      exported: /^[A-Z]/.test(name),
    };
    symbols.push(def);
    symbolById.set(id, def);
    return def;
  };

  const moduleSym = registerSymbol('<init>', '<init>', 1, false);
  const importByAlias = new Map<string, ImportedBinding>();

  // Pass 1: Package & Imports
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'ident' && t.value === 'package' && tokens[i + 1]?.kind === 'ident') {
      packageName = tokens[i + 1].value;
      continue;
    }
    if (t.kind === 'ident' && t.value === 'import') {
      if (tokens[i + 1]?.value === '(') {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        let p = i + 2;
        while (p < closeP) {
          if (tokens[p].kind === 'ident' && tokens[p + 1]?.kind === 'string') {
            const alias = tokens[p].value;
            const mod = tokens[p + 1].value;
            const b: ImportedBinding = { localAlias: alias, modulePath: mod, importedSymbol: '*', isRelative: false, line: tokens[p].line };
            imports.push(b);
            if (alias !== '_' && alias !== '.') importByAlias.set(alias, b);
            p += 2;
          } else if (tokens[p].kind === 'string') {
            const mod = tokens[p].value;
            const alias = defaultGoAlias(mod);
            const b: ImportedBinding = { localAlias: alias, modulePath: mod, importedSymbol: '*', isRelative: false, line: tokens[p].line };
            imports.push(b);
            importByAlias.set(alias, b);
            p++;
          } else {
            p++;
          }
        }
        i = closeP;
      } else if (tokens[i + 1]?.kind === 'ident' && tokens[i + 2]?.kind === 'string') {
        const alias = tokens[i + 1].value;
        const mod = tokens[i + 2].value;
        const b: ImportedBinding = { localAlias: alias, modulePath: mod, importedSymbol: '*', isRelative: false, line: t.line };
        imports.push(b);
        if (alias !== '_' && alias !== '.') importByAlias.set(alias, b);
      } else if (tokens[i + 1]?.kind === 'string') {
        const mod = tokens[i + 1].value;
        const alias = defaultGoAlias(mod);
        const b: ImportedBinding = { localAlias: alias, modulePath: mod, importedSymbol: '*', isRelative: false, line: t.line };
        imports.push(b);
        importByAlias.set(alias, b);
      }
    }
  }

  for (const imp of imports) {
    if (imp.modulePath === 'net/http') frameworksDetected.add('net/http');
    if (imp.modulePath.includes('gin-gonic/gin')) frameworksDetected.add('gin');
    if (imp.modulePath.includes('labstack/echo')) frameworksDetected.add('echo');
    if (imp.modulePath.includes('go-chi/chi')) frameworksDetected.add('chi');
    if (imp.modulePath.includes('google.golang.org/grpc')) frameworksDetected.add('grpc');
  }

  // Pass 2: Functions, methods, local variable type tracking, struct literal callbacks, routes, and calls
  const scopeStack: Array<{
    braceDepth: number;
    sym: FunctionSymbolDef;
    localTypes: Map<string, { modulePath: string; typeName: string }>;
    unmappedVars: Set<string>;
  }> = [];
  let braceDepth = 0;

  const activeFrame = () => (scopeStack.length > 0 ? scopeStack[scopeStack.length - 1] : null);
  const activeSymbol = (): FunctionSymbolDef => activeFrame()?.sym ?? moduleSym;

  const GO_ROUTE_METHODS = new Set([
    'handlefunc',
    'handle',
    'get',
    'post',
    'put',
    'delete',
    'patch',
    'any',
  ]);

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'punct' && t.value === '{') {
      braceDepth++;
      continue;
    }
    if (t.kind === 'punct' && t.value === '}') {
      while (scopeStack.length > 0 && scopeStack[scopeStack.length - 1].braceDepth === braceDepth) {
        scopeStack.pop();
      }
      braceDepth = Math.max(0, braceDepth - 1);
      continue;
    }

    // Function or method declaration: `func [(recv *Type)] Name(params) ... {`
    if (t.kind === 'ident' && t.value === 'func') {
      let p = i + 1;
      let recvType = '';
      const paramTypes = new Map<string, { modulePath: string; typeName: string }>();

      // Optional method receiver `(s *Server)`
      if (tokens[p]?.value === '(') {
        const closeR = findMatchingClose(tokens, p, '(', ')');
        for (let k = p + 1; k < closeR; k++) {
          if (tokens[k].kind === 'ident') recvType = tokens[k].value;
        }
        p = closeR + 1;
      }

      if (tokens[p]?.kind === 'ident' && tokens[p + 1]?.value === '(') {
        const fnName = tokens[p].value;
        const openP = p + 1;
        const closeP = findMatchingClose(tokens, openP, '(', ')');

        // Parse parameter types: `(c *gin.Context, ctx context.Context, req *pb.PlaceOrderRequest)`
        const paramSlices = splitTopLevelArgs(tokens, openP, closeP);
        let hasCtxParam = false;
        let hasPbReqParam = false;
        for (const [ps, pe] of paramSlices) {
          const varTok = tokens[ps];
          if (varTok?.kind === 'ident') {
            for (let k = ps + 1; k + 2 < pe; k++) {
              if (tokens[k].kind === 'ident' && tokens[k + 1].value === '.' && tokens[k + 2].kind === 'ident') {
                const pkgAlias = tokens[k].value;
                const typeName = tokens[k + 2].value;
                const imp = importByAlias.get(pkgAlias);
                if (imp) {
                  paramTypes.set(varTok.value, { modulePath: imp.modulePath, typeName });
                }
                if (pkgAlias === 'context' && typeName === 'Context') hasCtxParam = true;
                if (/Request$|Req$/.test(typeName)) hasPbReqParam = true;
              }
            }
          }
        }

        // Find opening `{`
        let openB = -1;
        for (let j = closeP + 1; j < Math.min(tokens.length, closeP + 20); j++) {
          if (tokens[j].value === '{') { openB = j; break; }
          if (tokens[j].value === ';') break;
        }
        if (openB > 0) {
          const qName = recvType ? `${recvType}.${fnName}` : fnName;
          const isGrpcRpc = Boolean(recvType) && hasCtxParam && hasPbReqParam && /^[A-Z]/.test(fnName);
          const sym = registerSymbol(fnName, qName, t.line, isGrpcRpc);
          if (isGrpcRpc) {
            frameworksDetected.add('grpc');
            routes.push({
              id: makeRouteId(workloadId, 'RPC', `${recvType}/${fnName}`, t.line),
              workloadId,
              method: 'RPC',
              routePath: `${recvType}/${fnName}`,
              handlerSymbolId: sym.id,
              handlerName: sym.name,
              filePath: normPath,
              line: t.line,
              language: 'go',
            });
          }
          scopeStack.push({
            braceDepth: braceDepth + 1,
            sym,
            localTypes: paramTypes,
            unmappedVars: new Set<string>(),
          });
          i = openB - 1;
          continue;
        }
      }
    }

    // Track `addr, err := netip.ParseAddr(...)` / `dec := yaml.NewDecoder(...)` / `addr = addr.Unmap()`
    const frame = activeFrame();
    if (frame && t.kind === 'ident' && (tokens[i + 1]?.value === ':=' || tokens[i + 1]?.value === '=' || tokens[i + 1]?.value === ',')) {
      const assignIdx =
        tokens[i + 1]?.value === ':=' || tokens[i + 1]?.value === '='
          ? i + 1
          : tokens[i + 2]?.kind === 'ident' && (tokens[i + 3]?.value === ':=' || tokens[i + 3]?.value === '=')
            ? i + 3
            : -1;
      if (assignIdx > 0) {
        const rhs0 = tokens[assignIdx + 1];
        const rhs1 = tokens[assignIdx + 2];
        const rhs2 = tokens[assignIdx + 3];
        if (rhs0?.kind === 'ident' && rhs1?.value === '.' && rhs2?.kind === 'ident') {
          if (rhs2.value === 'Unmap') {
            frame.unmappedVars.add(t.value);
            frame.unmappedVars.add(rhs0.value);
          } else {
            const imp = importByAlias.get(rhs0.value);
            if (imp) {
              const inferredType =
                rhs2.value === 'ParseAddr' || rhs2.value === 'MustParseAddr'
                  ? 'Addr'
                  : rhs2.value === 'NewDecoder'
                    ? 'Decoder'
                    : rhs2.value;
              frame.localTypes.set(t.value, { modulePath: imp.modulePath, typeName: inferredType });
            }
          }
        }
      }
    }

    // Struct literal callback hooks: `ssh.ServerConfig{ PublicKeyCallback: ... }`
    if (
      t.kind === 'ident' &&
      tokens[i + 1]?.value === '.' &&
      tokens[i + 2]?.kind === 'ident' &&
      tokens[i + 3]?.value === '{'
    ) {
      const imp = importByAlias.get(t.value);
      if (imp) {
        const structName = tokens[i + 2].value;
        const closeB = findMatchingClose(tokens, i + 3, '{', '}');
        const caller = activeSymbol();
        for (let k = i + 4; k < closeB; k++) {
          if (tokens[k].kind === 'ident' && tokens[k + 1]?.value === ':') {
            const fieldName = tokens[k].value;
            if (fieldName === 'PublicKeyCallback' || fieldName === 'KeyboardInteractiveCallback' || fieldName === 'PasswordCallback') {
              addCallToMap(callsBySymbolId, caller.id, {
                callerSymbolId: caller.id,
                calleeName: `${t.value}.${structName}.${fieldName}`,
                importedModule: imp.modulePath,
                rawExpr: `${t.value}.${structName}{ ${fieldName}: ... }`,
                filePath: normPath,
                line: tokens[k].line,
                receiver: t.value,
                methodName: `${structName}.${fieldName}`,
                argSnippet: '',
              });
            }
          }
        }
      }
    }

    // Call expression `<chain>(...)`
    if (t.kind === 'punct' && t.value === '(' && i > 0 && tokens[i - 1]?.kind === 'ident') {
      const prev = tokens[i - 1].value;
      if (CONTROL_KEYWORDS.has(prev)) continue;
      const { chain } = extractDottedChainBefore(tokens, i - 1);
      if (chain.length === 0) continue;
      const closeP = findMatchingClose(tokens, i, '(', ')');
      const argSnippet = buildArgSnippet(tokens, i, closeP);
      const methodName = chain[chain.length - 1];
      const receiver = chain.length > 1 ? chain[0] : undefined;

      // Check HTTP route registration: `http.HandleFunc`, `r.HandleFunc`, `r.GET`, `r.POST`, `r.Get`, `g.Handle`
      if (receiver && GO_ROUTE_METHODS.has(methodName.toLowerCase())) {
        const args = splitTopLevelArgs(tokens, i, closeP);
        // `Handle("POST", "/path", fn)` vs `GET("/path", fn)` / `HandleFunc(baseUrl + "/", svc.homeHandler)`
        let routeMethod = methodName.toUpperCase();
        let pathArgIdx = 0;
        let handlerArgIdx = 1;
        if (methodName.toLowerCase() === 'handle' && args.length >= 3 && tokens[args[0][0]]?.kind === 'string') {
          routeMethod = tokens[args[0][0]].value.toUpperCase();
          pathArgIdx = 1;
          handlerArgIdx = 2;
        } else if (methodName.toLowerCase() === 'handlefunc' || methodName.toLowerCase() === 'handle') {
          routeMethod = 'ALL';
          // Check trailing `.Methods("POST")`
          if (tokens[closeP + 1]?.value === '.' && tokens[closeP + 2]?.value === 'Methods' && tokens[closeP + 3]?.value === '(') {
            const mClose = findMatchingClose(tokens, closeP + 3, '(', ')');
            for (let m = closeP + 4; m < mClose; m++) {
              if (tokens[m].kind === 'string') { routeMethod = tokens[m].value.toUpperCase(); break; }
              if (tokens[m].kind === 'ident' && /^Method(Get|Post|Put|Delete|Patch)$/.test(tokens[m].value)) {
                routeMethod = tokens[m].value.slice(6).toUpperCase();
                break;
              }
            }
          }
        }

        if (args.length > handlerArgIdx) {
          const [pStart, pEnd] = args[pathArgIdx];
          let routePath = '';
          for (let k = pStart; k < pEnd; k++) {
            if (tokens[k].kind === 'string') { routePath = tokens[k].value; break; }
          }
          if (routePath) {
            const [hStart, hEnd] = args[handlerArgIdx];
            // Inline `func(...) { ... }` handler
            if (tokens[hStart]?.value === 'func') {
              const inlineOpen = tokens.findIndex((x, idx) => idx > hStart && idx < hEnd && x.value === '{');
              if (inlineOpen > 0) {
                const anonName = `route_${routeMethod.toLowerCase()}_L${tokens[hStart].line}`;
                const anonSym = registerSymbol(anonName, anonName, tokens[hStart].line, true);
                routes.push({
                  id: makeRouteId(workloadId, routeMethod, routePath, t.line),
                  workloadId,
                  method: routeMethod,
                  routePath,
                  handlerSymbolId: anonSym.id,
                  handlerName: anonSym.name,
                  filePath: normPath,
                  line: t.line,
                  language: 'go',
                });
                // Push scope for inline func body so its calls belong to anonSym!
                const inlineParamTypes = new Map(frame?.localTypes ?? []);
                const hOpenP = tokens.findIndex((x, idx) => idx > hStart && idx < inlineOpen && x.value === '(');
                if (hOpenP > 0) {
                  const hCloseP = findMatchingClose(tokens, hOpenP, '(', ')');
                  for (const [ps, pe] of splitTopLevelArgs(tokens, hOpenP, hCloseP)) {
                    const vTok = tokens[ps];
                    if (vTok?.kind === 'ident') {
                      for (let k = ps + 1; k + 2 < pe; k++) {
                        if (tokens[k].kind === 'ident' && tokens[k + 1].value === '.' && tokens[k + 2].kind === 'ident') {
                          const imp = importByAlias.get(tokens[k].value);
                          if (imp) inlineParamTypes.set(vTok.value, { modulePath: imp.modulePath, typeName: tokens[k + 2].value });
                        }
                      }
                    }
                  }
                }
                scopeStack.push({
                  braceDepth: braceDepth + 1,
                  sym: anonSym,
                  localTypes: inlineParamTypes,
                  unmappedVars: new Set<string>(),
                });
                i = inlineOpen - 1;
                continue;
              }
            } else {
              // Named handler `handleUpload` or `svc.homeHandler`
              let hName = '';
              for (let k = hEnd - 1; k >= hStart; k--) {
                if (tokens[k].kind === 'ident') { hName = tokens[k].value; break; }
              }
              if (hName) {
                const targetSym =
                  symbols.find((s) => s.name === hName) ??
                  registerSymbol(hName, hName, tokens[hStart].line, true);
                targetSym.isRouteHandler = true;
                routes.push({
                  id: makeRouteId(workloadId, routeMethod, routePath, t.line),
                  workloadId,
                  method: routeMethod,
                  routePath,
                  handlerSymbolId: targetSym.id,
                  handlerName: targetSym.name,
                  filePath: normPath,
                  line: t.line,
                  language: 'go',
                });
              }
            }
          }
        }
      }

      const caller = activeSymbol();
      const imp = receiver ? importByAlias.get(receiver) : undefined;
      const localType = receiver ? frame?.localTypes.get(receiver) : undefined;
      // Handle chained `addr.Unmap().IsPrivate()` or previously unmapped variable
      const isUnmappedSafe =
        (receiver && frame?.unmappedVars.has(receiver)) ||
        (chain.length >= 2 && chain.includes('Unmap'));
      const effectiveArgSnippet = isUnmappedSafe ? `${argSnippet} Unmap()`.trim() : argSnippet;

      addCallToMap(callsBySymbolId, caller.id, {
        callerSymbolId: caller.id,
        calleeName: chain.join('.'),
        importedModule: imp?.modulePath ?? localType?.modulePath,
        rawExpr: `${chain.join('.')}(${argSnippet.slice(0, 80)})`,
        filePath: normPath,
        line: tokens[i - 1].line,
        receiver,
        methodName,
        argSnippet: effectiveArgSnippet,
        localTypeModule: localType?.modulePath,
        localTypeSymbol: localType?.typeName,
      });
    }
  }

  return {
    filePath: normPath,
    language: 'go',
    workloadId,
    packageName,
    imports,
    wildcardImportModules: [],
    reExports: [],
    routes,
    symbols,
    callsBySymbolId,
    frameworksDetected,
    rawContent: content,
  };
}

// ============================================================================
// Language Extractor 4: Java
// ============================================================================

function parseJavaSource(filePath: string, content: string, workloadId: string): ParsedSourceFile {
  const normPath = normalizeSlashPath(filePath);
  const tokens = tokenizeSource(content, 'java').filter((t) => t.kind !== 'newline');
  const imports: ImportedBinding[] = [];
  const wildcardImportModules: string[] = [];
  const routes: RouteEntrySite[] = [];
  const symbols: FunctionSymbolDef[] = [];
  const symbolById = new Map<string, FunctionSymbolDef>();
  const callsBySymbolId = new Map<string, InternalCallSite[]>();
  const frameworksDetected = new Set<string>();
  let packageName = '';

  const registerSymbol = (
    name: string,
    qualifiedName: string,
    line: number,
    isRouteHandler = false
  ): FunctionSymbolDef => {
    const id = makeSymbolId(workloadId, normPath, qualifiedName);
    const existing = symbolById.get(id);
    if (existing) {
      existing.isRouteHandler = existing.isRouteHandler || isRouteHandler;
      return existing;
    }
    const def: FunctionSymbolDef = {
      id,
      workloadId,
      name,
      qualifiedName,
      filePath: normPath,
      line,
      language: 'java',
      isRouteHandler,
      exported: true,
    };
    symbols.push(def);
    symbolById.set(id, def);
    return def;
  };

  const importByClass = new Map<string, ImportedBinding>();

  // Pass 1: Package & Imports
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'ident' && t.value === 'package') {
      const parts: string[] = [];
      let p = i + 1;
      while (p < tokens.length && tokens[p].value !== ';') {
        if (tokens[p].kind === 'ident') parts.push(tokens[p].value);
        p++;
      }
      packageName = parts.join('.');
      i = p;
      continue;
    }
    if (t.kind === 'ident' && t.value === 'import') {
      let p = i + 1;
      let isStatic = false;
      if (tokens[p]?.value === 'static') { isStatic = true; p++; }
      const parts: string[] = [];
      let isStar = false;
      while (p < tokens.length && tokens[p].value !== ';') {
        if (tokens[p].value === '*') isStar = true;
        else if (tokens[p].kind === 'ident') parts.push(tokens[p].value);
        p++;
      }
      if (isStar && parts.length > 0) {
        const pkgPrefix = parts.join('.');
        wildcardImportModules.push(pkgPrefix);
        imports.push({ localAlias: '*', modulePath: pkgPrefix, importedSymbol: '*', isRelative: false, line: t.line });
      } else if (parts.length >= 2) {
        const clsOrSym = parts[parts.length - 1];
        const pkgPrefix = isStatic && parts.length >= 3 ? parts.slice(0, -2).join('.') : parts.slice(0, -1).join('.');
        const b: ImportedBinding = {
          localAlias: clsOrSym,
          modulePath: pkgPrefix,
          importedSymbol: clsOrSym,
          isRelative: false,
          line: t.line,
        };
        imports.push(b);
        importByClass.set(clsOrSym, b);
      }
      i = p;
    }
  }

  for (const imp of imports) {
    if (imp.modulePath.startsWith('org.springframework')) frameworksDetected.add('spring');
    if (imp.modulePath.startsWith('javax.ws.rs') || imp.modulePath.startsWith('jakarta.ws.rs')) frameworksDetected.add('jaxrs');
    if (imp.modulePath.startsWith('io.grpc')) frameworksDetected.add('grpc');
    if (imp.modulePath.startsWith('org.apache.catalina')) frameworksDetected.add('tomcat');
  }

  const resolveJavaTypeModule = (typeName: string): string | undefined => {
    const direct = importByClass.get(typeName);
    if (direct) return direct.modulePath;
    if (typeName === 'ObjectInputStream') return 'java.io';
    if (typeName === 'DriverManager') return 'java.sql';
    if (wildcardImportModules.length > 0) return wildcardImportModules[0];
    return undefined;
  };

  // Pass 2: Classes, annotations, field/local variable types, methods, constructors, and chained calls
  const classStack: Array<{
    name: string;
    braceDepth: number;
    basePath: string;
    isController: boolean;
    isGrpcImpl: boolean;
    fields: Map<string, { typeName: string; modulePath?: string; safeCtor?: string }>;
  }> = [];
  let activeMethod: {
    sym: FunctionSymbolDef;
    braceDepth: number;
    locals: Map<string, { typeName: string; modulePath?: string; safeCtor?: string }>;
  } | null = null;

  let braceDepth = 0;
  let pendingAnnotations: Array<{ name: string; path: string; method?: string; line: number }> = [];

  const SPRING_MAPPING_METHODS: Record<string, string> = {
    GetMapping: 'GET',
    PostMapping: 'POST',
    PutMapping: 'PUT',
    DeleteMapping: 'DELETE',
    PatchMapping: 'PATCH',
    RequestMapping: 'ALL',
  };
  const JAXRS_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH']);

  const extractAnnotationPath = (openP: number, closeP: number): string => {
    for (let k = openP + 1; k < closeP; k++) {
      if (tokens[k].kind === 'string') return tokens[k].value;
    }
    return '';
  };

  const currentClass = () => (classStack.length > 0 ? classStack[classStack.length - 1] : null);
  const lookupVarType = (varName: string) =>
    activeMethod?.locals.get(varName) ?? currentClass()?.fields.get(varName);

  const moduleSym = registerSymbol('<class-init>', '<class-init>', 1, false);

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];

    if (t.kind === 'punct' && t.value === '{') {
      braceDepth++;
      continue;
    }
    if (t.kind === 'punct' && t.value === '}') {
      if (activeMethod && activeMethod.braceDepth === braceDepth) {
        activeMethod = null;
      }
      while (classStack.length > 0 && classStack[classStack.length - 1].braceDepth === braceDepth) {
        classStack.pop();
      }
      braceDepth = Math.max(0, braceDepth - 1);
      continue;
    }

    // Annotation: `@PostMapping("/transactions")` / `@RestController` / `@Path("/items")`
    if (t.kind === 'punct' && t.value === '@' && tokens[i + 1]?.kind === 'ident') {
      const annName = tokens[i + 1].value;
      let annPath = '';
      let annMethod: string | undefined = SPRING_MAPPING_METHODS[annName];
      let nextIdx = i + 1;
      if (tokens[i + 2]?.value === '(') {
        const closeP = findMatchingClose(tokens, i + 2, '(', ')');
        annPath = extractAnnotationPath(i + 2, closeP);
        // Check `RequestMethod.POST`
        for (let k = i + 3; k < closeP; k++) {
          if (tokens[k].kind === 'ident' && /^(GET|POST|PUT|DELETE|PATCH)$/.test(tokens[k].value)) {
            annMethod = tokens[k].value;
          }
        }
        nextIdx = closeP;
      }
      if (JAXRS_METHODS.has(annName)) annMethod = annName;
      pendingAnnotations.push({ name: annName, path: annPath, method: annMethod, line: t.line });
      i = nextIdx;
      continue;
    }

    // Class declaration: `public [final] class Foo [extends BarImplBase] {`
    if (t.kind === 'ident' && (t.value === 'class' || t.value === 'interface') && tokens[i + 1]?.kind === 'ident') {
      const clsName = tokens[i + 1].value;
      let isGrpcImpl = false;
      let openB = -1;
      for (let j = i + 2; j < Math.min(tokens.length, i + 25); j++) {
        if (tokens[j].kind === 'ident' && /ImplBase$/.test(tokens[j].value)) isGrpcImpl = true;
        if (tokens[j].value === '{') { openB = j; break; }
      }
      if (openB > 0) {
        const isController = pendingAnnotations.some(
          (a) => a.name === 'RestController' || a.name === 'Controller' || a.name === 'Path'
        );
        const basePath = pendingAnnotations.find((a) => a.name === 'RequestMapping' || a.name === 'Path')?.path ?? '';
        classStack.push({
          name: clsName,
          braceDepth: braceDepth + 1,
          basePath,
          isController,
          isGrpcImpl,
          fields: new Map(),
        });
        pendingAnnotations = [];
        i = openB - 1;
        continue;
      }
    }

    // Inside class body (not inside method): detect fields & methods
    const cls = currentClass();
    if (cls && !activeMethod && braceDepth === cls.braceDepth) {
      // Field declaration: `[modifiers] Type varName [= new Type(...)] ;`
      // Method declaration: `[modifiers] [RetType] methodName(params) [throws ...] {`
      if (t.kind === 'ident' && !CONTROL_KEYWORDS.has(t.value) && tokens[i + 1]?.value === '(') {
        // Method or constructor!
        const methodName = t.value;
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        let openB = -1;
        for (let j = closeP + 1; j < Math.min(tokens.length, closeP + 15); j++) {
          if (tokens[j].value === '{') { openB = j; break; }
          if (tokens[j].value === ';') break;
        }
        if (openB > 0) {
          const qName = `${cls.name}.${methodName}`;
          let isRoute = false;
          const methodRoutes: Array<{ method: string; path: string; line: number }> = [];

          const springAnn = pendingAnnotations.find((a) => a.name in SPRING_MAPPING_METHODS);
          if (springAnn) {
            isRoute = true;
            const fullPath = `${cls.basePath.replace(/\/+$/, '')}/${springAnn.path.replace(/^\/+/, '')}`.replace(/\/+/g, '/') || '/';
            methodRoutes.push({ method: springAnn.method ?? 'GET', path: fullPath, line: springAnn.line });
          } else {
            const jaxMethod = pendingAnnotations.find((a) => JAXRS_METHODS.has(a.name));
            const jaxPath = pendingAnnotations.find((a) => a.name === 'Path');
            if (jaxMethod || (cls.isController && jaxPath)) {
              isRoute = true;
              const p = jaxPath?.path ?? '';
              const fullPath = `${cls.basePath.replace(/\/+$/, '')}/${p.replace(/^\/+/, '')}`.replace(/\/+/g, '/') || '/';
              methodRoutes.push({ method: jaxMethod?.name ?? 'GET', path: fullPath, line: (jaxMethod ?? jaxPath)!.line });
            }
          }

          // gRPC Java ImplBase method with StreamObserver parameter
          if (!isRoute && cls.isGrpcImpl) {
            for (let k = i + 2; k < closeP; k++) {
              if (tokens[k].kind === 'ident' && tokens[k].value === 'StreamObserver') {
                isRoute = true;
                methodRoutes.push({ method: 'RPC', path: `${cls.name}/${methodName}`, line: t.line });
                break;
              }
            }
          }

          const sym = registerSymbol(methodName, qName, t.line, isRoute);
          for (const mr of methodRoutes) {
            routes.push({
              id: makeRouteId(workloadId, mr.method, mr.path, mr.line),
              workloadId,
              method: mr.method,
              routePath: mr.path,
              handlerSymbolId: sym.id,
              handlerName: sym.name,
              filePath: normPath,
              line: mr.line,
              language: 'java',
            });
          }

          // Extract parameter types into method locals
          const locals = new Map<string, { typeName: string; modulePath?: string; safeCtor?: string }>();
          for (const [ps, pe] of splitTopLevelArgs(tokens, i + 1, closeP)) {
            if (pe - ps >= 2) {
              const pName = tokens[pe - 1];
              // Walk back before pName to find type ident
              let pType = '';
              for (let k = pe - 2; k >= ps; k--) {
                if (tokens[k].kind === 'ident' && !CONTROL_KEYWORDS.has(tokens[k].value)) {
                  pType = tokens[k].value;
                  break;
                }
              }
              if (pName?.kind === 'ident' && pType) {
                locals.set(pName.value, { typeName: pType, modulePath: resolveJavaTypeModule(pType) });
              }
            }
          }

          activeMethod = { sym, braceDepth: braceDepth + 1, locals };
          pendingAnnotations = [];
          i = openB - 1;
          continue;
        }
      }

      // Class field declaration: `Type fieldName [= ...];`
      if (
        t.kind === 'ident' &&
        /^[A-Z]/.test(t.value) &&
        tokens[i + 1]?.kind === 'ident' &&
        (tokens[i + 2]?.value === ';' || tokens[i + 2]?.value === '=')
      ) {
        const typeName = t.value;
        const fieldName = tokens[i + 1].value;
        let safeCtor: string | undefined;
        if (tokens[i + 2]?.value === '=' && tokens[i + 3]?.value === 'new') {
          const openP = tokens.findIndex((x, idx) => idx > i + 3 && idx < i + 12 && x.value === '(');
          if (openP > 0) {
            const closeP = findMatchingClose(tokens, openP, '(', ')');
            safeCtor = buildArgSnippet(tokens, openP, closeP);
          }
        }
        cls.fields.set(fieldName, { typeName, modulePath: resolveJavaTypeModule(typeName), safeCtor });
        pendingAnnotations = [];
      }
    }

    // Inside method body: local variable declarations `Type varName = ...;` or Java 10+ `var x = new Type(...);`
    if (
      activeMethod &&
      t.kind === 'ident' &&
      (/^[A-Z]/.test(t.value) || t.value === 'var') &&
      tokens[i + 1]?.kind === 'ident' &&
      (tokens[i + 2]?.value === '=' || tokens[i + 2]?.value === ';')
    ) {
      let typeName = t.value;
      const varName = tokens[i + 1].value;
      let safeCtor: string | undefined;
      if (tokens[i + 2]?.value === '=' && tokens[i + 3]?.value === 'new') {
        if (typeName === 'var' && tokens[i + 4]?.kind === 'ident') {
          typeName = tokens[i + 4].value;
        }
        const openP = tokens.findIndex((x, idx) => idx > i + 3 && idx < i + 12 && x.value === '(');
        if (openP > 0) {
          const closeP = findMatchingClose(tokens, openP, '(', ')');
          safeCtor = buildArgSnippet(tokens, openP, closeP);
        }
      }
      if (typeName !== 'var') {
        activeMethod.locals.set(varName, { typeName, modulePath: resolveJavaTypeModule(typeName), safeCtor });
      }
    }

    // Call or constructor invocation: `new Foo(...)` or `a.b(...)` or `fn(...)`
    if (t.kind === 'punct' && t.value === '(' && i > 0 && tokens[i - 1]?.kind === 'ident') {
      const prev = tokens[i - 1].value;
      if (CONTROL_KEYWORDS.has(prev)) continue;
      // Skip annotation parens (already handled above)
      const { chain, startIdx } = extractDottedChainBefore(tokens, i - 1);
      if (chain.length === 0) continue;
      if (startIdx > 0 && tokens[startIdx - 1]?.value === '@') continue;
      // Skip method definitions
      if (!activeMethod && cls && braceDepth === cls.braceDepth) continue;

      const isCtor = startIdx > 0 && tokens[startIdx - 1]?.value === 'new';
      const closeP = findMatchingClose(tokens, i, '(', ')');
      const argSnippet = buildArgSnippet(tokens, i, closeP);
      const methodName = chain[chain.length - 1];
      const receiver = chain.length > 1 ? chain[0] : undefined;
      const caller = activeMethod?.sym ?? moduleSym;

      let resolvedMod: string | undefined;
      let resolvedSym: string | undefined;
      let localSafeReason: string | undefined;

      // Propagate constructor safety on chained calls like `new Yaml(new SafeConstructor(...)).load(raw)`
      if (!isCtor && !receiver && startIdx >= 2 && tokens[startIdx - 1]?.value === '.' && tokens[startIdx - 2]?.value === ')') {
        let depth = 0;
        let matchOpen = -1;
        for (let k = startIdx - 2; k >= 0; k--) {
          if (tokens[k].value === ')') depth++;
          else if (tokens[k].value === '(') {
            depth--;
            if (depth === 0) { matchOpen = k; break; }
          }
        }
        if (matchOpen > 0) {
          localSafeReason = buildArgSnippet(tokens, matchOpen, startIdx - 2);
          if (tokens[matchOpen - 1]?.kind === 'ident') {
            resolvedSym = tokens[matchOpen - 1].value;
            resolvedMod = resolveJavaTypeModule(resolvedSym);
          }
        }
      }

      if (isCtor) {
        resolvedMod = resolveJavaTypeModule(methodName);
        resolvedSym = methodName;
      } else if (receiver) {
        const recvVar = receiver === 'this' && chain.length >= 3 ? lookupVarType(chain[1]) : lookupVarType(receiver);
        if (recvVar) {
          resolvedMod = recvVar.modulePath;
          resolvedSym = recvVar.typeName;
          localSafeReason = recvVar.safeCtor;
        } else {
          resolvedMod = resolveJavaTypeModule(receiver);
          resolvedSym = receiver;
        }
      } else if (!resolvedMod) {
        resolvedMod = resolveJavaTypeModule(methodName);
      }

      addCallToMap(callsBySymbolId, caller.id, {
        callerSymbolId: caller.id,
        calleeName: chain.join('.'),
        importedModule: resolvedMod,
        rawExpr: `${isCtor ? 'new ' : ''}${chain.join('.')}(${argSnippet.slice(0, 80)})`,
        filePath: normPath,
        line: tokens[i - 1].line,
        receiver,
        methodName,
        isConstructor: isCtor,
        argSnippet,
        localTypeModule: resolvedMod,
        localTypeSymbol: resolvedSym,
        localSafeReason,
      });
    }
  }

  return {
    filePath: normPath,
    language: 'java',
    workloadId,
    packageName,
    imports,
    wildcardImportModules,
    reExports: [],
    routes,
    symbols,
    callsBySymbolId,
    frameworksDetected,
    rawContent: content,
  };
}

/**
 * Parses a single source file into structured imports, routes, function symbols, and call sites.
 */
export function parseSourceFile(
  filePath: string,
  content: string,
  workloadId: string,
  language?: SourceLanguage
): ParsedSourceFile | null {
  const lang = language ?? detectSourceLanguage(filePath);
  if (!lang) return null;
  if (lang === 'javascript' || lang === 'typescript') {
    return parseJsTsSource(filePath, content, workloadId, lang);
  }
  if (lang === 'python') return parsePythonSource(filePath, content, workloadId);
  if (lang === 'go') return parseGoSource(filePath, content, workloadId);
  return parseJavaSource(filePath, content, workloadId);
}

// ============================================================================
// Stage 3: Inter-Procedural Call-Graph Resolution & Vulnerable-Symbol Matching
// ============================================================================

function dirnameOf(p: string): string {
  const clean = normalizeSlashPath(p);
  const idx = clean.lastIndexOf('/');
  return idx >= 0 ? clean.slice(0, idx) : '';
}

function resolveRelativePath(fromFile: string, relSpec: string, fileMap: Map<string, ParsedSourceFile>): ParsedSourceFile | undefined {
  const baseDir = dirnameOf(fromFile);
  const segs = (baseDir ? `${baseDir}/${relSpec}` : relSpec).split('/');
  const out: string[] = [];
  for (const s of segs) {
    if (!s || s === '.') continue;
    if (s === '..') out.pop();
    else out.push(s);
  }
  const stem = out.join('/');
  const candidates = [
    stem,
    `${stem}.ts`,
    `${stem}.tsx`,
    `${stem}.js`,
    `${stem}.mjs`,
    `${stem}.cjs`,
    `${stem}.py`,
    `${stem}/index.ts`,
    `${stem}/index.tsx`,
    `${stem}/index.js`,
    `${stem}/__init__.py`,
  ];
  for (const c of candidates) {
    const hit = fileMap.get(c);
    if (hit) return hit;
  }
  return undefined;
}

function resolvePythonRelativeImport(fromFile: string, modPath: string, fileMap: Map<string, ParsedSourceFile>): ParsedSourceFile | undefined {
  const m = /^(\.+)(.*)$/.exec(modPath);
  if (!m) {
    // Non-relative local module check (e.g. `from utils import parse_yaml`)
    const relPath = modPath.replace(/\./g, '/');
    const dir = dirnameOf(fromFile);
    const candidates = [
      dir ? `${dir}/${relPath}.py` : `${relPath}.py`,
      `${relPath}.py`,
      dir ? `${dir}/${relPath}/__init__.py` : `${relPath}/__init__.py`,
    ];
    for (const c of candidates) {
      const hit = fileMap.get(c);
      if (hit) return hit;
    }
    return undefined;
  }
  const upLevels = m[1].length - 1;
  const sub = m[2].replace(/\./g, '/');
  const prefix = '../'.repeat(upLevels) + (sub ? `./${sub}` : '.');
  return resolveRelativePath(fromFile, prefix, fileMap);
}

function moduleMatchesRule(importedMod: string | undefined, rule: VulnSymbolRule): boolean {
  if (!importedMod) return false;
  const low = importedMod.toLowerCase();
  const hints = VULN_RULE_MATCH_HINTS[rule.cveId.toUpperCase()];
  const allModules = [...rule.importModules, ...(hints?.bridgeModules ?? [])];
  for (const pat of allModules) {
    const pLow = pat.toLowerCase();
    if (low === pLow || low.startsWith(`${pLow}/`) || low.startsWith(`${pLow}.`) || pLow.startsWith(`${low}.`)) {
      return true;
    }
  }
  return false;
}

function fileImportsModuleForRule(pf: ParsedSourceFile, rule: VulnSymbolRule): boolean {
  for (const imp of pf.imports) {
    if (moduleMatchesRule(imp.modulePath, rule)) return true;
  }
  for (const wc of pf.wildcardImportModules) {
    if (moduleMatchesRule(wc, rule)) return true;
  }
  return false;
}

function fileImportsPackageName(pf: ParsedSourceFile, pkgName: string): boolean {
  const norm = pkgName.toLowerCase().replace(/^.*:/, '').replace(/_/g, '-');
  const normUnderscore = norm.replace(/-/g, '_');
  const shortLast = norm.split('/').pop() ?? norm;
  for (const imp of pf.imports) {
    const m = imp.modulePath.toLowerCase();
    if (
      m === norm ||
      m === normUnderscore ||
      m.startsWith(`${norm}/`) ||
      m.startsWith(`${norm}.`) ||
      m.startsWith(`${normUnderscore}.`) ||
      m.includes(shortLast)
    ) {
      return true;
    }
  }
  return false;
}

function callMatchesRuleSymbol(call: InternalCallSite, rule: VulnSymbolRule, pf: ParsedSourceFile): boolean {
  const modMatched =
    moduleMatchesRule(call.importedModule, rule) ||
    moduleMatchesRule(call.localTypeModule, rule) ||
    (pf.language === 'java' &&
      (fileImportsModuleForRule(pf, rule) ||
        rule.importModules.some((m) => m === 'java.io' || m === 'java.sql')));

  // Special case: Express `res.redirect` / `res.render` (no explicit receiver import, `express` imported in file)
  const isExpressResCall =
    (pf.language === 'javascript' || pf.language === 'typescript') &&
    (call.receiver === 'res' || call.receiver === 'response') &&
    (rule.cveId === 'CVE-2024-29041' || rule.cveId === 'CVE-2022-29078') &&
    (pf.frameworksDetected.has('express') || fileImportsModuleForRule(pf, rule));

  if (!modMatched && !isExpressResCall) return false;

  const candidateNames = new Set<string>([call.calleeName, call.methodName]);
  if (call.localTypeSymbol) {
    candidateNames.add(`${call.localTypeSymbol}.${call.methodName}`);
  }
  // Check aliased ES/Python symbol import: `import { zipObjectDeep as z } from 'lodash'` -> `z(...)`
  if (!call.receiver) {
    const imp = pf.imports.find((x) => x.localAlias === call.methodName);
    if (imp?.importedSymbol && imp.importedSymbol !== '*' && imp.importedSymbol !== 'default') {
      candidateNames.add(imp.importedSymbol);
    }
    if (imp?.importedSymbol === 'default' && rule.vulnerableSymbols.includes(imp.modulePath)) {
      candidateNames.add(imp.modulePath);
    }
  }

  for (const sym of rule.vulnerableSymbols) {
    if (candidateNames.has(sym)) return true;
    // Match `_.zipObjectDeep` against any alias receiver `<alias>.zipObjectDeep` when module matched!
    const dotIdx = sym.lastIndexOf('.');
    if (dotIdx > 0) {
      const bare = sym.slice(dotIdx + 1);
      const prefix = sym.slice(0, dotIdx);
      if (call.methodName === bare) {
        if (prefix === '_' || prefix === 'yaml' || prefix === 'jwt' || prefix === 'tar' || prefix === 'ejs' || prefix === 'axios' || prefix === 'ssh' || prefix === 'html' || prefix === 'language' || prefix === 'protojson' || prefix === 'requests' || prefix === 'pkcs12' || prefix === 'res' || prefix === 'Logger') {
          return true;
        }
        if (call.localTypeSymbol === prefix || call.receiver === prefix) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Fail-Safe Dynamic / Reflection Barrier Detector (Fabric-Style Coverage Soundness).
 *
 * Uses the comment-, docstring-, and string-aware Stage-1 tokenizer so comments or string literals
 * never cause false barrier flags, while accurately detecting dynamic dispatch constructs across
 * JS/TS, Python, Go, and Java that make static absence-of-reachability proofs unsound (`PARTIAL` coverage).
 */
export function detectDynamicBarriers(
  filePath: string,
  content: string,
  language?: SourceLanguage,
  symbols?: FunctionSymbolDef[]
): DynamicBarrierFinding[] {
  const lang = language ?? detectSourceLanguage(filePath);
  if (!lang || lang === 'rust') return [];
  const normPath = normalizeSlashPath(filePath);
  const tokens = tokenizeSource(content, lang).filter((t) => t.kind !== 'newline');
  if (tokens.length === 0) return [];

  const sortedSyms = (symbols ?? [])
    .filter((s) => s.name !== '<module>' && s.name !== '<init>')
    .sort((a, b) => a.line - b.line);

  const findSymbolName = (line: number): string | undefined => {
    let best: string | undefined;
    for (const s of sortedSyms) {
      if (s.line <= line) best = s.qualifiedName || s.name;
      else break;
    }
    return best;
  };

  const barriers: DynamicBarrierFinding[] = [];
  const seen = new Set<string>();
  const pushBarrier = (kind: DynamicBarrierFinding['kind'], expr: string, line: number): void => {
    const key = `${kind}|${line}|${expr}`;
    if (seen.has(key)) return;
    seen.add(key);
    barriers.push({
      kind,
      expr,
      filePath: normPath,
      line,
      symbolName: findSymbolName(line),
    });
  };

  const isSingleStringArg = (openParenIdx: number, closeParenIdx: number): boolean => {
    const args = splitTopLevelArgs(tokens, openParenIdx, closeParenIdx);
    if (args.length === 0) return false;
    const [aStart, aEnd] = args[0];
    return aEnd - aStart === 1 && tokens[aStart]?.kind === 'string';
  };

  if (lang === 'javascript' || lang === 'typescript') {
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      // `eval(...)`, `globalThis.eval(...)`, `window.eval(...)`, `global.eval(...)`, `(0, eval)(...)`
      if (t.kind === 'ident' && t.value === 'eval') {
        const prev = i > 0 ? tokens[i - 1] : undefined;
        const prev2 = i > 1 ? tokens[i - 2] : undefined;
        const isGlobalRecv =
          prev?.value === '.' &&
          (prev2?.value === 'globalThis' || prev2?.value === 'window' || prev2?.value === 'global');
        const isMemberCall = (prev?.value === '.' || prev?.value === '?.') && !isGlobalRecv;
        if (!isMemberCall && tokens[i + 1]?.value === '(') {
          const closeP = findMatchingClose(tokens, i + 1, '(', ')');
          const argSnip = buildArgSnippet(tokens, i + 1, closeP);
          const prefix = isGlobalRecv ? `${prev2!.value}.` : '';
          pushBarrier('js-eval', `${prefix}eval(${argSnip.slice(0, 60)})`, t.line);
          continue;
        }
        // Indirect eval: `(0, eval)(...)`
        if (!isMemberCall && tokens[i + 1]?.value === ')' && tokens[i + 2]?.value === '(') {
          const closeP = findMatchingClose(tokens, i + 2, '(', ')');
          const argSnip = buildArgSnippet(tokens, i + 2, closeP);
          pushBarrier('js-eval', `(0, eval)(${argSnip.slice(0, 60)})`, t.line);
          continue;
        }
      }

      // `new Function(...)`
      if (
        t.kind === 'ident' &&
        t.value === 'new' &&
        tokens[i + 1]?.kind === 'ident' &&
        tokens[i + 1].value === 'Function' &&
        tokens[i + 2]?.value === '('
      ) {
        const closeP = findMatchingClose(tokens, i + 2, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 2, closeP);
        pushBarrier('js-eval', `new Function(${argSnip.slice(0, 60)})`, t.line);
        continue;
      }

      // Dynamic `import(nonLiteral)`
      if (t.kind === 'ident' && t.value === 'import' && tokens[i + 1]?.value === '(') {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        if (!isSingleStringArg(i + 1, closeP)) {
          const argSnip = buildArgSnippet(tokens, i + 1, closeP);
          pushBarrier('js-dynamic-import', `import(${argSnip.slice(0, 60)})`, t.line);
        }
        continue;
      }

      // Dynamic `require(nonLiteral)` (standalone or `module.require(...)`)
      if (t.kind === 'ident' && t.value === 'require' && tokens[i + 1]?.value === '(') {
        const prev = i > 0 ? tokens[i - 1] : undefined;
        const prev2 = i > 1 ? tokens[i - 2] : undefined;
        const isModuleRequire = prev?.value === '.' && prev2?.value === 'module';
        const isOtherMember = (prev?.value === '.' || prev?.value === '?.') && !isModuleRequire;
        if (!isOtherMember) {
          const closeP = findMatchingClose(tokens, i + 1, '(', ')');
          if (!isSingleStringArg(i + 1, closeP)) {
            const argSnip = buildArgSnippet(tokens, i + 1, closeP);
            pushBarrier('js-dynamic-import', `${isModuleRequire ? 'module.' : ''}require(${argSnip.slice(0, 60)})`, t.line);
          }
        }
      }
    }
    return barriers;
  }

  if (lang === 'python') {
    const importlibAliases = new Set<string>(['importlib']);
    let hasDirectImportModule = false;
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].kind === 'ident' && tokens[i].value === 'import' && tokens[i + 1]?.value === 'importlib') {
        if (tokens[i + 2]?.value === 'as' && tokens[i + 3]?.kind === 'ident') {
          importlibAliases.add(tokens[i + 3].value);
        }
      }
      if (tokens[i].kind === 'ident' && tokens[i].value === 'from' && tokens[i + 1]?.value === 'importlib') {
        hasDirectImportModule = true;
      }
    }

    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.kind !== 'ident' || tokens[i + 1]?.value !== '(') continue;
      const prev = i > 0 ? tokens[i - 1] : undefined;
      const prev2 = i > 1 ? tokens[i - 2] : undefined;
      const isBuiltinsRecv = prev?.value === '.' && prev2?.value === 'builtins';
      const isOtherMember = prev?.value === '.' && !isBuiltinsRecv;

      // `eval(`, `exec(`, `getattr(` — strictly standalone or `builtins.*` (never `ImageMath.eval(`!)
      if ((t.value === 'eval' || t.value === 'exec' || t.value === 'getattr') && !isOtherMember) {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('py-reflection', `${isBuiltinsRecv ? 'builtins.' : ''}${t.value}(${argSnip.slice(0, 60)})`, t.line);
        continue;
      }

      // `__import__(`
      if (t.value === '__import__' && !isOtherMember) {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('py-dynamic-import', `__import__(${argSnip.slice(0, 60)})`, t.line);
        continue;
      }

      // `importlib.import_module(` or bare `import_module(`
      if (t.value === 'import_module') {
        const isImportlibCall = prev?.value === '.' && prev2?.kind === 'ident' && importlibAliases.has(prev2.value);
        if (isImportlibCall || (prev?.value !== '.' && hasDirectImportModule)) {
          const closeP = findMatchingClose(tokens, i + 1, '(', ')');
          const argSnip = buildArgSnippet(tokens, i + 1, closeP);
          const prefix = isImportlibCall ? `${prev2!.value}.` : '';
          pushBarrier('py-dynamic-import', `${prefix}import_module(${argSnip.slice(0, 60)})`, t.line);
        }
      }
    }
    return barriers;
  }

  if (lang === 'go') {
    const reflectAliases = new Set<string>(['reflect']);
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].kind === 'string' && tokens[i].value === 'reflect' && i > 0 && tokens[i - 1].kind === 'ident' && tokens[i - 1].value !== 'import') {
        reflectAliases.add(tokens[i - 1].value);
      }
    }

    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.kind !== 'ident' || tokens[i + 1]?.value !== '(') continue;
      if (
        t.value === 'ValueOf' &&
        i >= 2 &&
        tokens[i - 1]?.value === '.' &&
        tokens[i - 2]?.kind === 'ident' &&
        reflectAliases.has(tokens[i - 2].value)
      ) {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('go-reflect', `${tokens[i - 2].value}.ValueOf(${argSnip.slice(0, 60)})`, t.line);
        continue;
      }
      if (t.value === 'MethodByName' && i >= 1 && tokens[i - 1]?.value === '.') {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('go-reflect', `.MethodByName(${argSnip.slice(0, 60)})`, t.line);
      }
    }
    return barriers;
  }

  if (lang === 'java') {
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.kind !== 'ident' || tokens[i + 1]?.value !== '(') continue;
      if (t.value === 'forName' && i >= 2 && tokens[i - 1]?.value === '.' && tokens[i - 2]?.value === 'Class') {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('java-reflection', `Class.forName(${argSnip.slice(0, 60)})`, t.line);
        continue;
      }
      if (t.value === 'getDeclaredMethod' && i >= 1 && tokens[i - 1]?.value === '.') {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('java-reflection', `.getDeclaredMethod(${argSnip.slice(0, 60)})`, t.line);
        continue;
      }
      if (t.value === 'invoke' && i >= 1 && tokens[i - 1]?.value === '.') {
        const closeP = findMatchingClose(tokens, i + 1, '(', ')');
        const argSnip = buildArgSnippet(tokens, i + 1, closeP);
        pushBarrier('java-reflection', `.invoke(${argSnip.slice(0, 60)})`, t.line);
      }
    }
    return barriers;
  }

  return barriers;
}

function externalPackageMatchesName(externalPackages: Map<string, ReachabilityEvidenceSource>, pkgName: string): boolean {
  const norm = pkgName.toLowerCase().replace(/^.*:/, '').replace(/_/g, '-');
  const normUnderscore = norm.replace(/-/g, '_');
  const shortLast = norm.split('/').pop() ?? norm;
  for (const extPkg of externalPackages.keys()) {
    const m = extPkg.toLowerCase();
    if (
      m === norm ||
      m === normUnderscore ||
      m.startsWith(`${norm}/`) ||
      m.startsWith(`${norm}.`) ||
      m.startsWith(`${normUnderscore}.`) ||
      (shortLast.length >= 3 && (m === shortLast || m.endsWith(`/${shortLast}`) || m.endsWith(`:${shortLast}`)))
    ) {
      return true;
    }
  }
  return false;
}

function runtimePkgMatchesVuln(recPkgOrMod: string | undefined, vulnPkgName: string): boolean {
  if (!recPkgOrMod) return false;
  const a = recPkgOrMod.toLowerCase().replace(/^.*:/, '').replace(/_/g, '-');
  const b = vulnPkgName.toLowerCase().replace(/^.*:/, '').replace(/_/g, '-');
  if (!a || !b) return false;
  const aStripped = a.replace(/\/v\d+$/, '');
  const bStripped = b.replace(/\/v\d+$/, '');
  return (
    a === b ||
    aStripped === bStripped ||
    a.startsWith(`${b}/`) ||
    a.startsWith(`${b}.`) ||
    b.startsWith(`${a}/`)
  );
}

const EVIDENCE_SOURCE_PRIORITY: Record<ReachabilityEvidenceSource, number> = {
  'runtime-symbol': 4,
  'compiler-govulncheck': 3,
  'compiler-scip': 2,
  'static-ast': 1,
};

function filePathsCompatible(a: string, b: string): boolean {
  const na = normalizeSlashPath(a).toLowerCase();
  const nb = normalizeSlashPath(b).toLowerCase();
  return na === nb || na.endsWith(`/${nb}`) || nb.endsWith(`/${na}`);
}

const CALLGRAPH_SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Pure-TS UTF-8 SHA-256 hex digest (100% browser-WASM pure, zero node:* / Buffer). */
function callGraphSha256Hex(input: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = 0x10000 + (((code & 0x3ff) << 10) | (next & 0x3ff));
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
        i++;
      } else {
        bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      }
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const hiBits = Math.floor(bitLen / 0x100000000);
  const loBits = bitLen >>> 0;
  bytes.push(
    (hiBits >>> 24) & 0xff, (hiBits >>> 16) & 0xff, (hiBits >>> 8) & 0xff, hiBits & 0xff,
    (loBits >>> 24) & 0xff, (loBits >>> 16) & 0xff, (loBits >>> 8) & 0xff, loBits & 0xff
  );
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + CALLGRAPH_SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, '0')).join('');
}

function collectConvenienceExternalInputs(opts?: {
  scipIndex?: SourceInput | string;
  govulncheck?: SourceInput | string;
  runtimeTrace?: SourceInput | string;
}): SourceInput[] {
  const out: SourceInput[] = [];
  if (opts?.scipIndex) {
    out.push(
      typeof opts.scipIndex === 'string'
        ? { filename: 'index.scip', content: opts.scipIndex }
        : opts.scipIndex
    );
  }
  if (opts?.govulncheck) {
    out.push(
      typeof opts.govulncheck === 'string'
        ? { filename: 'govulncheck.json', content: opts.govulncheck }
        : opts.govulncheck
    );
  }
  if (opts?.runtimeTrace) {
    out.push(
      typeof opts.runtimeTrace === 'string'
        ? { filename: 'runtime-trace.json', content: opts.runtimeTrace }
        : opts.runtimeTrace
    );
  }
  return out;
}

const BUILD_MANIFEST_BASENAME_RE =
  /^(?:package\.json|go\.mod|pyproject\.toml|requirements(?:[-_][a-z0-9]+)?\.txt|pom\.xml|build\.gradle(?:\.kts)?|cargo\.toml|setup\.py)$/i;

function isBuildManifestFile(filePath: string): boolean {
  const clean = normalizeSlashPath(filePath);
  const base = clean.slice(clean.lastIndexOf('/') + 1);
  return BUILD_MANIFEST_BASENAME_RE.test(base);
}

/**
 * Builds the intra- and inter-file Plane-B Call Graph for a single Kubernetes workload,
 * fuses external compiler SCIP, Go `govulncheck -json`, and live runtime symbol traces,
 * enforces Fabric-style dynamic-barrier & source-inventory coverage soundness (`COMPLETE` | `PARTIAL` | `UNKNOWN`),
 * matches vulnerable API call sites (with zero-FP safe-argument filtering and Go OSV auto-symbols),
 * runs unbounded reverse BFS from vulnerable sinks back to `:RouteHandler` endpoints, and classifies every
 * SBOM CVE into `CALL_GRAPH_PROVEN` | `UNCERTAIN_DYNAMIC` | `PACKAGE_IMPORTED` | `UNREACHABLE_DEAD_CODE` | `NO_SOURCE_SCANNED`.
 */
export function buildServiceCallGraph(
  workloadId: string,
  sourceFiles: SourceInput[],
  sbomVulns: NormalizedVulnerability[],
  options?: BuildServiceCallGraphOptions
): ServiceCallGraphSummary {
  const start = performance.now();
  const rulesMap = getMergedVulnSymbolRules(options?.osvAdvisories);

  // 1. Partition inputs into static source files vs external reachability artifacts (SCIP / govulncheck / runtime trace)
  const parsedFiles: ParsedSourceFile[] = [];
  const fileMap = new Map<string, ParsedSourceFile>();
  const externalInputs: SourceInput[] = [
    ...(options?.externalInputs ?? []),
    ...collectConvenienceExternalInputs(options),
  ];

  for (const sf of sourceFiles) {
    if (!sf.content) continue;
    if (isExternalReachabilityInput(sf.filename, sf.content) !== null) {
      externalInputs.push(sf);
      continue;
    }
    if (isBuildManifestFile(sf.filename)) {
      // Manifest filenames (package.json, go.mod, etc.) are skipped from AST parsing
      // and NEVER by themselves attest complete workload source inventory!
      continue;
    }
    if (isTestOrMockSourceFile(sf.filename)) continue;
    const lang = detectSourceLanguage(sf.filename);
    if (!lang) continue;
    const pf = parseSourceFile(sf.filename, sf.content, workloadId, lang);
    if (pf) {
      parsedFiles.push(pf);
      fileMap.set(pf.filePath, pf);
    }
  }

  // 1b. Parse external compiler & runtime reachability inputs (SCIP, govulncheck, V8/Python/Shear runtime traces)
  const externalBundle = parseExternalReachabilityInputs(
    externalInputs,
    workloadId,
    options?.installedPackages,
    options?.osvAdvisories
  );

  // 1c. Detect dynamic/reflection barriers across all active (non-test) source files
  const dynamicBarriers: DynamicBarrierFinding[] = [];
  for (const pf of parsedFiles) {
    dynamicBarriers.push(...detectDynamicBarriers(pf.filePath, pf.rawContent, pf.language, pf.symbols));
  }

  const evidenceSourcesSet = new Set<ReachabilityEvidenceSource>(externalBundle.evidenceSourcesUsed);
  if (parsedFiles.length > 0) evidenceSourcesSet.add('static-ast');
  const evidenceSourcesUsed = [...evidenceSourcesSet];

  // If zero static source files AND zero external compiler/runtime artifacts were scanned -> UNKNOWN / NO_SOURCE_SCANNED
  if (parsedFiles.length === 0 && evidenceSourcesUsed.length === 0) {
    const reachMap: ServiceCallGraphSummary['reachabilityByWorkloadCve'] = {};
    for (const v of sbomVulns) {
      reachMap[`${workloadId}|${v.id.toUpperCase()}`] = {
        state: 'NO_SOURCE_SCANNED',
        evidenceQuality: 'INFERRED',
        coverageState: 'UNKNOWN',
        callChain: [],
      };
    }
    return {
      workloadsScanned: [],
      filesParsed: 0,
      routesExtracted: 0,
      symbolsExtracted: 0,
      callEdgesExtracted: 0,
      vulnApiEdgesExtracted: 0,
      nodes: [],
      edges: [],
      evidenceSourcesUsed: [],
      coverageByWorkload: { [workloadId]: 'UNKNOWN' },
      dynamicBarriers: [],
      scipSymbolsIndexed: 0,
      govulncheckFindingsIndexed: 0,
      runtimeSymbolsIndexed: 0,
      vexSuppressionsBlockedByCoverage: 0,
      reachabilityByWorkloadCve: reachMap,
      autoVexAssertions: [],
      parseMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  const primaryEvidenceSource: ReachabilityEvidenceSource = evidenceSourcesSet.has('compiler-govulncheck')
    ? 'compiler-govulncheck'
    : evidenceSourcesSet.has('compiler-scip')
      ? 'compiler-scip'
      : evidenceSourcesSet.has('static-ast')
        ? 'static-ast'
        : 'runtime-symbol';

  // 2. Fallback: for Go services with no explicit HTTP/RPC routes, tag `func main()` as entry route
  const totalExplicitRoutes = parsedFiles.reduce((s, f) => s + f.routes.length, 0);
  if (totalExplicitRoutes === 0) {
    for (const pf of parsedFiles) {
      if (pf.language === 'go') {
        const mainSym = pf.symbols.find((s) => s.name === 'main');
        if (mainSym) {
          mainSym.isRouteHandler = true;
          pf.routes.push({
            id: makeRouteId(workloadId, 'CLI', 'main', mainSym.line),
            workloadId,
            method: 'CLI',
            routePath: 'main',
            handlerSymbolId: mainSym.id,
            handlerName: mainSym.name,
            filePath: pf.filePath,
            line: mainSym.line,
            language: 'go',
          });
        }
      }
    }
  }

  // 3. Build symbol lookup indices (intra-file, Go package-directory, Java class/package, barrel re-exports)
  const allSymbols = new Map<string, FunctionSymbolDef>();
  const symbolsByFileAndName = new Map<string, Map<string, FunctionSymbolDef>>();
  const goDirSymbols = new Map<string, Map<string, FunctionSymbolDef>>();
  const javaClassSymbols = new Map<string, Map<string, FunctionSymbolDef>>();
  const javaPkgSymbols = new Map<string, Map<string, FunctionSymbolDef>>();
  const allRoutes: RouteEntrySite[] = [];
  const routeByHandlerId = new Map<string, RouteEntrySite>();
  const serviceFrameworks = new Set<string>();

  for (const pf of parsedFiles) {
    for (const fw of pf.frameworksDetected) serviceFrameworks.add(fw);
    const fMap = new Map<string, FunctionSymbolDef>();
    symbolsByFileAndName.set(pf.filePath, fMap);

    for (const sym of pf.symbols) {
      allSymbols.set(sym.id, sym);
      fMap.set(sym.name, sym);
      fMap.set(sym.qualifiedName, sym);

      if (pf.language === 'go') {
        const dir = dirnameOf(pf.filePath);
        let dMap = goDirSymbols.get(dir);
        if (!dMap) { dMap = new Map(); goDirSymbols.set(dir, dMap); }
        dMap.set(sym.name, sym);
        dMap.set(sym.qualifiedName, sym);
      }
      if (pf.language === 'java') {
        const dotIdx = sym.qualifiedName.indexOf('.');
        if (dotIdx > 0) {
          const cls = sym.qualifiedName.slice(0, dotIdx);
          let cMap = javaClassSymbols.get(cls);
          if (!cMap) { cMap = new Map(); javaClassSymbols.set(cls, cMap); }
          cMap.set(sym.name, sym);
        }
        if (pf.packageName) {
          let pMap = javaPkgSymbols.get(pf.packageName);
          if (!pMap) { pMap = new Map(); javaPkgSymbols.set(pf.packageName, pMap); }
          pMap.set(sym.qualifiedName, sym);
        }
      }
    }
  }

  // Re-bind route handlers that were defined in another file (e.g. Go `main.go` -> `handlers.go`, JS `server.ts` -> `routes/b2bOrder.ts`)
  for (const pf of parsedFiles) {
    for (const rt of pf.routes) {
      let handlerSym = allSymbols.get(rt.handlerSymbolId);
      // If route created a placeholder symbol with 0 calls, try resolving to the real symbol in Go package or imported JS/TS file!
      const placeholderCalls = pf.callsBySymbolId.get(rt.handlerSymbolId);
      const isStub = !placeholderCalls || placeholderCalls.length === 0;
      if (isStub) {
        if (pf.language === 'go') {
          const goReal = goDirSymbols.get(dirnameOf(pf.filePath))?.get(rt.handlerName);
          if (goReal && goReal.id !== rt.handlerSymbolId) {
            goReal.isRouteHandler = true;
            rt.handlerSymbolId = goReal.id;
            handlerSym = goReal;
          }
        } else if (pf.language === 'javascript' || pf.language === 'typescript') {
          const imp = pf.imports.find((x) => x.localAlias === rt.handlerName && x.isRelative);
          if (imp) {
            const targetFile = resolveRelativePath(pf.filePath, imp.modulePath, fileMap);
            if (targetFile) {
              const targetSym =
                symbolsByFileAndName.get(targetFile.filePath)?.get(imp.importedSymbol ?? rt.handlerName) ??
                targetFile.symbols.find((s) => s.name === rt.handlerName || s.exported);
              if (targetSym) {
                targetSym.isRouteHandler = true;
                rt.handlerSymbolId = targetSym.id;
                handlerSym = targetSym;
              }
            }
          }
        } else if (pf.language === 'python') {
          // Re-bind Django `path('api/xml/', views.parse_xml)` / `from . import views` / `from .views import parse_xml`
          for (const imp of pf.imports) {
            const targetFile =
              resolvePythonRelativeImport(pf.filePath, imp.modulePath, fileMap) ??
              (imp.isRelative && imp.importedSymbol && imp.importedSymbol !== '*'
                ? resolvePythonRelativeImport(pf.filePath, `${imp.modulePath}${imp.importedSymbol}`, fileMap)
                : undefined);
            if (!targetFile) continue;
            const wantedName =
              imp.localAlias === rt.handlerName && imp.importedSymbol && imp.importedSymbol !== '*'
                ? imp.importedSymbol
                : rt.handlerName;
            const targetSym = symbolsByFileAndName.get(targetFile.filePath)?.get(wantedName);
            if (targetSym && targetSym.id !== rt.handlerSymbolId) {
              targetSym.isRouteHandler = true;
              rt.handlerSymbolId = targetSym.id;
              handlerSym = targetSym;
              break;
            }
          }
        }
      }
      if (handlerSym) handlerSym.isRouteHandler = true;
      allRoutes.push(rt);
      if (!routeByHandlerId.has(rt.handlerSymbolId)) {
        routeByHandlerId.set(rt.handlerSymbolId, rt);
      }
    }
  }

  // Helper: resolve a JS/TS symbol through barrel `export { x } from './sub'` chains (unbounded cycle-safe)
  const resolveJsExport = (
    targetFile: ParsedSourceFile,
    symName: string,
    visitedFiles: Set<string> = new Set()
  ): FunctionSymbolDef | undefined => {
    const visitKey = `${targetFile.filePath}|${symName}`;
    if (visitedFiles.has(visitKey)) return undefined;
    visitedFiles.add(visitKey);
    const direct = symbolsByFileAndName.get(targetFile.filePath)?.get(symName);
    if (direct) return direct;
    if (symName === 'default') {
      const defSym = targetFile.symbols.find((s) => s.name === 'default' || s.exported);
      if (defSym) return defSym;
    }
    for (const re of targetFile.reExports) {
      if (re.exportedName === symName || re.exportedName === '*') {
        const nextFile = resolveRelativePath(targetFile.filePath, re.fromModule, fileMap);
        if (nextFile) {
          const hit = resolveJsExport(nextFile, re.exportedName === '*' ? symName : re.localName, visitedFiles);
          if (hit) return hit;
        }
      }
    }
    return undefined;
  };

  // 4. Resolve intra- and cross-file `:CALLS` edges (Static AST + External SCIP / govulncheck)
  const callEdges: Array<{ from: string; to: string; filePath: string; line: number }> = [];
  const callEdgeDedup = new Set<string>();
  const edgeSourceByKey = new Map<string, ReachabilityEvidenceSource>();
  const reverseCallAdj = new Map<string, Set<string>>();

  const addResolvedCallEdge = (
    from: string,
    to: string,
    filePath: string,
    line: number,
    source: ReachabilityEvidenceSource = 'static-ast'
  ): void => {
    if (from === to) return;
    const key = `${from}|${to}`;
    const prevSource = edgeSourceByKey.get(key);
    if (!prevSource || EVIDENCE_SOURCE_PRIORITY[source] > EVIDENCE_SOURCE_PRIORITY[prevSource]) {
      edgeSourceByKey.set(key, source);
    }
    if (callEdgeDedup.has(key)) return;
    callEdgeDedup.add(key);
    callEdges.push({ from, to, filePath, line });
    let preds = reverseCallAdj.get(to);
    if (!preds) { preds = new Set(); reverseCallAdj.set(to, preds); }
    preds.add(from);
  };

  for (const pf of parsedFiles) {
    const localSyms = symbolsByFileAndName.get(pf.filePath)!;
    for (const [callerId, calls] of pf.callsBySymbolId) {
      for (const call of calls) {
        let resolved: FunctionSymbolDef | undefined;

        // (a) Same-file direct symbol match
        if (!call.receiver || call.receiver === 'this' || call.receiver === 'self') {
          resolved = localSyms.get(call.methodName);
        }

        // (b) JS/TS cross-file relative import / barrel re-export
        if (!resolved && (pf.language === 'javascript' || pf.language === 'typescript')) {
          const aliasKey = call.receiver ?? call.methodName;
          const imp = pf.imports.find((x) => x.localAlias === aliasKey && x.isRelative);
          if (imp) {
            const targetFile = resolveRelativePath(pf.filePath, imp.modulePath, fileMap);
            if (targetFile) {
              const wanted = call.receiver
                ? call.methodName
                : imp.importedSymbol && imp.importedSymbol !== '*'
                  ? imp.importedSymbol
                  : call.methodName;
              resolved = resolveJsExport(targetFile, wanted);
            }
          }
        }

        // (c) Python cross-file import
        if (!resolved && pf.language === 'python') {
          const aliasKey = call.receiver ?? call.methodName;
          const imp = pf.imports.find((x) => x.localAlias === aliasKey);
          if (imp) {
            const targetFile =
              resolvePythonRelativeImport(pf.filePath, imp.modulePath, fileMap) ??
              (imp.isRelative && imp.importedSymbol && imp.importedSymbol !== '*'
                ? resolvePythonRelativeImport(pf.filePath, `${imp.modulePath}${imp.importedSymbol}`, fileMap)
                : undefined);
            if (targetFile) {
              const wanted = call.receiver
                ? call.methodName
                : imp.importedSymbol && imp.importedSymbol !== '*'
                  ? imp.importedSymbol
                  : call.methodName;
              resolved = symbolsByFileAndName.get(targetFile.filePath)?.get(wanted);
            }
          }
        }

        // (d) Go intra-package directory merge (all *.go files in same directory share package namespace!)
        if (!resolved && pf.language === 'go') {
          const dirMap = goDirSymbols.get(dirnameOf(pf.filePath));
          if (dirMap) {
            resolved = dirMap.get(call.methodName);
          }
        }

        // (e) Java same-package / @Autowired service class method resolution
        if (!resolved && pf.language === 'java') {
          if (call.localTypeSymbol) {
            resolved = javaClassSymbols.get(call.localTypeSymbol)?.get(call.methodName);
          }
          if (!resolved && call.receiver) {
            resolved = javaClassSymbols.get(call.receiver)?.get(call.methodName);
          }
          if (!resolved && pf.packageName && call.localTypeSymbol) {
            resolved = javaPkgSymbols.get(pf.packageName)?.get(`${call.localTypeSymbol}.${call.methodName}`);
          }
        }

        if (resolved) {
          call.resolvedCalleeId = resolved.id;
          addResolvedCallEdge(callerId, resolved.id, call.filePath, call.line, 'static-ast');
        }
      }
    }
  }

  // 4b. Fuse external compiler/runtime symbols, routes, and `:CALLS` edges (SCIP DI bridges, govulncheck SSA stacks, runtime traces)
  const extSymIdMap = new Map<string, string>();
  const existingSymbolsList = [...allSymbols.values()];

  for (const extSym of externalBundle.symbols) {
    let matchedStatic: FunctionSymbolDef | undefined = allSymbols.get(extSym.id);
    if (!matchedStatic && extSym.name !== '<module>' && extSym.name !== '<init>') {
      matchedStatic = existingSymbolsList.find(
        (st) =>
          filePathsCompatible(st.filePath, extSym.filePath) &&
          (st.qualifiedName === extSym.qualifiedName || st.name === extSym.name)
      );
    }
    if (matchedStatic) {
      extSymIdMap.set(extSym.id, matchedStatic.id);
      if (extSym.isRouteHandler) matchedStatic.isRouteHandler = true;
    } else {
      const cloned: FunctionSymbolDef = { ...extSym };
      allSymbols.set(cloned.id, cloned);
      extSymIdMap.set(extSym.id, cloned.id);
    }
  }

  for (const extRt of externalBundle.routes) {
    const mappedHandlerId = extSymIdMap.get(extRt.handlerSymbolId) ?? extRt.handlerSymbolId;
    const handlerSym = allSymbols.get(mappedHandlerId);
    if (handlerSym) handlerSym.isRouteHandler = true;
    if (!routeByHandlerId.has(mappedHandlerId)) {
      const mergedRoute: RouteEntrySite = {
        ...extRt,
        handlerSymbolId: mappedHandlerId,
        handlerName: handlerSym?.name ?? extRt.handlerName,
      };
      allRoutes.push(mergedRoute);
      routeByHandlerId.set(mappedHandlerId, mergedRoute);
    }
  }

  for (const extEdge of externalBundle.callEdges) {
    const fromId = extSymIdMap.get(extEdge.from) ?? extEdge.from;
    const toId = extSymIdMap.get(extEdge.to) ?? extEdge.to;
    if (allSymbols.has(fromId) && allSymbols.has(toId)) {
      addResolvedCallEdge(fromId, toId, extEdge.filePath, extEdge.line, extEdge.evidenceSource);
    }
  }

  // 5. Match vulnerable API sinks against SBOM vulnerabilities (with safe-arg zero-FP filtering!)
  const vulnApiEdges: SbomEdge[] = [];
  const vulnApiDedup = new Set<string>();
  const hitsByCve = new Map<
    string,
    Array<{
      callerId: string;
      callExpr: string;
      filePath: string;
      line: number;
      rule?: VulnSymbolRule;
      pkgId: string;
      evidenceSource: ReachabilityEvidenceSource;
      evidenceQuality: EvidenceQuality;
      directRoute?: RouteEntrySite;
      directChainNames?: string[];
    }>
  >();

  // Deduplicate SBOM vulns by uppercase CVE ID and build alias index
  const uniqueVulns = new Map<string, NormalizedVulnerability>();
  const vulnKeyByIdOrAlias = new Map<string, string>();
  for (const v of sbomVulns) {
    const key = v.id.toUpperCase();
    if (!uniqueVulns.has(key)) {
      uniqueVulns.set(key, v);
      vulnKeyByIdOrAlias.set(key, key);
      for (const alias of v.aliases ?? []) {
        const up = alias.toUpperCase();
        if (up && !vulnKeyByIdOrAlias.has(up)) vulnKeyByIdOrAlias.set(up, key);
      }
    }
  }

  // 5a. Static AST vulnerable sink matching
  for (const [cveId, vuln] of uniqueVulns) {
    const rule = rulesMap.get(cveId);
    if (!rule) continue;
    const hints = VULN_RULE_MATCH_HINTS[cveId];
    const cveNodeId = `cve:${cveId}`;

    // Model A: FRAMEWORK_IMPLICIT — triggered automatically when service exposes routes on matching framework
    if (rule.invocationModel === 'FRAMEWORK_IMPLICIT') {
      const triggerFws = hints?.frameworkTriggers ?? [];
      const matchingRoute = allRoutes.find((r) => {
        if (triggerFws.length === 0) return true;
        const pf = fileMap.get(r.filePath);
        return pf && triggerFws.some((fw) => pf.frameworksDetected.has(fw) || serviceFrameworks.has(fw));
      });
      if (matchingRoute) {
        const pf = fileMap.get(matchingRoute.filePath);
        if (!isCallSafeByArgs(rule, '', pf?.rawContent)) {
          const edgeKey = `${matchingRoute.handlerSymbolId}|${cveNodeId}|${vuln.packageKey}`;
          if (!vulnApiDedup.has(edgeKey)) {
            vulnApiDedup.add(edgeKey);
            vulnApiEdges.push({
              type: 'CALLS_VULN_API',
              from: matchingRoute.handlerSymbolId,
              to: cveNodeId,
              pkgId: vuln.packageKey,
              workloadId,
              moduleName: rule.importModules[0] ?? vuln.packageName,
              callExpr: `${matchingRoute.method} ${matchingRoute.routePath} (${rule.vulnerableSymbols[0] ?? 'framework'})`,
              filePath: matchingRoute.filePath,
              line: matchingRoute.line,
              confidence: 'HIGH',
              invocationModel: 'FRAMEWORK_IMPLICIT',
            });
            const list = hitsByCve.get(cveId) ?? [];
            list.push({
              callerId: matchingRoute.handlerSymbolId,
              callExpr: `${matchingRoute.method} ${matchingRoute.routePath}`,
              filePath: matchingRoute.filePath,
              line: matchingRoute.line,
              rule,
              pkgId: vuln.packageKey,
              evidenceSource: 'static-ast',
              evidenceQuality: 'DECLARED',
            });
            hitsByCve.set(cveId, list);
          }
        }
      }
      continue;
    }

    // Model B & C: DIRECT_SYMBOL and BRIDGE_OR_FACADE
    for (const pf of parsedFiles) {
      for (const [callerId, calls] of pf.callsBySymbolId) {
        for (const call of calls) {
          if (!callMatchesRuleSymbol(call, rule, pf)) continue;
          const combinedArgSnippet = call.localSafeReason
            ? `${call.argSnippet} ${call.localSafeReason}`
            : call.argSnippet;
          if (isCallSafeByArgs(rule, combinedArgSnippet, pf.rawContent)) {
            call.safeArgMatched = true;
            continue;
          }
          const edgeKey = `${callerId}|${cveNodeId}|${vuln.packageKey}`;
          if (!vulnApiDedup.has(edgeKey)) {
            vulnApiDedup.add(edgeKey);
            vulnApiEdges.push({
              type: 'CALLS_VULN_API',
              from: callerId,
              to: cveNodeId,
              pkgId: vuln.packageKey,
              workloadId,
              moduleName: call.importedModule ?? call.localTypeModule ?? rule.importModules[0] ?? vuln.packageName,
              callExpr: call.rawExpr,
              filePath: call.filePath,
              line: call.line,
              confidence: 'HIGH',
              invocationModel: rule.invocationModel,
            });
          }
          const list = hitsByCve.get(cveId) ?? [];
          list.push({
            callerId,
            callExpr: call.rawExpr,
            filePath: call.filePath,
            line: call.line,
            rule,
            pkgId: vuln.packageKey,
            evidenceSource: 'static-ast',
            evidenceQuality: 'DECLARED',
          });
          hitsByCve.set(cveId, list);
        }
      }
    }
  }

  // 5b. Fuse external compiler (SCIP, govulncheck) & runtime-symbol vulnerable sink hits (`evidenceQuality: 'OBSERVED'`)
  for (const extHit of externalBundle.vulnHits) {
    const candidateIds = [extHit.cveId.toUpperCase(), ...extHit.aliases.map((a) => a.toUpperCase())];
    let targetCveKey: string | undefined;
    for (const cid of candidateIds) {
      const mapped = vulnKeyByIdOrAlias.get(cid);
      if (mapped) {
        targetCveKey = mapped;
        break;
      }
    }

    // If an explicit vulnerability source (govulncheck or runtime trace with explicit cveIds) reports a finding
    // not listed in sbomVulns, synthesize an entry so standalone govulncheck / runtime scans surface it cleanly.
    if (!targetCveKey && (extHit.explicitCveAssertion || uniqueVulns.size === 0)) {
      targetCveKey = extHit.cveId.toUpperCase();
      const synthPkgId =
        extHit.pkgId ??
        `pkg:${extHit.evidenceSource === 'compiler-govulncheck' ? 'golang' : 'generic'}/${extHit.packageName || 'unknown'}@${extHit.packageVersion ?? '0.0.0'}`;
      uniqueVulns.set(targetCveKey, {
        id: targetCveKey,
        aliases: extHit.aliases,
        packageKey: synthPkgId,
        packageName: extHit.packageName || extHit.moduleName,
        installedVersion: extHit.packageVersion ?? '',
        fixedVersions: [],
        vendorStatus: 'affected',
        severity: 'HIGH',
        cwes: [],
        vexStatus: 'affected',
        sourceFile: extHit.evidenceSource,
      });
      vulnKeyByIdOrAlias.set(targetCveKey, targetCveKey);
    }

    if (!targetCveKey) continue;
    const vuln = uniqueVulns.get(targetCveKey)!;
    const callerId = extSymIdMap.get(extHit.callerSymbolId) ?? extHit.callerSymbolId;
    if (!allSymbols.has(callerId)) {
      allSymbols.set(callerId, {
        id: callerId,
        workloadId,
        name: extHit.callerSymbolName,
        qualifiedName: extHit.callerSymbolName,
        filePath: extHit.filePath,
        line: extHit.line,
        language: extHit.evidenceSource === 'compiler-govulncheck' ? 'go' : 'typescript',
        isRouteHandler: Boolean(extHit.directRoute),
        exported: true,
      });
    }

    const cveNodeId = `cve:${targetCveKey}`;
    const pkgId = vuln.packageKey || extHit.pkgId || '';
    const edgeKey = `${callerId}|${cveNodeId}|${pkgId}`;
    if (!vulnApiDedup.has(edgeKey)) {
      vulnApiDedup.add(edgeKey);
      vulnApiEdges.push({
        type: 'CALLS_VULN_API',
        from: callerId,
        to: cveNodeId,
        pkgId,
        workloadId,
        moduleName: extHit.moduleName || vuln.packageName,
        callExpr: extHit.callExpr,
        filePath: extHit.filePath,
        line: extHit.line,
        confidence: 'HIGH',
        invocationModel: extHit.rule?.invocationModel ?? 'DIRECT_SYMBOL',
      });
    }

    const mappedRoute = extHit.directRoute
      ? routeByHandlerId.get(extSymIdMap.get(extHit.directRoute.handlerSymbolId) ?? extHit.directRoute.handlerSymbolId) ??
        extHit.directRoute
      : undefined;

    const list = hitsByCve.get(targetCveKey) ?? [];
    list.push({
      callerId,
      callExpr: extHit.callExpr,
      filePath: extHit.filePath,
      line: extHit.line,
      rule: extHit.rule ?? rulesMap.get(targetCveKey),
      pkgId,
      evidenceSource: extHit.evidenceSource,
      evidenceQuality: extHit.evidenceQuality,
      directRoute: mappedRoute,
      directChainNames: extHit.directChainNames,
    });
    hitsByCve.set(targetCveKey, list);
  }

  // 5c. Runtime symbol/package elevation for CVEs without a curated symbol rule when runtime observed the package executing
  if (externalBundle.runtimeSymbolsObserved.length > 0) {
    for (const [cveId, vuln] of uniqueVulns) {
      if (rulesMap.has(cveId) || (hitsByCve.get(cveId)?.length ?? 0) > 0) continue;
      const matchedObs = externalBundle.runtimeSymbolsObserved.find(
        (rec) =>
          rec.hitCount > 0 &&
          (runtimePkgMatchesVuln(rec.package, vuln.packageName) || runtimePkgMatchesVuln(rec.module, vuln.packageName))
      );
      if (!matchedObs) continue;

      const symId = `sym:${workloadId}:runtime:${matchedObs.symbol}`;
      if (!allSymbols.has(symId)) {
        allSymbols.set(symId, {
          id: symId,
          workloadId,
          name: matchedObs.symbol,
          qualifiedName: matchedObs.symbol,
          filePath: matchedObs.file ?? `runtime/${vuln.packageName}`,
          line: matchedObs.line ?? 1,
          language: 'javascript',
          isRouteHandler: true,
          exported: true,
        });
      }
      const rtRoute: RouteEntrySite = routeByHandlerId.get(symId) ?? {
        id: `route:${workloadId}:RUNTIME:/runtime/${matchedObs.symbol}#L${matchedObs.line ?? 1}`,
        workloadId,
        method: 'RUNTIME',
        routePath: `/runtime/${matchedObs.symbol}`,
        handlerSymbolId: symId,
        handlerName: matchedObs.symbol,
        filePath: matchedObs.file ?? `runtime/${vuln.packageName}`,
        line: matchedObs.line ?? 1,
        language: 'javascript',
      };
      if (!routeByHandlerId.has(symId)) {
        allRoutes.push(rtRoute);
        routeByHandlerId.set(symId, rtRoute);
      }

      const cveNodeId = `cve:${cveId}`;
      const edgeKey = `${symId}|${cveNodeId}|${vuln.packageKey}`;
      if (!vulnApiDedup.has(edgeKey)) {
        vulnApiDedup.add(edgeKey);
        vulnApiEdges.push({
          type: 'CALLS_VULN_API',
          from: symId,
          to: cveNodeId,
          pkgId: vuln.packageKey,
          workloadId,
          moduleName: matchedObs.module ?? matchedObs.package ?? vuln.packageName,
          callExpr: `${matchedObs.symbol}() [runtime hitCount=${matchedObs.hitCount}]`,
          filePath: rtRoute.filePath,
          line: rtRoute.line,
          confidence: 'HIGH',
          invocationModel: 'DIRECT_SYMBOL',
        });
      }
      const list = hitsByCve.get(cveId) ?? [];
      list.push({
        callerId: symId,
        callExpr: `${matchedObs.symbol}() [runtime hitCount=${matchedObs.hitCount}]`,
        filePath: rtRoute.filePath,
        line: rtRoute.line,
        pkgId: vuln.packageKey,
        evidenceSource: 'runtime-symbol',
        evidenceQuality: 'OBSERVED',
        directRoute: rtRoute,
        directChainNames: [matchedObs.symbol],
      });
      hitsByCve.set(cveId, list);
    }
  }

  // 6. Exact unbounded visited-set reverse BFS from each vulnerable call site back to `:RouteHandler`.
  // Optional safety budgets (`maxCallDepth` / `maxVisitedNodes`) default to Infinity (unbounded);
  // when explicitly configured and hit, the search reports `budgetExhausted: true` so the finding is
  // classified as uncertain instead of falsely claiming `UNREACHABLE_DEAD_CODE` or emitting OpenVEX `not_affected`!
  const maxCallDepth =
    typeof options?.maxCallDepth === 'number' && Number.isFinite(options.maxCallDepth) && options.maxCallDepth >= 0
      ? Math.floor(options.maxCallDepth)
      : Number.POSITIVE_INFINITY;
  const maxVisitedNodes =
    typeof options?.maxVisitedNodes === 'number' &&
    Number.isFinite(options.maxVisitedNodes) &&
    options.maxVisitedNodes >= 1
      ? Math.floor(options.maxVisitedNodes)
      : Number.POSITIVE_INFINITY;

  const findShortestRouteChain = (
    startSymId: string
  ): {
    route: RouteEntrySite;
    chainNames: string[];
    edgeSources: ReachabilityEvidenceSource[];
    budgetExhausted: false;
  } | {
    route: null;
    budgetExhausted: boolean;
    budgetReason?: string;
  } => {
    const startSym = allSymbols.get(startSymId);
    if (!startSym) return { route: null, budgetExhausted: false };
    if (startSym.isRouteHandler) {
      const rt = routeByHandlerId.get(startSymId);
      if (rt) return { route: rt, chainNames: [startSym.name], edgeSources: [], budgetExhausted: false };
    }
    const visited = new Set<string>([startSymId]);
    const parent = new Map<string, string>();
    const queue: Array<{ id: string; depth: number }> = [{ id: startSymId, depth: 0 }];
    let qIdx = 0;
    let budgetExhausted = false;
    let budgetReason: string | undefined;

    while (qIdx < queue.length) {
      const cur = queue[qIdx++];
      const preds = reverseCallAdj.get(cur.id);
      if (!preds || preds.size === 0) continue;
      if (cur.depth >= maxCallDepth) {
        budgetExhausted = true;
        budgetReason = `UNCERTAIN_BUDGET_EXHAUSTED: reverse call-graph BFS reached configured maxCallDepth=${maxCallDepth} from ${startSym.name} with unexplored callers`;
        continue;
      }
      for (const predId of preds) {
        if (visited.has(predId)) continue;
        if (visited.size >= maxVisitedNodes) {
          budgetExhausted = true;
          budgetReason = `UNCERTAIN_BUDGET_EXHAUSTED: reverse call-graph BFS reached configured maxVisitedNodes=${maxVisitedNodes} from ${startSym.name}`;
          continue;
        }
        visited.add(predId);
        parent.set(predId, cur.id);
        const predSym = allSymbols.get(predId);
        if (predSym?.isRouteHandler) {
          const rt = routeByHandlerId.get(predId);
          if (rt) {
            // Reconstruct forward path: [routeHandler, ..., startSymId]
            const chain: string[] = [];
            const edgeSources: ReachabilityEvidenceSource[] = [];
            let node: string | undefined = predId;
            while (node) {
              chain.push(allSymbols.get(node)?.name ?? node);
              const nextNode = parent.get(node);
              if (nextNode) {
                const es = edgeSourceByKey.get(`${node}|${nextNode}`);
                if (es) edgeSources.push(es);
              }
              node = nextNode;
            }
            return { route: rt, chainNames: chain, edgeSources, budgetExhausted: false };
          }
        }
        queue.push({ id: predId, depth: cur.depth + 1 });
      }
    }
    return { route: null, budgetExhausted, budgetReason };
  };

  // 6b. Coverage soundness & build/source-inventory completeness verification (fail-closed!)
  // Neither a single visible HTTP route nor a loose manifest filename (package.json/go.mod)
  // may ever certify COMPLETE coverage or auto-OpenVEX `not_affected` suppression.
  const hasCompleteCompilerIndex =
    evidenceSourcesSet.has('compiler-govulncheck') ||
    (evidenceSourcesSet.has('compiler-scip') && (externalBundle.scipSymbolsIndexed ?? 0) > 0);

  let sourceInventoryVerified = false;
  let inventoryBarrierReason: string | undefined;

  if (options?.sourceInventoryComplete === false) {
    sourceInventoryVerified = false;
    inventoryBarrierReason =
      'UNVERIFIED_SOURCE_COMPLETENESS: sourceInventoryComplete=false; auto-OpenVEX not_affected suppressed under PARTIAL coverage';
  } else if (options?.buildManifest) {
    const bm = options.buildManifest;
    if (bm.complete === false) {
      sourceInventoryVerified = false;
      inventoryBarrierReason =
        'UNVERIFIED_SOURCE_COMPLETENESS: buildManifest.complete=false; auto-OpenVEX not_affected suppressed under PARTIAL coverage';
    } else if (bm.entrypointsDeclared === false) {
      sourceInventoryVerified = false;
      inventoryBarrierReason =
        'UNVERIFIED_SOURCE_COMPLETENESS: buildManifest.entrypointsDeclared=false; auto-OpenVEX not_affected suppressed under PARTIAL coverage';
    } else {
      const expectedFiles = (bm.expectedSourceFiles ?? []).filter((exp) => !isTestOrMockSourceFile(exp));
      const coveredFilePaths = new Set<string>(parsedFiles.map((pf) => pf.filePath));
      for (const sym of allSymbols.values()) {
        if (sym.filePath) coveredFilePaths.add(sym.filePath);
      }
      const coveredList = [...coveredFilePaths];
      const missingFiles = expectedFiles.filter(
        (exp) => !coveredList.some((c) => filePathsCompatible(c, exp))
      );
      if (missingFiles.length > 0) {
        sourceInventoryVerified = false;
        inventoryBarrierReason = `UNVERIFIED_SOURCE_COMPLETENESS: buildManifest missing ${missingFiles.length} expected source file(s) (e.g. ${missingFiles.slice(0, 3).join(', ')}); auto-OpenVEX not_affected suppressed under PARTIAL coverage`;
      } else if (
        bm.complete === true ||
        expectedFiles.length > 0 ||
        hasCompleteCompilerIndex ||
        externalBundle.fullScopeRuntimeCovered
      ) {
        sourceInventoryVerified = true;
      } else {
        sourceInventoryVerified = false;
        inventoryBarrierReason = `UNVERIFIED_SOURCE_COMPLETENESS: buildManifest lacks complete=true and expectedSourceFiles for ${workloadId}; auto-OpenVEX not_affected suppressed under PARTIAL coverage`;
      }
    }
  } else if (options?.sourceInventoryComplete === true) {
    sourceInventoryVerified = true;
  } else if (hasCompleteCompilerIndex || externalBundle.fullScopeRuntimeCovered) {
    sourceInventoryVerified = true;
  } else {
    sourceInventoryVerified = false;
    inventoryBarrierReason = `UNVERIFIED_SOURCE_COMPLETENESS: ${parsedFiles.length} ad-hoc source file(s) lack explicit complete build/source inventory attestation for ${workloadId}; auto-OpenVEX not_affected suppressed under PARTIAL coverage`;
  }

  const explicitInventoryAttested = sourceInventoryVerified;

  const hasStaticOrCompiler =
    parsedFiles.length > 0 ||
    evidenceSourcesSet.has('compiler-scip') ||
    evidenceSourcesSet.has('compiler-govulncheck');
  const baseCoverageState: CoverageState =
    sourceInventoryVerified &&
    explicitInventoryAttested &&
    ((hasStaticOrCompiler && dynamicBarriers.length === 0) || externalBundle.fullScopeRuntimeCovered)
      ? 'COMPLETE'
      : 'PARTIAL';

  let workloadCoverageState: CoverageState = baseCoverageState;

  // Compute deterministic provenance bindings for any auto-generated OpenVEX assertions
  const sortedInventoryEntries = [
    ...parsedFiles.map((pf) => `${pf.filePath}|${pf.rawContent.length}|${callGraphSha256Hex(pf.rawContent)}`),
    ...externalInputs.map(
      (ef) => `ext:${normalizeSlashPath(ef.filename)}|${ef.content.length}|${callGraphSha256Hex(ef.content)}`
    ),
  ].sort();
  const inventoryDigest = `sha256:${callGraphSha256Hex(
    JSON.stringify({ workloadId, files: sortedInventoryEntries })
  )}`;
  const entryPointSet = [
    ...new Set(allRoutes.map((r) => `${r.method} ${r.routePath} (${r.handlerName})`)),
  ].sort();
  const attestationMode = options?.buildManifest
    ? 'build-manifest-inventory'
    : options?.sourceInventoryComplete === true
      ? 'attested-source-inventory'
      : hasCompleteCompilerIndex
        ? 'compiler-index'
        : externalBundle.fullScopeRuntimeCovered
          ? 'full-scope-runtime'
          : 'partial-unattested';
  const analysisScope = `${attestationMode}+${evidenceSourcesUsed.slice().sort().join('+') || 'static-ast'}+unbounded-bfs`;

  const boundProductRefs: string[] = [];
  let artifactDigest: string | undefined;
  const rawWorkloadImages = [...(options?.workloadImages ?? [])];
  for (const rawImg of rawWorkloadImages) {
    const trimmed = rawImg.trim();
    if (!trimmed || trimmed.startsWith('wl:')) continue;
    const norm = normalizeImageRef(trimmed);
    if (!norm.repository) continue;
    const shortName = norm.repository.split('/').pop() || norm.repository;
    const ver = norm.digest ? `@${norm.digest}` : norm.tag ? `@${norm.tag}` : '';
    boundProductRefs.push(`pkg:oci/${shortName}${ver}?repository_url=${norm.repoKey}`);
    if (norm.canonicalDigestKey) {
      boundProductRefs.push(norm.canonicalDigestKey);
      if (!artifactDigest) artifactDigest = norm.digest;
    }
    if (norm.canonicalTagKey) {
      boundProductRefs.push(norm.canonicalTagKey);
      if (!artifactDigest) artifactDigest = norm.canonicalTagKey;
    }
    if (!norm.digest && !norm.canonicalTagKey && norm.canonicalId) {
      boundProductRefs.push(norm.canonicalId);
      if (!artifactDigest) artifactDigest = norm.canonicalId;
    }
  }
  const manifestImageDigest = options?.buildManifest?.imageDigest?.trim();
  if (manifestImageDigest) {
    if (/^(?:sha256|sha512):[a-f0-9]{64,128}$/i.test(manifestImageDigest)) {
      artifactDigest = manifestImageDigest.toLowerCase();
      if (rawWorkloadImages.length > 0) {
        const firstNorm = normalizeImageRef(rawWorkloadImages[0]);
        if (firstNorm.repoKey) {
          const shortName = firstNorm.repository.split('/').pop() || firstNorm.repository;
          boundProductRefs.unshift(
            `pkg:oci/${shortName}@${artifactDigest}?repository_url=${firstNorm.repoKey}`,
            `${firstNorm.repoKey}@${artifactDigest}`
          );
        }
      } else {
        boundProductRefs.push(artifactDigest);
      }
    } else if (!manifestImageDigest.startsWith('wl:')) {
      const norm = normalizeImageRef(manifestImageDigest);
      if (norm.repository) {
        const shortName = norm.repository.split('/').pop() || norm.repository;
        const ver = norm.digest ? `@${norm.digest}` : norm.tag ? `@${norm.tag}` : '';
        boundProductRefs.unshift(
          `pkg:oci/${shortName}${ver}?repository_url=${norm.repoKey}`,
          norm.canonicalDigestKey ?? norm.canonicalTagKey ?? norm.canonicalId
        );
        artifactDigest = norm.digest ?? norm.canonicalId;
      }
    }
  }
  const uniqueBoundProductRefs = [...new Set(boundProductRefs.filter(Boolean))];
  const hasBoundArtifactIdentity = uniqueBoundProductRefs.length > 0 && Boolean(artifactDigest);

  // 7. Classify every SBOM CVE with Fabric-style Coverage Soundness + Auto-OpenVEX gating
  const reachabilityByWorkloadCve: ServiceCallGraphSummary['reachabilityByWorkloadCve'] = {};
  const autoVexAssertions: VexAssertion[] = [];
  let vexSuppressionsBlockedByCoverage = 0;

  const emitScopedAutoVex = (
    cveId: string,
    vuln: NormalizedVulnerability,
    impactStatement: string
  ): void => {
    // NEVER emit an automatic `not_affected` VEX assertion unless bound to an immutable/canonical image/artifact ref!
    if (!hasBoundArtifactIdentity) {
      vexSuppressionsBlockedByCoverage++;
      return;
    }
    const subPurls = vuln.packageKey ? [normalizePurl(vuln.packageKey)] : [];
    const productScopes: VexProductScope[] = uniqueBoundProductRefs.map((productRef) => ({
      productRef,
      ...(subPurls.length > 0 ? { subcomponentPurls: subPurls } : {}),
    }));
    autoVexAssertions.push({
      vulnerabilityId: cveId,
      aliases: vuln.aliases ?? [],
      productRefs: uniqueBoundProductRefs,
      subcomponentPurls: subPurls,
      productScopes,
      scopeBound: true,
      artifactDigest,
      inventoryDigest,
      workloadId,
      entryPointSet,
      analysisScope,
      status: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
      impactStatement,
      sourceFile: `kubecut-callgraph:${workloadId}`,
    });
  };

  const absenceEvidenceQuality: EvidenceQuality =
    evidenceSourcesSet.has('compiler-govulncheck') ||
    evidenceSourcesSet.has('compiler-scip') ||
    externalBundle.fullScopeRuntimeCovered
      ? 'OBSERVED'
      : 'DECLARED';

  const buildDynamicBarrierReason = (): string => {
    if (inventoryBarrierReason) {
      return inventoryBarrierReason;
    }
    if (dynamicBarriers.length > 0) {
      const first = dynamicBarriers[0];
      return `${dynamicBarriers.length} dynamic/reflection barrier(s) detected (e.g. ${first.kind} '${first.expr}' at ${first.filePath}:${first.line}); auto-OpenVEX not_affected suppressed under PARTIAL coverage`;
    }
    return 'Partial runtime trace without complete source or compiler index coverage; auto-OpenVEX not_affected suppressed under PARTIAL coverage';
  };

  for (const [cveId, vuln] of uniqueVulns) {
    const key = `${workloadId}|${cveId}`;
    const rule = rulesMap.get(cveId);
    const hits = hitsByCve.get(cveId) ?? [];

    let bestProof: {
      route: RouteEntrySite;
      chainNames: string[];
      filePath: string;
      line: number;
      rule?: VulnSymbolRule;
      evidenceSource: ReachabilityEvidenceSource;
      evidenceQuality: EvidenceQuality;
    } | null = null;
    let budgetExhaustedReason: string | undefined;

    for (const hit of hits) {
      const found = findShortestRouteChain(hit.callerId);
      let resolvedRoute: RouteEntrySite | undefined;
      let resolvedChain: string[] | undefined;
      let resolvedSource: ReachabilityEvidenceSource = hit.evidenceSource;
      let resolvedQuality: EvidenceQuality = hit.evidenceQuality;

      if (found.route) {
        resolvedRoute = found.route;
        resolvedChain = found.chainNames;
        // If static AST sink was connected via a compiler SCIP / govulncheck edge (e.g. DI interface bridge), upgrade source!
        for (const es of found.edgeSources) {
          if (EVIDENCE_SOURCE_PRIORITY[es] > EVIDENCE_SOURCE_PRIORITY[resolvedSource]) {
            resolvedSource = es;
            resolvedQuality = 'OBSERVED';
          }
        }
      } else {
        if (found.budgetExhausted && !budgetExhaustedReason) {
          budgetExhaustedReason = found.budgetReason;
        }
        if (hit.directRoute && hit.directChainNames && hit.directChainNames.length > 0) {
          resolvedRoute = hit.directRoute;
          resolvedChain = hit.directChainNames;
        }
      }

      if (resolvedRoute && resolvedChain) {
        const betterPriority =
          !bestProof ||
          EVIDENCE_SOURCE_PRIORITY[resolvedSource] > EVIDENCE_SOURCE_PRIORITY[bestProof.evidenceSource] ||
          (EVIDENCE_SOURCE_PRIORITY[resolvedSource] === EVIDENCE_SOURCE_PRIORITY[bestProof.evidenceSource] &&
            resolvedChain.length < bestProof.chainNames.length);
        if (betterPriority) {
          bestProof = {
            route: resolvedRoute,
            chainNames: resolvedChain,
            filePath: hit.filePath,
            line: hit.line,
            rule: hit.rule,
            evidenceSource: resolvedSource,
            evidenceQuality: resolvedQuality,
          };
        }
      }
    }

    if (bestProof) {
      reachabilityByWorkloadCve[key] = {
        state: 'CALL_GRAPH_PROVEN',
        evidenceQuality: bestProof.evidenceQuality,
        coverageState: baseCoverageState,
        evidenceSource: bestProof.evidenceSource,
        routeMethod: bestProof.route.method,
        routePath: bestProof.route.routePath,
        callChain: bestProof.chainNames,
        vulnCallFile: bestProof.filePath,
        vulnCallLine: bestProof.line,
        codeRefactorTitle: bestProof.rule?.codeRefactorTitle,
        codeRefactorPatch: bestProof.rule?.codeRefactorPatch,
      };
      continue;
    }

    // If an explicit reverse-BFS search budget was exhausted before proving absence, NEVER claim UNREACHABLE_DEAD_CODE
    // or emit OpenVEX `not_affected`!
    if (budgetExhaustedReason) {
      workloadCoverageState = 'PARTIAL';
      reachabilityByWorkloadCve[key] = {
        state: 'UNCERTAIN_DYNAMIC',
        evidenceQuality: 'INFERRED',
        coverageState: 'PARTIAL',
        evidenceSource: primaryEvidenceSource,
        dynamicBarrierReason: budgetExhaustedReason,
        callChain: [],
      };
      vexSuppressionsBlockedByCoverage++;
      continue;
    }

    // CRITICAL FABRIC-STYLE COVERAGE SOUNDNESS RULE:
    // Empty reachability proves absence ONLY when baseCoverageState === 'COMPLETE' AND explicitInventoryAttested.
    // Under PARTIAL coverage (unverified source completeness, dynamic/reflection barrier, or partial runtime trace),
    // classify as UNCERTAIN_DYNAMIC and DO NOT emit an auto-OpenVEX `not_affected` assertion!
    if (baseCoverageState === 'PARTIAL' || !explicitInventoryAttested) {
      workloadCoverageState = 'PARTIAL';
      reachabilityByWorkloadCve[key] = {
        state: 'UNCERTAIN_DYNAMIC',
        evidenceQuality: 'INFERRED',
        coverageState: 'PARTIAL',
        evidenceSource: primaryEvidenceSource,
        dynamicBarrierReason: buildDynamicBarrierReason(),
        callChain: [],
      };
      vexSuppressionsBlockedByCoverage++;
      continue;
    }

    // baseCoverageState === 'COMPLETE' && explicitInventoryAttested -> exact absence proof
    if (rule) {
      reachabilityByWorkloadCve[key] = {
        state: 'UNREACHABLE_DEAD_CODE',
        evidenceQuality: absenceEvidenceQuality,
        coverageState: 'COMPLETE',
        evidenceSource: primaryEvidenceSource,
        callChain: [],
      };
      emitScopedAutoVex(
        cveId,
        vuln,
        `code_not_reachable: ${primaryEvidenceSource} call-graph (${baseCoverageState} coverage) across ${parsedFiles.length} source file(s) found no route reaching vulnerable symbol(s) [${rule.vulnerableSymbols.slice(0, 4).join(', ')}]`
      );
    } else {
      // Unknown CVE without curated/OSV symbol rule -> check package-level import reachability
      const imported =
        parsedFiles.some((pf) => fileImportsPackageName(pf, vuln.packageName)) ||
        externalPackageMatchesName(externalBundle.importedPackages, vuln.packageName);
      if (imported) {
        reachabilityByWorkloadCve[key] = {
          state: 'PACKAGE_IMPORTED',
          evidenceQuality: absenceEvidenceQuality,
          coverageState: 'COMPLETE',
          evidenceSource: primaryEvidenceSource,
          callChain: [],
        };
      } else {
        reachabilityByWorkloadCve[key] = {
          state: 'UNREACHABLE_DEAD_CODE',
          evidenceQuality: absenceEvidenceQuality,
          coverageState: 'COMPLETE',
          evidenceSource: primaryEvidenceSource,
          callChain: [],
        };
        emitScopedAutoVex(
          cveId,
          vuln,
          `code_not_reachable: package '${vuln.packageName}' is never imported in ${parsedFiles.length} scanned source file(s) of ${workloadId}`
        );
      }
    }
  }

  // 8. Materialize Plane-B `:SbomEntity` nodes & edges (ZERO :Asset / ZERO :ATTACK pollution!)
  const sbomNodes: SbomNode[] = [];
  const sbomEdges: SbomEdge[] = [];
  const seenNodeIds = new Set<string>();

  for (const rt of allRoutes) {
    if (!seenNodeIds.has(rt.id)) {
      seenNodeIds.add(rt.id);
      sbomNodes.push({
        id: rt.id,
        label: 'CodeEntry',
        name: `${rt.method} ${rt.routePath}`,
        method: rt.method,
        routePath: rt.routePath,
        handlerSymbol: rt.handlerName,
        filePath: rt.filePath,
        line: rt.line,
        language: rt.language,
        workloadId,
      });
    }
    sbomEdges.push({ type: 'EXPOSES_ROUTE', from: workloadId, to: rt.id, workloadId });
    sbomEdges.push({ type: 'HANDLES_VIA', from: rt.id, to: rt.handlerSymbolId, workloadId });
  }

  for (const sym of allSymbols.values()) {
    if (!seenNodeIds.has(sym.id)) {
      seenNodeIds.add(sym.id);
      sbomNodes.push({
        id: sym.id,
        label: 'CodeSymbol',
        name: sym.name,
        filePath: sym.filePath,
        line: sym.line,
        language: sym.language,
        workloadId,
        isRouteHandler: sym.isRouteHandler,
      });
    }
  }

  for (const ce of callEdges) {
    sbomEdges.push({
      type: 'CALLS',
      from: ce.from,
      to: ce.to,
      filePath: ce.filePath,
      line: ce.line,
      workloadId,
    });
  }

  for (const ve of vulnApiEdges) {
    sbomEdges.push(ve);
  }

  return {
    workloadsScanned: [workloadId],
    filesParsed: parsedFiles.length,
    routesExtracted: allRoutes.length,
    symbolsExtracted: allSymbols.size,
    callEdgesExtracted: callEdges.length,
    vulnApiEdgesExtracted: vulnApiEdges.length,
    nodes: sbomNodes,
    edges: sbomEdges,
    evidenceSourcesUsed,
    coverageByWorkload: { [workloadId]: workloadCoverageState },
    dynamicBarriers,
    scipSymbolsIndexed: externalBundle.scipSymbolsIndexed,
    govulncheckFindingsIndexed: externalBundle.govulncheckFindingsIndexed,
    runtimeSymbolsIndexed: externalBundle.runtimeSymbolsIndexed,
    vexSuppressionsBlockedByCoverage,
    reachabilityByWorkloadCve,
    autoVexAssertions,
    parseMs: Number((performance.now() - start).toFixed(2)),
  };
}

/**
 * Reconstructs workload -> NormalizedVulnerability[] from an existing `CompiledGraph.sbomGraph`
 * when a caller evaluates code reachability without passing the raw `SupplyChainBundle`.
 */
function extractWorkloadVulnsFromSbomGraph(
  graph: CompiledGraph
): Map<string, NormalizedVulnerability[]> {
  const result = new Map<string, NormalizedVulnerability[]>();
  const sbom = graph.sbomGraph;
  if (!sbom) return result;

  const nodeById = new Map<string, SbomNode>();
  for (const n of sbom.nodes) nodeById.set(n.id, n);

  const imgsByWl = new Map<string, string[]>();
  const pkgsByImg = new Map<string, string[]>();
  const affByPkg = new Map<string, SbomEdge[]>();

  for (const e of sbom.edges) {
    if (e.type === 'RUNS_IMAGE') {
      const arr = imgsByWl.get(e.from) ?? [];
      arr.push(e.to);
      imgsByWl.set(e.from, arr);
    } else if (e.type === 'CONTAINS_PKG') {
      if (e.runtimeScope === 'dev' || e.runtimeScope === 'build' || e.runtimeScope === 'excluded') continue;
      const arr = pkgsByImg.get(e.from) ?? [];
      arr.push(e.to);
      pkgsByImg.set(e.from, arr);
    } else if (e.type === 'AFFECTED_BY') {
      if (e.vexStatus === 'not_affected' || e.vexStatus === 'fixed' || e.vexStatus === 'false_positive') continue;
      const arr = affByPkg.get(e.from) ?? [];
      arr.push(e);
      affByPkg.set(e.from, arr);
    }
  }

  for (const [wlId, imgIds] of imgsByWl) {
    const vulns: NormalizedVulnerability[] = [];
    const seen = new Set<string>();
    for (const imgId of imgIds) {
      for (const pkgId of pkgsByImg.get(imgId) ?? []) {
        const pkgNode = nodeById.get(pkgId);
        for (const aff of affByPkg.get(pkgId) ?? []) {
          const cveNode = nodeById.get(aff.to);
          if (!cveNode) continue;
          const cveId = (cveNode.cveId ?? cveNode.name).toUpperCase();
          const k = `${cveId}|${pkgId}`;
          if (seen.has(k)) continue;
          seen.add(k);
          vulns.push({
            id: cveId,
            aliases: [],
            packageKey: pkgId,
            packageName: pkgNode?.name ?? pkgId,
            installedVersion: pkgNode?.version ?? '',
            fixedVersions: aff.fixedVersion ? [aff.fixedVersion] : [],
            vendorStatus: aff.patchAvailable ? 'fixed' : 'affected',
            severity: (cveNode.cvss ?? 0) >= 9.0 ? 'CRITICAL' : (cveNode.cvss ?? 0) >= 7.0 ? 'HIGH' : 'MEDIUM',
            cvssScore: cveNode.cvss,
            cwes: [],
            vexStatus: (aff.vexStatus as NormalizedVulnerability['vexStatus']) || 'affected',
            inKev: cveNode.inKev,
            epssScore: cveNode.epss,
            exploitClass: cveNode.exploitClass,
            sourceFile: 'sbom-graph',
          });
        }
      }
    }
    result.set(wlId, vulns);
  }

  return result;
}

/**
 * Evaluates function-level code reachability across one or more Kubernetes workloads on a `CompiledGraph`:
 * 1. Builds and merges Plane-B `ServiceCallGraphSummary` (`graph.callGraph`).
 * 2. Annotates Plane-A CVE edges with `codeReachable` and prunes edges proven `UNREACHABLE_DEAD_CODE`.
 * 3. For `CALL_GRAPH_PROVEN` CVEs with a surgical refactor patch, optionally injects a serial
 *    `CVE_CODE_CALL_GATE` (`cutId: code-refactor:<cve>:<wl>`, cost `3.0`) enabling 3-way minimal cuts
 *    (`code-refactor:` vs `pkg-upgrade:` vs K8s `vpatch:netpol:`) in Safe-CELF!
 */
export function evaluateCodeReachability(
  graph: CompiledGraph,
  workloadSourceMap: Map<string, SourceInput[]>,
  bundle?: SupplyChainBundle,
  options?: EvaluateCodeReachabilityOptions
): {
  graph: CompiledGraph;
  callGraph: ServiceCallGraphSummary;
  codeRefactorEdgesAdded: number;
  prunedAttackCveEdges: number;
} {
  const start = performance.now();
  const emitCodeRefactorGates = options?.emitCodeRefactorGates ?? true;
  const osvAdvisories = options?.osvAdvisories ?? bundle?.osvAdvisories ?? [];
  const sbomVulnsByWl = extractWorkloadVulnsFromSbomGraph(graph);

  // Merge per-workload call graphs (supporting static source, SCIP, govulncheck & runtime symbol traces)
  const mergedEvidenceSources = new Set<ReachabilityEvidenceSource>();
  const mergedCoverageByWorkload: Record<string, CoverageState> = {};
  const mergedDynamicBarriers: DynamicBarrierFinding[] = [];
  const seenMergedNodeIds = new Set<string>();
  const merged: ServiceCallGraphSummary = {
    workloadsScanned: [],
    filesParsed: 0,
    routesExtracted: 0,
    symbolsExtracted: 0,
    callEdgesExtracted: 0,
    vulnApiEdgesExtracted: 0,
    nodes: [],
    edges: [],
    evidenceSourcesUsed: [],
    coverageByWorkload: mergedCoverageByWorkload,
    dynamicBarriers: mergedDynamicBarriers,
    scipSymbolsIndexed: 0,
    govulncheckFindingsIndexed: 0,
    runtimeSymbolsIndexed: 0,
    vexSuppressionsBlockedByCoverage: 0,
    reachabilityByWorkloadCve: {},
    autoVexAssertions: [],
    parseMs: 0,
  };

  const sharedExternalInputs: SourceInput[] = [
    ...(options?.externalInputs ?? []),
    ...collectConvenienceExternalInputs(options),
  ];

  // Collect canonical image refs per workload from both `graph.workloadImages` and Plane-B `:RUNS_IMAGE`
  const sbomImagesByWl = new Map<string, string[]>();
  if (graph.sbomGraph) {
    const sbomNodeById = new Map<string, SbomNode>(graph.sbomGraph.nodes.map((n) => [n.id, n]));
    for (const e of graph.sbomGraph.edges) {
      if (e.type !== 'RUNS_IMAGE') continue;
      const imgNode = sbomNodeById.get(e.to);
      if (!imgNode) continue;
      const ref = imgNode.digest
        ? `${imgNode.name}@${imgNode.digest}`
        : imgNode.version
          ? `${imgNode.name}:${imgNode.version}`
          : imgNode.name;
      if (ref) {
        const arr = sbomImagesByWl.get(e.from) ?? [];
        if (!arr.includes(ref)) arr.push(ref);
        sbomImagesByWl.set(e.from, arr);
      }
    }
  }

  const allWlIds = new Set<string>(workloadSourceMap.keys());
  if (options?.workloadExternalMap) {
    for (const wlId of options.workloadExternalMap.keys()) allWlIds.add(wlId);
  }
  if (allWlIds.size === 0 && sharedExternalInputs.length > 0) {
    for (const wlId of sbomVulnsByWl.keys()) allWlIds.add(wlId);
  }

  for (const wlId of allWlIds) {
    const srcFiles = workloadSourceMap.get(wlId) ?? [];
    const wlExternal = [
      ...(options?.workloadExternalMap?.get(wlId) ?? []),
      ...sharedExternalInputs,
    ];
    const wlVulns = sbomVulnsByWl.get(wlId) ?? [];
    const wlImages = [
      ...new Set([
        ...(graph.workloadImages?.[wlId] ?? []),
        ...(sbomImagesByWl.get(wlId) ?? []),
      ]),
    ];
    const sub = buildServiceCallGraph(wlId, srcFiles, wlVulns, {
      osvAdvisories,
      externalInputs: wlExternal.length > 0 ? wlExternal : undefined,
      workloadImages: wlImages.length > 0 ? wlImages : undefined,
      sourceInventoryComplete: options?.sourceInventoryComplete,
      buildManifest: options?.buildManifest,
      maxCallDepth: options?.maxCallDepth,
      maxVisitedNodes: options?.maxVisitedNodes,
    });
    if (sub.filesParsed > 0 || (sub.evidenceSourcesUsed && sub.evidenceSourcesUsed.length > 0)) {
      merged.workloadsScanned.push(wlId);
    }
    merged.filesParsed += sub.filesParsed;
    merged.routesExtracted += sub.routesExtracted;
    merged.symbolsExtracted += sub.symbolsExtracted;
    merged.callEdgesExtracted += sub.callEdgesExtracted;
    merged.vulnApiEdgesExtracted += sub.vulnApiEdgesExtracted;
    for (const n of sub.nodes) {
      if (!seenMergedNodeIds.has(n.id)) {
        seenMergedNodeIds.add(n.id);
        merged.nodes.push(n);
      }
    }
    merged.edges.push(...sub.edges);
    for (const src of sub.evidenceSourcesUsed ?? []) mergedEvidenceSources.add(src);
    if (sub.coverageByWorkload) Object.assign(mergedCoverageByWorkload, sub.coverageByWorkload);
    if (sub.dynamicBarriers && sub.dynamicBarriers.length > 0) {
      mergedDynamicBarriers.push(...sub.dynamicBarriers);
    }
    merged.scipSymbolsIndexed = (merged.scipSymbolsIndexed ?? 0) + (sub.scipSymbolsIndexed ?? 0);
    merged.govulncheckFindingsIndexed =
      (merged.govulncheckFindingsIndexed ?? 0) + (sub.govulncheckFindingsIndexed ?? 0);
    merged.runtimeSymbolsIndexed = (merged.runtimeSymbolsIndexed ?? 0) + (sub.runtimeSymbolsIndexed ?? 0);
    merged.vexSuppressionsBlockedByCoverage =
      (merged.vexSuppressionsBlockedByCoverage ?? 0) + (sub.vexSuppressionsBlockedByCoverage ?? 0);
    Object.assign(merged.reachabilityByWorkloadCve, sub.reachabilityByWorkloadCve);
    merged.autoVexAssertions.push(...sub.autoVexAssertions);
  }
  merged.evidenceSourcesUsed = [...mergedEvidenceSources];
  merged.parseMs = Number((performance.now() - start).toFixed(2));

  // Gate Plane-A CVE edges and optionally inject serial `CVE_CODE_CALL_GATE` (`code-refactor:`) edges
  const nextNodes: GraphNode[] = [...graph.nodes];
  const nodeIds = new Set(nextNodes.map((n) => n.id));
  const nextEdges: GraphEdge[] = [];
  let maxEdgeNum = 0;
  for (const e of graph.edges) {
    const m = /^e(\d+)$/.exec(e.id);
    if (m) maxEdgeNum = Math.max(maxEdgeNum, Number(m[1]));
  }

  let prunedAttackCveEdges = 0;
  let codeRefactorEdgesAdded = 0;
  const CVE_ATTACK_KINDS = new Set([
    'CVE_EXPLOIT_RCE',
    'CVE_EXPLOIT_AUTH_BYPASS',
    'CVE_CLUSTER_NETWORK_RCE',
    'CVE_EXPLOIT_SSRF_IMDS',
    'CVE_SSRF_IMDS',
    'CVE_CONTAINER_ESCAPE',
  ]);

  for (const e of graph.edges) {
    if (!e.cveId || !CVE_ATTACK_KINDS.has(e.kind)) {
      nextEdges.push(e);
      continue;
    }
    const targetWlId = e.to.startsWith('wl:') ? e.to : e.from;
    const key = `${targetWlId}|${e.cveId.toUpperCase()}`;
    const verdict = merged.reachabilityByWorkloadCve[key];
    if (!verdict) {
      nextEdges.push({ ...e, codeReachable: 'NO_SOURCE_SCANNED', evidenceState: e.evidenceState ?? 'PROVEN' });
      continue;
    }

    if (verdict.state === 'UNREACHABLE_DEAD_CODE' && verdict.coverageState === 'COMPLETE') {
      prunedAttackCveEdges++;
      continue;
    }

    if (
      verdict.state === 'CALL_GRAPH_PROVEN' &&
      emitCodeRefactorGates &&
      verdict.codeRefactorPatch &&
      e.to === targetWlId
    ) {
      const gateId = `gate:code:${e.cveId.toUpperCase()}:${targetWlId}`;
      if (!nodeIds.has(gateId)) {
        nodeIds.add(gateId);
        nextNodes.push({
          id: gateId,
          label: 'ExposureGate',
          kind: 'CodeCallGate',
          name: `code-call:${e.cveId.toUpperCase()}`,
          namespace: nextNodes.find((n) => n.id === targetWlId)?.namespace ?? '',
          tierZero: false,
          isEntryPoint: false,
          internetExposed: false,
          riskScore: 85,
          summary: `Reachable vulnerable API call (${verdict.routeMethod ?? 'HTTP'} ${verdict.routePath ?? '/'} -> ${verdict.callChain.join(' -> ')})`,
          sourceFile: verdict.vulnCallFile ?? e.sourceFile,
          sourceLine: verdict.vulnCallLine ?? e.sourceLine,
          metadata: {
            gateType: 'code-call-gate',
            cveId: e.cveId.toUpperCase(),
            callChain: verdict.callChain.join(' -> '),
          },
        });
      }

      // Edge 1 (serial): prev -> codeGate (retains original `pkg-upgrade:` or `zeroday:` cutId)
      nextEdges.push({
        ...e,
        to: gateId,
        codeReachable: 'CALL_GRAPH_PROVEN',
        evidenceState: e.evidenceState ?? 'PROVEN',
      });

      // Edge 2 (serial): codeGate -> targetWl (surgical `code-refactor:` cut, cost 3.0!)
      const refactorCutId = `code-refactor:${e.cveId.toUpperCase()}:${targetWlId}`;
      maxEdgeNum++;
      nextEdges.push({
        id: `e${maxEdgeNum}`,
        from: gateId,
        to: targetWlId,
        kind: 'CVE_CODE_CALL_GATE',
        layer: 'vulnerability',
        technique: 'Reachable Vulnerable API Call Site',
        mitreId: 'T1190',
        severity: e.severity,
        weight: 1,
        remediable: true,
        cutId: refactorCutId,
        remediationKind: 'code-refactor-vuln-call',
        remediationTitle: verdict.codeRefactorTitle ?? `Refactor vulnerable API call for ${e.cveId.toUpperCase()}`,
        remediationSummary: `Eliminate reachable call chain ${verdict.callChain.join(' -> ')} at ${verdict.vulnCallFile ?? ''}:${verdict.vulnCallLine ?? 0}`,
        remediationPatch: verdict.codeRefactorPatch,
        reason: `Route ${verdict.routeMethod ?? 'HTTP'} ${verdict.routePath ?? '/'} reaches vulnerable call site (${e.cveId.toUpperCase()})`,
        sourceFile: verdict.vulnCallFile ?? e.sourceFile,
        sourceLine: verdict.vulnCallLine ?? e.sourceLine,
        resourceRef: `${verdict.vulnCallFile ?? e.resourceRef}:${verdict.vulnCallLine ?? 0}`,
        cutCategory: 'code-refactor',
        remediationCost: 3.0,
        patchAvailable: true,
        isVirtualPatch: false,
        cveId: e.cveId.toUpperCase(),
        inKev: e.inKev,
        epss: e.epss,
        cvss: e.cvss,
        codeReachable: 'CALL_GRAPH_PROVEN',
        evidenceState: 'PROVEN',
      });
      codeRefactorEdgesAdded++;
      continue;
    }

    nextEdges.push({ ...e, codeReachable: verdict.state, evidenceState: e.evidenceState ?? 'PROVEN' });
  }

  // Update Plane-B `:AFFECTED_BY` reachability status when SBOM graph exists (conservatively across ALL workloads!)
  let nextSbom = graph.sbomGraph;
  if (nextSbom) {
    const cveStateBest = new Map<string, { state: CodeReachabilityState; source?: ReachabilityEvidenceSource }>();
    const rank: Record<CodeReachabilityState, number> = {
      CALL_GRAPH_PROVEN: 4,
      UNCERTAIN_DYNAMIC: 3,
      PACKAGE_IMPORTED: 2,
      NO_SOURCE_SCANNED: 1,
      UNREACHABLE_DEAD_CODE: 0,
    };
    // Any workload in the cluster that was NOT scanned retains NO_SOURCE_SCANNED so a scanned workload's
    // UNREACHABLE_DEAD_CODE cannot suppress a shared Package->CVE edge!
    for (const [wlId, wlVulns] of sbomVulnsByWl.entries()) {
      if (allWlIds.has(wlId)) continue;
      for (const v of wlVulns) {
        const cveId = v.id.toUpperCase();
        if (!cveStateBest.has(cveId)) {
          cveStateBest.set(cveId, { state: 'NO_SOURCE_SCANNED' });
        }
      }
    }
    for (const [k, info] of Object.entries(merged.reachabilityByWorkloadCve)) {
      const cveId = k.slice(k.lastIndexOf('|') + 1);
      const prev = cveStateBest.get(cveId);
      if (
        !prev ||
        rank[info.state] > rank[prev.state] ||
        (rank[info.state] === rank[prev.state] && info.evidenceSource === 'runtime-symbol')
      ) {
        cveStateBest.set(cveId, { state: info.state, source: info.evidenceSource });
      }
    }
    nextSbom = {
      ...nextSbom,
      nodes: [...nextSbom.nodes],
      edges: nextSbom.edges.map((se) => {
        if (se.type !== 'AFFECTED_BY') return se;
        const cveId = se.to.replace(/^cve:/i, '').toUpperCase();
        const best = cveStateBest.get(cveId);
        if (!best) return se;
        const st = best.state;
        const mappedReach =
          st === 'CALL_GRAPH_PROVEN'
            ? best.source === 'runtime-symbol'
              ? 'RUNTIME_LOADED'
              : 'STATIC_CALLGRAPH'
            : st === 'UNCERTAIN_DYNAMIC'
              ? 'PACKAGE_PRESENT'
              : st === 'PACKAGE_IMPORTED'
                ? 'IMPORT_REACHABLE'
                : st === 'UNREACHABLE_DEAD_CODE'
                  ? 'UNREACHABLE'
                  : se.reachability;
        return { ...se, reachability: mappedReach };
      }),
    };
  }

  const nextGraph: CompiledGraph = {
    ...graph,
    nodes: nextNodes,
    edges: nextEdges,
    sbomGraph: nextSbom,
    callGraph: merged,
    stats: { ...graph.stats },
  };

  return {
    graph: nextGraph,
    callGraph: merged,
    codeRefactorEdgesAdded,
    prunedAttackCveEdges,
  };
}
