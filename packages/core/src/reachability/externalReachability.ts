import type {
  EvidenceQuality,
  FunctionSymbolDef,
  NormalizedPackage,
  ReachabilityEvidenceSource,
  RouteEntrySite,
  SourceLanguage,
  VulnSymbolRule,
} from '../model/types.js';
import type { SourceInput } from '../parser/k8sParser.js';
import {
  getMergedVulnSymbolRules,
  isCallSafeByArgs,
  VULN_RULE_MATCH_HINTS,
} from './vulnSymbols.js';

// ============================================================================
// Pure-TS UTF-8 & Base64 Codecs (Zero node:* imports, Zero binary globals)
// ============================================================================

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: false });
const UTF8_ENCODER = new TextEncoder();

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) {
    table[B64_ALPHABET.charCodeAt(i)] = i;
  }
  table['-'.charCodeAt(0)] = 62;
  table['_'.charCodeAt(0)] = 63;
  return table;
})();

export function decodeBase64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/[\r\n\t\s=]+/g, '');
  const outLen = Math.floor((clean.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outPos = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i++) {
    const code = clean.charCodeAt(i);
    if (code >= 128) continue;
    const val = B64_LOOKUP[code];
    if (val < 0) continue;
    acc = (acc << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (outPos < outLen) {
        out[outPos++] = (acc >> bits) & 0xff;
      }
    }
  }
  return outPos === outLen ? out : out.subarray(0, outPos);
}

export function encodeBytesToBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += B64_ALPHABET[(triple >> 18) & 0x3f];
    out += B64_ALPHABET[(triple >> 12) & 0x3f];
    out += has1 ? B64_ALPHABET[(triple >> 6) & 0x3f] : '=';
    out += has2 ? B64_ALPHABET[triple & 0x3f] : '=';
  }
  return out;
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^file:\/\/\/?/i, '').replace(/^\.\//, '');
}

// ============================================================================
// Shared External Reachability Types
// ============================================================================

export type ExternalReachabilityKind = 'scip' | 'govulncheck' | 'runtime-symbol';

export interface ScipToolInfo {
  name: string;
  version?: string;
  arguments?: string[];
}

export interface ScipMetadata {
  version?: number;
  tool_info?: ScipToolInfo;
  toolInfo?: ScipToolInfo;
  project_root?: string;
  projectRoot?: string;
  text_document_encoding?: number;
  textDocumentEncoding?: number;
}

export interface ScipRelationship {
  symbol: string;
  is_reference?: boolean;
  isReference?: boolean;
  is_implementation?: boolean;
  isImplementation?: boolean;
  is_type_definition?: boolean;
  isTypeDefinition?: boolean;
  is_definition?: boolean;
  isDefinition?: boolean;
}

export interface ScipSymbolInformation {
  symbol: string;
  documentation?: string[];
  relationships?: ScipRelationship[];
  kind?: number;
  display_name?: string;
  displayName?: string;
  enclosing_symbol?: string;
  enclosingSymbol?: string;
}

export interface ScipOccurrence {
  range: number[];
  symbol: string;
  symbol_roles?: number;
  symbolRoles?: number;
  enclosing_range?: number[];
  enclosingRange?: number[];
}

export interface ScipDocument {
  relative_path?: string;
  relativePath?: string;
  occurrences?: ScipOccurrence[];
  symbols?: ScipSymbolInformation[];
  language?: string;
  text?: string;
}

export interface ScipJsonIndex {
  metadata?: ScipMetadata;
  documents?: ScipDocument[];
  external_symbols?: ScipSymbolInformation[];
  externalSymbols?: ScipSymbolInformation[];
}

export interface ParsedScipSymbol {
  raw: string;
  isLocal: boolean;
  scheme: string;
  manager: string;
  packageName: string;
  packageVersion: string;
  descriptors: string;
  modulePath: string;
  typeName?: string;
  memberName: string;
  qualifiedSymbol: string;
  isCallable: boolean;
  isType: boolean;
}

export interface ExternalVulnHit {
  cveId: string;
  aliases: string[];
  callerSymbolId: string;
  callerSymbolName: string;
  callExpr: string;
  filePath: string;
  line: number;
  moduleName: string;
  packageName: string;
  packageVersion?: string;
  pkgId?: string;
  rule?: VulnSymbolRule;
  evidenceSource: ReachabilityEvidenceSource;
  evidenceQuality: EvidenceQuality;
  /** Optional explicit call chain (e.g. from govulncheck SSA trace). */
  directChainNames?: string[];
  /** Optional explicit route (e.g. from govulncheck SSA trace or runtime trace). */
  directRoute?: RouteEntrySite;
  /** True when the input explicitly asserted a CVE ID (e.g. govulncheck OSV or runtime cveIds). */
  explicitCveAssertion?: boolean;
}

export interface ScipParseResult {
  index: ScipJsonIndex;
  format: 'binary-protobuf' | 'json';
  toolName?: string;
  documentsParsed: number;
  symbolsIndexed: number;
  routes: RouteEntrySite[];
  symbols: FunctionSymbolDef[];
  callEdges: Array<{ from: string; to: string; filePath: string; line: number }>;
  vulnHits: ExternalVulnHit[];
  importedPackages: Set<string>;
}

export interface GovulncheckPosition {
  filename?: string;
  offset?: number;
  line?: number;
  column?: number;
}

export interface GovulncheckFrame {
  module?: string;
  version?: string;
  package?: string;
  function?: string;
  receiver?: string;
  position?: GovulncheckPosition;
}

export interface GovulncheckFinding {
  osvId: string;
  aliases: string[];
  canonicalCveId: string;
  fixedVersion?: string;
  level: 'symbol' | 'package' | 'module';
  moduleName: string;
  packagePath: string;
  vulnSymbol?: string;
  trace: GovulncheckFrame[];
  summary?: string;
}

export interface GovulncheckParseResult {
  findings: GovulncheckFinding[];
  osvCount: number;
  routes: RouteEntrySite[];
  symbols: FunctionSymbolDef[];
  callEdges: Array<{ from: string; to: string; filePath: string; line: number }>;
  vulnHits: ExternalVulnHit[];
  importedPackages: Set<string>;
}

export interface RuntimeSymbolRecord {
  package?: string;
  module?: string;
  symbol: string;
  file?: string;
  line?: number;
  hitCount: number;
  cveIds?: string[];
}

export interface RuntimeSymbolTraceInput {
  kind?: 'runtime-symbol-trace' | 'jvm-loaded-classes' | 'ebpf-symbols' | 'pprof-symbols';
  workloadId?: string;
  fullScopeCovered?: boolean;
  symbols?: Array<{
    package?: string;
    module?: string;
    symbol: string;
    file?: string;
    line?: number;
    hitCount?: number;
    cveIds?: string[];
  }>;
  loadedClasses?: string[];
}

export interface RuntimeSymbolParseResult {
  format: 'v8-coverage' | 'python-coverage' | 'shear-runtime-trace';
  workloadId?: string;
  fullScopeCovered: boolean;
  symbolsObserved: RuntimeSymbolRecord[];
  routes: RouteEntrySite[];
  symbols: FunctionSymbolDef[];
  vulnHits: ExternalVulnHit[];
  importedPackages: Set<string>;
}

export interface ExternalReachabilityBundle {
  workloadId: string;
  evidenceSourcesUsed: ReachabilityEvidenceSource[];
  scipSymbolsIndexed: number;
  govulncheckFindingsIndexed: number;
  runtimeSymbolsIndexed: number;
  fullScopeRuntimeCovered: boolean;
  routes: RouteEntrySite[];
  symbols: FunctionSymbolDef[];
  callEdges: Array<{
    from: string;
    to: string;
    filePath: string;
    line: number;
    evidenceSource: ReachabilityEvidenceSource;
  }>;
  vulnHits: ExternalVulnHit[];
  importedPackages: Map<string, ReachabilityEvidenceSource>;
  runtimeSymbolsObserved: RuntimeSymbolRecord[];
}

// ============================================================================
// Pure-TS Protobuf Wire Reader & Writer (scip.proto)
// ============================================================================

class ProtoReader {
  private pos = 0;

  constructor(
    private readonly buf: Uint8Array,
    private readonly end: number = buf.length
  ) {}

  eof(): boolean {
    return this.pos >= this.end;
  }

  readVarintBigInt(): bigint {
    let result = 0n;
    let shift = 0n;
    while (this.pos < this.end && shift < 70n) {
      const b = this.buf[this.pos++];
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result;
      shift += 7n;
    }
    return result;
  }

  readUint32(): number {
    return Number(this.readVarintBigInt() & 0xffffffffn) >>> 0;
  }

  readInt32(): number {
    return Number(this.readVarintBigInt() & 0xffffffffn) | 0;
  }

  readBool(): boolean {
    return this.readVarintBigInt() !== 0n;
  }

  readBytes(): Uint8Array {
    const len = this.readUint32();
    const start = this.pos;
    const stop = Math.min(this.end, start + len);
    this.pos = stop;
    return this.buf.subarray(start, stop);
  }

  readString(): string {
    return UTF8_DECODER.decode(this.readBytes());
  }

  readPackedInt32(): number[] {
    const slice = this.readBytes();
    const sub = new ProtoReader(slice);
    const out: number[] = [];
    while (!sub.eof()) {
      out.push(sub.readInt32());
    }
    return out;
  }

  skipField(wireType: number): void {
    switch (wireType) {
      case 0:
        this.readVarintBigInt();
        break;
      case 1:
        this.pos = Math.min(this.end, this.pos + 8);
        break;
      case 2: {
        const len = this.readUint32();
        this.pos = Math.min(this.end, this.pos + len);
        break;
      }
      case 3: {
        while (!this.eof()) {
          const tag = this.readUint32();
          const wt = tag & 7;
          if (wt === 4) break;
          this.skipField(wt);
        }
        break;
      }
      case 4:
        break;
      case 5:
        this.pos = Math.min(this.end, this.pos + 4);
        break;
      default:
        this.pos = this.end;
        break;
    }
  }
}

class ProtoWriter {
  private readonly chunks: Uint8Array[] = [];
  private totalLen = 0;

  private push(bytes: Uint8Array): void {
    if (bytes.length === 0) return;
    this.chunks.push(bytes);
    this.totalLen += bytes.length;
  }

  writeVarint(value: number | bigint): void {
    let v = typeof value === 'bigint' ? value : BigInt(value);
    if (v < 0n) {
      v = BigInt.asUintN(64, v);
    }
    const bytes: number[] = [];
    while (v >= 0x80n) {
      bytes.push(Number((v & 0x7fn) | 0x80n));
      v >>= 7n;
    }
    bytes.push(Number(v));
    this.push(new Uint8Array(bytes));
  }

  writeTag(fieldNumber: number, wireType: number): void {
    this.writeVarint((fieldNumber << 3) | wireType);
  }

  writeString(fieldNumber: number, value: string | undefined): void {
    if (!value) return;
    const encoded = UTF8_ENCODER.encode(value);
    this.writeTag(fieldNumber, 2);
    this.writeVarint(encoded.length);
    this.push(encoded);
  }

  writeInt32(fieldNumber: number, value: number | undefined): void {
    if (value === undefined || value === 0) return;
    this.writeTag(fieldNumber, 0);
    this.writeVarint(value | 0);
  }

  writeBool(fieldNumber: number, value: boolean | undefined): void {
    if (!value) return;
    this.writeTag(fieldNumber, 0);
    this.writeVarint(1);
  }

  writePackedInt32(fieldNumber: number, values: number[] | undefined): void {
    if (!values || values.length === 0) return;
    const sub = new ProtoWriter();
    for (const v of values) {
      sub.writeVarint(v | 0);
    }
    const bytes = sub.finish();
    this.writeTag(fieldNumber, 2);
    this.writeVarint(bytes.length);
    this.push(bytes);
  }

  writeMessage(fieldNumber: number, msgBytes: Uint8Array): void {
    this.writeTag(fieldNumber, 2);
    this.writeVarint(msgBytes.length);
    this.push(msgBytes);
  }

  finish(): Uint8Array {
    const out = new Uint8Array(this.totalLen);
    let offset = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    return out;
  }
}

function isPrintableUtf8StringBytes(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return false;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    // Reject ASCII control characters (< 0x20, except tab/LF/CR unlikely in symbol) and DEL (0x7f)
    if (b < 0x20 || b === 0x7f) return false;
  }
  return true;
}

function decodeScipToolInfo(bytes: Uint8Array): ScipToolInfo {
  const r = new ProtoReader(bytes);
  const info: ScipToolInfo = { name: '' };
  const args: string[] = [];
  while (!r.eof()) {
    const tag = r.readUint32();
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 2) info.name = r.readString();
    else if (field === 2 && wt === 2) info.version = r.readString();
    else if (field === 3 && wt === 2) args.push(r.readString());
    else r.skipField(wt);
  }
  if (args.length > 0) info.arguments = args;
  return info;
}

function decodeScipMetadata(bytes: Uint8Array): ScipMetadata {
  const r = new ProtoReader(bytes);
  const meta: ScipMetadata = {};
  while (!r.eof()) {
    const tag = r.readUint32();
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 0) meta.version = r.readInt32();
    else if (field === 2 && wt === 2) meta.tool_info = decodeScipToolInfo(r.readBytes());
    else if (field === 3 && wt === 2) meta.project_root = r.readString();
    else if (field === 4 && wt === 0) meta.text_document_encoding = r.readInt32();
    else r.skipField(wt);
  }
  return meta;
}

function decodeScipRelationship(bytes: Uint8Array): ScipRelationship {
  const r = new ProtoReader(bytes);
  const rel: ScipRelationship = { symbol: '' };
  while (!r.eof()) {
    const tag = r.readUint32();
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 2) rel.symbol = r.readString();
    else if (field === 2 && wt === 0) rel.is_reference = r.readBool();
    else if (field === 3 && wt === 0) rel.is_implementation = r.readBool();
    else if (field === 4 && wt === 0) rel.is_type_definition = r.readBool();
    else if (field === 5 && wt === 0) rel.is_definition = r.readBool();
    else r.skipField(wt);
  }
  return rel;
}

function decodeScipSymbolInfo(bytes: Uint8Array): ScipSymbolInformation {
  const r = new ProtoReader(bytes);
  const info: ScipSymbolInformation = { symbol: '' };
  const docs: string[] = [];
  const rels: ScipRelationship[] = [];
  while (!r.eof()) {
    const tag = r.readUint32();
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 2) {
      info.symbol = r.readString();
    } else if (field === 3 && wt === 2) {
      docs.push(r.readString());
    } else if (field === 4 && wt === 2) {
      rels.push(decodeScipRelationship(r.readBytes()));
    } else if (field === 5 && wt === 0) {
      info.kind = r.readInt32();
    } else if (field === 6 && wt === 2) {
      info.display_name = r.readString();
    } else if (field === 7 && wt === 2) {
      // Field 7 is `enclosing_symbol` (string) in compact scip test schema, or `signature_documentation` (Document) in full scip.proto.
      const raw = r.readBytes();
      if (!info.enclosing_symbol && isPrintableUtf8StringBytes(raw)) {
        info.enclosing_symbol = UTF8_DECODER.decode(raw);
      }
    } else if (field === 8 && wt === 2) {
      // Official scip.proto field 8: `string enclosing_symbol = 8;`
      info.enclosing_symbol = r.readString();
    } else {
      r.skipField(wt);
    }
  }
  if (docs.length > 0) info.documentation = docs;
  if (rels.length > 0) info.relationships = rels;
  return info;
}

function decodeScipOccurrence(bytes: Uint8Array): ScipOccurrence {
  const r = new ProtoReader(bytes);
  const occ: ScipOccurrence = { range: [], symbol: '', symbol_roles: 0 };
  while (!r.eof()) {
    const tag = r.readUint32();
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 2) {
      occ.range.push(...r.readPackedInt32());
    } else if (field === 1 && wt === 0) {
      occ.range.push(r.readInt32());
    } else if (field === 2 && wt === 2) {
      occ.symbol = r.readString();
    } else if (field === 3 && wt === 0) {
      occ.symbol_roles = r.readInt32();
    } else if (field === 7 && wt === 2) {
      occ.enclosing_range = occ.enclosing_range ?? [];
      occ.enclosing_range.push(...r.readPackedInt32());
    } else if (field === 7 && wt === 0) {
      occ.enclosing_range = occ.enclosing_range ?? [];
      occ.enclosing_range.push(r.readInt32());
    } else {
      r.skipField(wt);
    }
  }
  return occ;
}

function decodeScipDocument(bytes: Uint8Array): ScipDocument {
  const r = new ProtoReader(bytes);
  const doc: ScipDocument = { relative_path: '', occurrences: [], symbols: [], language: '' };
  while (!r.eof()) {
    const tag = r.readUint32();
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 2) doc.relative_path = r.readString();
    else if (field === 2 && wt === 2) doc.occurrences!.push(decodeScipOccurrence(r.readBytes()));
    else if (field === 3 && wt === 2) doc.symbols!.push(decodeScipSymbolInfo(r.readBytes()));
    else if (field === 4 && wt === 2) doc.language = r.readString();
    else if (field === 5 && wt === 2) doc.text = r.readString();
    else r.skipField(wt);
  }
  return doc;
}

/**
 * Decodes official wire-format `sourcegraph/scip` binary Protobuf bytes (`index.scip`)
 * in pure TypeScript with zero `node:*` imports and zero external protobuf runtime.
 */
export function decodeScipIndexBinary(bytes: Uint8Array): ScipJsonIndex {
  const r = new ProtoReader(bytes);
  const index: ScipJsonIndex = { documents: [], external_symbols: [] };
  while (!r.eof()) {
    const tag = r.readUint32();
    if (tag === 0) break;
    const field = tag >>> 3;
    const wt = tag & 7;
    if (field === 1 && wt === 2) {
      index.metadata = decodeScipMetadata(r.readBytes());
    } else if (field === 2 && wt === 2) {
      index.documents!.push(decodeScipDocument(r.readBytes()));
    } else if (field === 3 && wt === 2) {
      index.external_symbols!.push(decodeScipSymbolInfo(r.readBytes()));
    } else {
      r.skipField(wt);
    }
  }
  return index;
}

function encodeScipSymbolInfo(sym: ScipSymbolInformation): Uint8Array {
  const w = new ProtoWriter();
  w.writeString(1, sym.symbol);
  if (sym.documentation) {
    for (const d of sym.documentation) w.writeString(3, d);
  }
  if (sym.relationships) {
    for (const rel of sym.relationships) {
      const rw = new ProtoWriter();
      rw.writeString(1, rel.symbol);
      rw.writeBool(2, rel.is_reference ?? rel.isReference);
      rw.writeBool(3, rel.is_implementation ?? rel.isImplementation);
      rw.writeBool(4, rel.is_type_definition ?? rel.isTypeDefinition);
      rw.writeBool(5, rel.is_definition ?? rel.isDefinition);
      w.writeMessage(4, rw.finish());
    }
  }
  w.writeInt32(5, sym.kind);
  w.writeString(6, sym.display_name ?? sym.displayName);
  w.writeString(7, sym.enclosing_symbol ?? sym.enclosingSymbol);
  return w.finish();
}

/**
 * Pure-TS Protobuf encoder for `sourcegraph/scip` `Index` messages.
 * Produces real wire-format `index.scip` bytes suitable for round-trip verification and testing.
 */
export function encodeScipIndexBinary(index: ScipJsonIndex): Uint8Array {
  const w = new ProtoWriter();

  if (index.metadata) {
    const mw = new ProtoWriter();
    mw.writeInt32(1, index.metadata.version);
    const tool = index.metadata.tool_info ?? index.metadata.toolInfo;
    if (tool) {
      const tw = new ProtoWriter();
      tw.writeString(1, tool.name);
      tw.writeString(2, tool.version);
      if (tool.arguments) {
        for (const a of tool.arguments) tw.writeString(3, a);
      }
      mw.writeMessage(2, tw.finish());
    }
    mw.writeString(3, index.metadata.project_root ?? index.metadata.projectRoot);
    mw.writeInt32(4, index.metadata.text_document_encoding ?? index.metadata.textDocumentEncoding);
    w.writeMessage(1, mw.finish());
  }

  for (const doc of index.documents ?? []) {
    const dw = new ProtoWriter();
    dw.writeString(1, doc.relative_path ?? doc.relativePath);
    for (const occ of doc.occurrences ?? []) {
      const ow = new ProtoWriter();
      ow.writePackedInt32(1, occ.range);
      ow.writeString(2, occ.symbol);
      ow.writeInt32(3, occ.symbol_roles ?? occ.symbolRoles);
      ow.writePackedInt32(7, occ.enclosing_range ?? occ.enclosingRange);
      dw.writeMessage(2, ow.finish());
    }
    for (const sym of doc.symbols ?? []) {
      dw.writeMessage(3, encodeScipSymbolInfo(sym));
    }
    dw.writeString(4, doc.language);
    dw.writeString(5, doc.text);
    w.writeMessage(2, dw.finish());
  }

  for (const ext of index.external_symbols ?? index.externalSymbols ?? []) {
    w.writeMessage(3, encodeScipSymbolInfo(ext));
  }

  return w.finish();
}

/** Alias exported for test suites building real wire-format `index.scip` fixtures. */
export const encodeScipIndexBinaryForTest = encodeScipIndexBinary;

// ============================================================================
// A. SCIP Symbol Parsing, Call-Graph Extraction & Vuln-Symbol Matching
// ============================================================================

const SCIP_ROLE_DEFINITION = 1;
const SCIP_ROLE_IMPORT = 2;
const SCIP_ROLE_TEST = 32;

function splitScipHeaderFields(symbol: string): [string, string, string, string, string] | null {
  const fields: string[] = [];
  let i = 0;
  const len = symbol.length;
  while (fields.length < 4 && i < len) {
    let cur = '';
    while (i < len) {
      if (symbol[i] === ' ') {
        if (symbol[i + 1] === ' ') {
          cur += ' ';
          i += 2;
          continue;
        }
        i++;
        break;
      }
      cur += symbol[i++];
    }
    fields.push(cur);
  }
  if (fields.length < 4) return null;
  return [fields[0], fields[1], fields[2], fields[3], symbol.slice(i)];
}

/**
 * Parses a SCIP symbol string (`<scheme> <manager> <pkg> <version> <descriptors>` or `local <id>`)
 * into structured package, module path, type name, and member/method name components.
 */
export function parseScipSymbol(symbol: string): ParsedScipSymbol {
  const raw = symbol.trim();
  if (!raw || raw.startsWith('local ')) {
    return {
      raw,
      isLocal: true,
      scheme: 'local',
      manager: '',
      packageName: '',
      packageVersion: '',
      descriptors: raw.slice(6),
      modulePath: '',
      memberName: raw,
      qualifiedSymbol: raw,
      isCallable: false,
      isType: false,
    };
  }

  const parts = splitScipHeaderFields(raw);
  if (!parts) {
    const clean = raw.replace(/\(\+?\d*\)\.?$/, '').replace(/[.#/]$/, '');
    const lastSeg = clean.split(/[./#]/).pop() ?? clean;
    return {
      raw,
      isLocal: false,
      scheme: '',
      manager: '',
      packageName: '',
      packageVersion: '',
      descriptors: raw,
      modulePath: '',
      memberName: lastSeg,
      qualifiedSymbol: lastSeg,
      isCallable: /\(\+?\d*\)\.?$/.test(raw),
      isType: raw.endsWith('#'),
    };
  }

  const [scheme, manager, rawPkg, rawVer, descriptors] = parts;
  const packageName = rawPkg === '.' ? '' : rawPkg;
  const packageVersion = rawVer === '.' ? '' : rawVer;

  // Tokenize SCIP descriptor chain respecting backtick-escaped segments
  const namespaces: string[] = [];
  const types: string[] = [];
  let memberName = '';
  let isCallable = false;
  let isType = false;

  let i = 0;
  const dLen = descriptors.length;
  while (i < dLen) {
    let seg = '';
    if (descriptors[i] === '`') {
      i++;
      while (i < dLen) {
        if (descriptors[i] === '`') {
          if (descriptors[i + 1] === '`') {
            seg += '`';
            i += 2;
            continue;
          }
          i++;
          break;
        }
        seg += descriptors[i++];
      }
    } else {
      while (i < dLen && !'/#.([:'.includes(descriptors[i])) {
        seg += descriptors[i++];
      }
    }

    if (i >= dLen) {
      if (seg) memberName = seg;
      break;
    }

    const suffix = descriptors[i];
    if (suffix === '/') {
      if (seg) namespaces.push(seg);
      i++;
    } else if (suffix === '#') {
      if (seg) {
        types.push(seg);
        memberName = seg;
        isType = true;
        isCallable = false;
      }
      i++;
    } else if (suffix === '(') {
      // Method/function descriptor `name().` or `name(+1).`, OR parameter `(param)`
      const closeIdx = descriptors.indexOf(')', i);
      if (closeIdx >= 0) {
        const inside = descriptors.slice(i + 1, closeIdx);
        const afterClose = descriptors[closeIdx + 1];
        if (afterClose === '.') {
          // Method descriptor `foo().` or `foo(+1).`
          if (seg) {
            memberName = seg;
            isCallable = true;
            isType = false;
          }
          i = closeIdx + 2;
        } else {
          // Parameter descriptor `(paramName)` — skip without overwriting function name
          if (seg && !memberName) memberName = seg;
          void inside;
          i = closeIdx + 1;
        }
      } else {
        i++;
      }
    } else if (suffix === '.') {
      if (seg) {
        memberName = seg;
        isType = false;
      }
      i++;
    } else if (suffix === '[') {
      const closeIdx = descriptors.indexOf(']', i);
      i = closeIdx >= 0 ? closeIdx + 1 : i + 1;
    } else if (suffix === ':') {
      if (seg) memberName = seg;
      i++;
    } else {
      i++;
    }
  }

  const isJavaOrPy =
    manager === 'maven' ||
    manager === 'pypi' ||
    manager === 'python' ||
    scheme.includes('java') ||
    scheme.includes('python');
  const filteredNs = namespaces.filter((ns) => !/\.(?:d\.ts|ts|tsx|js|jsx|mjs|cjs|py|go|java|rs)$/i.test(ns));
  const modulePath = isJavaOrPy ? filteredNs.join('.') : filteredNs.join('/');
  const typeName = types.length > 0 ? types[types.length - 1] : undefined;
  if (!memberName && typeName) memberName = typeName;
  if (!memberName && namespaces.length > 0) memberName = namespaces[namespaces.length - 1];

  const isCtor = memberName === '<init>' && Boolean(typeName);
  const effectiveMember = isCtor && typeName ? typeName : memberName;
  const qualifiedSymbol =
    typeName && effectiveMember && typeName !== effectiveMember
      ? `${typeName}.${effectiveMember}`
      : effectiveMember;

  return {
    raw,
    isLocal: false,
    scheme,
    manager,
    packageName,
    packageVersion,
    descriptors,
    modulePath,
    typeName,
    memberName: effectiveMember,
    qualifiedSymbol,
    isCallable: isCallable || isCtor,
    isType,
  };
}

function normalizeScipLanguage(lang: string | undefined, relPath: string): SourceLanguage {
  const low = (lang ?? '').toLowerCase();
  if (low.includes('typescript') || low === 'ts') return 'typescript';
  if (low.includes('javascript') || low === 'js') return 'javascript';
  if (low.includes('python') || low === 'py') return 'python';
  if (low === 'go' || low === 'golang') return 'go';
  if (low.includes('java') || low === 'kotlin' || low === 'scala') return 'java';
  if (low.includes('rust') || low === 'rs') return 'rust';

  const clean = relPath.toLowerCase();
  if (/\.(?:ts|tsx|mts|cts)$/.test(clean)) return 'typescript';
  if (/\.(?:js|jsx|mjs|cjs)$/.test(clean)) return 'javascript';
  if (clean.endsWith('.py')) return 'python';
  if (clean.endsWith('.go')) return 'go';
  if (clean.endsWith('.java')) return 'java';
  if (clean.endsWith('.rs')) return 'rust';
  return 'typescript';
}

function normalizePackageToken(pkg: string): string {
  return pkg.trim().toLowerCase().replace(/_/g, '-');
}

function packageOrModuleMatchesRule(
  pkgName: string | undefined,
  modPath: string | undefined,
  rule: VulnSymbolRule
): boolean {
  const hints = VULN_RULE_MATCH_HINTS[rule.cveId.toUpperCase()];
  const candidatePackages = new Set<string>();
  if (pkgName) {
    const low = pkgName.toLowerCase();
    candidatePackages.add(low);
    candidatePackages.add(normalizePackageToken(low));
    const colonIdx = low.lastIndexOf(':');
    if (colonIdx > 0) {
      candidatePackages.add(low.slice(colonIdx + 1));
      candidatePackages.add(normalizePackageToken(low.slice(colonIdx + 1)));
    }
    const strippedGoV = low.replace(/\/v\d+$/, '');
    candidatePackages.add(strippedGoV);
  }
  const modLow = (modPath ?? '').toLowerCase();
  const modDots = modLow.replace(/\//g, '.');
  const modSlashes = modLow.replace(/\./g, '/');

  for (const rp of rule.packageNames) {
    const rpLow = rp.toLowerCase();
    const rpNorm = normalizePackageToken(rpLow);
    const rpArtifact = rpLow.includes(':') ? rpLow.slice(rpLow.lastIndexOf(':') + 1) : rpLow;
    if (
      candidatePackages.has(rpLow) ||
      candidatePackages.has(rpNorm) ||
      candidatePackages.has(rpArtifact) ||
      (pkgName && pkgName.toLowerCase().startsWith(`${rpLow}/`))
    ) {
      return true;
    }
  }

  const allModules = [...rule.importModules, ...(hints?.bridgeModules ?? [])];
  for (const im of allModules) {
    const imLow = im.toLowerCase();
    const imDots = imLow.replace(/\//g, '.');
    const imSlashes = imLow.replace(/\./g, '/');
    if (
      modLow === imLow ||
      modDots === imDots ||
      modSlashes === imSlashes ||
      modLow.startsWith(`${imLow}/`) ||
      modLow.startsWith(`${imLow}.`) ||
      modDots.startsWith(`${imDots}.`) ||
      modSlashes.startsWith(`${imSlashes}/`) ||
      (pkgName && (pkgName.toLowerCase() === imLow || pkgName.toLowerCase().startsWith(`${imLow}/`)))
    ) {
      return true;
    }
  }

  return false;
}

function symbolNameMatchesRule(
  memberName: string,
  qualifiedSymbol: string,
  typeName: string | undefined,
  rule: VulnSymbolRule,
  displayName?: string
): boolean {
  const candidates = new Set<string>([memberName, qualifiedSymbol]);
  if (typeName) candidates.add(typeName);
  if (displayName) candidates.add(displayName);
  if (memberName.includes('.')) {
    candidates.add(memberName.slice(memberName.lastIndexOf('.') + 1));
  }

  for (const vulnSym of rule.vulnerableSymbols) {
    if (candidates.has(vulnSym)) return true;
    const dotIdx = vulnSym.lastIndexOf('.');
    if (dotIdx > 0) {
      const bare = vulnSym.slice(dotIdx + 1);
      const prefix = vulnSym.slice(0, dotIdx);
      if (memberName === bare || displayName === bare) {
        if (
          typeName === prefix ||
          prefix === '_' ||
          prefix === 'yaml' ||
          prefix === 'jwt' ||
          prefix === 'tar' ||
          prefix === 'ejs' ||
          prefix === 'axios' ||
          prefix === 'ssh' ||
          prefix === 'html' ||
          prefix === 'language' ||
          prefix === 'protojson' ||
          prefix === 'requests' ||
          prefix === 'pkcs12' ||
          prefix === 'res' ||
          prefix === 'Logger' ||
          prefix === 'Context' ||
          prefix === 'Addr' ||
          prefix === 'Yaml' ||
          prefix === 'Environment' ||
          prefix === 'ImageMath' ||
          prefix === 'PoolManager'
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function isScipTestPath(relPath: string): boolean {
  const clean = normalizePath(relPath);
  if (/(?:^|\/)(?:test|tests|__tests__|spec|specs|mocks|__mocks__|fixtures|testdata|e2e)\//i.test(clean)) {
    return true;
  }
  const base = clean.slice(clean.lastIndexOf('/') + 1);
  return (
    /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(base) ||
    /_test\.go$/i.test(base) ||
    /(?:Test|Tests|IT)\.java$/.test(base) ||
    /^test_.*\.py$|_test\.py$/i.test(base)
  );
}

const SCIP_ROUTE_REGISTRATION_RE =
  /(?:express|fastify|koa|gin-gonic\/gin|labstack\/echo|go-chi\/chi|gorilla\/mux|net\/http|flask|fastapi|django|springframework\.web|jaxrs|actix_web|axum).*(?:get|post|put|delete|patch|use|all|route|api_route|handlefunc|handle|postmapping|getmapping|putmapping|deletemapping|requestmapping|restcontroller|path)\b/i;

const SCIP_SAFE_SYMBOL_NAMES = new Set([
  'SafeConstructor',
  'SafeLoader',
  'CSafeLoader',
  'BaseLoader',
  'BasicPolymorphicTypeValidator',
  'setupDefaultSecurity',
  'allowTypes',
  'allowTypesByWildcard',
  'ObjectInputFilter',
  'Unmap',
]);

/**
 * Parses a `sourcegraph/scip` index from EITHER:
 * - Official wire-format binary Protobuf (`Uint8Array`, `'base64:...'`, or raw binary string)
 * - SCIP JSON (`scip print --json` or `ScipJsonIndex` object)
 *
 * Extracts compiler-resolved definitions, cross-file `:CALLS` edges (including `relationships[].is_implementation`
 * DI / interface bridges and `enclosing_symbol` nesting), route entry handlers, and external package
 * vulnerable symbol hits matched against `VULN_SYMBOL_MAP` + Go OSV rules.
 */
export function parseScipIndex(
  input: Uint8Array | string | ScipJsonIndex,
  workloadId = 'wl:default/deployment/app',
  osvAdvisories?: Array<Record<string, unknown>>
): ScipParseResult {
  let index: ScipJsonIndex;
  let format: 'binary-protobuf' | 'json' = 'json';

  if (input instanceof Uint8Array) {
    index = decodeScipIndexBinary(input);
    format = 'binary-protobuf';
  } else if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith('{')) {
      try {
        index = JSON.parse(trimmed) as ScipJsonIndex;
        format = 'json';
      } catch {
        index = { documents: [], external_symbols: [] };
      }
    } else if (/^base64:/i.test(trimmed)) {
      const bytes = decodeBase64ToBytes(trimmed.slice(7));
      index = decodeScipIndexBinary(bytes);
      format = 'binary-protobuf';
    } else {
      const latin1 = new Uint8Array(input.length);
      for (let i = 0; i < input.length; i++) {
        latin1[i] = input.charCodeAt(i) & 0xff;
      }
      index = decodeScipIndexBinary(latin1);
      if ((index.documents?.length ?? 0) === 0 && (index.external_symbols?.length ?? 0) === 0 && /^[A-Za-z0-9+/=\s_-]+$/.test(trimmed)) {
        const maybeB64 = decodeScipIndexBinary(decodeBase64ToBytes(trimmed));
        if ((maybeB64.documents?.length ?? 0) > 0 || (maybeB64.external_symbols?.length ?? 0) > 0) {
          index = maybeB64;
        }
      }
      format = 'binary-protobuf';
    }
  } else {
    index = input;
    format = 'json';
  }

  const rulesMap = getMergedVulnSymbolRules(osvAdvisories);
  const allRules = [...rulesMap.values()];
  const toolInfo = index.metadata?.tool_info ?? index.metadata?.toolInfo;

  // 1. Collect all SymbolInformation metadata across documents and external_symbols
  const symInfoMap = new Map<string, ScipSymbolInformation>();
  for (const ext of index.external_symbols ?? index.externalSymbols ?? []) {
    if (ext.symbol) symInfoMap.set(ext.symbol, ext);
  }
  for (const doc of index.documents ?? []) {
    for (const sym of doc.symbols ?? []) {
      if (sym.symbol) symInfoMap.set(sym.symbol, sym);
    }
  }

  // 2. Collect all project-defined symbols (skipping test files & SCIP Test occurrences)
  const scipSymToDef = new Map<string, FunctionSymbolDef>();
  const defSpansByDoc = new Map<
    string,
    Array<{
      scipSymbol: string;
      def: FunctionSymbolDef;
      parsed: ParsedScipSymbol;
      startLine: number;
      endLine: number;
      hasExplicitRange: boolean;
    }>
  >();

  const makeScipSymId = (filePath: string, qualifiedName: string): string =>
    `sym:${workloadId}:${normalizePath(filePath)}:${qualifiedName}`;

  const documents = (index.documents ?? []).filter((d) => {
    const rp = normalizePath(d.relative_path ?? d.relativePath ?? '');
    return rp.length > 0 && !isScipTestPath(rp);
  });

  // Track which SCIP symbols belong to project packages (defined in at least one document)
  const projectPackages = new Set<string>();
  const docByPath = new Map<string, ScipDocument>();

  for (const doc of documents) {
    const relPath = normalizePath(doc.relative_path ?? doc.relativePath ?? '');
    docByPath.set(relPath, doc);
    const lang = normalizeScipLanguage(doc.language, relPath);
    const spans: Array<{
      scipSymbol: string;
      def: FunctionSymbolDef;
      parsed: ParsedScipSymbol;
      startLine: number;
      endLine: number;
      hasExplicitRange: boolean;
    }> = [];

    for (const occ of doc.occurrences ?? []) {
      const roles = occ.symbol_roles ?? occ.symbolRoles ?? 0;
      if ((roles & SCIP_ROLE_TEST) !== 0) continue;
      if ((roles & SCIP_ROLE_DEFINITION) === 0) continue;
      if (!occ.symbol || occ.symbol.startsWith('local ')) continue;

      const parsed = parseScipSymbol(occ.symbol);
      if (parsed.packageName) projectPackages.add(parsed.packageName);
      const info = symInfoMap.get(occ.symbol);
      const startLine = (occ.range[0] ?? 0) + 1;
      const encRange = occ.enclosing_range ?? occ.enclosingRange;
      const hasExplicitRange = Boolean(encRange && encRange.length >= 3);
      const endLine = hasExplicitRange
        ? ((encRange!.length >= 4 ? encRange![2] : encRange![0]) + 1)
        : Number.MAX_SAFE_INTEGER;

      const name = info?.display_name ?? info?.displayName ?? parsed.memberName;
      const qualifiedName = parsed.qualifiedSymbol || name;
      const symId = makeScipSymId(relPath, qualifiedName);

      if (!scipSymToDef.has(occ.symbol)) {
        scipSymToDef.set(occ.symbol, {
          id: symId,
          workloadId,
          name,
          qualifiedName,
          filePath: relPath,
          line: startLine,
          language: lang,
          isRouteHandler: false,
          exported: true,
        });
      }

      spans.push({
        scipSymbol: occ.symbol,
        def: scipSymToDef.get(occ.symbol)!,
        parsed,
        startLine,
        endLine,
        hasExplicitRange,
      });
    }

    // Also register callable symbols listed in doc.symbols that weren't in Definition occurrences
    for (const si of doc.symbols ?? []) {
      if (!si.symbol || si.symbol.startsWith('local ') || scipSymToDef.has(si.symbol)) continue;
      const parsed = parseScipSymbol(si.symbol);
      const name = si.display_name ?? si.displayName ?? parsed.memberName;
      const qualifiedName = parsed.qualifiedSymbol || name;
      scipSymToDef.set(si.symbol, {
        id: makeScipSymId(relPath, qualifiedName),
        workloadId,
        name,
        qualifiedName,
        filePath: relPath,
        line: 1,
        language: lang,
        isRouteHandler: false,
        exported: true,
      });
    }

    // Compute fallback endLine for definitions without explicit enclosing_range
    spans.sort((a, b) => a.startLine - b.startLine);
    const callableSpans = spans.filter((s) => !s.parsed.isType);
    for (let i = 0; i < callableSpans.length; i++) {
      if (!callableSpans[i].hasExplicitRange) {
        const next = callableSpans[i + 1];
        callableSpans[i].endLine = next ? Math.max(callableSpans[i].startLine, next.startLine - 1) : Number.MAX_SAFE_INTEGER;
      }
    }
    defSpansByDoc.set(relPath, spans);
  }

  // 3. Extract cross-file call edges, DI/interface implementation bridges, route hints, and external vuln hits
  const callEdges: Array<{ from: string; to: string; filePath: string; line: number }> = [];
  const callEdgeDedup = new Set<string>();
  const inDegree = new Map<string, number>();
  const importedPackages = new Set<string>();
  const vulnHits: ExternalVulnHit[] = [];
  const vulnHitDedup = new Set<string>();
  const explicitRouteSymbols = new Map<string, { method: string; path: string; filePath: string; line: number }>();

  const addCall = (fromId: string, toId: string, filePath: string, line: number): void => {
    if (!fromId || !toId || fromId === toId) return;
    const key = `${fromId}|${toId}`;
    if (callEdgeDedup.has(key)) return;
    callEdgeDedup.add(key);
    callEdges.push({ from: fromId, to: toId, filePath, line });
    inDegree.set(toId, (inDegree.get(toId) ?? 0) + 1);
  };

  // 3a. Bridge `relationships[].is_implementation` (DI & Interface Dispatch!) + `enclosing_symbol` nesting
  const typeImplMap = new Map<string, Set<string>>(); // interfaceTypeScip -> Set<concreteTypeScip>
  const ensureSymbolDef = (scipSymbol: string, fallbackFile: string, fallbackLine: number, fallbackLang: SourceLanguage): FunctionSymbolDef => {
    const existing = scipSymToDef.get(scipSymbol);
    if (existing) return existing;
    const parsed = parseScipSymbol(scipSymbol);
    const info = symInfoMap.get(scipSymbol);
    const name = info?.display_name ?? info?.displayName ?? parsed.memberName;
    const qualifiedName = parsed.qualifiedSymbol || name;
    const def: FunctionSymbolDef = {
      id: makeScipSymId(fallbackFile, qualifiedName),
      workloadId,
      name,
      qualifiedName,
      filePath: fallbackFile,
      line: fallbackLine,
      language: fallbackLang,
      isRouteHandler: false,
      exported: true,
    };
    scipSymToDef.set(scipSymbol, def);
    return def;
  };

  for (const [symKey, si] of symInfoMap) {
    const implDef = scipSymToDef.get(symKey);
    const enclosing = si.enclosing_symbol ?? si.enclosingSymbol;
    if (enclosing && implDef) {
      const parentDef = scipSymToDef.get(enclosing);
      if (parentDef && parentDef.id !== implDef.id) {
        const parentParsed = parseScipSymbol(enclosing);
        // Only link callable enclosing -> nested callable (avoid class -> every method edge)
        if (!parentParsed.isType) {
          addCall(parentDef.id, implDef.id, implDef.filePath, implDef.line);
        }
      }
    }

    for (const rel of si.relationships ?? []) {
      const isImpl = Boolean(rel.is_implementation ?? rel.isImplementation);
      if (!isImpl || !rel.symbol) continue;
      const symParsed = parseScipSymbol(symKey);
      const targetParsed = parseScipSymbol(rel.symbol);
      if (symParsed.isType && targetParsed.isType) {
        const set = typeImplMap.get(rel.symbol) ?? new Set<string>();
        set.add(symKey);
        typeImplMap.set(rel.symbol, set);
      }
      if (implDef) {
        // Method-level interface implementation: call to Interface#m dispatches to Concrete#m!
        const ifaceDef = ensureSymbolDef(rel.symbol, implDef.filePath, implDef.line, implDef.language);
        addCall(ifaceDef.id, implDef.id, implDef.filePath, implDef.line);
      }
    }
  }

  // Class-level DI implementation bridging: if ConcreteClass# implements Interface#,
  // connect Interface#foo(). -> ConcreteClass#foo(). for matching method names!
  if (typeImplMap.size > 0) {
    for (const [ifaceTypeScip, concreteTypeScips] of typeImplMap) {
      const ifacePrefix = ifaceTypeScip; // e.g. ".../Parser#"
      for (const [candidateScip, ifaceMethodDef] of scipSymToDef) {
        if (!candidateScip.startsWith(ifacePrefix) || candidateScip === ifacePrefix) continue;
        const suffix = candidateScip.slice(ifacePrefix.length); // e.g. "parse()."
        for (const concretePrefix of concreteTypeScips) {
          const concreteMethodScip = concretePrefix + suffix;
          const concreteMethodDef = scipSymToDef.get(concreteMethodScip);
          if (concreteMethodDef) {
            addCall(ifaceMethodDef.id, concreteMethodDef.id, concreteMethodDef.filePath, concreteMethodDef.line);
          }
        }
      }
    }
  }

  // 3b. Scan occurrences in each document to attribute calls & external vuln refs to enclosing definitions
  for (const doc of documents) {
    const relPath = normalizePath(doc.relative_path ?? doc.relativePath ?? '');
    const lang = normalizeScipLanguage(doc.language, relPath);
    const spans = defSpansByDoc.get(relPath) ?? [];
    const callableSpans = spans.filter((s) => !s.parsed.isType);

    // Module-level fallback symbol for top-level code
    let moduleDef: FunctionSymbolDef | undefined;
    const getModuleDef = (): FunctionSymbolDef => {
      if (!moduleDef) {
        const modKey = `scip-module:${relPath}`;
        moduleDef = ensureSymbolDef(modKey, relPath, 1, lang);
        moduleDef.name = '<module>';
        moduleDef.qualifiedName = '<module>';
      }
      return moduleDef;
    };

    const findEnclosingDef = (line: number): FunctionSymbolDef => {
      // Tier 1: innermost explicit enclosing_range
      let bestExplicit: (typeof spans)[number] | null = null;
      for (const sp of callableSpans) {
        if (sp.hasExplicitRange && line >= sp.startLine && line <= sp.endLine) {
          if (
            !bestExplicit ||
            sp.endLine - sp.startLine < bestExplicit.endLine - bestExplicit.startLine
          ) {
            bestExplicit = sp;
          }
        }
      }
      if (bestExplicit) return bestExplicit.def;

      // Tier 2: inferred span from latest callable definition starting at <= line
      let bestInferred: (typeof spans)[number] | null = null;
      for (const sp of callableSpans) {
        if (line >= sp.startLine && line <= sp.endLine) {
          if (!bestInferred || sp.startLine >= bestInferred.startLine) {
            bestInferred = sp;
          }
        }
      }
      if (bestInferred) return bestInferred.def;

      // Tier 3: latest any definition starting at <= line
      for (let k = spans.length - 1; k >= 0; k--) {
        if (line >= spans[k].startLine) return spans[k].def;
      }
      return getModuleDef();
    };

    // Detect lines with HTTP route registration references (e.g. `app.post`, `HandleFunc`, `@PostMapping`)
    const routeRegLines = new Map<number, string>();
    for (const occ of doc.occurrences ?? []) {
      const roles = occ.symbol_roles ?? occ.symbolRoles ?? 0;
      if ((roles & SCIP_ROLE_TEST) !== 0 || (roles & SCIP_ROLE_IMPORT) !== 0) continue;
      if (SCIP_ROUTE_REGISTRATION_RE.test(occ.symbol)) {
        const line = (occ.range[0] ?? 0) + 1;
        const parsed = parseScipSymbol(occ.symbol);
        const m = /^(get|post|put|delete|patch)/i.exec(parsed.memberName);
        routeRegLines.set(line, m ? m[1].toUpperCase() : 'ALL');
      }
    }

    // Track per-caller safe guard symbols referenced inside the same enclosing function
    const safeSymbolsByCaller = new Map<string, Set<string>>();
    const nonDefOccurrences: Array<{ occ: ScipOccurrence; line: number; caller: FunctionSymbolDef; parsed: ParsedScipSymbol }> = [];

    for (const occ of doc.occurrences ?? []) {
      const roles = occ.symbol_roles ?? occ.symbolRoles ?? 0;
      if ((roles & SCIP_ROLE_TEST) !== 0) continue;
      if (!occ.symbol || occ.symbol.startsWith('local ')) continue;
      const line = (occ.range[0] ?? 0) + 1;

      if ((roles & SCIP_ROLE_DEFINITION) !== 0) {
        // Check if an HTTP route annotation sits on the preceding 1-2 lines (Java `@PostMapping`, Python `@app.route`)
        const decMethod = routeRegLines.get(line - 1) ?? routeRegLines.get(line - 2);
        if (decMethod) {
          const def = scipSymToDef.get(occ.symbol);
          if (def && !parseScipSymbol(occ.symbol).isType) {
            explicitRouteSymbols.set(def.id, {
              method: decMethod,
              path: `/${def.name}`,
              filePath: relPath,
              line,
            });
          }
        }
        continue;
      }

      const parsed = parseScipSymbol(occ.symbol);
      if (parsed.packageName && !projectPackages.has(parsed.packageName)) {
        importedPackages.add(normalizePackageToken(parsed.packageName));
      }
      if (parsed.modulePath) {
        importedPackages.add(parsed.modulePath.toLowerCase());
      }

      if ((roles & SCIP_ROLE_IMPORT) !== 0) continue;

      const caller = findEnclosingDef(line);
      if (
        SCIP_SAFE_SYMBOL_NAMES.has(parsed.memberName) ||
        (parsed.typeName && SCIP_SAFE_SYMBOL_NAMES.has(parsed.typeName))
      ) {
        const set = safeSymbolsByCaller.get(caller.id) ?? new Set<string>();
        if (SCIP_SAFE_SYMBOL_NAMES.has(parsed.memberName)) set.add(parsed.memberName);
        if (parsed.typeName && SCIP_SAFE_SYMBOL_NAMES.has(parsed.typeName)) set.add(parsed.typeName);
        safeSymbolsByCaller.set(caller.id, set);
      }

      // If this occurrence is on the same line as an HTTP route registration and references a project symbol,
      // mark that project symbol as an explicit route handler!
      const regMethod = routeRegLines.get(line);
      if (regMethod && scipSymToDef.has(occ.symbol)) {
        const targetDef = scipSymToDef.get(occ.symbol)!;
        if (!parsed.isType) {
          explicitRouteSymbols.set(targetDef.id, {
            method: regMethod,
            path: `/${targetDef.name}`,
            filePath: relPath,
            line,
          });
        }
      }

      nonDefOccurrences.push({ occ, line, caller, parsed });
    }

    // Resolve internal `:CALLS` edges and external vulnerable API hits
    for (const { occ, line, caller, parsed } of nonDefOccurrences) {
      const targetDef = scipSymToDef.get(occ.symbol);
      if (targetDef) {
        addCall(caller.id, targetDef.id, relPath, line);
        continue;
      }

      // External package symbol reference -> match against curated + Go OSV vulnerable symbol rules
      const extInfo = symInfoMap.get(occ.symbol);
      const displayName = extInfo?.display_name ?? extInfo?.displayName;
      const safeGuards = safeSymbolsByCaller.get(caller.id);
      const safeSnippet = safeGuards ? [...safeGuards].join(' ') : '';

      for (const rule of allRules) {
        if (rule.invocationModel === 'FRAMEWORK_IMPLICIT') continue;
        if (!packageOrModuleMatchesRule(parsed.packageName, parsed.modulePath, rule)) continue;
        if (!symbolNameMatchesRule(parsed.memberName, parsed.qualifiedSymbol, parsed.typeName, rule, displayName)) {
          continue;
        }
        if (safeSnippet && isCallSafeByArgs(rule, safeSnippet, doc.text)) {
          continue;
        }

        const cveId = rule.cveId.toUpperCase();
        const dedupKey = `${caller.id}|${cveId}|${parsed.raw}`;
        if (vulnHitDedup.has(dedupKey)) continue;
        vulnHitDedup.add(dedupKey);

        vulnHits.push({
          cveId,
          aliases: [],
          callerSymbolId: caller.id,
          callerSymbolName: caller.name,
          callExpr: `${parsed.qualifiedSymbol || parsed.memberName}() [scip:${parsed.packageName || parsed.modulePath}]`,
          filePath: relPath,
          line,
          moduleName: parsed.modulePath || parsed.packageName || rule.importModules[0] || '',
          packageName: parsed.packageName || rule.packageNames[0] || '',
          packageVersion: parsed.packageVersion || undefined,
          rule,
          evidenceSource: 'compiler-scip',
          evidenceQuality: 'OBSERVED',
        });
      }
    }
  }

  // 4. Materialize SCIP routes (explicit registrations first; otherwise framework/entry conventions)
  const routes: RouteEntrySite[] = [];
  const addedRouteHandlers = new Set<string>();

  const registerRoute = (def: FunctionSymbolDef, method: string, routePath: string, filePath: string, line: number): void => {
    if (addedRouteHandlers.has(def.id)) return;
    addedRouteHandlers.add(def.id);
    def.isRouteHandler = true;
    routes.push({
      id: `route:${workloadId}:${method.toUpperCase()}:${routePath}#L${line}`,
      workloadId,
      method: method.toUpperCase(),
      routePath,
      handlerSymbolId: def.id,
      handlerName: def.name,
      filePath,
      line,
      language: def.language,
    });
  };

  for (const [symId, meta] of explicitRouteSymbols) {
    const def = [...scipSymToDef.values()].find((s) => s.id === symId);
    if (def) {
      registerRoute(def, meta.method, meta.path, meta.filePath, meta.line);
    }
  }

  // Convention-based entrypoints when explicit route registration symbols were not emitted in SCIP
  if (routes.length === 0) {
    const DEAD_NAME_RE = /^(?:unused|dead|noop|legacy_?unused|test_)/i;
    const ENTRY_PATH_RE = /(?:^|\/)(?:routes?|controllers?|handlers?|api|endpoints?|pages\/api|app\/.*\/route|server|main|views)\b/i;
    const ENTRY_NAME_RE = /^(?:main|GET|POST|PUT|DELETE|PATCH|middleware|handle[A-Z_]|on[A-Z_]|serve[A-Z_]|api[A-Z_])/;

    for (const def of scipSymToDef.values()) {
      if (def.name === '<module>' || def.name === '<init>') continue;
      if (DEAD_NAME_RE.test(def.name) || DEAD_NAME_RE.test(def.qualifiedName)) continue;
      const deg = inDegree.get(def.id) ?? 0;
      if (deg > 0) continue;

      const isNextRoute = /(?:^|\/)app(\/.*)\/route\.[cm]?[jt]sx?$/i.test(def.filePath);
      if (isNextRoute && /^(?:GET|POST|PUT|DELETE|PATCH)$/.test(def.name)) {
        const m = /(?:^|\/)app(\/.*)\/route\.[cm]?[jt]sx?$/i.exec(def.filePath);
        registerRoute(def, def.name, m?.[1] || '/', def.filePath, def.line);
        continue;
      }
      if (def.name === 'main') {
        registerRoute(def, 'CLI', 'main', def.filePath, def.line);
        continue;
      }
      if (ENTRY_PATH_RE.test(def.filePath) || ENTRY_NAME_RE.test(def.name) || /Controller\.|Handler\./.test(def.qualifiedName)) {
        registerRoute(def, 'SCIP', `/${def.qualifiedName}`, def.filePath, def.line);
      }
    }
  }

  return {
    index,
    format,
    toolName: toolInfo?.name || undefined,
    documentsParsed: documents.length,
    symbolsIndexed: scipSymToDef.size,
    routes,
    symbols: [...scipSymToDef.values()],
    callEdges,
    vulnHits,
    importedPackages,
  };
}

// ============================================================================
// B. Native Go `govulncheck -json` Streaming NDJSON / Concatenated JSON Decoder
// ============================================================================

/**
 * Splits streaming NDJSON OR pretty-printed concatenated JSON objects (`{ ... }\n{ ... }`)
 * OR a JSON array of objects into parsed records without external dependencies.
 */
function parseConcatenatedJsonObjects(content: string): Array<Record<string, unknown>> {
  const trimmed = content.trim();
  if (!trimmed) return [];

  // Fast path: JSON array
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'));
      }
    } catch {
      // fall through to streaming scanner
    }
  }

  const objects: Array<Record<string, unknown>> = [];
  let depth = 0;
  let inString = false;
  let escape = false;
  let objStart = -1;

  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (inString) {
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === '{') {
      if (depth === 0) objStart = i;
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0 && objStart >= 0) {
        const slice = content.slice(objStart, i + 1);
        try {
          const parsed = JSON.parse(slice);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            objects.push(parsed as Record<string, unknown>);
          }
        } catch {
          // ignore malformed fragment
        }
        objStart = -1;
      } else if (depth < 0) {
        depth = 0;
        objStart = -1;
      }
    }
  }

  return objects;
}

function formatGoFrameSymbol(frame: GovulncheckFrame): { name: string; qualifiedName: string } {
  const fn = (frame.function ?? '').trim();
  const recv = (frame.receiver ?? '').replace(/^\*/, '').trim();
  if (recv && fn) return { name: fn, qualifiedName: `${recv}.${fn}` };
  if (fn) return { name: fn, qualifiedName: fn };
  const pkgShort = (frame.package ?? frame.module ?? 'pkg').split('/').pop() ?? 'pkg';
  return { name: pkgShort, qualifiedName: pkgShort };
}

/**
 * Parses official Go `govulncheck -json` streaming output (both line-delimited NDJSON and
 * pretty-printed concatenated JSON objects `{ "osv": ... }`, `{ "finding": { "osv": ..., "trace": [...] } }`).
 *
 * Maps `osv.aliases` (e.g. `CVE-...`, `GHSA-...`) + SSA call-stack `trace[]` frames into
 * Plane-B `:CodeEntry` / `:CodeSymbol` / `:CALLS` / `:CALLS_VULN_API` evidence with
 * `evidenceSource: 'compiler-govulncheck'` and `evidenceQuality: 'OBSERVED'`.
 */
export function parseGovulncheckJson(
  content: string,
  workloadId = 'wl:default/deployment/go-app',
  osvAdvisories?: Array<Record<string, unknown>>
): GovulncheckParseResult {
  const events = parseConcatenatedJsonObjects(content);
  const osvById = new Map<string, Record<string, unknown>>();
  const rawFindings: Array<Record<string, unknown>> = [];

  for (const ev of events) {
    if (ev.osv && typeof ev.osv === 'object' && !Array.isArray(ev.osv)) {
      const osv = ev.osv as Record<string, unknown>;
      const id = String(osv.id ?? '').trim().toUpperCase();
      if (id) osvById.set(id, osv);
    }
    if (ev.finding && typeof ev.finding === 'object' && !Array.isArray(ev.finding)) {
      rawFindings.push(ev.finding as Record<string, unknown>);
    }
  }

  const combinedOsvs = [...(osvAdvisories ?? []), ...osvById.values()];
  const rulesMap = getMergedVulnSymbolRules(combinedOsvs);

  const findings: GovulncheckFinding[] = [];
  const routes: RouteEntrySite[] = [];
  const symbolsMap = new Map<string, FunctionSymbolDef>();
  const callEdges: Array<{ from: string; to: string; filePath: string; line: number }> = [];
  const callEdgeDedup = new Set<string>();
  const vulnHits: ExternalVulnHit[] = [];
  const importedPackages = new Set<string>();
  const routeDedup = new Set<string>();

  const registerSym = (
    filePath: string,
    name: string,
    qualifiedName: string,
    line: number,
    isRouteHandler: boolean
  ): FunctionSymbolDef => {
    const cleanFile = normalizePath(filePath || 'main.go');
    const id = `sym:${workloadId}:${cleanFile}:${qualifiedName}`;
    const existing = symbolsMap.get(id);
    if (existing) {
      existing.isRouteHandler = existing.isRouteHandler || isRouteHandler;
      return existing;
    }
    const def: FunctionSymbolDef = {
      id,
      workloadId,
      name,
      qualifiedName,
      filePath: cleanFile,
      line: line > 0 ? line : 1,
      language: 'go',
      isRouteHandler,
      exported: /^[A-Z]/.test(name),
    };
    symbolsMap.set(id, def);
    return def;
  };

  for (const rf of rawFindings) {
    const osvId = String(rf.osv ?? '').trim().toUpperCase();
    if (!osvId) continue;
    const osv = osvById.get(osvId);
    const aliases = Array.isArray(osv?.aliases)
      ? (osv!.aliases as unknown[]).map((a) => String(a ?? '').trim().toUpperCase()).filter(Boolean)
      : [];
    const cveAlias = aliases.find((a) => /^CVE-\d{4}-\d{4,}$/.test(a));
    const canonicalCveId = cveAlias ?? osvId;
    const allAliases = [...new Set([osvId, ...aliases].filter((a) => a !== canonicalCveId))];

    const rawTrace = Array.isArray(rf.trace) ? (rf.trace as Array<Record<string, unknown>>) : [];
    const trace: GovulncheckFrame[] = rawTrace.map((fr) => {
      const posObj = fr.position && typeof fr.position === 'object' ? (fr.position as Record<string, unknown>) : undefined;
      return {
        module: fr.module != null ? String(fr.module) : undefined,
        version: fr.version != null ? String(fr.version) : undefined,
        package: fr.package != null ? String(fr.package) : undefined,
        function: fr.function != null ? String(fr.function) : undefined,
        receiver: fr.receiver != null ? String(fr.receiver) : undefined,
        position: posObj
          ? {
              filename: posObj.filename != null ? String(posObj.filename) : undefined,
              offset: posObj.offset != null ? Number(posObj.offset) : undefined,
              line: posObj.line != null ? Number(posObj.line) : undefined,
              column: posObj.column != null ? Number(posObj.column) : undefined,
            }
          : undefined,
      };
    });

    if (trace.length === 0) continue;

    // Detect trace orientation: official govulncheck emits callee-first (`trace[0]` = vulnerable function, `trace[last]` = entry).
    const affectedMods = new Set<string>();
    const affected = Array.isArray(osv?.affected) ? (osv!.affected as Array<Record<string, unknown>>) : [];
    for (const aff of affected) {
      const pkg = aff.package as Record<string, unknown> | undefined;
      if (pkg?.name) affectedMods.add(String(pkg.name).toLowerCase());
    }

    let forwardTrace = [...trace];
    if (trace.length >= 2) {
      const firstMod = (trace[0].module ?? '').toLowerCase();
      const lastMod = (trace[trace.length - 1].module ?? '').toLowerCase();
      const firstIsAffected = affectedMods.size > 0 && affectedMods.has(firstMod);
      const lastIsAffected = affectedMods.size > 0 && affectedMods.has(lastMod);
      const firstIsMain = trace[0].function === 'main';
      if (lastIsAffected && !firstIsAffected) {
        // Caller-first order already
        forwardTrace = [...trace];
      } else if (firstIsMain && !firstIsAffected) {
        forwardTrace = [...trace];
      } else {
        // Standard govulncheck callee-first order -> reverse to [entry, ..., caller, vulnCallee]
        forwardTrace = [...trace].reverse();
      }
    }

    const vulnFrame = forwardTrace[forwardTrace.length - 1];
    const moduleName = vulnFrame.module ?? trace[0].module ?? '';
    const packagePath = vulnFrame.package ?? trace[0].package ?? moduleName;
    const vulnSym = vulnFrame.function
      ? vulnFrame.receiver
        ? `${vulnFrame.receiver.replace(/^\*/, '')}.${vulnFrame.function}`
        : vulnFrame.function
      : undefined;

    const level: GovulncheckFinding['level'] = vulnSym
      ? 'symbol'
      : vulnFrame.package || trace[0].package
        ? 'package'
        : 'module';

    if (level !== 'module') {
      if (moduleName) importedPackages.add(moduleName.toLowerCase());
      if (packagePath) importedPackages.add(packagePath.toLowerCase());
    }

    const fixedVersion = rf.fixed_version != null ? String(rf.fixed_version) : undefined;
    const summary = osv?.summary != null ? String(osv.summary) : undefined;

    findings.push({
      osvId,
      aliases: allAliases,
      canonicalCveId,
      fixedVersion,
      level,
      moduleName,
      packagePath,
      vulnSymbol: vulnSym,
      trace: forwardTrace,
      summary,
    });

    // Only symbol-level SSA traces prove CALL_GRAPH_PROVEN reachability!
    if (level !== 'symbol') continue;

    const callerFrames = forwardTrace.length > 1 ? forwardTrace.slice(0, -1) : forwardTrace;
    const chainSymbols: FunctionSymbolDef[] = [];

    for (let idx = 0; idx < callerFrames.length; idx++) {
      const fr = callerFrames[idx];
      const { name, qualifiedName } = formatGoFrameSymbol(fr);
      const fPath = fr.position?.filename || (fr.package ? `${fr.package}.go` : 'main.go');
      const fLine = fr.position?.line ?? 1;
      const sym = registerSym(fPath, name, qualifiedName, fLine, idx === 0);
      chainSymbols.push(sym);

      if (idx > 0) {
        const prev = chainSymbols[idx - 1];
        const edgeKey = `${prev.id}|${sym.id}`;
        if (!callEdgeDedup.has(edgeKey) && prev.id !== sym.id) {
          callEdgeDedup.add(edgeKey);
          callEdges.push({ from: prev.id, to: sym.id, filePath: prev.filePath, line: prev.line });
        }
      }
    }

    const entrySym = chainSymbols[0];
    const directCaller = chainSymbols[chainSymbols.length - 1];
    const routePath = `/${callerFrames[0].package ? callerFrames[0].package.split('/').pop() + '/' : ''}${entrySym.name}`;
    const routeId = `route:${workloadId}:SSA:${routePath}#L${entrySym.line}`;
    const route: RouteEntrySite = {
      id: routeId,
      workloadId,
      method: 'SSA',
      routePath,
      handlerSymbolId: entrySym.id,
      handlerName: entrySym.name,
      filePath: entrySym.filePath,
      line: entrySym.line,
      language: 'go',
    };
    if (!routeDedup.has(entrySym.id)) {
      routeDedup.add(entrySym.id);
      routes.push(route);
    }

    const rule =
      rulesMap.get(canonicalCveId) ??
      allAliases.map((a) => rulesMap.get(a)).find((r): r is VulnSymbolRule => Boolean(r));

    const callLine = callerFrames[callerFrames.length - 1].position?.line ?? directCaller.line;
    const callFile = normalizePath(callerFrames[callerFrames.length - 1].position?.filename || directCaller.filePath);

    vulnHits.push({
      cveId: canonicalCveId,
      aliases: allAliases,
      callerSymbolId: directCaller.id,
      callerSymbolName: directCaller.name,
      callExpr: `${packagePath}.${vulnSym}()`,
      filePath: callFile,
      line: callLine,
      moduleName: packagePath || moduleName,
      packageName: moduleName || packagePath,
      packageVersion: vulnFrame.version,
      rule,
      evidenceSource: 'compiler-govulncheck',
      evidenceQuality: 'OBSERVED',
      directChainNames: chainSymbols.map((s) => s.name),
      directRoute: route,
      explicitCveAssertion: true,
    });
  }

  return {
    findings,
    osvCount: osvById.size,
    routes,
    symbols: [...symbolsMap.values()],
    callEdges,
    vulnHits,
    importedPackages,
  };
}

// ============================================================================
// C. Native Runtime Symbol / Coverage / eBPF Trace Decoder
// ============================================================================

function inferPackageFromRuntimePath(filePath: string | undefined): { packageName?: string; modulePath?: string; language: SourceLanguage } {
  if (!filePath) return { language: 'javascript' };
  const norm = normalizePath(filePath);

  // Node `node_modules/@scope/pkg/...` or `node_modules/pkg/...`
  const nm = /(?:^|\/)node_modules\/(@[^/]+\/[^/]+|[^/]+)(?:\/(.*))?$/i.exec(norm);
  if (nm) {
    return { packageName: nm[1], modulePath: nm[1], language: 'javascript' };
  }

  // Python `site-packages/<pkg>/...` or `dist-packages/<pkg>/...`
  const sp = /(?:site-packages|dist-packages)\/([^/]+)(?:\/(.*))?$/i.exec(norm);
  if (sp) {
    const pkg = sp[1].replace(/\.py$/i, '');
    const sub = sp[2] ? sp[2].replace(/\.py$/i, '').replace(/\/__init__$/, '').replace(/\//g, '.') : '';
    return {
      packageName: pkg,
      modulePath: sub ? `${pkg}.${sub}` : pkg,
      language: 'python',
    };
  }

  const low = norm.toLowerCase();
  if (low.endsWith('.py')) return { language: 'python' };
  if (low.endsWith('.go')) return { language: 'go' };
  if (low.endsWith('.java') || low.endsWith('.class')) return { language: 'java' };
  if (low.endsWith('.rs')) return { language: 'rust' };
  if (/\.(?:ts|tsx|mts|cts)$/.test(low)) return { language: 'typescript' };
  return { language: 'javascript' };
}

function splitRuntimeSymbolName(rawSymbol: string): {
  inferredModule?: string;
  typeName?: string;
  memberName: string;
  qualifiedSymbol: string;
} {
  const clean = rawSymbol.trim().replace(/\(\)$/, '');
  // Handle Go-style `golang.org/x/net/html.Parse` or `pkg/mod.(*Type).Method`
  if (clean.includes('/')) {
    const lastSlash = clean.lastIndexOf('/');
    const afterSlash = clean.slice(lastSlash + 1);
    const dotParts = afterSlash.split('.').filter(Boolean);
    if (dotParts.length >= 3) {
      const mod = `${clean.slice(0, lastSlash)}/${dotParts[0]}`;
      const typeName = dotParts[dotParts.length - 2].replace(/^[(*]+|[)]+$/g, '');
      const memberName = dotParts[dotParts.length - 1];
      return { inferredModule: mod, typeName, memberName, qualifiedSymbol: `${typeName}.${memberName}` };
    }
    if (dotParts.length === 2) {
      const mod = `${clean.slice(0, lastSlash)}/${dotParts[0]}`;
      return { inferredModule: mod, memberName: dotParts[1], qualifiedSymbol: dotParts[1] };
    }
  }

  // Handle Java/Python/JS dotted or `#` notation: `org.yaml.snakeyaml.Yaml.load` or `org.yaml.snakeyaml.Yaml#load` or `yaml.load`
  const norm = clean.replace(/#/g, '.');
  const parts = norm.split('.').filter(Boolean);
  if (parts.length >= 3) {
    const memberName = parts[parts.length - 1];
    const maybeType = parts[parts.length - 2];
    const isClassLike = /^[A-Z]/.test(maybeType);
    const inferredModule = isClassLike ? parts.slice(0, -2).join('.') : parts.slice(0, -1).join('.');
    return {
      inferredModule: inferredModule || undefined,
      typeName: isClassLike ? maybeType : undefined,
      memberName,
      qualifiedSymbol: isClassLike ? `${maybeType}.${memberName}` : `${maybeType}.${memberName}`,
    };
  }
  if (parts.length === 2) {
    const isClassLike = /^[A-Z]/.test(parts[0]);
    return {
      inferredModule: isClassLike ? undefined : parts[0],
      typeName: isClassLike ? parts[0] : undefined,
      memberName: parts[1],
      qualifiedSymbol: `${parts[0]}.${parts[1]}`,
    };
  }
  return { memberName: clean, qualifiedSymbol: clean };
}

/**
 * Decodes live runtime symbol / coverage / eBPF traces across 3 formats:
 * 1. Node/V8 Coverage JSON (`{ result: [{ scriptId, url, functions: [{ functionName, ranges: [{ count }] }] }] }`)
 * 2. Python `coverage.py` / `sys.settrace` JSON (`{ files: { ... }, executed_symbols?, loaded_modules? }`)
 * 3. Shear Canonical Runtime Trace JSON (`{ kind: 'runtime-symbol-trace' | 'jvm-loaded-classes' | 'ebpf-symbols' | 'pprof-symbols', workloadId?, symbols: [...] }`)
 *
 * Elevates matched vulnerable symbols to `CALL_GRAPH_PROVEN` with `evidenceSource: 'runtime-symbol'`
 * and `evidenceQuality: 'OBSERVED'`, proving reachability even through reflection, dynamic DI, or compiled binaries.
 */
export function parseRuntimeSymbolTrace(
  content: string | Record<string, unknown>,
  workloadId = 'wl:default/deployment/app',
  osvAdvisories?: Array<Record<string, unknown>>
): RuntimeSymbolParseResult {
  let obj: Record<string, unknown>;
  if (typeof content === 'string') {
    try {
      const parsed = JSON.parse(content);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return {
          format: 'shear-runtime-trace',
          fullScopeCovered: false,
          symbolsObserved: [],
          routes: [],
          symbols: [],
          vulnHits: [],
          importedPackages: new Set(),
        };
      }
      obj = parsed as Record<string, unknown>;
    } catch {
      return {
        format: 'shear-runtime-trace',
        fullScopeCovered: false,
        symbolsObserved: [],
        routes: [],
        symbols: [],
        vulnHits: [],
        importedPackages: new Set(),
      };
    }
  } else {
    obj = content;
  }

  const rulesMap = getMergedVulnSymbolRules(osvAdvisories);
  const allRules = [...rulesMap.values()];
  const symbolsObserved: RuntimeSymbolRecord[] = [];
  const importedPackages = new Set<string>();
  const resolvedWlId = typeof obj.workloadId === 'string' && obj.workloadId ? obj.workloadId : workloadId;
  const fullScopeCovered = Boolean(obj.fullScopeCovered);
  let format: RuntimeSymbolParseResult['format'] = 'shear-runtime-trace';

  // Format 1: Node / V8 Coverage JSON
  if (Array.isArray(obj.result)) {
    format = 'v8-coverage';
    for (const script of obj.result as Array<Record<string, unknown>>) {
      if (!script || typeof script !== 'object') continue;
      const url = typeof script.url === 'string' ? script.url : '';
      const file = normalizePath(url);
      const inferred = inferPackageFromRuntimePath(file);
      if (inferred.packageName) importedPackages.add(normalizePackageToken(inferred.packageName));

      const fns = Array.isArray(script.functions) ? (script.functions as Array<Record<string, unknown>>) : [];
      for (const fn of fns) {
        const fnName = typeof fn.functionName === 'string' ? fn.functionName.trim() : '';
        if (!fnName) continue;
        const ranges = Array.isArray(fn.ranges) ? (fn.ranges as Array<Record<string, unknown>>) : [];
        let maxCount = 0;
        for (const r of ranges) {
          const c = Number(r?.count ?? 0);
          if (c > maxCount) maxCount = c;
        }
        if (maxCount <= 0) continue;
        symbolsObserved.push({
          package: inferred.packageName,
          module: inferred.modulePath,
          symbol: fnName,
          file: file || undefined,
          hitCount: maxCount,
        });
      }
    }
  } else if (
    (obj.files && typeof obj.files === 'object' && !Array.isArray(obj.files)) ||
    Array.isArray(obj.executed_symbols) ||
    Array.isArray(obj.loaded_modules)
  ) {
    // Format 2: Python coverage.py / sys.settrace JSON
    format = 'python-coverage';
    if (Array.isArray(obj.loaded_modules)) {
      for (const mod of obj.loaded_modules) {
        const m = String(mod ?? '').trim();
        if (m) importedPackages.add(normalizePackageToken(m.split('.')[0]));
      }
    }
    if (Array.isArray(obj.executed_symbols)) {
      for (const item of obj.executed_symbols) {
        if (typeof item === 'string') {
          const s = item.trim();
          if (!s) continue;
          const split = splitRuntimeSymbolName(s);
          const pkg = split.inferredModule?.split('.')[0];
          if (pkg) importedPackages.add(normalizePackageToken(pkg));
          symbolsObserved.push({
            package: pkg,
            module: split.inferredModule,
            symbol: s,
            hitCount: 1,
          });
        } else if (item && typeof item === 'object') {
          const rec = item as Record<string, unknown>;
          const sym = String(rec.symbol ?? '').trim();
          const hitCount = rec.hitCount !== undefined ? Number(rec.hitCount) : 1;
          if (!sym || hitCount <= 0) continue;
          const pkg = rec.package != null ? String(rec.package) : undefined;
          const mod = rec.module != null ? String(rec.module) : undefined;
          if (pkg) importedPackages.add(normalizePackageToken(pkg));
          if (mod) importedPackages.add(normalizePackageToken(mod.split('.')[0]));
          symbolsObserved.push({
            package: pkg,
            module: mod,
            symbol: sym,
            file: rec.file != null ? normalizePath(String(rec.file)) : undefined,
            line: rec.line != null ? Number(rec.line) : undefined,
            hitCount,
            cveIds: Array.isArray(rec.cveIds) ? rec.cveIds.map((c) => String(c).toUpperCase()) : undefined,
          });
        }
      }
    }
    if (obj.files && typeof obj.files === 'object' && !Array.isArray(obj.files)) {
      for (const [fPath, rawInfo] of Object.entries(obj.files as Record<string, unknown>)) {
        if (!rawInfo || typeof rawInfo !== 'object') continue;
        const info = rawInfo as Record<string, unknown>;
        const normFile = normalizePath(fPath);
        const inferred = inferPackageFromRuntimePath(normFile);
        const executedLines = Array.isArray(info.executed_lines) ? (info.executed_lines as number[]) : [];
        if (executedLines.length > 0 && inferred.packageName) {
          importedPackages.add(normalizePackageToken(inferred.packageName));
        }
        if (info.functions && typeof info.functions === 'object' && !Array.isArray(info.functions)) {
          for (const [fnName, fnData] of Object.entries(info.functions as Record<string, unknown>)) {
            if (!fnName || !fnData || typeof fnData !== 'object') continue;
            const fd = fnData as Record<string, unknown>;
            const fnExec = Array.isArray(fd.executed_lines) ? fd.executed_lines.length : 0;
            const summaryObj = fd.summary && typeof fd.summary === 'object' ? (fd.summary as Record<string, unknown>) : undefined;
            const coveredLines = Number(summaryObj?.covered_lines ?? fnExec);
            if (coveredLines <= 0) continue;
            symbolsObserved.push({
              package: inferred.packageName,
              module: inferred.modulePath,
              symbol: fnName,
              file: normFile,
              line: Array.isArray(fd.executed_lines) && fd.executed_lines.length > 0 ? Number(fd.executed_lines[0]) : executedLines[0],
              hitCount: coveredLines,
            });
          }
        }
      }
    }
  } else {
    // Format 3: Shear canonical runtime trace (`runtime-symbol-trace`, `jvm-loaded-classes`, `ebpf-symbols`, `pprof-symbols`)
    format = 'shear-runtime-trace';
    const rawSyms = Array.isArray(obj.symbols) ? (obj.symbols as Array<Record<string, unknown>>) : [];
    for (const item of rawSyms) {
      if (!item || typeof item !== 'object') continue;
      const sym = String(item.symbol ?? '').trim();
      const hitCount = item.hitCount !== undefined ? Number(item.hitCount) : 1;
      if (!sym || hitCount <= 0) continue;
      const pkg = item.package != null ? String(item.package) : undefined;
      const mod = item.module != null ? String(item.module) : undefined;
      const file = item.file != null ? normalizePath(String(item.file)) : undefined;
      const inferred = inferPackageFromRuntimePath(file);
      const effPkg = pkg ?? inferred.packageName;
      if (effPkg) importedPackages.add(normalizePackageToken(effPkg));
      if (mod) importedPackages.add(mod.toLowerCase());
      symbolsObserved.push({
        package: effPkg,
        module: mod ?? inferred.modulePath,
        symbol: sym,
        file,
        line: item.line != null ? Number(item.line) : undefined,
        hitCount,
        cveIds: Array.isArray(item.cveIds) ? item.cveIds.map((c) => String(c).toUpperCase()) : undefined,
      });
    }
    if (Array.isArray(obj.loadedClasses)) {
      for (const cls of obj.loadedClasses) {
        const name = String(cls ?? '').trim();
        if (!name) continue;
        symbolsObserved.push({
          symbol: name,
          hitCount: 1,
        });
      }
    }
  }

  // Match observed runtime symbols against explicit cveIds & curated/OSV vulnerable symbol rules
  const routes: RouteEntrySite[] = [];
  const symbolsMap = new Map<string, FunctionSymbolDef>();
  const vulnHits: ExternalVulnHit[] = [];
  const hitDedup = new Set<string>();

  const registerRuntimeEntry = (rec: RuntimeSymbolRecord, lang: SourceLanguage): { sym: FunctionSymbolDef; route: RouteEntrySite } => {
    const cleanFile = rec.file || `runtime/${rec.package || 'trace'}`;
    const split = splitRuntimeSymbolName(rec.symbol);
    const symId = `sym:${resolvedWlId}:runtime:${split.qualifiedSymbol}`;
    let sym = symbolsMap.get(symId);
    if (!sym) {
      sym = {
        id: symId,
        workloadId: resolvedWlId,
        name: split.memberName || rec.symbol,
        qualifiedName: split.qualifiedSymbol || rec.symbol,
        filePath: cleanFile,
        line: rec.line && rec.line > 0 ? rec.line : 1,
        language: lang,
        isRouteHandler: true,
        exported: true,
      };
      symbolsMap.set(symId, sym);
    }
    const routePath = `/runtime/${sym.qualifiedName}`;
    const route: RouteEntrySite = {
      id: `route:${resolvedWlId}:RUNTIME:${routePath}#L${sym.line}`,
      workloadId: resolvedWlId,
      method: 'RUNTIME',
      routePath,
      handlerSymbolId: sym.id,
      handlerName: sym.name,
      filePath: sym.filePath,
      line: sym.line,
      language: lang,
    };
    if (!routes.some((r) => r.handlerSymbolId === sym!.id)) {
      routes.push(route);
    }
    return { sym, route };
  };

  for (const rec of symbolsObserved) {
    const split = splitRuntimeSymbolName(rec.symbol);
    const inferredLang =
      format === 'v8-coverage'
        ? 'javascript'
        : format === 'python-coverage'
          ? 'python'
          : inferPackageFromRuntimePath(rec.file).language;
    const effModule = rec.module ?? split.inferredModule;
    const effPkg = rec.package ?? effModule?.split(/[./]/)[0];

    // 1. Explicit CVE IDs attached to the runtime observation
    if (rec.cveIds && rec.cveIds.length > 0) {
      const { sym, route } = registerRuntimeEntry(rec, inferredLang);
      for (const rawCve of rec.cveIds) {
        const cveId = rawCve.toUpperCase();
        const dedupKey = `${sym.id}|${cveId}`;
        if (hitDedup.has(dedupKey)) continue;
        hitDedup.add(dedupKey);
        const rule = rulesMap.get(cveId);
        vulnHits.push({
          cveId,
          aliases: [],
          callerSymbolId: sym.id,
          callerSymbolName: sym.name,
          callExpr: `${rec.symbol}() [runtime hitCount=${rec.hitCount}]`,
          filePath: sym.filePath,
          line: sym.line,
          moduleName: effModule || effPkg || rule?.importModules[0] || '',
          packageName: effPkg || rule?.packageNames[0] || '',
          rule,
          evidenceSource: 'runtime-symbol',
          evidenceQuality: 'OBSERVED',
          directChainNames: [sym.name],
          directRoute: route,
          explicitCveAssertion: true,
        });
      }
      continue;
    }

    // 2. Match against curated + Go OSV vulnerable symbol catalog
    for (const rule of allRules) {
      const pkgOrModMatch = packageOrModuleMatchesRule(effPkg, effModule, rule);
      const symMatch =
        symbolNameMatchesRule(split.memberName, split.qualifiedSymbol, split.typeName, rule, rec.symbol) ||
        (rule.cveId === 'CVE-2021-44228' && /JndiLookup$/i.test(rec.symbol));
      if (!pkgOrModMatch || !symMatch) continue;

      const cveId = rule.cveId.toUpperCase();
      const lang: SourceLanguage =
        rule.ecosystem === 'maven'
          ? 'java'
          : rule.ecosystem === 'pypi'
            ? 'python'
            : rule.ecosystem === 'golang'
              ? 'go'
              : inferredLang;
      const { sym, route } = registerRuntimeEntry(rec, lang);
      const dedupKey = `${sym.id}|${cveId}`;
      if (hitDedup.has(dedupKey)) continue;
      hitDedup.add(dedupKey);

      vulnHits.push({
        cveId,
        aliases: [],
        callerSymbolId: sym.id,
        callerSymbolName: sym.name,
        callExpr: `${rec.symbol}() [runtime hitCount=${rec.hitCount}]`,
        filePath: sym.filePath,
        line: sym.line,
        moduleName: effModule || rule.importModules[0] || '',
        packageName: effPkg || rule.packageNames[0] || '',
        rule,
        evidenceSource: 'runtime-symbol',
        evidenceQuality: 'OBSERVED',
        directChainNames: [sym.name],
        directRoute: route,
      });
    }
  }

  return {
    format,
    workloadId: resolvedWlId,
    fullScopeCovered,
    symbolsObserved,
    routes,
    symbols: [...symbolsMap.values()],
    vulnHits,
    importedPackages,
  };
}

// ============================================================================
// D. Auto-Detector & Unified External Reachability Entry Point
// ============================================================================

const RUNTIME_KIND_SET = new Set([
  'runtime-symbol-trace',
  'jvm-loaded-classes',
  'ebpf-symbols',
  'pprof-symbols',
]);

/**
 * Deterministically detects whether an input file is an external compiler or runtime
 * reachability artifact (`'scip'`, `'govulncheck'`, `'runtime-symbol'`, or `null`).
 * Strictly non-colliding with K8s YAML, Terraform, CycloneDX/SPDX/Trivy/Grype/OSV SBOMs, and source files.
 */
export function isExternalReachabilityInput(
  filename: string,
  content: string
): ExternalReachabilityKind | null {
  const cleanName = normalizePath(filename).toLowerCase();
  const trimmed = (content ?? '').trim();

  // 1. Filename-based SCIP binary / JSON detection
  if (
    cleanName.endsWith('.scip') ||
    cleanName.endsWith('.scip.json') ||
    cleanName.endsWith('.scip.pb') ||
    cleanName.endsWith('.scip.b64') ||
    (cleanName.includes('scip') && /^base64:/i.test(trimmed))
  ) {
    return 'scip';
  }

  // 2. Filename-based govulncheck detection
  if (cleanName.includes('govulncheck') && /\.(?:json|ndjson|jsonl)$/i.test(cleanName)) {
    return 'govulncheck';
  }

  // 3. Content inspection for JSON / NDJSON inputs
  if (!trimmed || (!trimmed.startsWith('{') && !trimmed.startsWith('['))) {
    return null;
  }

  // Quick pre-checks before full JSON parsing
  if (
    /"scanner_name"\s*:\s*"govulncheck"/.test(trimmed) ||
    (/"finding"\s*:\s*\{/.test(trimmed) && /"osv"\s*:\s*"GO-/.test(trimmed) && /"trace"\s*:\s*\[/.test(trimmed)) ||
    (/"finding"\s*:\s*\{/.test(trimmed) && /"trace"\s*:\s*\[/.test(trimmed) && /"osv"\s*:/.test(trimmed))
  ) {
    return 'govulncheck';
  }

  // Try single JSON object inspection for SCIP JSON & runtime traces
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        // Shear canonical runtime symbol trace
        if (typeof parsed.kind === 'string' && RUNTIME_KIND_SET.has(parsed.kind)) {
          return 'runtime-symbol';
        }
        // Node / V8 Coverage JSON
        if (
          Array.isArray(parsed.result) &&
          parsed.result.length > 0 &&
          typeof parsed.result[0] === 'object' &&
          parsed.result[0] !== null &&
          'functions' in (parsed.result[0] as Record<string, unknown>) &&
          ('scriptId' in (parsed.result[0] as Record<string, unknown>) ||
            'url' in (parsed.result[0] as Record<string, unknown>))
        ) {
          return 'runtime-symbol';
        }
        // Python coverage.py / sys.settrace JSON
        if (
          Array.isArray(parsed.executed_symbols) ||
          Array.isArray(parsed.loaded_modules) ||
          (parsed.files &&
            typeof parsed.files === 'object' &&
            !Array.isArray(parsed.files) &&
            Object.values(parsed.files as Record<string, unknown>).some(
              (v) =>
                v &&
                typeof v === 'object' &&
                ('executed_lines' in (v as Record<string, unknown>) ||
                  'functions' in (v as Record<string, unknown>))
            ))
        ) {
          return 'runtime-symbol';
        }
        // SCIP JSON (`scip print --json`)
        if (
          Array.isArray(parsed.documents) &&
          (parsed.metadata !== undefined ||
            Array.isArray(parsed.external_symbols) ||
            Array.isArray(parsed.externalSymbols) ||
            parsed.documents.some(
              (d) =>
                d &&
                typeof d === 'object' &&
                ('relative_path' in (d as Record<string, unknown>) ||
                  'relativePath' in (d as Record<string, unknown>) ||
                  'occurrences' in (d as Record<string, unknown>))
            ))
        ) {
          return 'scip';
        }
        // Single-object govulncheck event
        if (parsed.finding && typeof parsed.finding === 'object' && 'trace' in (parsed.finding as Record<string, unknown>)) {
          return 'govulncheck';
        }
      }
    } catch {
      // Multi-object concatenated JSON (govulncheck -json) already matched regex above; double-check via splitter
      const objs = parseConcatenatedJsonObjects(trimmed);
      if (
        objs.some(
          (o) =>
            (o.finding && typeof o.finding === 'object' && 'trace' in (o.finding as Record<string, unknown>)) ||
            (o.config &&
              typeof o.config === 'object' &&
              (o.config as Record<string, unknown>).scanner_name === 'govulncheck')
        )
      ) {
        return 'govulncheck';
      }
    }
  }

  return null;
}

/**
 * Unified entry point parsing any mix of SCIP binary/JSON indexes, Go `govulncheck -json` streams,
 * and V8 / Python `coverage.py` / Shear runtime symbol traces into a merged Plane-B external
 * reachability bundle ready for fusion in `buildServiceCallGraph`.
 */
export function parseExternalReachabilityInputs(
  inputs: SourceInput[],
  workloadId: string,
  installedPackages?: NormalizedPackage[],
  osvAdvisories?: Array<Record<string, unknown>>
): ExternalReachabilityBundle {
  const sources = new Set<ReachabilityEvidenceSource>();
  const routes: RouteEntrySite[] = [];
  const symbolsMap = new Map<string, FunctionSymbolDef>();
  const callEdges: ExternalReachabilityBundle['callEdges'] = [];
  const vulnHits: ExternalVulnHit[] = [];
  const importedPackages = new Map<string, ReachabilityEvidenceSource>();
  const runtimeSymbolsObserved: RuntimeSymbolRecord[] = [];

  let scipSymbolsIndexed = 0;
  let govulncheckFindingsIndexed = 0;
  let runtimeSymbolsIndexed = 0;
  let fullScopeRuntimeCovered = false;

  // Build installed package lookup for enriching pkgId when available
  const pkgIdByNormName = new Map<string, string>();
  for (const pkg of installedPackages ?? []) {
    pkgIdByNormName.set(normalizePackageToken(pkg.name), pkg.id);
    pkgIdByNormName.set(pkg.name.toLowerCase(), pkg.id);
  }

  const enrichPkgId = (hit: ExternalVulnHit): ExternalVulnHit => {
    if (hit.pkgId || !hit.packageName) return hit;
    const found =
      pkgIdByNormName.get(hit.packageName.toLowerCase()) ??
      pkgIdByNormName.get(normalizePackageToken(hit.packageName));
    return found ? { ...hit, pkgId: found } : hit;
  };

  for (const inp of inputs) {
    if (!inp?.content) continue;
    const kind = isExternalReachabilityInput(inp.filename, inp.content);
    if (!kind) continue;

    if (kind === 'scip') {
      const res = parseScipIndex(inp.content, workloadId, osvAdvisories);
      if (res.documentsParsed > 0 || res.symbolsIndexed > 0 || res.vulnHits.length > 0) {
        sources.add('compiler-scip');
      }
      scipSymbolsIndexed += res.symbolsIndexed;
      for (const s of res.symbols) {
        const existing = symbolsMap.get(s.id);
        if (existing) {
          existing.isRouteHandler = existing.isRouteHandler || s.isRouteHandler;
        } else {
          symbolsMap.set(s.id, s);
        }
      }
      routes.push(...res.routes);
      for (const e of res.callEdges) {
        callEdges.push({ ...e, evidenceSource: 'compiler-scip' });
      }
      for (const h of res.vulnHits) {
        vulnHits.push(enrichPkgId(h));
      }
      for (const pkg of res.importedPackages) {
        if (!importedPackages.has(pkg)) importedPackages.set(pkg, 'compiler-scip');
      }
    } else if (kind === 'govulncheck') {
      const res = parseGovulncheckJson(inp.content, workloadId, osvAdvisories);
      if (res.findings.length > 0 || res.osvCount > 0) {
        sources.add('compiler-govulncheck');
      }
      govulncheckFindingsIndexed += res.findings.length;
      for (const s of res.symbols) {
        const existing = symbolsMap.get(s.id);
        if (existing) {
          existing.isRouteHandler = existing.isRouteHandler || s.isRouteHandler;
        } else {
          symbolsMap.set(s.id, s);
        }
      }
      routes.push(...res.routes);
      for (const e of res.callEdges) {
        callEdges.push({ ...e, evidenceSource: 'compiler-govulncheck' });
      }
      for (const h of res.vulnHits) {
        vulnHits.push(enrichPkgId(h));
      }
      for (const pkg of res.importedPackages) {
        if (!importedPackages.has(pkg)) importedPackages.set(pkg, 'compiler-govulncheck');
      }
    } else if (kind === 'runtime-symbol') {
      const res = parseRuntimeSymbolTrace(inp.content, workloadId, osvAdvisories);
      // Respect optional workloadId scoping if trace explicitly targets a different workload
      if (res.workloadId && res.workloadId !== workloadId && inp.content.includes('"workloadId"')) {
        continue;
      }
      if (res.symbolsObserved.length > 0 || res.fullScopeCovered || res.importedPackages.size > 0) {
        sources.add('runtime-symbol');
      }
      if (res.fullScopeCovered) fullScopeRuntimeCovered = true;
      runtimeSymbolsIndexed += res.symbolsObserved.length;
      runtimeSymbolsObserved.push(...res.symbolsObserved);
      for (const s of res.symbols) {
        const existing = symbolsMap.get(s.id);
        if (existing) {
          existing.isRouteHandler = existing.isRouteHandler || s.isRouteHandler;
        } else {
          symbolsMap.set(s.id, s);
        }
      }
      routes.push(...res.routes);
      for (const h of res.vulnHits) {
        vulnHits.push(enrichPkgId(h));
      }
      for (const pkg of res.importedPackages) {
        importedPackages.set(pkg, 'runtime-symbol');
      }
    }
  }

  return {
    workloadId,
    evidenceSourcesUsed: [...sources],
    scipSymbolsIndexed,
    govulncheckFindingsIndexed,
    runtimeSymbolsIndexed,
    fullScopeRuntimeCovered,
    routes,
    symbols: [...symbolsMap.values()],
    callEdges,
    vulnHits,
    importedPackages,
    runtimeSymbolsObserved,
  };
}
