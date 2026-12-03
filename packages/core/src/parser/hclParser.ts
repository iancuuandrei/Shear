import type { HclDiagnostic, HclEvaluationResult, HclResourceBlock } from '../model/types.js';

// ============================================================================
// Pure-TypeScript HCL2 Lexer, Parser & Multi-File Partial Evaluator
// (ZERO node:* imports — identical execution in Node CLI & Browser WASM)
// Conforms to HashiCorp HCL2 Native Syntax Spec (hclsyntax/spec.md).
// ============================================================================

export type HclTokenKind =
  | 'IDENT'
  | 'NUMBER'
  | 'STRING'
  | 'HEREDOC'
  | 'NEWLINE'
  | 'LBRACE'
  | 'RBRACE'
  | 'LBRACKET'
  | 'RBRACKET'
  | 'LPAREN'
  | 'RPAREN'
  | 'EQ'
  | 'COLON'
  | 'COMMA'
  | 'DOT'
  | 'ELLIPSIS'
  | 'FATARROW'
  | 'QUESTION'
  | 'BANG'
  | 'PLUS'
  | 'MINUS'
  | 'STAR'
  | 'SLASH'
  | 'PERCENT'
  | 'EQEQ'
  | 'NEQ'
  | 'LT'
  | 'LTE'
  | 'GT'
  | 'GTE'
  | 'AND'
  | 'OR'
  | 'EOF';

export interface HclToken {
  kind: HclTokenKind;
  value: string;
  line: number;
  col: number;
  /** True for strings/heredocs that may contain ${...} template interpolations. */
  isTemplate?: boolean;
}

export interface HclSpan {
  file: string;
  startLine: number;
  endLine: number;
}

export type HclExpr =
  | { kind: 'literal'; value: string | number | boolean | null; span: HclSpan }
  | { kind: 'template'; raw: string; span: HclSpan }
  | { kind: 'tuple'; items: HclExpr[]; span: HclSpan }
  | { kind: 'object'; entries: Array<{ key: string | HclExpr; value: HclExpr }>; span: HclSpan }
  | { kind: 'var'; name: string; span: HclSpan }
  | { kind: 'attr'; target: HclExpr; attr: string; span: HclSpan }
  | { kind: 'index'; target: HclExpr; index: HclExpr; span: HclSpan }
  | { kind: 'splat'; target: HclExpr; attr?: string; span: HclSpan }
  | { kind: 'call'; name: string; args: HclExpr[]; expandFinal?: boolean; span: HclSpan }
  | { kind: 'unary'; op: '!' | '-'; expr: HclExpr; span: HclSpan }
  | { kind: 'binary'; op: string; left: HclExpr; right: HclExpr; span: HclSpan }
  | { kind: 'conditional'; cond: HclExpr; trueExpr: HclExpr; falseExpr: HclExpr; span: HclSpan }
  | {
      kind: 'for';
      keyVar?: string;
      valVar: string;
      collection: HclExpr;
      keyExpr?: HclExpr;
      valExpr: HclExpr;
      condExpr?: HclExpr;
      isObject: boolean;
      grouping?: boolean;
      span: HclSpan;
    };

export interface HclRawBlock {
  type: string;
  labels: string[];
  attributes: Record<string, HclExpr>;
  blocks: HclRawBlock[];
  span: HclSpan;
}

export interface HclParsedFile {
  sourceFile: string;
  attributes: Record<string, HclExpr>;
  blocks: HclRawBlock[];
  diagnostics: HclDiagnostic[];
}

export interface HclWorkspaceOptions {
  /** Include statically disabled (count = 0 / empty for_each) blocks with disabled: true. Default false. */
  includeDisabled?: boolean;
  /** Maximum static count/for_each expansion instances per resource. Default 64. */
  maxExpansions?: number;
}

// ============================================================================
// 1. Lexer (`tokenizeHcl`)
// ============================================================================

function isIdentStart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isIdentPart(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95 ||
    c === 45 // HCL2 permits hyphens inside identifiers (e.g. `num-service-accounts`)
  );
}

function isDigit(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

function decodeQuotedEscape(src: string, idx: number): { ch: string; nextIdx: number } {
  const esc = src[idx];
  switch (esc) {
    case 'n':
      return { ch: '\n', nextIdx: idx + 1 };
    case 'r':
      return { ch: '\r', nextIdx: idx + 1 };
    case 't':
      return { ch: '\t', nextIdx: idx + 1 };
    case '"':
      return { ch: '"', nextIdx: idx + 1 };
    case '\\':
      return { ch: '\\', nextIdx: idx + 1 };
    case 'u': {
      const hex = src.slice(idx + 1, idx + 5);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        return { ch: String.fromCharCode(parseInt(hex, 16)), nextIdx: idx + 5 };
      }
      return { ch: 'u', nextIdx: idx + 1 };
    }
    case 'U': {
      const hex = src.slice(idx + 1, idx + 9);
      if (/^[0-9a-fA-F]{8}$/.test(hex)) {
        return { ch: String.fromCodePoint(parseInt(hex, 16)), nextIdx: idx + 9 };
      }
      return { ch: 'U', nextIdx: idx + 1 };
    }
    default:
      return { ch: esc ?? '', nextIdx: idx + 1 };
  }
}

/**
 * Strips the minimum common leading horizontal whitespace across all non-empty lines
 * per HCL2 indented heredoc (`<<-EOF`) specification.
 */
function dedentHeredoc(body: string): string {
  if (!body) return '';
  const lines = body.split('\n');
  let minIndent = Infinity;
  for (const line of lines) {
    if (line.trim().length === 0) continue;
    let indent = 0;
    while (indent < line.length && (line[indent] === ' ' || line[indent] === '\t')) {
      indent++;
    }
    if (indent < minIndent) minIndent = indent;
  }
  if (!Number.isFinite(minIndent) || minIndent === 0) return body;
  return lines.map((l) => (l.length >= minIndent ? l.slice(minIndent) : l.trimStart())).join('\n');
}

export function tokenizeHcl(
  content: string,
  sourceFile = '<inline>.tf'
): { tokens: HclToken[]; diagnostics: HclDiagnostic[] } {
  const tokens: HclToken[] = [];
  const diagnostics: HclDiagnostic[] = [];
  const len = content.length;
  let i = 0;
  let line = 1;
  let col = 1;

  // Strip UTF-8 BOM if present
  if (len > 0 && content.charCodeAt(0) === 0xfeff) {
    i = 1;
  }

  const pushTok = (kind: HclTokenKind, value: string, tLine: number, tCol: number, isTemplate?: boolean) => {
    tokens.push(isTemplate ? { kind, value, line: tLine, col: tCol, isTemplate } : { kind, value, line: tLine, col: tCol });
  };

  while (i < len) {
    const ch = content[i];

    // Spaces & tabs
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i++;
      col++;
      continue;
    }

    // Newline
    if (ch === '\n') {
      pushTok('NEWLINE', '\n', line, col);
      i++;
      line++;
      col = 1;
      continue;
    }

    // Line comment `#` or `//`
    if (ch === '#' || (ch === '/' && content[i + 1] === '/')) {
      while (i < len && content[i] !== '\n') {
        i++;
        col++;
      }
      continue;
    }

    // Block comment `/* ... */`
    if (ch === '/' && content[i + 1] === '*') {
      const startLine = line;
      i += 2;
      col += 2;
      let closed = false;
      while (i < len) {
        if (content[i] === '*' && content[i + 1] === '/') {
          i += 2;
          col += 2;
          closed = true;
          break;
        }
        if (content[i] === '\n') {
          line++;
          col = 1;
        } else {
          col++;
        }
        i++;
      }
      if (!closed) {
        diagnostics.push({
          severity: 'warning',
          message: 'Unterminated block comment',
          sourceFile,
          sourceLine: startLine,
        });
      }
      continue;
    }

    // Heredoc: `<<EOF` or `<<-EOF`
    if (ch === '<' && content[i + 1] === '<') {
      const startLine = line;
      const startCol = col;
      let j = i + 2;
      let indented = false;
      if (content[j] === '-') {
        indented = true;
        j++;
      }
      const delimStart = j;
      while (j < len && isIdentPart(content[j])) {
        j++;
      }
      const delim = content.slice(delimStart, j);
      // Verify trailing horizontal whitespace then newline
      let k = j;
      while (k < len && (content[k] === ' ' || content[k] === '\t' || content[k] === '\r')) {
        k++;
      }
      if (delim.length > 0 && (k >= len || content[k] === '\n')) {
        i = k < len ? k + 1 : k;
        line++;
        col = 1;
        const bodyLines: string[] = [];
        let foundEnd = false;
        while (i <= len) {
          const lineStart = i;
          while (i < len && content[i] !== '\n') {
            i++;
          }
          let rawLine = content.slice(lineStart, i);
          if (rawLine.endsWith('\r')) rawLine = rawLine.slice(0, -1);
          const checkLine = indented ? rawLine.trim() : rawLine;
          if (checkLine === delim) {
            foundEnd = true;
            if (i < len && content[i] === '\n') {
              i++;
              line++;
              col = 1;
            }
            break;
          }
          bodyLines.push(rawLine);
          if (i < len && content[i] === '\n') {
            i++;
            line++;
            col = 1;
          } else {
            break;
          }
        }
        if (!foundEnd) {
          diagnostics.push({
            severity: 'warning',
            message: `Unterminated heredoc <<${indented ? '-' : ''}${delim}`,
            sourceFile,
            sourceLine: startLine,
          });
        }
        let body = bodyLines.join('\n');
        if (indented) {
          body = dedentHeredoc(body);
        }
        const hasTemplate = body.includes('${') || body.includes('%{');
        pushTok('HEREDOC', body, startLine, startCol, hasTemplate);
        continue;
      }
    }

    // Quoted string `"..."` with nested `${...}` & `%{...}` brace-depth tracking
    if (ch === '"') {
      const startLine = line;
      const startCol = col;
      i++;
      col++;
      let out = '';
      let hasTemplate = false;
      let closed = false;

      while (i < len) {
        const c = content[i];
        if (c === '"') {
          i++;
          col++;
          closed = true;
          break;
        }
        if (c === '\\' && i + 1 < len) {
          const dec = decodeQuotedEscape(content, i + 1);
          out += dec.ch;
          col += dec.nextIdx - i;
          i = dec.nextIdx;
          continue;
        }
        // Escaped template markers `$${` or `%%{`
        if ((c === '$' && content[i + 1] === '$' && content[i + 2] === '{') || (c === '%' && content[i + 1] === '%' && content[i + 2] === '{')) {
          hasTemplate = true;
          out += content.slice(i, i + 3);
          i += 3;
          col += 3;
          continue;
        }
        // Template interpolation `${...}` or directive `%{...}`
        if ((c === '$' || c === '%') && content[i + 1] === '{') {
          hasTemplate = true;
          out += c + '{';
          i += 2;
          col += 2;
          let depth = 1;
          let inInnerStr = false;
          while (i < len && depth > 0) {
            const ic = content[i];
            if (inInnerStr) {
              if (ic === '\\' && i + 1 < len) {
                out += ic + content[i + 1];
                i += 2;
                col += 2;
                continue;
              }
              if (ic === '"') {
                inInnerStr = false;
              }
              out += ic;
              if (ic === '\n') {
                line++;
                col = 1;
              } else {
                col++;
              }
              i++;
              continue;
            }
            if (ic === '"') {
              inInnerStr = true;
              out += ic;
              i++;
              col++;
              continue;
            }
            if (ic === '{') depth++;
            else if (ic === '}') depth--;
            out += ic;
            if (ic === '\n') {
              line++;
              col = 1;
            } else {
              col++;
            }
            i++;
          }
          continue;
        }
        if (c === '\n') {
          line++;
          col = 1;
        } else {
          col++;
        }
        out += c;
        i++;
      }

      if (!closed) {
        diagnostics.push({
          severity: 'warning',
          message: 'Unterminated string literal',
          sourceFile,
          sourceLine: startLine,
        });
      }
      pushTok('STRING', out, startLine, startCol, hasTemplate);
      continue;
    }

    // Numbers
    if (isDigit(ch)) {
      const startLine = line;
      const startCol = col;
      let j = i;
      while (j < len && isDigit(content[j])) j++;
      if (j < len && content[j] === '.' && j + 1 < len && isDigit(content[j + 1])) {
        j++;
        while (j < len && isDigit(content[j])) j++;
      }
      if (j < len && (content[j] === 'e' || content[j] === 'E')) {
        let k = j + 1;
        if (k < len && (content[k] === '+' || content[k] === '-')) k++;
        if (k < len && isDigit(content[k])) {
          j = k;
          while (j < len && isDigit(content[j])) j++;
        }
      }
      const numStr = content.slice(i, j);
      col += j - i;
      i = j;
      pushTok('NUMBER', numStr, startLine, startCol);
      continue;
    }

    // Identifiers (allowing embedded hyphens per HCL2 spec)
    if (isIdentStart(ch)) {
      const startLine = line;
      const startCol = col;
      let j = i + 1;
      while (j < len && isIdentPart(content[j])) j++;
      const ident = content.slice(i, j);
      col += j - i;
      i = j;
      pushTok('IDENT', ident, startLine, startCol);
      continue;
    }

    // Multi-char operators & punctuation
    const startLine = line;
    const startCol = col;
    const two = content.slice(i, i + 2);
    const three = content.slice(i, i + 3);

    if (three === '...') {
      pushTok('ELLIPSIS', '...', startLine, startCol);
      i += 3;
      col += 3;
      continue;
    }
    if (two === '==') {
      pushTok('EQEQ', '==', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }
    if (two === '!=') {
      pushTok('NEQ', '!=', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }
    if (two === '<=') {
      pushTok('LTE', '<=', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }
    if (two === '>=') {
      pushTok('GTE', '>=', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }
    if (two === '&&') {
      pushTok('AND', '&&', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }
    if (two === '||') {
      pushTok('OR', '||', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }
    if (two === '=>') {
      pushTok('FATARROW', '=>', startLine, startCol);
      i += 2;
      col += 2;
      continue;
    }

    // Single-char operators & punctuation
    const singleMap: Record<string, HclTokenKind> = {
      '{': 'LBRACE',
      '}': 'RBRACE',
      '[': 'LBRACKET',
      ']': 'RBRACKET',
      '(': 'LPAREN',
      ')': 'RPAREN',
      '=': 'EQ',
      ':': 'COLON',
      ',': 'COMMA',
      '.': 'DOT',
      '?': 'QUESTION',
      '!': 'BANG',
      '+': 'PLUS',
      '-': 'MINUS',
      '*': 'STAR',
      '/': 'SLASH',
      '%': 'PERCENT',
      '<': 'LT',
      '>': 'GT',
    };

    const mapped = singleMap[ch];
    if (mapped) {
      pushTok(mapped, ch, startLine, startCol);
      i++;
      col++;
      continue;
    }

    // Unrecognized character: skip safely with warning
    diagnostics.push({
      severity: 'warning',
      message: `Unexpected character "${ch}" in HCL input`,
      sourceFile,
      sourceLine: startLine,
    });
    i++;
    col++;
  }

  pushTok('EOF', '', line, col);
  return { tokens, diagnostics };
}

// ============================================================================
// 2. Recursive-Descent Parser (`parseHcl`)
// ============================================================================

class HclParserImpl {
  private pos = 0;

  constructor(
    private readonly tokens: HclToken[],
    private readonly sourceFile: string,
    private readonly diagnostics: HclDiagnostic[]
  ) {}

  private peek(offset = 0): HclToken {
    const idx = this.pos + offset;
    return idx < this.tokens.length ? this.tokens[idx] : this.tokens[this.tokens.length - 1];
  }

  private next(): HclToken {
    const tok = this.peek();
    if (this.pos < this.tokens.length - 1) this.pos++;
    return tok;
  }

  private skipNewlines(): void {
    while (this.peek().kind === 'NEWLINE') {
      this.pos++;
    }
  }

  private peekNonNewline(offset = 0): HclToken {
    let idx = this.pos;
    let seen = 0;
    while (idx < this.tokens.length) {
      if (this.tokens[idx].kind !== 'NEWLINE') {
        if (seen === offset) return this.tokens[idx];
        seen++;
      }
      idx++;
    }
    return this.tokens[this.tokens.length - 1];
  }

  private makeSpan(startLine: number, endLine?: number): HclSpan {
    return {
      file: this.sourceFile,
      startLine,
      endLine: endLine ?? this.peek().line,
    };
  }

  parseFile(): HclParsedFile {
    const body = this.parseBody('EOF');
    return {
      sourceFile: this.sourceFile,
      attributes: body.attributes,
      blocks: body.blocks,
      diagnostics: this.diagnostics,
    };
  }

  parseBody(stopKind: 'EOF' | 'RBRACE'): {
    attributes: Record<string, HclExpr>;
    blocks: HclRawBlock[];
  } {
    const attributes: Record<string, HclExpr> = {};
    const blocks: HclRawBlock[] = [];

    while (true) {
      this.skipNewlines();
      const tok = this.peek();
      if (tok.kind === 'EOF' || tok.kind === stopKind) break;

      // Expect attribute or block starting with IDENT (or STRING for quoted attr keys in rare cases)
      if (tok.kind === 'IDENT' || tok.kind === 'STRING') {
        const startTok = this.next();
        const afterTok = this.peek();

        if (afterTok.kind === 'EQ') {
          this.next(); // consume '='
          const expr = this.parseExpr();
          attributes[startTok.value] = expr;
          // Consume optional trailing comma/newline
          if (this.peek().kind === 'COMMA') this.next();
          continue;
        }

        // Block: <type> (STRING | IDENT)* { <body> }
        const labels: string[] = [];
        while (this.peek().kind === 'STRING' || this.peek().kind === 'IDENT') {
          labels.push(this.next().value);
        }
        // Allow optional newline before `{`
        if (this.peek().kind === 'NEWLINE' && this.peekNonNewline().kind === 'LBRACE') {
          this.skipNewlines();
        }
        if (this.peek().kind === 'LBRACE') {
          this.next(); // consume '{'
          const inner = this.parseBody('RBRACE');
          const endLine = this.peek().line;
          if (this.peek().kind === 'RBRACE') {
            this.next();
          } else {
            this.diagnostics.push({
              severity: 'warning',
              message: `Expected '}' closing block "${startTok.value}"`,
              sourceFile: this.sourceFile,
              sourceLine: startTok.line,
            });
          }
          blocks.push({
            type: startTok.value,
            labels,
            attributes: inner.attributes,
            blocks: inner.blocks,
            span: this.makeSpan(startTok.line, endLine),
          });
          continue;
        }

        // Recovery: unexpected token after identifier
        this.diagnostics.push({
          severity: 'warning',
          message: `Unexpected token "${this.peek().value || this.peek().kind}" after "${startTok.value}"`,
          sourceFile: this.sourceFile,
          sourceLine: startTok.line,
        });
        while (
          this.peek().kind !== 'NEWLINE' &&
          this.peek().kind !== 'EOF' &&
          this.peek().kind !== stopKind
        ) {
          this.next();
        }
        continue;
      }

      // Unexpected token at body level: skip forward safely
      this.diagnostics.push({
        severity: 'warning',
        message: `Skipping unexpected token "${tok.value || tok.kind}" in block body`,
        sourceFile: this.sourceFile,
        sourceLine: tok.line,
      });
      this.next();
    }

    return { attributes, blocks };
  }

  parseExpr(): HclExpr {
    return this.parseConditional();
  }

  private parseConditional(): HclExpr {
    const cond = this.parseOr();
    if (this.peekNonNewline().kind === 'QUESTION') {
      this.skipNewlines();
      this.next(); // '?'
      this.skipNewlines();
      const trueExpr = this.parseExpr();
      this.skipNewlines();
      if (this.peek().kind === 'COLON') {
        this.next();
      }
      this.skipNewlines();
      const falseExpr = this.parseExpr();
      return {
        kind: 'conditional',
        cond,
        trueExpr,
        falseExpr,
        span: this.makeSpan(cond.span.startLine, falseExpr.span.endLine),
      };
    }
    return cond;
  }

  private parseOr(): HclExpr {
    let left = this.parseAnd();
    while (this.peek().kind === 'OR') {
      const op = this.next().value;
      this.skipNewlines();
      const right = this.parseAnd();
      left = { kind: 'binary', op, left, right, span: this.makeSpan(left.span.startLine, right.span.endLine) };
    }
    return left;
  }

  private parseAnd(): HclExpr {
    let left = this.parseEquality();
    while (this.peek().kind === 'AND') {
      const op = this.next().value;
      this.skipNewlines();
      const right = this.parseEquality();
      left = { kind: 'binary', op, left, right, span: this.makeSpan(left.span.startLine, right.span.endLine) };
    }
    return left;
  }

  private parseEquality(): HclExpr {
    let left = this.parseComparison();
    while (this.peek().kind === 'EQEQ' || this.peek().kind === 'NEQ') {
      const op = this.next().value;
      this.skipNewlines();
      const right = this.parseComparison();
      left = { kind: 'binary', op, left, right, span: this.makeSpan(left.span.startLine, right.span.endLine) };
    }
    return left;
  }

  private parseComparison(): HclExpr {
    let left = this.parseAdditive();
    while (
      this.peek().kind === 'LT' ||
      this.peek().kind === 'LTE' ||
      this.peek().kind === 'GT' ||
      this.peek().kind === 'GTE'
    ) {
      const op = this.next().value;
      this.skipNewlines();
      const right = this.parseAdditive();
      left = { kind: 'binary', op, left, right, span: this.makeSpan(left.span.startLine, right.span.endLine) };
    }
    return left;
  }

  private parseAdditive(): HclExpr {
    let left = this.parseMultiplicative();
    while (this.peek().kind === 'PLUS' || this.peek().kind === 'MINUS') {
      const op = this.next().value;
      this.skipNewlines();
      const right = this.parseMultiplicative();
      left = { kind: 'binary', op, left, right, span: this.makeSpan(left.span.startLine, right.span.endLine) };
    }
    return left;
  }

  private parseMultiplicative(): HclExpr {
    let left = this.parseUnary();
    while (
      this.peek().kind === 'STAR' ||
      this.peek().kind === 'SLASH' ||
      this.peek().kind === 'PERCENT'
    ) {
      const op = this.next().value;
      this.skipNewlines();
      const right = this.parseUnary();
      left = { kind: 'binary', op, left, right, span: this.makeSpan(left.span.startLine, right.span.endLine) };
    }
    return left;
  }

  private parseUnary(): HclExpr {
    if (this.peek().kind === 'BANG' || this.peek().kind === 'MINUS') {
      const tok = this.next();
      const expr = this.parseUnary();
      return {
        kind: 'unary',
        op: tok.kind === 'BANG' ? '!' : '-',
        expr,
        span: this.makeSpan(tok.line, expr.span.endLine),
      };
    }
    return this.parsePostfix();
  }

  private parsePostfix(): HclExpr {
    let expr = this.parsePrimary();

    while (true) {
      const tok = this.peek();
      if (tok.kind === 'DOT') {
        this.next();
        const attrTok = this.peek();
        if (attrTok.kind === 'STAR') {
          this.next();
          expr = { kind: 'splat', target: expr, span: this.makeSpan(expr.span.startLine, attrTok.line) };
        } else if (attrTok.kind === 'IDENT' || attrTok.kind === 'NUMBER') {
          this.next();
          expr = {
            kind: 'attr',
            target: expr,
            attr: attrTok.value,
            span: this.makeSpan(expr.span.startLine, attrTok.line),
          };
        } else {
          break;
        }
        continue;
      }

      if (tok.kind === 'LBRACKET') {
        this.next();
        this.skipNewlines();
        if (this.peek().kind === 'STAR') {
          this.next();
          this.skipNewlines();
          const closeTok = this.peek().kind === 'RBRACKET' ? this.next() : this.peek();
          expr = { kind: 'splat', target: expr, span: this.makeSpan(expr.span.startLine, closeTok.line) };
        } else {
          const idxExpr = this.parseExpr();
          this.skipNewlines();
          const closeTok = this.peek().kind === 'RBRACKET' ? this.next() : this.peek();
          expr = {
            kind: 'index',
            target: expr,
            index: idxExpr,
            span: this.makeSpan(expr.span.startLine, closeTok.line),
          };
        }
        continue;
      }

      break;
    }

    return expr;
  }

  private parsePrimary(): HclExpr {
    const tok = this.peek();

    if (tok.kind === 'STRING' || tok.kind === 'HEREDOC') {
      this.next();
      if (tok.isTemplate) {
        return { kind: 'template', raw: tok.value, span: this.makeSpan(tok.line, tok.line) };
      }
      return { kind: 'literal', value: tok.value, span: this.makeSpan(tok.line, tok.line) };
    }

    if (tok.kind === 'NUMBER') {
      this.next();
      return { kind: 'literal', value: Number(tok.value), span: this.makeSpan(tok.line, tok.line) };
    }

    if (tok.kind === 'IDENT') {
      if (tok.value === 'true' || (tok.value === 'True' && this.peek(1).kind !== 'DOT' && this.peek(1).kind !== 'LPAREN')) {
        this.next();
        return { kind: 'literal', value: true, span: this.makeSpan(tok.line, tok.line) };
      }
      if (tok.value === 'false' || (tok.value === 'False' && this.peek(1).kind !== 'DOT' && this.peek(1).kind !== 'LPAREN')) {
        this.next();
        return { kind: 'literal', value: false, span: this.makeSpan(tok.line, tok.line) };
      }
      if (tok.value === 'null') {
        this.next();
        return { kind: 'literal', value: null, span: this.makeSpan(tok.line, tok.line) };
      }

      this.next();
      // Function call: `ident(arg1, arg2, ...)` (supports provider-qualified `provider::func(...)` too)
      let fnName = tok.value;
      if (this.peek().kind === 'COLON' && this.peek(1).kind === 'COLON' && this.peek(2).kind === 'IDENT') {
        this.next();
        this.next();
        fnName = `${fnName}::${this.next().value}`;
      }
      if (this.peek().kind === 'LPAREN') {
        this.next(); // '('
        const args: HclExpr[] = [];
        let expandFinal = false;
        this.skipNewlines();
        while (this.peek().kind !== 'RPAREN' && this.peek().kind !== 'EOF') {
          args.push(this.parseExpr());
          this.skipNewlines();
          if (this.peek().kind === 'ELLIPSIS') {
            this.next();
            expandFinal = true;
            this.skipNewlines();
          }
          if (this.peek().kind === 'COMMA') {
            this.next();
            this.skipNewlines();
          } else {
            break;
          }
        }
        const closeTok = this.peek().kind === 'RPAREN' ? this.next() : this.peek();
        return {
          kind: 'call',
          name: fnName,
          args,
          expandFinal,
          span: this.makeSpan(tok.line, closeTok.line),
        };
      }
      return { kind: 'var', name: fnName, span: this.makeSpan(tok.line, tok.line) };
    }

    if (tok.kind === 'LPAREN') {
      this.next();
      this.skipNewlines();
      const inner = this.parseExpr();
      this.skipNewlines();
      if (this.peek().kind === 'RPAREN') this.next();
      return inner;
    }

    if (tok.kind === 'LBRACKET') {
      return this.parseTupleOrFor();
    }

    if (tok.kind === 'LBRACE') {
      return this.parseObjectOrFor();
    }

    // Fallback literal null on unexpected token
    this.next();
    return { kind: 'literal', value: null, span: this.makeSpan(tok.line, tok.line) };
  }

  private parseTupleOrFor(): HclExpr {
    const startTok = this.next(); // '['
    this.skipNewlines();

    // Tuple `for` expression: `[for k, v in coll : expr if cond]`
    if (this.peek().kind === 'IDENT' && this.peek().value === 'for') {
      return this.parseForExpr(startTok.line, false);
    }

    const items: HclExpr[] = [];
    while (this.peek().kind !== 'RBRACKET' && this.peek().kind !== 'EOF') {
      items.push(this.parseExpr());
      this.skipNewlines();
      if (this.peek().kind === 'COMMA') {
        this.next();
        this.skipNewlines();
      } else {
        break;
      }
    }
    const endTok = this.peek().kind === 'RBRACKET' ? this.next() : this.peek();
    return { kind: 'tuple', items, span: this.makeSpan(startTok.line, endTok.line) };
  }

  private parseObjectOrFor(): HclExpr {
    const startTok = this.next(); // '{'
    this.skipNewlines();

    // Object `for` expression: `{for k, v in coll : kExpr => vExpr... if cond}`
    if (
      this.peek().kind === 'IDENT' &&
      this.peek().value === 'for' &&
      this.peekNonNewline(1).kind === 'IDENT' &&
      this.peekNonNewline(1).value !== '='
    ) {
      const nextAfterFor = this.peek(1);
      if (nextAfterFor.kind !== 'EQ' && nextAfterFor.kind !== 'COLON') {
        return this.parseForExpr(startTok.line, true);
      }
    }

    const entries: Array<{ key: string | HclExpr; value: HclExpr }> = [];
    while (this.peek().kind !== 'RBRACE' && this.peek().kind !== 'EOF') {
      this.skipNewlines();
      if (this.peek().kind === 'RBRACE' || this.peek().kind === 'EOF') break;

      let key: string | HclExpr;
      const kTok = this.peek();
      if (kTok.kind === 'IDENT' && (this.peek(1).kind === 'EQ' || this.peek(1).kind === 'COLON')) {
        key = this.next().value;
      } else if (kTok.kind === 'STRING' && !kTok.isTemplate && (this.peek(1).kind === 'EQ' || this.peek(1).kind === 'COLON')) {
        key = this.next().value;
      } else {
        key = this.parseExpr();
      }

      if (this.peek().kind === 'EQ' || this.peek().kind === 'COLON') {
        this.next();
      }
      this.skipNewlines();
      const value = this.parseExpr();
      entries.push({ key, value });

      if (this.peek().kind === 'COMMA') {
        this.next();
      }
      this.skipNewlines();
    }

    const endTok = this.peek().kind === 'RBRACE' ? this.next() : this.peek();
    return { kind: 'object', entries, span: this.makeSpan(startTok.line, endTok.line) };
  }

  private parseForExpr(startLine: number, isObject: boolean): HclExpr {
    this.next(); // consume 'for'
    const firstVar = this.next().value;
    let keyVar: string | undefined;
    let valVar = firstVar;
    if (this.peek().kind === 'COMMA') {
      this.next();
      keyVar = firstVar;
      valVar = this.next().value;
    }
    if (this.peek().kind === 'IDENT' && this.peek().value === 'in') {
      this.next();
    }
    const collection = this.parseExpr();
    this.skipNewlines();
    if (this.peek().kind === 'COLON') this.next();
    this.skipNewlines();

    let keyExpr: HclExpr | undefined;
    let valExpr: HclExpr;
    let grouping = false;
    if (isObject) {
      keyExpr = this.parseExpr();
      this.skipNewlines();
      if (this.peek().kind === 'FATARROW') this.next();
      this.skipNewlines();
      valExpr = this.parseExpr();
      if (this.peek().kind === 'ELLIPSIS') {
        this.next();
        grouping = true;
      }
    } else {
      valExpr = this.parseExpr();
    }

    this.skipNewlines();
    let condExpr: HclExpr | undefined;
    if (this.peek().kind === 'IDENT' && this.peek().value === 'if') {
      this.next();
      this.skipNewlines();
      condExpr = this.parseExpr();
      this.skipNewlines();
    }

    const closeKind = isObject ? 'RBRACE' : 'RBRACKET';
    const endTok = this.peek().kind === closeKind ? this.next() : this.peek();

    return {
      kind: 'for',
      keyVar,
      valVar,
      collection,
      keyExpr,
      valExpr,
      condExpr,
      isObject,
      grouping,
      span: this.makeSpan(startLine, endTok.line),
    };
  }
}

export function parseHcl(content: string, filename = '<inline>.tf'): HclParsedFile {
  const { tokens, diagnostics } = tokenizeHcl(content, filename);
  const parser = new HclParserImpl(tokens, filename, diagnostics);
  return parser.parseFile();
}

function parseInlineHclExpr(exprSource: string, sourceFile: string, line: number): HclExpr {
  const { tokens, diagnostics } = tokenizeHcl(exprSource, sourceFile);
  // Shift line numbers for provenance
  for (const t of tokens) {
    t.line = line;
  }
  const parser = new HclParserImpl(tokens, sourceFile, diagnostics);
  return parser.parseExpr();
}

// ============================================================================
// 3. Pure-TS Base64 Helpers (Zero node:buffer dependency!)
// ============================================================================

const B64_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function pureBase64Encode(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += B64_ALPHA[(n >> 18) & 63];
    out += B64_ALPHA[(n >> 12) & 63];
    out += i + 1 < bytes.length ? B64_ALPHA[(n >> 6) & 63] : '=';
    out += i + 2 < bytes.length ? B64_ALPHA[n & 63] : '=';
  }
  return out;
}

function pureBase64Decode(input: string): string {
  const clean = input.replace(/[^A-Za-z0-9+/=]/g, '');
  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = B64_ALPHA.indexOf(clean[i]);
    const c1 = B64_ALPHA.indexOf(clean[i + 1]);
    const c2 = clean[i + 2] === '=' ? -1 : B64_ALPHA.indexOf(clean[i + 2]);
    const c3 = clean[i + 3] === '=' ? -1 : B64_ALPHA.indexOf(clean[i + 3]);
    if (c0 < 0 || c1 < 0) break;
    bytes.push((c0 << 2) | (c1 >> 4));
    if (c2 >= 0) bytes.push(((c1 & 15) << 4) | (c2 >> 2));
    if (c3 >= 0) bytes.push(((c2 & 3) << 6) | c3);
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

// ============================================================================
// 4. Multi-File Static Partial Evaluator (`evaluateHclWorkspace`)
// ============================================================================

interface EvalScope {
  variables: Record<string, unknown>;
  locals: Record<string, unknown>;
  /** Keyed by `${type}.${name}` for resources and `data.${type}.${name}` for data sources. */
  symbols: Map<string, Record<string, unknown>>;
  /** In-memory source file map for `file()` / `templatefile()`. */
  files: Map<string, string>;
  /** Local loop bindings (`each`, `count`, dynamic iterators, `for` variables). */
  bindings: Record<string, unknown>;
  /** Recursion depth guard. */
  depth: number;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function formatPrintf(fmt: string, args: unknown[]): string {
  let argIdx = 0;
  return fmt.replace(/%(%|[-+# 0]*\d*(?:\.\d+)?[sdfvq])/g, (match, spec: string) => {
    if (spec === '%') return '%';
    const val = args[argIdx++];
    const code = spec[spec.length - 1];
    if (code === 'd') return String(Math.trunc(Number(val ?? 0)));
    if (code === 'f') return String(Number(val ?? 0));
    if (code === 'q') return JSON.stringify(String(val ?? ''));
    return val === undefined || val === null ? '' : typeof val === 'object' ? JSON.stringify(val) : String(val);
  });
}

function evalTemplateString(raw: string, scope: EvalScope, sourceFile: string, line: number): unknown {
  // Fast path: check if the entire string is a single `${expr}` (HCL2 preserves non-string types!)
  const trimmed = raw;
  const parts: Array<{ isExpr: boolean; content: string }> = [];
  let i = 0;
  let literalBuf = '';

  while (i < trimmed.length) {
    const ch = trimmed[i];
    // Escaped `$${` or `%%{` -> literal `${` or `%{`
    if (ch === '$' && trimmed[i + 1] === '$' && trimmed[i + 2] === '{') {
      literalBuf += '${';
      i += 3;
      continue;
    }
    if (ch === '%' && trimmed[i + 1] === '%' && trimmed[i + 2] === '{') {
      literalBuf += '%{';
      i += 3;
      continue;
    }
    if ((ch === '$' || ch === '%') && trimmed[i + 1] === '{') {
      const isDirective = ch === '%';
      if (literalBuf.length > 0) {
        parts.push({ isExpr: false, content: literalBuf });
        literalBuf = '';
      }
      i += 2;
      let depth = 1;
      let inStr = false;
      const start = i;
      while (i < trimmed.length && depth > 0) {
        const ic = trimmed[i];
        if (inStr) {
          if (ic === '\\' && i + 1 < trimmed.length) {
            i += 2;
            continue;
          }
          if (ic === '"') inStr = false;
          i++;
          continue;
        }
        if (ic === '"') {
          inStr = true;
          i++;
          continue;
        }
        if (ic === '{') depth++;
        else if (ic === '}') depth--;
        if (depth > 0) i++;
      }
      const exprBody = trimmed.slice(start, i);
      if (i < trimmed.length && trimmed[i] === '}') i++;
      if (!isDirective) {
        parts.push({ isExpr: true, content: exprBody });
      }
      continue;
    }
    literalBuf += ch;
    i++;
  }
  if (literalBuf.length > 0) {
    parts.push({ isExpr: false, content: literalBuf });
  }

  // Single interpolation `${expr}` preserves exact evaluated type (number/bool/list/object)
  if (parts.length === 1 && parts[0].isExpr) {
    const innerExpr = parseInlineHclExpr(parts[0].content, sourceFile, line);
    return evalExpr(innerExpr, scope);
  }

  let out = '';
  for (const part of parts) {
    if (!part.isExpr) {
      out += part.content;
    } else {
      const innerExpr = parseInlineHclExpr(part.content, sourceFile, line);
      const val = evalExpr(innerExpr, scope);
      if (val === null || val === undefined) {
        out += '';
      } else if (typeof val === 'object') {
        out += JSON.stringify(val);
      } else {
        out += String(val);
      }
    }
  }
  return out;
}

function getSymbolicPath(expr: HclExpr): string[] | null {
  if (expr.kind === 'var') return [expr.name];
  if (expr.kind === 'attr') {
    const base = getSymbolicPath(expr.target);
    return base ? [...base, expr.attr] : null;
  }
  if (expr.kind === 'index') {
    const base = getSymbolicPath(expr.target);
    if (!base) return null;
    if (expr.index.kind === 'literal' && (typeof expr.index.value === 'number' || typeof expr.index.value === 'string')) {
      return [...base, String(expr.index.value)];
    }
    return [...base, '0'];
  }
  if (expr.kind === 'splat') {
    const base = getSymbolicPath(expr.target);
    return base ? [...base, '*'] : null;
  }
  return null;
}

function evalStdlibCall(name: string, rawArgs: HclExpr[], expandFinal: boolean, scope: EvalScope): unknown {
  const fn = name.includes('::') ? name.split('::').pop()! : name;

  // Special short-circuit / error-catching functions
  if (fn === 'try') {
    for (const a of rawArgs) {
      try {
        const v = evalExpr(a, scope);
        if (v !== null && v !== undefined && !(typeof v === 'string' && v.startsWith('${tfref:'))) {
          return v;
        }
      } catch {
        // continue to fallback
      }
    }
    return rawArgs.length > 0 ? evalExpr(rawArgs[rawArgs.length - 1], scope) : null;
  }
  if (fn === 'can') {
    if (rawArgs.length === 0) return false;
    try {
      const v = evalExpr(rawArgs[0], scope);
      return v !== undefined;
    } catch {
      return false;
    }
  }

  let args: unknown[] = rawArgs.map((a) => evalExpr(a, scope));
  if (expandFinal && args.length > 0 && Array.isArray(args[args.length - 1])) {
    const tail = args.pop() as unknown[];
    args = [...args, ...tail];
  }

  switch (fn) {
    case 'jsonencode':
      return JSON.stringify(args[0] ?? null);
    case 'jsondecode': {
      if (typeof args[0] === 'string') {
        try {
          return JSON.parse(args[0]);
        } catch {
          return {};
        }
      }
      return args[0] ?? {};
    }
    case 'concat': {
      const out: unknown[] = [];
      for (const a of args) {
        if (Array.isArray(a)) out.push(...a);
        else if (a !== undefined && a !== null) out.push(a);
      }
      return out;
    }
    case 'flatten': {
      const flat = (arr: unknown[]): unknown[] => {
        const res: unknown[] = [];
        for (const item of arr) {
          if (Array.isArray(item)) res.push(...flat(item));
          else res.push(item);
        }
        return res;
      };
      return Array.isArray(args[0]) ? flat(args[0]) : [];
    }
    case 'merge': {
      const out: Record<string, unknown> = {};
      for (const a of args) {
        if (isPlainObject(a)) {
          Object.assign(out, a);
        }
      }
      return out;
    }
    case 'format':
      return formatPrintf(String(args[0] ?? ''), args.slice(1));
    case 'formatlist': {
      const fmt = String(args[0] ?? '');
      const rest = args.slice(1);
      const listArg = rest.find((a) => Array.isArray(a)) as unknown[] | undefined;
      if (!listArg) return [formatPrintf(fmt, rest)];
      return listArg.map((_, idx) =>
        formatPrintf(
          fmt,
          rest.map((a) => (Array.isArray(a) ? a[idx] : a))
        )
      );
    }
    case 'lower':
      return String(args[0] ?? '').toLowerCase();
    case 'upper':
      return String(args[0] ?? '').toUpperCase();
    case 'trimspace':
      return String(args[0] ?? '').trim();
    case 'trimprefix': {
      const s = String(args[0] ?? '');
      const pre = String(args[1] ?? '');
      return pre && s.startsWith(pre) ? s.slice(pre.length) : s;
    }
    case 'trimsuffix': {
      const s = String(args[0] ?? '');
      const suf = String(args[1] ?? '');
      return suf && s.endsWith(suf) ? s.slice(0, s.length - suf.length) : s;
    }
    case 'trim': {
      const s = String(args[0] ?? '');
      const cut = String(args[1] ?? '');
      if (!cut) return s;
      const escaped = cut.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return s.replace(new RegExp(`^[${escaped}]+|[${escaped}]+$`, 'g'), '');
    }
    case 'replace': {
      const s = String(args[0] ?? '');
      const sub = String(args[1] ?? '');
      const rep = String(args[2] ?? '');
      if (sub.startsWith('/') && sub.endsWith('/') && sub.length > 2) {
        try {
          return s.replace(new RegExp(sub.slice(1, -1), 'g'), rep);
        } catch {
          return s;
        }
      }
      return sub ? s.split(sub).join(rep) : s;
    }
    case 'split': {
      const sep = String(args[0] ?? '');
      const s = String(args[1] ?? '');
      return s.split(sep);
    }
    case 'join': {
      const sep = String(args[0] ?? '');
      const lists = args.slice(1).flatMap((a) => (Array.isArray(a) ? a : [a]));
      return lists.map((v) => String(v ?? '')).join(sep);
    }
    case 'startswith':
      return String(args[0] ?? '').startsWith(String(args[1] ?? ''));
    case 'endswith':
      return String(args[0] ?? '').endsWith(String(args[1] ?? ''));
    case 'tolist':
    case 'toset':
      return Array.isArray(args[0])
        ? fn === 'toset'
          ? Array.from(new Set(args[0]))
          : [...args[0]]
        : args[0] !== undefined && args[0] !== null
          ? [args[0]]
          : [];
    case 'tomap':
      return isPlainObject(args[0]) ? { ...args[0] } : {};
    case 'tostring':
      return args[0] === null || args[0] === undefined ? '' : String(args[0]);
    case 'tonumber':
      return Number(args[0] ?? 0);
    case 'tobool':
      return args[0] === true || args[0] === 'true';
    case 'coalesce':
      for (const a of args) {
        if (a !== null && a !== undefined && a !== '') return a;
      }
      return null;
    case 'coalescelist':
      for (const a of args) {
        if (Array.isArray(a) && a.length > 0) return a;
      }
      return [];
    case 'length':
      if (Array.isArray(args[0]) || typeof args[0] === 'string') return args[0].length;
      if (isPlainObject(args[0])) return Object.keys(args[0]).length;
      return 0;
    case 'keys':
      return isPlainObject(args[0]) ? Object.keys(args[0]).sort() : [];
    case 'values':
      return isPlainObject(args[0]) ? Object.keys(args[0]).sort().map((k) => (args[0] as Record<string, unknown>)[k]) : [];
    case 'lookup': {
      const map = args[0];
      const key = String(args[1] ?? '');
      if (isPlainObject(map) && key in map) return map[key];
      return args.length >= 3 ? args[2] : null;
    }
    case 'element': {
      const list = Array.isArray(args[0]) ? args[0] : [];
      if (list.length === 0) return null;
      const idx = Math.trunc(Number(args[1] ?? 0)) % list.length;
      return list[idx < 0 ? idx + list.length : idx];
    }
    case 'contains': {
      const list = Array.isArray(args[0]) ? args[0] : [];
      return list.includes(args[1]);
    }
    case 'distinct':
      return Array.isArray(args[0]) ? Array.from(new Set(args[0])) : [];
    case 'compact':
      return Array.isArray(args[0]) ? args[0].filter((x) => x !== '' && x !== null && x !== undefined) : [];
    case 'zipmap': {
      const ks = Array.isArray(args[0]) ? args[0] : [];
      const vs = Array.isArray(args[1]) ? args[1] : [];
      const out: Record<string, unknown> = {};
      for (let i = 0; i < Math.min(ks.length, vs.length); i++) {
        out[String(ks[i])] = vs[i];
      }
      return out;
    }
    case 'one':
      return Array.isArray(args[0]) && args[0].length > 0 ? args[0][0] : null;
    case 'range': {
      let start = 0;
      let limit = 0;
      let step = 1;
      if (args.length === 1) {
        limit = Number(args[0] ?? 0);
      } else if (args.length === 2) {
        start = Number(args[0] ?? 0);
        limit = Number(args[1] ?? 0);
      } else if (args.length >= 3) {
        start = Number(args[0] ?? 0);
        limit = Number(args[1] ?? 0);
        step = Number(args[2] ?? 1) || 1;
      }
      const res: number[] = [];
      for (let n = start; step > 0 ? n < limit : n > limit; n += step) {
        res.push(n);
        if (res.length >= 256) break;
      }
      return res;
    }
    case 'base64encode':
      return pureBase64Encode(String(args[0] ?? ''));
    case 'base64decode':
      return pureBase64Decode(String(args[0] ?? ''));
    case 'file': {
      const path = String(args[0] ?? '').replace(/^\.\//, '');
      for (const [k, v] of scope.files.entries()) {
        if (k === path || k.endsWith(`/${path}`) || k.endsWith(`\\${path}`)) {
          return v;
        }
      }
      return `\${file:${path}}`;
    }
    case 'templatefile': {
      const path = String(args[0] ?? '').replace(/^\.\//, '');
      const vars = isPlainObject(args[1]) ? args[1] : {};
      for (const [k, v] of scope.files.entries()) {
        if (k === path || k.endsWith(`/${path}`) || k.endsWith(`\\${path}`)) {
          return evalTemplateString(
            v,
            { ...scope, bindings: { ...scope.bindings, ...vars }, depth: scope.depth + 1 },
            k,
            1
          );
        }
      }
      return `\${templatefile:${path}}`;
    }
    case 'timestamp':
      return '2026-01-01T00:00:00Z';
    case 'timeadd':
    case 'formatdate':
      return String(args[0] ?? '2026-01-01');
    default:
      return `\${fn:${fn}(${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(',')})}`;
  }
}

function resolveRefPath(segments: string[], scope: EvalScope): unknown {
  if (segments.length === 0) return null;
  const root = segments[0];

  // Local loop / iterator bindings (`each.key`, `each.value`, `count.index`, dynamic iterator, `for` var)
  if (root in scope.bindings) {
    let cur: unknown = scope.bindings[root];
    for (let i = 1; i < segments.length; i++) {
      if (isPlainObject(cur) && segments[i] in cur) {
        cur = cur[segments[i]];
      } else if (Array.isArray(cur) && /^\d+$/.test(segments[i])) {
        cur = cur[Number(segments[i])];
      } else {
        return `\${tfref:${segments.join('.')}}`;
      }
    }
    return cur;
  }

  // `var.<name>`
  if (root === 'var' && segments.length >= 2) {
    const varName = segments[1];
    if (varName in scope.variables) {
      let cur: unknown = scope.variables[varName];
      for (let i = 2; i < segments.length; i++) {
        if (isPlainObject(cur) && segments[i] in cur) cur = cur[segments[i]];
        else return `\${var.${segments.slice(1).join('.')}}`;
      }
      return cur;
    }
    return `\${var.${segments.slice(1).join('.')}}`;
  }

  // `local.<name>`
  if (root === 'local' && segments.length >= 2) {
    const localName = segments[1];
    if (localName in scope.locals) {
      let cur: unknown = scope.locals[localName];
      for (let i = 2; i < segments.length; i++) {
        if (isPlainObject(cur) && segments[i] in cur) cur = cur[segments[i]];
        else if (Array.isArray(cur) && /^\d+$/.test(segments[i])) cur = cur[Number(segments[i])];
        else return `\${local.${segments.slice(1).join('.')}}`;
      }
      return cur;
    }
    return `\${local.${segments.slice(1).join('.')}}`;
  }

  // `data.<type>.<name>.<attr...>`
  if (root === 'data' && segments.length >= 3) {
    const addr = `data.${segments[1]}.${segments[2]}`;
    const sym = scope.symbols.get(addr);
    if (sym) {
      let cur: unknown = sym;
      let idx = 3;
      // Skip numeric index `[0]` if symbol isn't an array
      if (idx < segments.length && /^\d+$/.test(segments[idx]) && !Array.isArray(cur)) {
        idx++;
      }
      for (; idx < segments.length; idx++) {
        const seg = segments[idx];
        if (seg === '*') continue;
        if (isPlainObject(cur) && seg in cur) {
          cur = cur[seg];
        } else if (Array.isArray(cur) && /^\d+$/.test(seg)) {
          cur = cur[Number(seg)];
        } else {
          return `\${tfref:${segments.join('.')}}`;
        }
      }
      return cur;
    }
    return `\${tfref:${segments.join('.')}}`;
  }

  // `<resource_type>.<name>.<attr...>`
  if (segments.length >= 2) {
    const addr = `${segments[0]}.${segments[1]}`;
    const sym = scope.symbols.get(addr);
    if (sym) {
      let cur: unknown = sym;
      let idx = 2;
      if (idx < segments.length && (/^\d+$/.test(segments[idx]) || segments[idx] === '*') && !Array.isArray(cur)) {
        idx++;
      }
      for (; idx < segments.length; idx++) {
        const seg = segments[idx];
        if (seg === '*') continue;
        if (isPlainObject(cur) && seg in cur) {
          cur = cur[seg];
        } else if (Array.isArray(cur) && /^\d+$/.test(seg)) {
          cur = cur[Number(seg)];
        } else {
          return `\${tfref:${segments.join('.')}}`;
        }
      }
      return cur;
    }
    return `\${tfref:${segments.join('.')}}`;
  }

  return `\${tfref:${segments.join('.')}}`;
}

function evalExpr(expr: HclExpr, scope: EvalScope): unknown {
  if (scope.depth > 24) return null;

  switch (expr.kind) {
    case 'literal':
      return expr.value;

    case 'template':
      return evalTemplateString(expr.raw, { ...scope, depth: scope.depth + 1 }, expr.span.file, expr.span.startLine);

    case 'tuple':
      return expr.items.map((item) => evalExpr(item, scope));

    case 'object': {
      const obj: Record<string, unknown> = {};
      for (const entry of expr.entries) {
        const k = typeof entry.key === 'string' ? entry.key : String(evalExpr(entry.key, scope) ?? '');
        obj[k] = evalExpr(entry.value, scope);
      }
      return obj;
    }

    case 'var':
      return resolveRefPath([expr.name], scope);

    case 'attr':
    case 'index':
    case 'splat': {
      // Check if it is a pure symbolic chain first (handles `aws_iam_role.foo.arn`, `data.google_iam_policy.x.policy_data`, etc.)
      const symPath = getSymbolicPath(expr);
      if (symPath) {
        return resolveRefPath(symPath, scope);
      }
      const targetVal = evalExpr(expr.target, scope);
      if (expr.kind === 'attr') {
        if (isPlainObject(targetVal) && expr.attr in targetVal) return targetVal[expr.attr];
        return null;
      }
      if (expr.kind === 'index') {
        const idxVal = evalExpr(expr.index, scope);
        if (Array.isArray(targetVal) && typeof idxVal === 'number') return targetVal[idxVal] ?? null;
        if (isPlainObject(targetVal) && idxVal !== null && idxVal !== undefined) {
          return targetVal[String(idxVal)] ?? null;
        }
        return null;
      }
      // Splat on evaluated array
      return Array.isArray(targetVal) ? targetVal : targetVal !== null && targetVal !== undefined ? [targetVal] : [];
    }

    case 'call':
      return evalStdlibCall(expr.name, expr.args, Boolean(expr.expandFinal), scope);

    case 'unary': {
      const v = evalExpr(expr.expr, scope);
      if (expr.op === '!') return !v;
      if (expr.op === '-') return -Number(v ?? 0);
      return v;
    }

    case 'binary': {
      const l = evalExpr(expr.left, scope);
      const r = evalExpr(expr.right, scope);
      switch (expr.op) {
        case '+':
          return Number(l) + Number(r);
        case '-':
          return Number(l) - Number(r);
        case '*':
          return Number(l) * Number(r);
        case '/':
          return Number(r) === 0 ? 0 : Number(l) / Number(r);
        case '%':
          return Number(r) === 0 ? 0 : Number(l) % Number(r);
        case '==':
          return l === r;
        case '!=':
          return l !== r;
        case '<':
          return Number(l) < Number(r);
        case '<=':
          return Number(l) <= Number(r);
        case '>':
          return Number(l) > Number(r);
        case '>=':
          return Number(l) >= Number(r);
        case '&&':
          return Boolean(l) && Boolean(r);
        case '||':
          return Boolean(l) || Boolean(r);
        default:
          return null;
      }
    }

    case 'conditional': {
      const c = evalExpr(expr.cond, scope);
      return c ? evalExpr(expr.trueExpr, scope) : evalExpr(expr.falseExpr, scope);
    }

    case 'for': {
      const coll = evalExpr(expr.collection, scope);
      const entries: Array<[unknown, unknown]> = [];
      if (Array.isArray(coll)) {
        coll.forEach((v, idx) => entries.push([idx, v]));
      } else if (isPlainObject(coll)) {
        for (const [k, v] of Object.entries(coll)) entries.push([k, v]);
      }

      if (expr.isObject) {
        const out: Record<string, unknown> = {};
        for (const [k, v] of entries) {
          const innerBindings = { ...scope.bindings, [expr.valVar]: v };
          if (expr.keyVar) innerBindings[expr.keyVar] = k;
          const childScope: EvalScope = { ...scope, bindings: innerBindings, depth: scope.depth + 1 };
          if (expr.condExpr && !evalExpr(expr.condExpr, childScope)) continue;
          const outKey = String(expr.keyExpr ? evalExpr(expr.keyExpr, childScope) : k);
          const outVal = evalExpr(expr.valExpr, childScope);
          if (expr.grouping) {
            const arr = (out[outKey] as unknown[] | undefined) ?? [];
            arr.push(outVal);
            out[outKey] = arr;
          } else {
            out[outKey] = outVal;
          }
        }
        return out;
      } else {
        const out: unknown[] = [];
        for (const [k, v] of entries) {
          const innerBindings = { ...scope.bindings, [expr.valVar]: v };
          if (expr.keyVar) innerBindings[expr.keyVar] = k;
          const childScope: EvalScope = { ...scope, bindings: innerBindings, depth: scope.depth + 1 };
          if (expr.condExpr && !evalExpr(expr.condExpr, childScope)) continue;
          out.push(evalExpr(expr.valExpr, childScope));
        }
        return out;
      }
    }
  }
}

function evalBlockBody(
  rawBlock: HclRawBlock,
  scope: EvalScope,
  maxExpansions: number
): { attributes: Record<string, unknown>; blocks: Record<string, Array<Record<string, unknown>>> } {
  const attributes: Record<string, unknown> = {};
  for (const [k, expr] of Object.entries(rawBlock.attributes)) {
    attributes[k] = evalExpr(expr, scope);
  }

  const blocks: Record<string, Array<Record<string, unknown>>> = {};

  const pushNestedBlock = (bType: string, evaluatedObj: Record<string, unknown>) => {
    const list = blocks[bType] ?? [];
    list.push(evaluatedObj);
    blocks[bType] = list;
  };

  for (const child of rawBlock.blocks) {
    if (child.type === 'dynamic' && child.labels.length >= 1) {
      const targetBlockType = child.labels[0];
      const iterName =
        child.attributes.iterator && child.attributes.iterator.kind === 'var'
          ? child.attributes.iterator.name
          : typeof (child.attributes.iterator ? evalExpr(child.attributes.iterator, scope) : undefined) === 'string'
            ? String(evalExpr(child.attributes.iterator!, scope))
            : targetBlockType;

      const forEachVal = child.attributes.for_each ? evalExpr(child.attributes.for_each, scope) : [];
      const contentBlock = child.blocks.find((b) => b.type === 'content');
      if (!contentBlock) continue;

      const items: Array<[unknown, unknown]> = [];
      if (Array.isArray(forEachVal)) {
        forEachVal.forEach((v, idx) => items.push([idx, v]));
      } else if (isPlainObject(forEachVal)) {
        for (const [k, v] of Object.entries(forEachVal)) items.push([k, v]);
      }

      let count = 0;
      for (const [k, v] of items) {
        if (count++ >= maxExpansions) break;
        const childScope: EvalScope = {
          ...scope,
          bindings: { ...scope.bindings, [iterName]: { key: k, value: v } },
          depth: scope.depth + 1,
        };
        const sub = evalBlockBody(contentBlock, childScope, maxExpansions);
        pushNestedBlock(targetBlockType, { ...sub.attributes, __blocks: sub.blocks });
      }
      continue;
    }

    const sub = evalBlockBody(child, scope, maxExpansions);
    const obj: Record<string, unknown> = { ...sub.attributes };
    if (child.labels.length > 0) {
      obj.__labels = child.labels;
    }
    if (Object.keys(sub.blocks).length > 0) {
      obj.__blocks = sub.blocks;
      // Also attach nested blocks directly by name for ergonomic access (e.g. `node_config.workload_metadata_config`)
      for (const [nbKey, nbArr] of Object.entries(sub.blocks)) {
        if (!(nbKey in obj)) {
          obj[nbKey] = nbArr;
        }
      }
    }
    pushNestedBlock(child.type, obj);
  }

  return { attributes, blocks };
}

/** Synthesize computed cloud attributes on a symbol entry so cross-resource references resolve deterministically. */
function buildResourceSymbolEntry(block: HclResourceBlock, label: string): Record<string, unknown> {
  const attrs = block.attributes;
  const sym: Record<string, unknown> = { ...attrs };
  const rType = block.resourceType;
  const prefix = block.blockType === 'data' ? `data.${rType}.${label}` : `${rType}.${label}`;

  if (rType === 'aws_iam_role') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.id = sym.id ?? name;
    sym.arn = sym.arn ?? `arn:aws:iam::000000000000:role/${name}`;
  } else if (rType === 'aws_iam_policy') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.arn = sym.arn ?? `arn:aws:iam::000000000000:policy/${name}`;
    sym.id = sym.id ?? sym.arn;
  } else if (rType === 'aws_iam_policy_document' && block.blockType === 'data') {
    const statements = (block.blocks.statement ?? []).map((st) => {
      const stObj: Record<string, unknown> = {
        Effect: typeof st.effect === 'string' ? st.effect : 'Allow',
      };
      if (st.sid) stObj.Sid = st.sid;
      if (st.actions) stObj.Action = st.actions;
      if (st.not_actions) stObj.NotAction = st.not_actions;
      if (st.resources) stObj.Resource = st.resources;
      if (st.not_resources) stObj.NotResource = st.not_resources;

      const nestedBlocks = isPlainObject(st.__blocks) ? (st.__blocks as Record<string, Array<Record<string, unknown>>>) : {};
      const principals = nestedBlocks.principals ?? [];
      if (principals.length > 0) {
        const pMap: Record<string, unknown> = {};
        for (const p of principals) {
          const pType = String(p.type ?? 'AWS');
          const ids = Array.isArray(p.identifiers) ? p.identifiers : p.identifiers ? [p.identifiers] : [];
          pMap[pType] = ids.length === 1 ? ids[0] : ids;
        }
        stObj.Principal = pMap;
      }

      const conditions = nestedBlocks.condition ?? [];
      if (conditions.length > 0) {
        const cMap: Record<string, Record<string, unknown>> = {};
        for (const c of conditions) {
          const test = String(c.test ?? 'StringEquals');
          const variable = String(c.variable ?? '');
          const vals = Array.isArray(c.values) ? c.values : c.values ? [c.values] : [];
          if (!cMap[test]) cMap[test] = {};
          cMap[test][variable] = vals.length === 1 ? vals[0] : vals;
        }
        stObj.Condition = cMap;
      }

      return stObj;
    });
    sym.json = JSON.stringify({ Version: '2012-10-17', Statement: statements });
  } else if (rType === 'google_service_account') {
    const accountId = typeof attrs.account_id === 'string' && attrs.account_id ? attrs.account_id : label;
    const project =
      typeof attrs.project === 'string' && attrs.project && !attrs.project.startsWith('${')
        ? attrs.project
        : 'gcp-project';
    const email = typeof attrs.email === 'string' && attrs.email ? attrs.email : `${accountId}@${project}.iam.gserviceaccount.com`;
    sym.account_id = accountId;
    sym.email = email;
    sym.member = `serviceAccount:${email}`;
    sym.name = `projects/${project}/serviceAccounts/${email}`;
    sym.id = sym.name;
  } else if (rType === 'google_project') {
    const projectId =
      typeof attrs.project_id === 'string' && attrs.project_id
        ? attrs.project_id
        : typeof attrs.name === 'string' && attrs.name
          ? attrs.name
          : label;
    sym.project_id = projectId;
    sym.number = attrs.number ?? '123456789012';
    sym.id = `projects/${projectId}`;
  } else if (rType === 'google_iam_policy' && block.blockType === 'data') {
    const bindings = (block.blocks.binding ?? []).map((b) => {
      const nestedBlocks = isPlainObject(b.__blocks) ? (b.__blocks as Record<string, Array<Record<string, unknown>>>) : {};
      const condBlock = (nestedBlocks.condition ?? [])[0];
      return {
        role: b.role,
        members: Array.isArray(b.members) ? b.members : [],
        ...(condBlock ? { condition: { expression: condBlock.expression, title: condBlock.title } } : {}),
      };
    });
    sym.policy_data = JSON.stringify({ bindings });
  } else if (rType === 'google_iam_workload_identity_pool') {
    const poolId =
      typeof attrs.workload_identity_pool_id === 'string' && attrs.workload_identity_pool_id
        ? attrs.workload_identity_pool_id
        : label;
    const project =
      typeof attrs.project === 'string' && attrs.project && !attrs.project.startsWith('${')
        ? attrs.project
        : '123456789012';
    sym.workload_identity_pool_id = poolId;
    sym.name = `projects/${project}/locations/global/workloadIdentityPools/${poolId}`;
    sym.id = sym.name;
  } else if (rType === 'google_project_iam_custom_role' || rType === 'google_organization_iam_custom_role') {
    const roleId = typeof attrs.role_id === 'string' && attrs.role_id ? attrs.role_id : label;
    const project =
      typeof attrs.project === 'string' && attrs.project && !attrs.project.startsWith('${')
        ? attrs.project
        : 'gcp-project';
    sym.role_id = roleId;
    sym.name = `projects/${project}/roles/${roleId}`;
    sym.id = sym.name;
  } else if (rType === 'google_storage_bucket') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.id = name;
  } else if (rType === 'google_secret_manager_secret') {
    const secretId = typeof attrs.secret_id === 'string' && attrs.secret_id ? attrs.secret_id : label;
    sym.secret_id = secretId;
    sym.id = `projects/gcp-project/secrets/${secretId}`;
    sym.name = sym.id;
  } else if (rType === 'google_bigquery_dataset') {
    const dsId = typeof attrs.dataset_id === 'string' && attrs.dataset_id ? attrs.dataset_id : label;
    sym.dataset_id = dsId;
    sym.id = dsId;
  } else if (rType === 'azurerm_user_assigned_identity') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.id = sym.id ?? `hcl:uami:${label}:id`;
    sym.principal_id = sym.principal_id ?? `hcl:uami:${label}:principal_id`;
    sym.client_id = sym.client_id ?? `hcl:uami:${label}:client_id`;
  } else if (rType === 'azurerm_kubernetes_cluster') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.id = sym.id ?? `/subscriptions/current/resourceGroups/${String(attrs.resource_group_name ?? 'rg')}/providers/Microsoft.ContainerService/managedClusters/${name}`;
    sym.oidc_issuer_url = sym.oidc_issuer_url ?? `https://eastus.oic.prod-aks.azure.com/00000000-0000-0000-0000-000000000000/${name}/`;
    sym.kubelet_identity = [{ object_id: `hcl:aks:${label}:kubelet_oid`, client_id: `hcl:aks:${label}:kubelet_cid` }];
    sym.identity = [{ principal_id: `hcl:aks:${label}:sys_pid` }];
  } else if (rType === 'azurerm_role_definition') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.role_definition_id = sym.role_definition_id ?? `hcl:azrole:${label}`;
    sym.role_definition_resource_id = sym.role_definition_resource_id ?? `hcl:azrole:${label}`;
    sym.id = sym.role_definition_resource_id;
  } else if (rType === 'azurerm_subscription') {
    const subId = typeof attrs.subscription_id === 'string' && attrs.subscription_id ? attrs.subscription_id : 'current';
    sym.id = `/subscriptions/${subId}`;
    sym.subscription_id = subId;
  } else if (rType === 'azurerm_resource_group') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.id = `/subscriptions/current/resourceGroups/${name}`;
  } else if (rType === 'azurerm_key_vault' || rType === 'azurerm_storage_account') {
    const name = typeof attrs.name === 'string' && attrs.name ? attrs.name : label;
    sym.name = name;
    sym.id = sym.id ?? `hcl:${rType}:${label}:${name}`;
  } else if (rType === 'azuread_application' || rType === 'azuread_service_principal' || rType === 'azuread_user') {
    const name =
      typeof attrs.display_name === 'string' && attrs.display_name
        ? attrs.display_name
        : typeof attrs.user_principal_name === 'string' && attrs.user_principal_name
          ? attrs.user_principal_name
          : label;
    sym.display_name = name;
    sym.object_id = sym.object_id ?? `hcl:${rType}:${label}:object_id`;
    sym.client_id = sym.client_id ?? `hcl:${rType}:${label}:client_id`;
    sym.application_id = sym.application_id ?? sym.client_id;
    sym.id = sym.id ?? `hcl:${rType}:${label}:id`;
  } else {
    if (!('id' in sym)) sym.id = typeof attrs.name === 'string' && attrs.name ? attrs.name : `hcl:${prefix}:id`;
    if (!('name' in sym)) sym.name = label;
  }

  return sym;
}

export function evaluateHclWorkspace(
  inputs: Array<{ filename: string; content: string }>,
  options?: HclWorkspaceOptions
): HclEvaluationResult {
  const start = performance.now();
  const includeDisabled = options?.includeDisabled ?? false;
  const maxExpansions = options?.maxExpansions ?? 64;

  const parsedFiles: HclParsedFile[] = [];
  const diagnostics: HclDiagnostic[] = [];
  const fileMap = new Map<string, string>();

  for (const inp of inputs) {
    fileMap.set(inp.filename, inp.content);
    const low = inp.filename.toLowerCase();
    // Parse .tf and .tfvars files (or inline inputs when no known non-HCL extension)
    if (
      low.endsWith('.tf') ||
      low.endsWith('.tfvars') ||
      low.endsWith('.hcl') ||
      (!low.endsWith('.yaml') && !low.endsWith('.yml') && !low.endsWith('.json'))
    ) {
      const parsed = parseHcl(inp.content, inp.filename);
      parsedFiles.push(parsed);
      diagnostics.push(...parsed.diagnostics);
    }
  }

  const variables: Record<string, unknown> = {};
  const locals: Record<string, unknown> = {};
  const symbols = new Map<string, Record<string, unknown>>();
  const baseScope: EvalScope = {
    variables,
    locals,
    symbols,
    files: fileMap,
    bindings: {},
    depth: 0,
  };

  // Pass 1: Collect variable defaults + .tfvars overrides
  for (const pf of parsedFiles) {
    if (pf.sourceFile.toLowerCase().endsWith('.tfvars')) {
      for (const [k, expr] of Object.entries(pf.attributes)) {
        variables[k] = evalExpr(expr, baseScope);
      }
      continue;
    }
    for (const blk of pf.blocks) {
      if (blk.type === 'variable' && blk.labels.length >= 1) {
        const varName = blk.labels[0];
        if (blk.attributes.default && !(varName in variables)) {
          variables[varName] = evalExpr(blk.attributes.default, baseScope);
        }
      }
    }
  }
  // Apply .tfvars overrides last so they win over variable defaults
  for (const pf of parsedFiles) {
    if (pf.sourceFile.toLowerCase().endsWith('.tfvars')) {
      for (const [k, expr] of Object.entries(pf.attributes)) {
        variables[k] = evalExpr(expr, baseScope);
      }
    }
  }

  // Pass 2: Evaluate `locals` across all files with multi-pass dependency resolution (up to 4 passes)
  const localExprs: Array<[string, HclExpr]> = [];
  for (const pf of parsedFiles) {
    for (const blk of pf.blocks) {
      if (blk.type === 'locals') {
        for (const [k, expr] of Object.entries(blk.attributes)) {
          localExprs.push([k, expr]);
        }
      }
    }
  }
  for (let pass = 0; pass < 4 && localExprs.length > 0; pass++) {
    for (const [k, expr] of localExprs) {
      locals[k] = evalExpr(expr, baseScope);
    }
  }

  // Pass 3: Expand `resource` & `data` blocks (2 passes so forward resource references resolve!)
  const rawResourceBlocks: Array<{ file: string; block: HclRawBlock }> = [];
  for (const pf of parsedFiles) {
    for (const blk of pf.blocks) {
      if ((blk.type === 'resource' || blk.type === 'data') && blk.labels.length >= 2) {
        rawResourceBlocks.push({ file: pf.sourceFile, block: blk });
      }
    }
  }

  // Pre-seed symbol table (Pass 3a) so forward references between resources resolve cleanly
  const expandRawBlocks = (): { resources: HclResourceBlock[]; dataSources: HclResourceBlock[] } => {
    const resources: HclResourceBlock[] = [];
    const dataSources: HclResourceBlock[] = [];

    for (const { file, block } of rawResourceBlocks) {
      const blockType = block.type as 'resource' | 'data';
      const resourceType = block.labels[0];
      const baseLabel = block.labels[1];
      const symKey = blockType === 'data' ? `data.${resourceType}.${baseLabel}` : `${resourceType}.${baseLabel}`;

      // Check `count`
      if ('count' in block.attributes) {
        const countVal = evalExpr(block.attributes.count, baseScope);
        const countNum = typeof countVal === 'boolean' ? (countVal ? 1 : 0) : Number(countVal);
        if (Number.isFinite(countNum) && countNum <= 0) {
          if (includeDisabled) {
            const evaled = evalBlockBody(block, baseScope, maxExpansions);
            const item: HclResourceBlock = {
              blockType,
              resourceType,
              name: baseLabel,
              attributes: evaled.attributes,
              blocks: evaled.blocks,
              sourceFile: file,
              sourceLine: block.span.startLine,
              disabled: true,
            };
            if (blockType === 'resource') resources.push(item);
            else dataSources.push(item);
          }
          continue;
        }
        const n = Number.isFinite(countNum) ? Math.min(Math.trunc(countNum), maxExpansions) : 1;
        for (let idx = 0; idx < n; idx++) {
          const iterScope: EvalScope = {
            ...baseScope,
            bindings: { count: { index: idx } },
            depth: 0,
          };
          const evaled = evalBlockBody(block, iterScope, maxExpansions);
          const instName = n === 1 ? baseLabel : `${baseLabel}[${idx}]`;
          const item: HclResourceBlock = {
            blockType,
            resourceType,
            name: instName,
            attributes: evaled.attributes,
            blocks: evaled.blocks,
            sourceFile: file,
            sourceLine: block.span.startLine,
          };
          const symEntry = buildResourceSymbolEntry(item, baseLabel);
          if (idx === 0) symbols.set(symKey, symEntry);
          symbols.set(`${symKey}[${idx}]`, symEntry);
          if (blockType === 'resource') resources.push(item);
          else dataSources.push(item);
        }
        continue;
      }

      // Check `for_each`
      if ('for_each' in block.attributes) {
        const feVal = evalExpr(block.attributes.for_each, baseScope);
        const entries: Array<[string, unknown]> = [];
        if (Array.isArray(feVal)) {
          feVal.forEach((v) => entries.push([String(v), v]));
        } else if (isPlainObject(feVal)) {
          for (const [k, v] of Object.entries(feVal)) entries.push([k, v]);
        }

        if (entries.length === 0) {
          // Empty static for_each -> disabled just like count = 0
          if (Array.isArray(feVal) || isPlainObject(feVal)) {
            if (includeDisabled) {
              const evaled = evalBlockBody(block, baseScope, maxExpansions);
              const item: HclResourceBlock = {
                blockType,
                resourceType,
                name: baseLabel,
                attributes: evaled.attributes,
                blocks: evaled.blocks,
                sourceFile: file,
                sourceLine: block.span.startLine,
                disabled: true,
              };
              if (blockType === 'resource') resources.push(item);
              else dataSources.push(item);
            }
            continue;
          }
          // Unresolved symbolic for_each -> evaluate once with symbolic each.key / each.value
          const iterScope: EvalScope = {
            ...baseScope,
            bindings: { each: { key: '${each.key}', value: '${each.value}' } },
            depth: 0,
          };
          const evaled = evalBlockBody(block, iterScope, maxExpansions);
          const item: HclResourceBlock = {
            blockType,
            resourceType,
            name: baseLabel,
            attributes: evaled.attributes,
            blocks: evaled.blocks,
            sourceFile: file,
            sourceLine: block.span.startLine,
          };
          symbols.set(symKey, buildResourceSymbolEntry(item, baseLabel));
          if (blockType === 'resource') resources.push(item);
          else dataSources.push(item);
          continue;
        }

        let count = 0;
        for (const [k, v] of entries) {
          if (count++ >= maxExpansions) break;
          const iterScope: EvalScope = {
            ...baseScope,
            bindings: { each: { key: k, value: v } },
            depth: 0,
          };
          const evaled = evalBlockBody(block, iterScope, maxExpansions);
          const instName = `${baseLabel}[${k}]`;
          const item: HclResourceBlock = {
            blockType,
            resourceType,
            name: instName,
            attributes: evaled.attributes,
            blocks: evaled.blocks,
            sourceFile: file,
            sourceLine: block.span.startLine,
          };
          const symEntry = buildResourceSymbolEntry(item, baseLabel);
          if (count === 1) symbols.set(symKey, symEntry);
          symbols.set(`${symKey}[${k}]`, symEntry);
          if (blockType === 'resource') resources.push(item);
          else dataSources.push(item);
        }
        continue;
      }

      // Standard single resource/data instance
      const evaled = evalBlockBody(block, baseScope, maxExpansions);
      const item: HclResourceBlock = {
        blockType,
        resourceType,
        name: baseLabel,
        attributes: evaled.attributes,
        blocks: evaled.blocks,
        sourceFile: file,
        sourceLine: block.span.startLine,
      };
      symbols.set(symKey, buildResourceSymbolEntry(item, baseLabel));
      if (blockType === 'resource') resources.push(item);
      else dataSources.push(item);
    }

    return { resources, dataSources };
  };

  // Pass 3a populates all resource/data symbols; Pass 3b re-evaluates with full cross-resource symbol resolution!
  expandRawBlocks();
  const { resources, dataSources } = expandRawBlocks();

  return {
    resources,
    dataSources,
    locals,
    variables,
    diagnostics,
    parseMs: Number((performance.now() - start).toFixed(2)),
  };
}
