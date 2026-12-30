import path from 'node:path';
import { parseFirebaseRules } from '../graph/firebase-rules-parser.ts';
import { PUBLIC_ENV_SECRET_RE, redactSecrets } from './redactor.ts';
import type { SecurityFinding, SeverityLevel, StackDomain, StrideCategory } from './types.ts';

export interface JsLocalImportEdge {
  importedIdentifiers: readonly string[];
  rawSpecifier: string;
  targetRelativePath?: string;
}

export interface JsModuleRecord {
  relativePath: string;
  redactedContent: string;
  redactedLines: readonly string[];
  localImports: JsLocalImportEdge[];
}

export interface RepoScanContext {
  jsModules: ReadonlyMap<string, JsModuleRecord>;
  publicHostingRewriteFunctions: ReadonlySet<string>;
  orphanDirectories: ReadonlySet<string>;
  rubySafeYamlDefault?: boolean;
}

export interface FileContext {
  relativePath: string;
  baseName: string;
  ext: string;
  redactedContent: string;
  redactedLines: readonly string[];
  redactedLineNumbers: readonly number[];
  skipSelfPatternDefinitions?: boolean;
  isShellScript?: boolean;
  repoContext?: RepoScanContext;
}

export interface StaticRuleMatch {
  line: number;
  snippet: string;
  severityOverride?: SeverityLevel;
  rootCauseOverride?: string;
  defensivePatchOverride?: string;
  orphanAsset?: boolean;
}

export interface StaticRule {
  ruleId: string;
  title: string;
  stack: StackDomain;
  severity: SeverityLevel;
  stride: StrideCategory;
  cwe: string;
  owaspAsvs: string;
  appliesTo: (ctx: FileContext) => boolean;
  evaluate: (ctx: FileContext) => StaticRuleMatch[];
  rootCause: string;
  defensivePatch: string;
  verificationHint: string;
}

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro']);
const PHP_EXTS = new Set(['.php', '.phtml', '.php8', '.inc']);

function isNonProductionOrTemplateFile(ctx: FileContext): boolean {
  const rel = ctx.relativePath;
  const base = ctx.baseName;
  if (
    /\.(?:example|sample|template|dist)$/i.test(base) ||
    base.startsWith('.env.example') ||
    base.startsWith('.env.sample') ||
    base.startsWith('.env.template')
  ) {
    return true;
  }
  if (
    ctx.ext === '.md' ||
    ctx.ext === '.mdx' ||
    ctx.ext === '.txt' ||
    ctx.ext === '.arb' ||
    /^(?:ai|docs)\//i.test(rel) ||
    /(?:^|\/)(?:l10n|locales|i18n|messages|translations)\//i.test(rel) ||
    /(?:i18n|missing|site)-keys\.mjs$/i.test(base)
  ) {
    return true;
  }
  if (
    /(?:^|\/)(?:test|tests|__tests__|__mocks__)\//i.test(rel) ||
    /\.(?:test|spec)\.[a-z0-9]+$/i.test(base) ||
    /(?:^test_|_test|_spec)\.(?:dart|go|py|rs|ts|js|mjs|cjs|exs|rb)$/i.test(base) ||
    /^test_[a-z0-9_]+\.[a-z0-9]+$/i.test(base) ||
    /(?:^|\/)config\/(?:dev|test)\.exs$/i.test(rel)
  ) {
    return true;
  }
  if (
    base === 'google-services.json' ||
    base === 'GoogleService-Info.plist' ||
    base === 'firebase_options.dart'
  ) {
    return true;
  }
  return false;
}

interface PhpTaintedVars {
  phpVars: Set<string>;
}

const PHP_UNTRUSTED_INPUT_RE =
  /(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"](?:QUERY_STRING|REQUEST_URI|PATH_INFO|HTTP_[^'"]+)['"]\s*\]|\$request->(?:input|query|post|get|all|route)\s*\()/;
const PHP_VAR_ASSIGN_RE = /^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);/;

function collectPhpTaintedVars(lines: readonly string[]): PhpTaintedVars {
  const phpVars = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;
    const assign = trimmed.match(PHP_VAR_ASSIGN_RE);
    if (!assign?.[1] || !assign[2]) continue;
    if (
      /\b(?:intval|floatval|escapeshellarg|escapeshellcmd|htmlspecialchars|htmlentities|esc_html|esc_attr)\s*\(|\(\s*int\s*\)/.test(
        assign[2],
      )
    ) {
      continue;
    }
    if (PHP_UNTRUSTED_INPUT_RE.test(assign[2])) {
      phpVars.add(assign[1]);
    }
  }
  return { phpVars };
}

function containsPhpTaint(line: string, phpVars: ReadonlySet<string>): boolean {
  if (PHP_UNTRUSTED_INPUT_RE.test(line)) return true;
  if (phpVars.size === 0) return false;
  for (const v of phpVars) {
    if (line.includes(v)) {
      const escaped = v.replace('$', '\\$');
      if (new RegExp(`${escaped}\\b`).test(line)) return true;
    }
  }
  return false;
}

function isCommentOrRegexDef(trimmedLine: string): boolean {
  return (
    trimmedLine.startsWith('//') ||
    trimmedLine.startsWith('*') ||
    trimmedLine.startsWith('/*') ||
    trimmedLine.startsWith('regex:') ||
    trimmedLine.startsWith('pattern:')
  );
}

function sanitizeBidiForSnippet(text: string): string {
  return text.replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, (ch) => {
    const hex = ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0');
    return `[U+${hex}]`;
  });
}

function sliceRedactedWindow(lines: readonly string[], zeroBasedIndex: number): string {
  const start = Math.max(0, zeroBasedIndex - 1);
  const end = Math.min(lines.length, zeroBasedIndex + 2);
  return sanitizeBidiForSnippet(lines.slice(start, end).join('\n'));
}

interface OneHopTaintedVars {
  sqlVars: Set<string>;
  cmdVars: Set<string>;
  urlVars: Set<string>;
}

const UNTRUSTED_INPUT_EXPR_RE =
  /\b(?:req\.(?:query|body|params|headers)\b|searchParams\.get\s*\(|request\.(?:args|form|values|json|query_params|GET|POST)\b|r\.URL\.Query\(\)\.Get\s*\(|process\.argv|Deno\.args)/;
const SQL_TEMPLATE_INIT_RE =
  /^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^`]*\$\{[^}]+\}/i;
const PY_GO_SQL_INIT_RE =
  /^\s*(?:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^'"]*\{[^}]+\}|([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*fmt\.Sprintf\s*\(\s*["'`]\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b)/i;
const CMD_TEMPLATE_INIT_RE =
  /^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*`[^`]*\$\{[^}]+\}[^`]*`/;
const URL_TAINT_INIT_RE =
  /^\s*(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:?=\s*([^;\r\n]+?);?\s*$/;

/**
 * Single-pass O(N) intra-procedural 1-hop taint collector identifying local SQL, shell-command,
 * and request-derived URL variables without building a full multi-file AST.
 */
function collectOneHopTaintedVars(lines: readonly string[]): OneHopTaintedVars {
  const sqlVars = new Set<string>();
  const cmdVars = new Set<string>();
  const urlVars = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || isCommentOrRegexDef(trimmed) || trimmed.startsWith('#')) continue;

    const sqlTpl = trimmed.match(SQL_TEMPLATE_INIT_RE);
    if (sqlTpl?.[1]) {
      sqlVars.add(sqlTpl[1]);
    }
    const pyGoSql = trimmed.match(PY_GO_SQL_INIT_RE);
    if (pyGoSql?.[1]) sqlVars.add(pyGoSql[1]);
    if (pyGoSql?.[2]) sqlVars.add(pyGoSql[2]);

    const cmdTpl = trimmed.match(CMD_TEMPLATE_INIT_RE);
    if (cmdTpl?.[1] && !/^(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*`(?:git|SELECT|INSERT|UPDATE|DELETE)\b/i.test(trimmed)) {
      if (UNTRUSTED_INPUT_EXPR_RE.test(trimmed) || !/^(?:const|let|var)\s+\w+\s*=\s*`\s*https?:/.test(trimmed)) {
        cmdVars.add(cmdTpl[1]);
      }
    }

    const urlMatch = trimmed.match(URL_TAINT_INIT_RE);
    if (urlMatch?.[1] && urlMatch[2] && UNTRUSTED_INPUT_EXPR_RE.test(urlMatch[2])) {
      urlVars.add(urlMatch[1]);
    }
  }
  return { sqlVars, cmdVars, urlVars };
}

function isSimpleCallWithVar(line: string, callRe: RegExp, vars: ReadonlySet<string>): boolean {
  if (vars.size === 0) return false;
  const m = line.match(callRe);
  const ident = m?.[1];
  return Boolean(ident && vars.has(ident));
}

type LinePredicateResult = boolean | Omit<StaticRuleMatch, 'line' | 'snippet'>;

function findMatchingLines(
  ctx: FileContext,
  matcher: (line: string, lineIndex: number, allLines: readonly string[]) => LinePredicateResult,
  maxPerFile = 3,
): StaticRuleMatch[] {
  const hits: StaticRuleMatch[] = [];
  for (let i = 0; i < ctx.redactedLines.length; i++) {
    const line = ctx.redactedLines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || isCommentOrRegexDef(trimmed)) continue;
    const outcome = matcher(line, i, ctx.redactedLines);
    if (!outcome) continue;
    hits.push({
      line: i + 1,
      snippet: sliceRedactedWindow(ctx.redactedLines, i),
      ...(typeof outcome === 'object' ? outcome : {}),
    });
    if (hits.length >= maxPerFile) break;
  }
  return hits;
}

const REGEX_ESCAPE_RE = /[.*+?^${}()|[\]\\]/g;
function escapeRegExp(literal: string): string {
  return literal.replace(REGEX_ESCAPE_RE, '\\$&');
}

function extractIdentifiersFromBinding(binding: string): string[] {
  const out = new Set<string>();
  const cleaned = binding.replace(/\/\*[\s\S]*?\*\//g, ' ');
  for (const part of cleaned.split(',')) {
    const parts = part.split(/\s*(?:\bas\b|:)\s*/);
    for (const piece of parts) {
      const matches = piece.match(/[A-Za-z_$][A-Za-z0-9_$]*/g);
      if (!matches) continue;
      for (const tok of matches) {
        if (tok !== 'type' && tok !== 'default') {
          out.add(tok);
        }
      }
    }
  }
  return Array.from(out);
}

/**
 * Extracts relative CommonJS (`require('./...')`) and ESM (`import ... from './...'`)
 * edges from a single JS/TS file for 1-to-2 hop verification without loading external packages.
 */
export function parseLocalJsImports(redactedContent: string): JsLocalImportEdge[] {
  if (
    !redactedContent.includes('import') &&
    !redactedContent.includes('require') &&
    !redactedContent.includes('export')
  ) {
    return [];
  }
  const stripped = redactedContent
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/^[ \t]*\/\/.*$/gm, '');
  const edges: JsLocalImportEdge[] = [];
  const seenKey = new Set<string>();

  const pushEdge = (rawSpecifier: string, ids: string[]): void => {
    if (!rawSpecifier.startsWith('./') && !rawSpecifier.startsWith('../')) return;
    const key = `${rawSpecifier}:${ids.join(',')}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    edges.push({ importedIdentifiers: ids, rawSpecifier });
  };

  const cjsRe =
    /(?:(?:const|let|var)\s+(\{[^}]{1,600}\}|[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*)?require\s*\(\s*['"](\.\.?\/[^'"]+)['"]\s*\)/g;
  for (const m of stripped.matchAll(cjsRe)) {
    pushEdge(m[2] ?? '', m[1] ? extractIdentifiersFromBinding(m[1]) : []);
  }

  const esmRe =
    /\bimport\s+(?:(\{[^}]{1,600}\}|[A-Za-z0-9_$*,\s{}]{1,240}?)\s+from\s+)?['"](\.\.?\/[^'"]+)['"]/g;
  for (const m of stripped.matchAll(esmRe)) {
    pushEdge(m[2] ?? '', m[1] ? extractIdentifiersFromBinding(m[1]) : []);
  }

  const reExportRe = /\bexport\s+(?:\*|\{[^}]{1,600}\})\s+from\s+['"](\.\.?\/[^'"]+)['"]/g;
  for (const m of stripped.matchAll(reExportRe)) {
    pushEdge(m[1] ?? '', []);
  }

  const dynImportRe = /\bimport\s*\(\s*['"](\.\.?\/[^'"]+)['"]\s*\)/g;
  for (const m of stripped.matchAll(dynImportRe)) {
    pushEdge(m[1] ?? '', []);
  }

  return edges;
}

const JS_TS_RESOLVE_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];

export function resolveRelativeModulePath(
  fromFilePath: string,
  specifier: string,
  knownPaths: ReadonlySet<string>,
): string | undefined {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return undefined;
  const fromDir = path.posix.dirname(fromFilePath);
  const rawJoined = fromDir === '.' ? specifier : `${fromDir}/${specifier}`;
  const normalized = path.posix.normalize(rawJoined);
  if (normalized.startsWith('../') || normalized === '..') return undefined;

  if (knownPaths.has(normalized)) return normalized;
  const extMatch = normalized.match(/(\.(?:m|c)?js)$/i);
  if (extMatch) {
    const stem = normalized.slice(0, -extMatch[1].length);
    for (const tsExt of ['.ts', '.tsx', '.mts', '.cts']) {
      if (knownPaths.has(`${stem}${tsExt}`)) return `${stem}${tsExt}`;
    }
  }
  for (const ext of JS_TS_RESOLVE_EXTS) {
    if (knownPaths.has(`${normalized}${ext}`)) return `${normalized}${ext}`;
  }
  for (const ext of JS_TS_RESOLVE_EXTS) {
    if (knownPaths.has(`${normalized}/index${ext}`)) return `${normalized}/index${ext}`;
  }
  return undefined;
}

function hasWholeIdentifier(haystack: string, identifier: string): boolean {
  if (!identifier) return false;
  return new RegExp(`(?<![A-Za-z0-9_$])${escapeRegExp(identifier)}(?![A-Za-z0-9_$])`).test(haystack);
}

function stripJsCommentsSimple(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^[ \t]*\/\/.*$/gm, '');
}

function extractBalancedSlice(
  lines: readonly string[],
  startLineIdx: number,
  startCol: number,
  openChar: '(' | '{',
  closeChar: ')' | '}',
  maxLines = 180,
): string {
  let depth = 0;
  let started = false;
  let quote: string | null = null;
  const out: string[] = [];
  const limit = Math.min(lines.length, startLineIdx + maxLines);
  for (let i = startLineIdx; i < limit; i++) {
    const line = lines[i] ?? '';
    const colStart = i === startLineIdx ? startCol : 0;
    out.push(i === startLineIdx ? line.slice(colStart) : line);
    for (let j = colStart; j < line.length; j++) {
      const ch = line[j] ?? '';
      if (quote) {
        if (ch === '\\') {
          j += 1;
          continue;
        }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '/' && line[j + 1] === '/') break;
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        continue;
      }
      if (ch === openChar) {
        depth += 1;
        started = true;
      } else if (ch === closeChar && started) {
        depth -= 1;
        if (depth <= 0) return out.join('\n');
      }
    }
  }
  return out.join('\n');
}

function extractLocalSymbolBody(lines: readonly string[], symbolName: string): string {
  const esc = escapeRegExp(symbolName);
  const fnRe = new RegExp(`(?:^|[;\\s])(?:async\\s+)?function\\s+${esc}\\s*\\(`);
  const varRe = new RegExp(`(?:(?:const|let|var)\\s+|exports\\.)${esc}\\s*=\\s*(?!onRequest\\b)`);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
    if (fnRe.test(line)) {
      for (let k = i; k < Math.min(lines.length, i + 8); k++) {
        const braceCol = (lines[k] ?? '').indexOf('{');
        if (braceCol >= 0) {
          return extractBalancedSlice(lines, k, braceCol, '{', '}', 200);
        }
      }
    } else if (varRe.test(line)) {
      const eqCol = line.indexOf('=');
      if (eqCol < 0) continue;
      const afterEq = line.slice(eqCol + 1);
      const arrowIdx = afterEq.indexOf('=>');
      if (arrowIdx >= 0) {
        const restCol = eqCol + 1 + arrowIdx + 2;
        for (let k = i; k < Math.min(lines.length, i + 6); k++) {
          const braceCol = (lines[k] ?? '').indexOf('{', k === i ? restCol : 0);
          if (braceCol >= 0) {
            return extractBalancedSlice(lines, k, braceCol, '{', '}', 200);
          }
          if ((lines[k] ?? '').includes(';')) break;
        }
      }
      const parenCol = line.indexOf('(', eqCol + 1);
      if (parenCol >= 0) {
        return line.slice(eqCol + 1) + '\n' + extractBalancedSlice(lines, i, parenCol, '(', ')', 40);
      }
      return lines.slice(i, Math.min(lines.length, i + 10)).join('\n');
    }
  }
  return '';
}

const AUTH_OR_APPCHECK_PROOF_RE =
  /\b(?:verifyIdToken|verifySessionCookie|enforceAppCheck\s*:\s*true|appCheck\s*\(\s*\)\s*\.\s*verifyToken|verifyAppCheck|X-Firebase-AppCheck|timingSafeEqual|createHmac|createVerify|crypto\.verify(?=\s*\()|constructEvent|verifyWebhook|verifyAndDecodeAppleJws|stripe-signature|svix-signature|wellKnown[A-Za-z0-9_]*|apple-app-site-association|assetlinks)\b/i;

const DB_OR_STORAGE_MUTATION_RE =
  /\b(?:collection|collectionGroup)\s*\([^)]*\)\s*\.\s*add\s*\(|\bdoc\s*\([^)]*\)\s*\.\s*(?:set|update|delete|create)\s*\(|\b(?:db|database|firestore)\s*\.\s*(?:runTransaction|batch)\s*\(|\b(?:tx|transaction|batch)\s*\.\s*(?:set|update|delete|create|commit)\s*\(|\b(?:bucket|storage)\b[\s\S]{0,80}?\.\s*(?:save|upload|delete|createWriteStream)\s*\(/i;

function extractImportedScopedText(
  mod: JsModuleRecord,
  importedIdentifiers: readonly string[],
): string {
  if (importedIdentifiers.length === 0) return mod.redactedContent;
  const parts: string[] = [];
  const seen = new Set<string>();
  const skip = new Set([
    'req', 'res', 'request', 'response', 'error', 'async', 'await', 'return',
    'const', 'let', 'var', 'function', 'if', 'else', 'try', 'catch', 'throw', 'new', 'true', 'false', 'null',
  ]);
  for (const id of importedIdentifiers) {
    if (seen.has(id)) continue;
    seen.add(id);
    const body = extractLocalSymbolBody(mod.redactedLines, id);
    if (body) parts.push(body);
  }
  if (parts.length === 0) return mod.redactedContent;
  const tokens = parts.join('\n').match(/\b[A-Za-z_$][A-Za-z0-9_$]{1,64}\b/g) ?? [];
  for (const tok of tokens) {
    if (skip.has(tok) || seen.has(tok)) continue;
    seen.add(tok);
    const body = extractLocalSymbolBody(mod.redactedLines, tok);
    if (body) parts.push(body);
  }
  return parts.join('\n');
}

function shouldPassOnRequest(
  ctx: FileContext,
  lineIdx: number,
  allLines: readonly string[],
): boolean {
  const headerSlice = allLines.slice(Math.max(0, lineIdx - 2), lineIdx + 1).join('\n');
  const exportMatch = headerSlice.match(
    /(?:exports\.|module\.exports\.|export\s+(?:const|let|var)\s+)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:[^;{]*\s)?onRequest\s*\(/,
  );
  const constMatch =
    exportMatch ??
    headerSlice.match(/(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*onRequest\s*\(/);
  const exportedName = constMatch?.[1];

  const col = (allLines[lineIdx] ?? '').indexOf('onRequest');
  const callSlice = extractBalancedSlice(allLines, lineIdx, Math.max(0, col), '(', ')', 160);

  // Hop 0: follow local helper functions/factories referenced in this onRequest call (2 sub-hops)
  const localBodyParts: string[] = [callSlice];
  const resolvedLocalSymbols = new Set<string>();
  const skipTokens = new Set([
    'onRequest', 'req', 'res', 'request', 'response', 'error', 'async', 'await', 'return',
    'const', 'let', 'var', 'function', 'if', 'else', 'try', 'catch', 'throw', 'new', 'true', 'false', 'null',
    exportedName ?? '',
  ]);
  for (let hop0 = 0; hop0 < 2; hop0++) {
    const combined = localBodyParts.join('\n');
    const tokens = combined.match(/\b[A-Za-z_$][A-Za-z0-9_$]{1,64}\b/g) ?? [];
    for (const tok of tokens) {
      if (skipTokens.has(tok) || resolvedLocalSymbols.has(tok)) continue;
      resolvedLocalSymbols.add(tok);
      const body = extractLocalSymbolBody(allLines, tok);
      if (body) localBodyParts.push(body);
    }
  }
  const localReachableText = localBodyParts.join('\n');

  // Hop 1 & Hop 2: follow local relative imports from jsModules strictly up to 2 hops
  const importedContents: string[] = [];
  const scopedImportedContents: string[] = [];
  const jsModules = ctx.repoContext?.jsModules;
  const selfRecord = jsModules?.get(ctx.relativePath);
  const onRequestCountInFile = (ctx.redactedContent.match(/\bonRequest\s*\(/g) ?? []).length;

  if (jsModules && selfRecord) {
    const visited = new Set<string>([ctx.relativePath]);
    const hop1Entries: Array<{ mod: JsModuleRecord; scopedText: string }> = [];
    for (const edge of selfRecord.localImports) {
      if (!edge.targetRelativePath || visited.has(edge.targetRelativePath)) continue;
      const usedDirectly = edge.importedIdentifiers.some((id) =>
        hasWholeIdentifier(localReachableText, id),
      );
      if (edge.importedIdentifiers.length > 0 && !usedDirectly) {
        continue;
      }
      if (edge.importedIdentifiers.length === 0 && !(onRequestCountInFile === 1 && selfRecord.localImports.length <= 6)) {
        continue;
      }
      const mod = jsModules.get(edge.targetRelativePath);
      if (mod) {
        visited.add(mod.relativePath);
        const scopedText = extractImportedScopedText(mod, edge.importedIdentifiers);
        hop1Entries.push({ mod, scopedText });
        importedContents.push(mod.redactedContent);
        scopedImportedContents.push(scopedText);
      }
    }
    for (const h1 of hop1Entries) {
      for (const edge2 of h1.mod.localImports) {
        if (!edge2.targetRelativePath || visited.has(edge2.targetRelativePath)) continue;
        if (
          edge2.importedIdentifiers.length > 0 &&
          !edge2.importedIdentifiers.some((id) => hasWholeIdentifier(h1.scopedText, id))
        ) {
          continue;
        }
        const mod2 = jsModules.get(edge2.targetRelativePath);
        if (mod2) {
          visited.add(mod2.relativePath);
          importedContents.push(mod2.redactedContent);
          scopedImportedContents.push(extractImportedScopedText(mod2, edge2.importedIdentifiers));
        }
      }
    }
  }

  const reachableText = stripJsCommentsSimple(
    [headerSlice, localReachableText, ...importedContents].join('\n'),
  );
  const mutationReachableText = stripJsCommentsSimple(
    [localReachableText, ...scopedImportedContents].join('\n'),
  );

  // 1. Auth, App Check, HMAC / timingSafeEqual / ECDSA crypto.verify, or .well-known
  if (AUTH_OR_APPCHECK_PROOF_RE.test(reachableText)) {
    return true;
  }

  // 2. Public GET/HEAD-only Firebase Hosting rewrite target or public CDN-cached catalog API
  const enforcesGetHeadOnly =
    /(?:req\.method|method)\s*!==\s*['"]GET['"]|\b405\b|methodNotAllowed|method-not-allowed/i.test(
      reachableText,
    );
  const hasDbOrStorageMutation = DB_OR_STORAGE_MUTATION_RE.test(mutationReachableText);
  if (enforcesGetHeadOnly && !hasDbOrStorageMutation) {
    const isPublicHostingTarget = Boolean(
      exportedName && ctx.repoContext?.publicHostingRewriteFunctions.has(exportedName),
    );
    const hasPublicCacheHeaders =
      /\b(?:s-maxage\s*=|stale-while-revalidate)\b/i.test(reachableText) ||
      (/\bCache-Control\b/i.test(reachableText) && /\bpublic\b/i.test(reachableText));
    const readsAuthCookies =
      /\b(?:req\.cookies|req\.headers\.cookie|req\.headers\.authorization|req\.get\s*\(\s*['"](?:cookie|authorization)['"]\s*\))/i.test(
        reachableText,
      );
    const touchesSensitiveUserCollections =
      /\bcollection\s*\(\s*['"](?:users|accounts|orders|payments|sessions|tokens|secrets|admin)['"]/i.test(
        reachableText,
      );
    if (
      isPublicHostingTarget ||
      (hasPublicCacheHeaders && !readsAuthCookies && !touchesSensitiveUserCollections)
    ) {
      return true;
    }
  }

  // 3. Retired / no-op stub endpoint: zero DB/Storage, zero Secrets, zero external HTTP/AI/exec calls
  const touchesDbOrStorage =
    /\b(?:firestore|getFirestore|collection|collectionGroup|doc|runTransaction|batch|getDatabase|getStorage|bucket)\s*\(|\bdb\./i.test(
      reachableText,
    );
  const touchesSecrets = /\bsecrets\s*:|defineSecret\s*\(|process\.env\.|secretmanager/i.test(
    reachableText,
  );
  const touchesExternalApi =
    /\b(?:fetch|axios|https?\.request|https?\.get|https?\.post|generativeModel|GoogleGenAI|vertex|openai|exec|execFile|spawn)\s*\(/i.test(
      reachableText,
    );
  if (!touchesDbOrStorage && !touchesSecrets && !touchesExternalApi) {
    return true;
  }

  return false;
}

const ESCAPER_FN_RE =
  /^(?:[A-Za-z_$][A-Za-z0-9_$]*\.)?(?:escapeHtml|escapeHTML|escHtml|htmlEscape|encodeHtml|sanitizeHtml|DOMPurify\.sanitize|sanitize)\s*\(/;
const STATIC_QUOTED_LITERAL_RE = /^(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')$/;
const SAFE_NUMBER_COERCION_RE = /^(?:Number|parseInt|parseFloat|Math\.(?:round|floor|ceil|max|min))\s*\(/;
const SAFE_DATE_FORMAT_RE =
  /^new\s+Date\s*\([^)]*\)\s*\.\s*(?:toLocale(?:Date|Time)?String|toISOString)\s*\(/;

function isSingleOuterCallMatching(expr: string, prefixRe: RegExp): boolean {
  const trimmed = expr.trim();
  const match = trimmed.match(prefixRe);
  if (!match) return false;
  const openIdx = trimmed.indexOf('(', Math.max(0, match[0].length - 1));
  if (openIdx < 0) return false;
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < trimmed.length; i++) {
    const ch = trimmed[i] ?? '';
    if (quote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i === trimmed.length - 1;
    }
  }
  return false;
}

function stripStatementSemicolonAndComment(text: string): string {
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? '';
    if (quote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '/' && text[i + 1] === '/') {
      return text.slice(0, i).trim().replace(/;+\s*$/, '').trim();
    }
    if (ch === ';') {
      return text.slice(0, i).trim();
    }
  }
  return text.trim().replace(/;+\s*$/, '').trim();
}

function extractTemplateLiteralInfo(
  rawRhs: string,
): { interpolations: string[]; trailingCode: string } | null {
  const trimmed = rawRhs.trimStart();
  if (!trimmed.startsWith('`')) return null;
  const interpolations: string[] = [];
  let i = 1;
  while (i < trimmed.length) {
    const ch = trimmed[i] ?? '';
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === '`') {
      const trailingCode = stripStatementSemicolonAndComment(trimmed.slice(i + 1));
      return { interpolations, trailingCode };
    }
    if (ch === '$' && trimmed[i + 1] === '{') {
      i += 2;
      const exprStart = i;
      let braceDepth = 1;
      let innerQuote: string | null = null;
      while (i < trimmed.length && braceDepth > 0) {
        const inner = trimmed[i] ?? '';
        if (innerQuote) {
          if (inner === '\\') {
            i += 2;
            continue;
          }
          if (inner === innerQuote) innerQuote = null;
          i += 1;
          continue;
        }
        if (inner === '"' || inner === "'" || inner === '`') {
          innerQuote = inner;
          i += 1;
          continue;
        }
        if (inner === '{') braceDepth += 1;
        else if (inner === '}') {
          braceDepth -= 1;
          if (braceDepth === 0) break;
        }
        i += 1;
      }
      if (braceDepth !== 0) return null;
      interpolations.push(trimmed.slice(exprStart, i).trim());
      i += 1;
      continue;
    }
    i += 1;
  }
  return null;
}

function isSimpleSafeLiteralRhs(rhs: string): boolean {
  const clean = stripStatementSemicolonAndComment(rhs);
  if (STATIC_QUOTED_LITERAL_RE.test(clean)) return true;
  if (/^\d+(?:\.\d+)?$/.test(clean) || /^(?:true|false)$/.test(clean)) return true;
  if (isSingleOuterCallMatching(clean, SAFE_NUMBER_COERCION_RE)) return true;
  if (isSingleOuterCallMatching(clean, SAFE_DATE_FORMAT_RE)) return true;
  return false;
}

function isSafeLocalConstant(
  expr: string,
  allLines: readonly string[],
  sinkLineIdx: number,
): boolean {
  const clean = expr.trim();
  if (!clean) return true;
  if (isSimpleSafeLiteralRhs(clean)) return true;
  if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(clean)) return false;

  const esc = escapeRegExp(clean);
  const start = Math.max(0, sinkLineIdx - 70);
  const declRe = new RegExp(`(?:const|let)\\s+${esc}\\s*=\\s*(.+)$`);
  const paramRe = new RegExp(`(?:function[^)]*\\b${esc}\\b|=>|\\{[^}]*\\b${esc}\\b[^}]*\\}\\s*=)`);
  const assignRe = new RegExp(`(?:^|[^.\\w$])${esc}\\s*([+\\-*/&|^]?=)(?!=)\\s*(.*)$`);

  let declIdx = -1;
  for (let i = sinkLineIdx - 1; i >= start; i--) {
    const l = allLines[i] ?? '';
    if (declRe.test(l)) {
      declIdx = i;
      break;
    }
  }
  if (declIdx < 0) return false;

  // Reject if a closer enclosing function parameter shadows or supplies this identifier
  for (let i = declIdx - 1; i >= Math.max(0, declIdx - 4); i--) {
    const l = allLines[i] ?? '';
    if (/\bfunction\b/.test(l) && new RegExp(`\\([^)]*\\b${esc}\\b[^)]*\\)`).test(l)) {
      return false;
    }
  }
  if (paramRe.test(allLines[declIdx] ?? '') && !declRe.test(allLines[declIdx] ?? '')) {
    return false;
  }

  for (let i = declIdx; i < sinkLineIdx; i++) {
    const l = (allLines[i] ?? '').trim();
    if (!l || l.startsWith('//')) continue;
    const am = l.match(assignRe);
    if (!am) continue;
    if (am[1] !== '=') return false;
    if (!isSimpleSafeLiteralRhs(am[2] ?? '')) return false;
  }
  return true;
}

function extractDomSinkRhs(allLines: readonly string[], lineIdx: number, afterEquals: string): string {
  const collected = [afterEquals];
  const initialTrimmed = afterEquals.trimStart();
  const limit = Math.min(allLines.length, lineIdx + 35);
  if (initialTrimmed.startsWith('`') && !extractTemplateLiteralInfo(afterEquals)) {
    for (let i = lineIdx + 1; i < limit; i++) {
      collected.push(allLines[i] ?? '');
      if (extractTemplateLiteralInfo(collected.join('\n'))) break;
    }
  } else if (initialTrimmed === '' || /\($/.test(initialTrimmed)) {
    for (let i = lineIdx + 1; i < limit; i++) {
      collected.push(allLines[i] ?? '');
      const joined = collected.join('\n');
      if (joined.trimStart().startsWith('`')) {
        if (extractTemplateLiteralInfo(joined)) break;
      } else if (joined.includes(';')) {
        break;
      }
    }
  }
  return collected.join('\n');
}

function classifyDomSinkLine(
  line: string,
  idx: number,
  allLines: readonly string[],
): LinePredicateResult {
  if (/\bdangerouslySetInnerHTML\s*=\s*\{/.test(line)) {
    const win = allLines.slice(Math.max(0, idx - 6), Math.min(allLines.length, idx + 6)).join('\n');
    if (/\b(?:application\/ld\+json|jsonLdString|JSON\.stringify)\b/.test(win)) {
      return false;
    }
    if (/\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|sanitize)\s*\(/.test(line)) {
      return {
        severityOverride: 'low',
        rootCauseOverride:
          'サニタイズ関数を経由していますが、dangerouslySetInnerHTML の利用箇所として継続監視対象（Low）に分類しました。',
      };
    }
    return true;
  }

  if (/\bdocument\.write\s*\(/.test(line)) {
    return true;
  }

  if (/\bv-html\s*=\s*["']/.test(line)) {
    if (/\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|sanitize)\s*\(/.test(line)) {
      return {
        severityOverride: 'low',
        rootCauseOverride:
          'サニタイズ関数を経由していますが、Vue v-html ディレクティブの継続監視対象（Low）に分類しました。',
      };
    }
    return true;
  }

  const svelteHtmlMatch = line.match(/\{@html\s+([^}]+)\}/);
  if (svelteHtmlMatch) {
    const exprText = svelteHtmlMatch[1] ?? '';
    if (/\b(?:application\/ld\+json|jsonLdString|JSON\.stringify)\b/.test(exprText)) {
      return false;
    }
    if (/\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|sanitize)\s*\(/.test(exprText)) {
      return {
        severityOverride: 'low',
        rootCauseOverride:
          'サニタイズ関数を経由していますが、Svelte {@html} の利用箇所として継続監視対象（Low）に分類しました。',
      };
    }
    return true;
  }

  const astroHtmlMatch = line.match(/\bset:html\s*=\s*\{([^}]+)\}/);
  if (astroHtmlMatch) {
    const exprText = astroHtmlMatch[1] ?? '';
    if (/\b(?:application\/ld\+json|jsonLdString|JSON\.stringify)\b/.test(exprText)) {
      return false;
    }
    if (/\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|sanitize)\s*\(/.test(exprText)) {
      return {
        severityOverride: 'low',
        rootCauseOverride:
          'サニタイズ関数を経由していますが、Astro set:html の利用箇所として継続監視対象（Low）に分類しました。',
      };
    }
    return true;
  }

  if (/\[innerHTML\]\s*=\s*["']/.test(line) || /\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(/.test(line)) {
    return true;
  }

  if (
    /\.\s*(?:insertAdjacentHTML|createContextualFragment)\s*\(/.test(line) ||
    /(?:\$|jQuery)\s*\([^)]+\)\s*\.\s*html\s*\(\s*(?!['"]\s*['"]\s*\))[^)]+\)/.test(line)
  ) {
    return true;
  }

  const assignMatch = line.match(/\.(?:innerHTML|outerHTML)\s*\+?=\s*(.*)$/);
  if (!assignMatch) return false;

  const rhs = extractDomSinkRhs(allLines, idx, assignMatch[1] ?? '');
  if (/\[REDACTED_|<script\b|\bon[a-z]+\s*=|javascript:/i.test(rhs)) {
    return true;
  }

  const expr = stripStatementSemicolonAndComment(rhs);
  if (!expr) return true;
  if (STATIC_QUOTED_LITERAL_RE.test(expr)) {
    return false;
  }

  const tpl = extractTemplateLiteralInfo(rhs);
  if (tpl) {
    if (tpl.trailingCode !== '') return true;
    if (tpl.interpolations.length === 0) return false;
    let sawEscaper = false;
    for (const interp of tpl.interpolations) {
      if (isSingleOuterCallMatching(interp, ESCAPER_FN_RE)) {
        sawEscaper = true;
        continue;
      }
      if (isSafeLocalConstant(interp, allLines, idx)) {
        continue;
      }
      return true;
    }
    if (!sawEscaper) return false;
    return {
      severityOverride: 'low',
      rootCauseOverride:
        'すべての動的補間式が escapeHtml / sanitize 系関数またはローカル定数を通過しているため危険度は Low です（より堅牢にするには textContent / createElement 構築を推奨）。',
    };
  }

  if (isSingleOuterCallMatching(expr, ESCAPER_FN_RE)) {
    return {
      severityOverride: 'low',
      rootCauseOverride:
        '出力は escapeHtml / sanitize 系関数を経由しているため High ではなく Low に分離しました（Trusted Types 準拠には textContent / createElement を推奨）。',
    };
  }

  return true;
}

export const STATIC_RULES: readonly StaticRule[] = [
  // =========================================================================
  // 1. TypeScript / Next.js / Node.js (ts-web-api)
  // =========================================================================
  {
    ruleId: 'LNG-TS-001',
    title: '未サニタイズ DOM シンクへの直接代入（DOM XSS 露出）',
    stack: 'ts-web-api',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-79',
    owaspAsvs: 'V5.3.3 Output Encoding & Trusted Types',
    appliesTo: (ctx) =>
      (JS_TS_EXTS.has(ctx.ext) || ctx.ext === '.html') &&
      !/(?:^|\/)(?:pitch_deck\.html|pitch-figma\.html|public\/pitch\/|public\/(?:[a-z]{2}\/)?arc\/aegis\/map\/)/i.test(
        ctx.relativePath,
      ),
    evaluate: (ctx) => findMatchingLines(ctx, classifyDomSinkLine),
    rootCause:
      '信頼境界外の文字列が HTML パーサシンク（innerHTML / dangerouslySetInnerHTML / document.write）へ直接渡されると、任意の Script 実行（DOM-based XSS）が成立する構造になっています。',
    defensivePatch: `// 防御パッチ: textContent または Sanitizer API + CSP Trusted Types を強制
element.textContent = untrustedInput;

// サーバーレスポンスヘッダで Trusted Types と Nonce CSP を強制:
// Content-Security-Policy: script-src 'nonce-<RANDOM>' 'strict-dynamic'; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script';`,
    verificationHint:
      '静的 grep で innerHTML / dangerouslySetInnerHTML が 0 件であること、およびレスポンスヘッダに require-trusted-types-for が含まれることを確認。',
  },
  {
    ruleId: 'LNG-TS-002',
    title: '動的コード評価またはシェル補間実行（コマンド・コード注入露出）',
    stack: 'ts-web-api',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-78',
    owaspAsvs: 'V5.3.8 OS Command & Dynamic Execution Prevention',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const isLocalRepoScript = /(?:^|\/)scripts\/[A-Za-z0-9_.-]+\.(?:mjs|cjs|js|ts)$/.test(
        ctx.relativePath,
      );
      const { cmdVars } = collectOneHopTaintedVars(ctx.redactedLines);
      return findMatchingLines(
        ctx,
        (line) =>
          /(?:^|[^\w.])eval\s*\(/.test(line) ||
          /\bnew\s+Function\s*\(/.test(line) ||
          /\bvm\.(?:runInNewContext|runInContext|runInThisContext)\s*\(\s*(?!['"`][^'"`]*['"`]\s*[,)])/.test(line) ||
          /\b(?:Bun\.spawn|Bun\.spawnSync|new\s+Deno\.Command)\s*\([^)]*['"](?:-c|\/c)['"][^)]*`[^`]*\$\{/.test(line) ||
          (/\bBun\.\$`[^`]*\$\{/.test(line) &&
            (UNTRUSTED_INPUT_EXPR_RE.test(line) ||
              Array.from(cmdVars).some((v) => line.includes(`\${${v}`)))) ||
          (/\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{/.test(line) &&
            !(isLocalRepoScript && /\bexecSync\s*\(\s*`git\s+/.test(line))) ||
          (!isLocalRepoScript && isSimpleCallWithVar(line, /\b(?:exec|execSync)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[,)]/, cmdVars)),
      );
    },
    rootCause:
      'eval / new Function またはテンプレート文字列を用いた exec() はシェルメタ文字を解釈するため、入力値次第でサーバー権限での任意コマンド実行に至る危険があります。',
    defensivePatch: `// 防御パッチ: シェルを介さない execFile と固定引数配列 + Zod 厳格検証を使用
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);

const safeArg = z.string().regex(/^[a-zA-Z0-9._-]+$/).parse(inputArg);
await execFileAsync('/usr/bin/git', ['status', '--', safeArg], { shell: false, timeout: 5000 });`,
    verificationHint: 'eval / new Function / 文字列補間付き exec を排除し、shell: false の execFile のみに統一されていることをテストで検証。',
  },
  {
    ruleId: 'LNG-TS-003',
    title: 'ワイルドカード CORS 許可構成（クロスオリジン情報読取リスク）',
    stack: 'ts-web-api',
    severity: 'high',
    stride: 'Information Disclosure',
    cwe: 'CWE-942',
    owaspAsvs: 'V14.5.3 Cross-Origin Resource Sharing',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext) || ctx.baseName.startsWith('next.config'),
    evaluate: (ctx) => {
      const fullNonComment = stripJsCommentsSimple(ctx.redactedContent);
      const isFileGetMethodGuarded = /req\.method\s*!==\s*['"]GET['"]/.test(fullNonComment);
      const hasSignedQueryStreamHelpers = /\b(?:extractQueryTicket|timingSafeEqual|createHmac|createVerify)\b/.test(
        fullNonComment,
      );
      return findMatchingLines(ctx, (line, idx, all) => {
        const isStarAcao = /['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]/.test(line);
        const isOriginConfig = /\borigin\s*:\s*(?:['"]\*['"]|true)\b/.test(line);
        if (!isStarAcao && !isOriginConfig) return false;

        const isOriginReflectTrue = /\borigin\s*:\s*true\b/.test(line);
        const localWindow = stripJsCommentsSimple(
          all.slice(Math.max(0, idx - 20), Math.min(all.length, idx + 25)).join('\n'),
        );
        const wideWindow = stripJsCommentsSimple(
          all.slice(Math.max(0, idx - 80), Math.min(all.length, idx + 80)).join('\n'),
        );

        const hasCredentials =
          /['"]Access-Control-Allow-Credentials['"]\s*,\s*['"]?true\b/i.test(wideWindow) ||
          /\bcredentials\s*:\s*true\b/.test(wideWindow);
        const readsCookieOrAuth =
          /\b(?:req\.(?:cookies|signedCookies|session)\b|req\.headers(?:\.(?:cookie|authorization)|\[['"](?:cookie|authorization)['"]\])|req\.get\s*\(\s*['"](?:cookie|authorization)['"]\s*\)|cookies\s*\(\s*\)|headers\s*\(\s*\)\s*\.\s*get\s*\(\s*['"](?:cookie|authorization)['"]\s*\))/i.test(
            wideWindow,
          );

        if (isOriginReflectTrue || hasCredentials || readsCookieOrAuth) {
          return true;
        }

        const isGetHeadOnlyCors =
          /['"]Access-Control-Allow-Methods['"]\s*,\s*['"]\s*(?:GET|HEAD|OPTIONS)(?:\s*,\s*(?:GET|HEAD|OPTIONS))*\s*['"]/i.test(
            localWindow,
          ) || isFileGetMethodGuarded;
        const isPublicCacheOrSignedStream =
          /\b(?:s-maxage|stale-while-revalidate)\b/i.test(wideWindow) ||
          (/\bCache-Control\b/i.test(localWindow) && /\bpublic\b/i.test(wideWindow)) ||
          /['"]Cross-Origin-Resource-Policy['"]\s*,\s*['"]cross-origin['"]/i.test(localWindow) ||
          (hasSignedQueryStreamHelpers && /\bRange\b/.test(localWindow));

        if (isGetHeadOnlyCors && isPublicCacheOrSignedStream) {
          return false;
        }

        return {
          severityOverride: 'low',
          rootCauseOverride:
            '状態なし・非認証（Cookie / Authorization / Allow-Credentials 未使用）エンドポイントでの Access-Control-Allow-Origin: "*" 検出です。資格情報付きでない限り重大露出（High）には当たりません（公開 CDN キャッシュ API へ安易に Vary: Origin を入れるとキャッシュ分割を招きます）。',
          defensivePatchOverride: `// 資格情報や Authorization を扱わない公開 GET/HEAD API・クエリ署名ストリームでは "*" が正当設計です。
// ※ 公開 CDN キャッシュ（s-maxage 等）へ安易に Vary: Origin を追加しないでください（キャッシュ分割の原因）。
// ※ 逆に Cookie / Authorization / Credentials: true を併用する場合のみ明示 Allowlist を適用してください：
// const ALLOWED_ORIGINS = new Set(['https://app.example.com']);`,
        };
      });
    },
    rootCause:
      'Cookie / Authorization 参照または Access-Control-Allow-Credentials: true と併用して Access-Control-Allow-Origin: * / origin: true を設定すると、クロスオリジンでの資格情報・非公開応答の読取が成立します。',
    defensivePatch: `// 防御パッチ（Cookie / Authorization / Credentials 併用エンドポイントのみ適用）:
// ※ 公開 CDN キャッシュ GET API（s-maxage 等）へ安易に Vary: Origin を付与するとキャッシュ効率が毀損するため適用対象を限定すること。
const ALLOWED_ORIGINS = new Set(['https://app.example.com']);
const origin = req.headers.origin;
if (origin && ALLOWED_ORIGINS.has(origin)) {
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin, Sec-Fetch-Site');
}`,
    verificationHint: '未許可 Origin ヘッダを付与した OPTIONS/GET リクエストに対し Access-Control-Allow-Origin が返らないことを単体テストで確認。',
  },
  {
    ruleId: 'LNG-TS-004',
    title: 'クライアント公開プレフィックス環境変数への機密キー混入',
    stack: 'ts-web-api',
    severity: 'critical',
    stride: 'Information Disclosure',
    cwe: 'CWE-200',
    owaspAsvs: 'V2.10.4 Secret Segregation',
    appliesTo: (ctx) =>
      !isNonProductionOrTemplateFile(ctx) &&
      (JS_TS_EXTS.has(ctx.ext) ||
        ctx.baseName.startsWith('.env') ||
        /^(?:next|nuxt|svelte|astro|vite)\.config\./.test(ctx.baseName)),
    evaluate: (ctx) => findMatchingLines(ctx, (line) => PUBLIC_ENV_SECRET_RE.test(line)),
    rootCause:
      'NEXT_PUBLIC_ や VITE_ プレフィックス付きの環境変数はフロントエンド JS バンドルに平文埋め込みされるため、全ユーザーに秘密鍵が露出します。',
    defensivePatch: `// 防御パッチ: 公開プレフィックスを削除し、サーバー専用 Route Handler / Cloud Run 側でのみ Secret Manager から参照
import 'server-only';
const serviceSecret = process.env.INTERNAL_SERVICE_SECRET; // NEXT_PUBLIC_ 絶対禁止`,
    verificationHint: 'クライアントビルド成果物内に SECRET / PRIVATE / SERVICE_ROLE 文字列が含まれないことをビルドゲートで検査。',
  },
  {
    ruleId: 'LNG-TS-005',
    title: 'postMessage のワイルドカード送信または送信元 Origin 未検証',
    stack: 'ts-web-api',
    severity: 'medium',
    stride: 'Spoofing',
    cwe: 'CWE-346',
    owaspAsvs: 'V14.5.4 Origin Validation',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext),
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) => /\.postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)/.test(line)),
    rootCause:
      'targetOrigin に "*" を指定した postMessage は、意図しない第三者フレームやリダイレクト先オリジンへ機密データを漏洩させます。',
    defensivePatch: `// 防御パッチ: 厳格な targetOrigin 指定と受信側 event.origin の完全一致検証
targetWindow.postMessage({ type: 'SYNC_STATE' }, 'https://trusted.example.com');

window.addEventListener('message', (event) => {
  if (event.origin !== 'https://trusted.example.com') return;
  // Zod 等で event.data のスキーマを検証してから処理
});`,
    verificationHint: 'postMessage 呼び出しの第2引数がすべて固定オリジン定数であることを確認。',
  },
  {
    ruleId: 'LNG-TS-006',
    title: 'SQL クエリへのテンプレート文字列補間または Unsafe Raw 実行（SQL 注入露出）',
    stack: 'ts-web-api',
    severity: 'critical',
    stride: 'Tampering',
    cwe: 'CWE-89',
    owaspAsvs: 'V5.3.4 Parameterized Database Queries',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const { sqlVars } = collectOneHopTaintedVars(ctx.redactedLines);
      return findMatchingLines(
        ctx,
        (line) =>
          /\b(?:\$queryRawUnsafe|\$executeRawUnsafe)\s*\(/.test(line) ||
          /\bsql\.raw\s*\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^`]*\$\{/i.test(line) ||
          /\.\s*(?:query|execute|raw)\s*\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^`]*\$\{/i.test(
            line,
          ) ||
          isSimpleCallWithVar(
            line,
            /\.\s*(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[,)]/,
            sqlVars,
          ),
      );
    },
    rootCause:
      'クエリ文字列へ `${...}` 補間や Unsafe Raw メソッドを直接使用すると、境界外入力が SQL 構文木そのものを書き換え、全レコード漏洩や改ざんに繋がります。',
    defensivePatch: `// 防御パッチ: プレースホルダ束縛（Parameterized Query）または型付きタグテンプレートへ統一
const result = await db.query('SELECT id, email FROM users WHERE id = $1', [validatedUserId]);
// Prisma の場合: await prisma.$queryRaw\`SELECT id FROM users WHERE id = \${validatedUserId}\`;`,
    verificationHint:
      '$queryRawUnsafe / $executeRawUnsafe および SQL テンプレート補間が 0 件であることを静的検査で確認。',
  },
  {
    ruleId: 'LNG-TS-007',
    title: 'トークン・署名用途での非暗号論的乱数または脆弱ハッシュアルゴリズム使用',
    stack: 'ts-web-api',
    severity: 'high',
    stride: 'Spoofing',
    cwe: 'CWE-338',
    owaspAsvs: 'V6.2.1 & V6.3.1 Cryptographic Randomness & Approved Digests',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const isOperationalScript = /(?:^|\/)scripts\//i.test(ctx.relativePath);
      return findMatchingLines(ctx, (line, idx, all) => {
        const isMd5 = /\bcreateHash\s*\(\s*['"]md5['"]\s*\)/i.test(line);
        const isSha1 = /\bcreateHash\s*\(\s*['"]sha1['"]\s*\)/i.test(line);
        const isWeakMathRandom =
          /\bMath\.random\s*\(\s*\)/.test(line) &&
          /\b(?:token|nonce|csrf|secret|session|otp|apiKey|password|salt)\b/i.test(line);

        if (!isMd5 && !isSha1 && !isWeakMathRandom) return false;

        if (isMd5 && !isWeakMathRandom) {
          const isAuthDigestLine =
            /\b(?:password|passwd|pwd|token|session|jwt|auth|secret|sign|signature|otp|apiKey|csrf|nonce)\b/i.test(
              line,
            );
          if (!isAuthDigestLine) {
            const win = all
              .slice(Math.max(0, idx - 15), Math.min(all.length, idx + 30))
              .join('\n');
            const isStorageChecksum =
              /\b(?:md5Hash|Content-MD5|contentMd5|ContentMD5|gcsMd5|objectMd5)\b/.test(win) ||
              (/\b(?:bucket\.file|\.save|\.getMetadata|createWriteStream|Storage)\b/.test(win) &&
                /\.digest\s*\(\s*['"]base64['"]\s*\)/.test(line));
            if (isStorageChecksum) {
              return false;
            }
          }
        }

        if (isOperationalScript) {
          return {
            severityOverride: 'low',
            rootCauseOverride:
              'scripts/ 配下のオフライン運用スクリプトにおける非暗号論的ハッシュ / 乱数の使用です（本番リクエスト経路ではないため Low へ重み付け分離しました）。',
          };
        }
        return true;
      });
    },
    rootCause:
      '`Math.random()` は内部状態を予測可能であり、`MD5` / `SHA-1` は衝突耐性が破綻しているため、セッショントークン・Nonce・署名ダイジェストの偽造リスクがあります。',
    defensivePatch: `// 防御パッチ: CSPRNG (crypto.randomBytes / crypto.randomUUID) と SHA-256 以上を使用
import crypto from 'node:crypto';
const csrfToken = crypto.randomBytes(32).toString('hex');
const digest = crypto.createHash('sha256').update(payload).digest('hex');`,
    verificationHint:
      '認証・Nonce・ダイジェスト処理で Math.random / md5 / sha1 が使用されていないことを確認。',
  },
  {
    ruleId: 'LNG-TS-008',
    title: '未検証リクエストパラメータを用いた外部 URL フェッチ・リダイレクト（SSRF 露出）',
    stack: 'ts-web-api',
    severity: 'high',
    stride: 'Spoofing',
    cwe: 'CWE-918',
    owaspAsvs: 'V10.2.3 Server-Side Request Forgery & Egress Allowlisting',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const { urlVars } = collectOneHopTaintedVars(ctx.redactedLines);
      return findMatchingLines(
        ctx,
        (line) =>
          /\b(?:fetch|axios(?:\.(?:get|post|request))?)\s*\(\s*(?:req\.(?:query|body|params)\b|searchParams\.get\s*\()/.test(
            line,
          ) ||
          /\bres\.redirect\s*\(\s*(?:req\.(?:query|body|params)\b|searchParams\.get\s*\()/.test(
            line,
          ) ||
          isSimpleCallWithVar(
            line,
            /\b(?:fetch|axios(?:\.(?:get|post|request))?|res\.redirect)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[,)]/,
            urlVars,
          ),
      );
    },
    rootCause:
      'クライアント制御パラメータをそのまま `fetch` や `redirect` に渡すと、クラウドメタデータ（`169.254.169.254` / `[::ffff:169.254.169.254]`）や IPv6 Site-Local（`fec0::/10`）・ULA（`fc00::/7`）を含む内部ネットワーク走査・フィッシング転送に悪用されます。',
    defensivePatch: `// 防御パッチ: HTTPS スキーム強制 + 許可ホスト Allowlist + IPv6 リテラル/Site-Local(fec0::/10)/メタデータ IP 拒否
const ALLOWED_HOSTS = new Set(['api.trusted-partner.example']);
const parsed = new URL(rawTargetUrl);
if (parsed.protocol !== 'https:' || parsed.hostname.startsWith('[') || !ALLOWED_HOSTS.has(parsed.hostname)) {
  throw new Error('Blocked outbound URL by SSRF allowlist policy.');
}`,
    verificationHint:
      '169.254.169.254・127.0.0.1・[fec0::1]・[::ffff:169.254.169.254]・未登録外部ドメインを渡した際にリクエスト送信前に拒否されることをテストで確認。',
  },
  {
    ruleId: 'LNG-TS-009',
    title: 'Node / Deno / NestJS / Prisma / GraphQL フレームワーク境界の安全性欠如',
    stack: 'ts-web-api',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-89',
    owaspAsvs: 'V5.3.4 & V9.1.1 Framework Boundary Hardening',
    appliesTo: (ctx) =>
      JS_TS_EXTS.has(ctx.ext) || ctx.baseName === 'deno.json' || ctx.baseName === 'deno.jsonc',
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) => {
        if (/\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(line)) {
          return { severityOverride: 'critical' };
        }
        if (
          /\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]/.test(line) ||
          /\brejectUnauthorized\s*:\s*false\b/.test(line)
        ) {
          return { severityOverride: 'high' };
        }
        if (/\bnew\s+ValidationPipe\s*\(\s*\)/.test(line)) {
          return { severityOverride: 'medium' };
        }
        if (/^\s*introspection\s*:\s*true\b/.test(line) && !/\bNODE_ENV\b/.test(line)) {
          return { severityOverride: 'medium' };
        }
        if (
          (ctx.baseName === 'deno.json' || ctx.baseName === 'deno.jsonc') &&
          /\bdeno\s+(?:run|serve)\s+(?:-[A-Za-z]*A\b|--allow-all\b)/.test(line)
        ) {
          return { severityOverride: 'medium' };
        }
        return false;
      }),
    rootCause:
      'Prisma `$queryRawUnsafe` は SQL 注入を招き、`rejectUnauthorized: false` は TLS 検証を無効化します。また NestJS の素の `ValidationPipe()`・GraphQL 常時 `introspection: true`・Deno `--allow-all` は過権限/情報露出につながります。',
    defensivePatch: `// 防御パッチ: パラメータ化 Prisma $queryRaw / NestJS whitelist ValidationPipe / Deno 最小権限許可
const users = await prisma.$queryRaw\`SELECT id FROM accounts WHERE email = \${email}\`;
app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
// deno.json: deno run --allow-net=api.example.com main.ts`,
    verificationHint: '$queryRawUnsafe, rejectUnauthorized: false, 未制限 ValidationPipe(), deno --allow-all が 0 件であることを確認。',
  },

  // =========================================================================
  // 2. Flutter / Dart + Firebase (flutter-firebase)
  // =========================================================================
  {
    ruleId: 'LNG-FB-001',
    title: 'Firestore / Storage Rules の無条件許可または全階層ワイルドカード書込み',
    stack: 'flutter-firebase',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-284',
    owaspAsvs: 'V4.1.3 Principle of Least Privilege (Deny by Default)',
    appliesTo: (ctx) => ctx.ext === '.rules',
    evaluate: (ctx) => {
      if (/\bservice\s+(?:cloud\.firestore|firebase\.storage)\s*\{/.test(ctx.redactedContent)) {
        const parsed = parseFirebaseRules(ctx.redactedContent, ctx.relativePath);
        const seenLines = new Set<number>();
        const hits: Array<{ line: number; snippet: string }> = [];
        for (const f of parsed.findings) {
          if (
            (f.ruleId === 'firebase/public-read' ||
              f.ruleId === 'firebase/public-write' ||
              f.ruleId === 'firebase/recursive-wildcard') &&
            !seenLines.has(f.location.line)
          ) {
            seenLines.add(f.location.line);
            const rawLine = ctx.redactedLines[f.location.line - 1] ?? f.evidence;
            hits.push({ line: f.location.line, snippet: rawLine.trim().slice(0, 180) });
          }
        }
        return hits;
      }
      return findMatchingLines(ctx, (line) => /\ballow\s+[^:;]*:\s*if\s+true\s*;/.test(line));
    },
    rootCause:
      '`if true` またはルート `{document=**}` 再帰ワイルドカードにより、未認証の外部クライアントから全コレクションの閲覧・改ざん・削除（課金枯渇攻撃を含む）が可能になっています。',
    defensivePatch: `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // デフォルト全拒否（Deny by Default）
    match /{document=**} {
      allow read, write: if false;
    }

    // コレクション単位の所有者一致 + フィールドホワイトリスト検証
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create, update: if request.auth != null
        && request.auth.uid == userId
        && request.resource.data.keys().hasOnly(['displayName', 'updatedAt'])
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
      allow delete: if false;
    }
  }
}`,
    verificationHint:
      '@firebase/rules-unit-testing エミュレータで未認証ユーザーおよび他 UID からの read/write が PERMISSION_DENIED になることを検証。',
  },
  {
    ruleId: 'LNG-FB-002',
    title: 'Firestore Rules の認証のみチェックによる水平権限昇格（IDOR）露出',
    stack: 'flutter-firebase',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-285',
    owaspAsvs: 'V4.2.1 Object-Level Access Control',
    appliesTo: (ctx) => ctx.ext === '.rules',
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) =>
        /\ballow\s+(?:write|update|delete|create|read,\s*write)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;/.test(
          line,
        ),
      ),
    rootCause:
      '`request.auth != null` のみでは匿名認証や新規登録した任意の攻撃者アカウントが他ユーザーのドキュメントを上書き・削除でき、テナント分離とスキーマ検証が欠落しています。',
    defensivePatch: `// 防御パッチ: UID 所有権検証 + ロール/フィールド不変条件（role 自己昇格防止）を追加
allow update: if request.auth != null
  && resource.data.ownerId == request.auth.uid
  && request.resource.data.ownerId == resource.data.ownerId
  && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'plan', 'isAdmin']);`,
    verificationHint: '別 UID でログインしたクライアントからの他者ドキュメント update/delete が拒否されることを Rules テストで確認。',
  },
  {
    ruleId: 'LNG-FB-003',
    title: 'Firebase Functions onRequest エンドポイントの App Check / 認証検証欠落',
    stack: 'flutter-firebase',
    severity: 'high',
    stride: 'Spoofing',
    cwe: 'CWE-306',
    owaspAsvs: 'V4.1.1 Enforced Access Control at Trusted Service Layer',
    appliesTo: (ctx) => JS_TS_EXTS.has(ctx.ext) && ctx.redactedContent.includes('firebase-functions'),
    evaluate: (ctx) => {
      if (!/\bonRequest\s*\(/.test(ctx.redactedContent)) return [];
      return findMatchingLines(
        ctx,
        (line, idx, all) => {
          if (!/\bonRequest\s*\(/.test(line)) return false;
          return !shouldPassOnRequest(ctx, idx, all);
        },
        4,
      );
    },
    rootCause:
      '公開 HTTP トリガー（onRequest）に Firebase Auth トークン検証および App Check 強制がないため、正規アプリ外からの直接リプレイ・自動課金枯渇リクエストを防げません。',
    defensivePatch: `// 防御パッチ: onCall + enforceAppCheck: true または ID トークン検証を必須化
import { onCall, HttpsError } from 'firebase-functions/v2/https';

export const secureAction = onCall(
  { region: 'asia-northeast1', enforceAppCheck: true, cors: ['https://app.example.com'] },
  async (request) => {
    if (!request.auth?.uid) {
      throw new HttpsError('unauthenticated', 'Authentication required.');
    }
  },
);`,
    verificationHint: 'Authorization ヘッダまたは X-Firebase-AppCheck なしの呼び出しが 401/403 で即時拒否されることを確認。',
  },
  {
    ruleId: 'LNG-FB-004',
    title: 'Flutter / モバイル通信の TLS 証明書検証無効化または平文 HTTP 許可',
    stack: 'flutter-firebase',
    severity: 'high',
    stride: 'Information Disclosure',
    cwe: 'CWE-295',
    owaspAsvs: 'V9.2.1 Strict TLS Certificate Validation',
    appliesTo: (ctx) =>
      ctx.ext === '.dart' || ctx.baseName === 'AndroidManifest.xml' || ctx.baseName === 'Info.plist',
    evaluate: (ctx) =>
      findMatchingLines(
        ctx,
        (line, idx, all) => {
          if (/\bbadCertificateCallback\b/.test(line)) {
            const cleanWindow = all
              .slice(idx, Math.min(all.length, idx + 3))
              .map((l) => l.replace(/\/\/.*$/, ''))
              .join(' ');
            const isUnconditionalFailClosed =
              /\bbadCertificateCallback\s*=\s*\([^()]*\)\s*(?:=>\s*false\s*[;,)\]}]|{\s*return\s+false\s*;\s*})/.test(
                cleanWindow,
              );
            if (!isUnconditionalFailClosed) return true;
          }
          return (
            /usesCleartextTraffic\s*=\s*["']true["']/.test(line) ||
            (/NSAllowsArbitraryLoads/.test(line) && /<true\s*\/>/.test(all[idx + 1] ?? ''))
          );
        },
      ),
    rootCause:
      'badCertificateCallback や平文 HTTP 許可（usesCleartextTraffic / NSAllowsArbitraryLoads）は中間者攻撃（MITM）によるトークン傍受・応答改ざんを許します。',
    defensivePatch: `// 防御パッチ: badCertificateCallback を完全削除し OS 標準 Trust Store + HTTPS のみ強制
// AndroidManifest.xml: android:usesCleartextTraffic="false"
// Info.plist: NSAllowsArbitraryLoads を削除（デフォルト false 維持）`,
    verificationHint: '自己署名証明書や http:// スキームへの接続がハンドシェイク段階で例外拒否されることを確認。',
  },
  {
    ruleId: 'LNG-FB-005',
    title: 'Flutter SharedPreferences への認証トークン・機密情報の平文保存',
    stack: 'flutter-firebase',
    severity: 'medium',
    stride: 'Information Disclosure',
    cwe: 'CWE-312',
    owaspAsvs: 'V8.2.2 Client-Side Secure Storage',
    appliesTo: (ctx) => ctx.ext === '.dart',
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) =>
        /\bsetString\s*\(\s*['"][^'"]*(?:token|secret|password|api_key|privateKey)[^'"]*['"]/i.test(line),
      ),
    rootCause:
      'SharedPreferences は端末上に暗号化されない XML/plist として保存されるため、バックアップ抽出や侵害端末からセッション鍵が平文で流出します。',
    defensivePatch: `// 防御パッチ: Keychain / Android Keystore ハードウェア保護付きの FlutterSecureStorage を使用
const storage = FlutterSecureStorage(
  aOptions: AndroidOptions(encryptedSharedPreferences: true),
  iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
);
await storage.write(key: 'session_token', value: token);`,
    verificationHint: 'SharedPreferences への機密キー保存箇所が 0 件であり、FlutterSecureStorage ラッパ経由のみであることを確認。',
  },
  {
    ruleId: 'LNG-FB-006',
    title: 'Firebase Data Connect の未認証 PUBLIC ミューテーションまたは機密クエリ公開',
    stack: 'flutter-firebase',
    severity: 'high',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-284',
    owaspAsvs: 'V4.1.3 Data Connect Operation-Level Access Control',
    appliesTo: (ctx) => ctx.ext === '.gql' || ctx.ext === '.graphql',
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line, idx, all) => {
        const cleanLine = line.replace(/#.*$/, '');
        const opMatch = cleanLine.match(/^\s*(mutation|query)\s+([A-Za-z_][A-Za-z0-9_]*)\b/i);
        if (!opMatch) return false;
        const opKind = opMatch[1]!.toLowerCase();
        const opName = opMatch[2] ?? '';
        const headerWindow = all
          .slice(idx, Math.min(all.length, idx + 3))
          .map((l) => l.replace(/#.*$/, ''))
          .join('\n');
        const beforeBody = headerWindow.split('{', 1)[0] ?? headerWindow;
        if (!/@auth\s*\(\s*level\s*:\s*PUBLIC\b/i.test(beforeBody)) {
          return false;
        }
        if (opKind === 'mutation') {
          return {
            severityOverride: 'critical',
            rootCauseOverride:
              `Firebase Data Connect ミューテーション \`${opName}\` が \`@auth(level: PUBLIC)\` で未認証公開されており、PostgreSQL (Cloud SQL) データの任意書換え・削除が成立します。`,
          };
        }
        const bodyLines: string[] = [];
        let depth = 0;
        let sawOpenBrace = false;
        for (let j = idx; j < Math.min(all.length, idx + 25); j++) {
          const raw = (all[j] ?? '').replace(/#.*$/, '');
          bodyLines.push(raw);
          for (const ch of raw) {
            if (ch === '{') {
              depth += 1;
              sawOpenBrace = true;
            } else if (ch === '}' && sawOpenBrace) {
              depth -= 1;
              if (depth <= 0) break;
            }
          }
          if (sawOpenBrace && depth <= 0) break;
        }
        const opAndBody = bodyLines.join('\n');
        if (
          /\b(?:users?|accounts?|profiles?|members?|orders?|payments?|wallets?|invoices?|secrets?|tokens?|sessions?|admins?|audits?|private|dms?|messages?)\b|(?:user|account|profile|member|order|payment|wallet|invoice|secret|token|session|admin|audit|private|message)/i.test(
            `${opName}\n${opAndBody}`,
          )
        ) {
          return {
            severityOverride: 'high',
            rootCauseOverride:
              `Firebase Data Connect の機密系クエリ \`${opName}\` が \`@auth(level: PUBLIC)\` に設定されており、個人情報や認証・課金情報が未認証で取得可能です。`,
          };
        }
        return false;
      }),
    rootCause:
      'Firebase Data Connect の `.gql` オペレーションで `@auth(level: PUBLIC)` をミューテーションや機密テーブル参照に付与すると、App Check・Firebase Auth 境界をバイパスして PostgreSQL / Cloud SQL を直接操作・閲覧されます。',
    defensivePatch: `# 防御パッチ: @auth(level: USER) + auth.uid 所有者 WHERE/CHECK 制約と App Check 強制を適用
mutation UpdateProfile($displayName: String!) @auth(level: USER) {
  user_update(key: { uid_expr: "auth.uid" }, data: { displayName: $displayName })
}`,
    verificationHint: 'Data Connect 全 mutation が @auth(level: USER | NO_ACCESS) であり、PUBLIC が公開カタログ query のみであることを確認。',
  },

  // =========================================================================
  // 3. Python / Go / Cloud Run / Docker (python-go-cloud)
  // =========================================================================
  {
    ruleId: 'LNG-SWF-001',
    title: 'Swift / Apple ATS 無効化・TLS 信頼バイパス・UserDefaults 機密保存・WKWebView 注入',
    stack: 'flutter-firebase',
    severity: 'high',
    stride: 'Information Disclosure',
    cwe: 'CWE-319',
    owaspAsvs: 'V9.1.1 & V2.10.4 Apple Mobile Transport & Keychain Hardening',
    appliesTo: (ctx) => ctx.ext === '.swift' || ctx.baseName === 'Info.plist',
    evaluate: (ctx) => {
      if (ctx.baseName === 'Info.plist') {
        return findMatchingLines(ctx, (line, idx, all) => {
          if (!/<key>\s*NSAllowsArbitraryLoads\s*<\/key>/i.test(line)) return false;
          const nextWindow = all.slice(idx, Math.min(all.length, idx + 3)).join('\n');
          return /<true\s*\/>/i.test(nextWindow);
        });
      }
      const hasSecTrustEval = /\bSecTrustEvaluateWithError\b/.test(ctx.redactedContent);
      return findMatchingLines(ctx, (line) => {
        if (!hasSecTrustEval && /\bURLCredential\s*\(\s*trust\s*:/.test(line)) {
          return true;
        }
        if (
          /\bUserDefaults\.standard\.set\s*\([^)]*forKey\s*:\s*"[^"]*(?:token|secret|password|api_?key|jwt|private_?key)[^"]*"/i.test(
            line,
          )
        ) {
          return true;
        }
        if (/\.evaluateJavaScript\s*\(\s*"[^"]*\\\(/.test(line)) {
          return true;
        }
        return false;
      });
    },
    rootCause:
      'Info.plist の `NSAllowsArbitraryLoads = true` や `URLCredential(trust:)` は TLS 保護を無効化し、`UserDefaults.standard` は暗号化されないため Keychain へ退避する必要があります。',
    defensivePatch: `// 防御パッチ (Swift): ATS を有効維持し、機密は Keychain (SecItemAdd) へ格納
let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: "session", kSecValueData as String: tokenData]
SecItemAdd(query as CFDictionary, nil)`,
    verificationHint: 'NSAllowsArbitraryLoads true、無検証 URLCredential(trust:)、UserDefaults 機密保存が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-CLD-001',
    title: 'Python シェル経由コマンド実行または安全でないデシリアライズ',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-78',
    owaspAsvs: 'V5.5.1 Safe Deserialization & Subprocess Isolation',
    appliesTo: (ctx) => ctx.ext === '.py',
    evaluate: (ctx) =>
      findMatchingLines(
        ctx,
        (line) =>
          /\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True/.test(line) ||
          /\bpickle\.loads?\s*\(/.test(line) ||
          (/\byaml\.load\s*\(/.test(line) && !/SafeLoader/.test(line)),
      ),
    rootCause:
      '`shell=True` や `pickle.loads` / `yaml.load`（SafeLoader なし）は、細工された入力で任意の OS コマンド実行・RCE に直結します。',
    defensivePatch: `# 防御パッチ: shell=False 固定引数リストと yaml.safe_load / Pydantic JSON 検証を使用
import subprocess
import yaml

subprocess.run(["/usr/bin/convert", input_path, output_path], shell=False, check=True, timeout=10)
config = yaml.safe_load(raw_yaml_text)`,
    verificationHint: 'bandit / grep により shell=True、pickle.load、SafeLoader なしの yaml.load が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-CLD-002',
    title: 'Dockerfile の root 実行または未固定 :latest ベースイメージ',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-250',
    owaspAsvs: 'V14.2.1 Container Least Privilege & Immutable Base',
    appliesTo: (ctx) =>
      ctx.baseName === 'Dockerfile' || ctx.baseName.startsWith('Dockerfile.') || ctx.ext === '.dockerfile',
    evaluate: (ctx) => {
      const hits = findMatchingLines(ctx, (line) => /^FROM\s+\S+:latest\b/i.test(line.trim()), 1);
      const hasNonRootUser = ctx.redactedLines.some((l) => {
        const m = l.trim().match(/^USER\s+(\S+)/i);
        return Boolean(m && m[1] && m[1] !== 'root' && m[1] !== '0');
      });
      if (!hasNonRootUser && ctx.redactedLines.length > 0 && hits.length === 0) {
        const fromIdx = ctx.redactedLines.findIndex((l) => /^FROM\s+/i.test(l.trim()));
        const idx = fromIdx >= 0 ? fromIdx : 0;
        hits.push({ line: idx + 1, snippet: sliceRedactedWindow(ctx.redactedLines, idx) });
      }
      return hits;
    },
    rootCause:
      'コンテナがデフォルトの root (UID 0) で稼働するとプロセス侵害時のエスケープ被害が最大化され、`:latest` タグはサプライチェーン上の意図しない破壊的更新を招きます。',
    defensivePatch: `# 防御パッチ: バージョン/ダイジェスト固定 + Distroless または非 root USER 強制
FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --chown=nonroot:nonroot dist/ ./dist/
USER nonroot:nonroot
ENTRYPOINT ["/nodejs/bin/node", "dist/src/cli.js"]`,
    verificationHint: '`docker inspect` または Dockerfile 検査で `USER` が非 root であり `:latest` が存在しないことを確認。',
  },
  {
    ruleId: 'LNG-CLD-003',
    title: 'Cloud Run / IAM 設定における allUsers 未認証公開バインディング',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Spoofing',
    cwe: 'CWE-284',
    owaspAsvs: 'V4.1.2 Cloud Service Perimeter & WAF',
    appliesTo: (ctx) =>
      ctx.ext === '.yaml' || ctx.ext === '.yml' || ctx.ext === '.tf' || ctx.ext === '.sh',
    evaluate: (ctx) => {
      const hasHardenedPublicGatewayControls =
        /(?:--service-account|--max-instances|--set-secrets)\b/.test(ctx.redactedContent);
      return findMatchingLines(
        ctx,
        (line) =>
          /\ballUsers\b/.test(line) ||
          /\ballAuthenticatedUsers\b/.test(line) ||
          (!hasHardenedPublicGatewayControls && /--allow-unauthenticated\b/.test(line)),
      );
    },
    rootCause:
      '内部マイクロサービスへ最小権限SAやスケーリング上限なしに `allUsers` や `--allow-unauthenticated` を直接付与すると、インターネットから無制限に呼び出され、DDoS・高額課金攻撃の対象になります（クライアントから Firebase Auth Bearer JWT + App Check で直接呼ぶ公開 API ゲートウェイの場合は、専用 `--service-account` と `--max-instances` を併用してください）。',
    defensivePatch: `# 防御パッチ: 内部サービスは --no-allow-unauthenticated、公開APIゲートウェイは最小権限SA + max-instances を強制
gcloud run services update my-service \\
  --no-allow-unauthenticated \\
  --ingress=internal-and-cloud-load-balancing \\
  --max-instances=20 \\
  --service-account=minimal-runner@project.iam.gserviceaccount.com`,
    verificationHint: 'gcloud run services get-iam-policy で allUsers が不要な内部サービスに付与されていないこと、公開APIは最小権限SAと上限が設定されていることを確認。',
  },
  {
    ruleId: 'LNG-CLD-004',
    title: 'Go / Python バックエンドの TLS 証明書検証スキップまたは HTTP タイムアウト未設定',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Denial of Service',
    cwe: 'CWE-400',
    owaspAsvs: 'V9.2.1 & V11.1.4 Connection Exhaustion & TLS Hardening',
    appliesTo: (ctx) => ctx.ext === '.go' || ctx.ext === '.py',
    evaluate: (ctx) =>
      findMatchingLines(
        ctx,
        (line) =>
          /\bInsecureSkipVerify\s*:\s*true\b/.test(line) ||
          /\bverify\s*=\s*False\b/.test(line) ||
          /\bhttp\.ListenAndServe\s*\(/.test(line),
      ),
    rootCause:
      '`InsecureSkipVerify: true` / `verify=False` は通信経路での盗聴を許し、Go の素の `http.ListenAndServe` は ReadHeaderTimeout を持たないため Slowloris 接続枯渇攻撃に脆弱です。',
    defensivePatch: `// 防御パッチ (Go): 明示的なタイムアウトとヘッダ上限を持つ http.Server + 厳格な TLS 1.3 設定
srv := &http.Server{
    Addr:              "127.0.0.1:8080",
    Handler:           mux,
    ReadHeaderTimeout: 5 * time.Second,
    ReadTimeout:       15 * time.Second,
    WriteTimeout:      30 * time.Second,
    IdleTimeout:       60 * time.Second,
    MaxHeaderBytes:    1 << 16,
}`,
    verificationHint: 'go vet / gosec で G402 (TLS InsecureSkipVerify) と G114 (http.ListenAndServe) が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-CLD-005',
    title: 'Python / Go における SQL クエリ文字列フォーマット結合（SQL 注入露出）',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Tampering',
    cwe: 'CWE-89',
    owaspAsvs: 'V5.3.4 Parameterized Database Queries',
    appliesTo: (ctx) => ctx.ext === '.py' || ctx.ext === '.go',
    evaluate: (ctx) => {
      const { sqlVars } = collectOneHopTaintedVars(ctx.redactedLines);
      return findMatchingLines(
        ctx,
        (line) =>
          /\.\s*(?:execute|executemany)\s*\(\s*f['"](?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^'"]*\{/i.test(
            line,
          ) ||
          /\.\s*(?:Query|QueryRow|QueryContext|Exec|ExecContext)\s*\([^)]*fmt\.Sprintf\s*\(\s*["'`](?:SELECT|INSERT|UPDATE|DELETE|WITH)\b/i.test(
            line,
          ) ||
          isSimpleCallWithVar(line, /\.\s*(?:execute|executemany)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,)]/, sqlVars) ||
          isSimpleCallWithVar(
            line,
            /\.\s*(?:Query|QueryRow|QueryContext|Exec|ExecContext)\s*\(\s*(?:ctx\s*,\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[,)]/,
            sqlVars,
          ),
      );
    },
    rootCause:
      'Python の f-string や Go の `fmt.Sprintf` で SQL 文を直接構築すると、境界外パラメータによりクエリ構造が改変されます。',
    defensivePatch: `# 防御パッチ (Python): プレースホルダ束縛タプルを使用
cursor.execute("SELECT id, role FROM accounts WHERE email = %s", (validated_email,))

// 防御パッチ (Go): プリペアドプレースホルダ ($1 / ?) を使用
rows, err := db.QueryContext(ctx, "SELECT id, role FROM accounts WHERE email = $1", validatedEmail)`,
    verificationHint: 'execute(f"...") および db.Query(fmt.Sprintf(...)) が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-PHP-001',
    title: 'PHP 動的コード評価・OSコマンド実行・Unsafe Deserialization（RCE 露出）',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-78',
    owaspAsvs: 'V5.3.8 & V5.5.3 PHP Command & Deserialization Defense',
    appliesTo: (ctx) => PHP_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const { phpVars } = collectPhpTaintedVars(ctx.redactedLines);
      return findMatchingLines(ctx, (line) => {
        if (/(?:^|[^\w>$])eval\s*\(\s*\$/.test(line)) return true;
        if (
          /\b(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\(/.test(line) &&
          !/\b(?:escapeshellarg|escapeshellcmd)\s*\(/.test(line) &&
          containsPhpTaint(line, phpVars)
        ) {
          return true;
        }
        if (
          /\bunserialize\s*\(/.test(line) &&
          !/allowed_classes['"]?\s*=>\s*false/i.test(line) &&
          containsPhpTaint(line, phpVars)
        ) {
          return true;
        }
        return false;
      });
    },
    rootCause:
      'PHP の eval()・未エスケープな exec/shell_exec・allowed_classes 制限なしの unserialize() へリクエスト入力が渡ると、即座にサーバー権限での任意コード実行（RCE）が成立します。',
    defensivePatch: `<?php
// 防御パッチ: unserialize は json_decode() または allowed_classes => false へ置換し、シェル引数は escapeshellarg で固定
$decoded = json_decode($rawInput, true, 512, JSON_THROW_ON_ERROR);
$safeArg = escapeshellarg((string) $request->input('target'));`,
    verificationHint: 'eval($...) および unserialize($untrusted) が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-PHP-002',
    title: 'PHP / Laravel / WordPress における SQL 文字列補間・結合（SQL 注入露出）',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Tampering',
    cwe: 'CWE-89',
    owaspAsvs: 'V5.3.4 PHP / Laravel / WordPress Parameterized SQL',
    appliesTo: (ctx) => PHP_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const { phpVars } = collectPhpTaintedVars(ctx.redactedLines);
      return findMatchingLines(ctx, (line) => {
        if (
          /\b(?:mysqli_query|->query|->exec)\s*\([^)]*(?:"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b[^"]*\$|\.\s*\$)/i.test(
            line,
          ) &&
          !/\bprepare\s*\(/.test(line)
        ) {
          return true;
        }
        if (
          /\$wpdb->(?:query|get_results|get_row|get_var|get_col)\s*\(/.test(line) &&
          !/\$wpdb->prepare\s*\(/.test(line) &&
          (/(?:"[^"]*\$|\.\s*\$)/.test(line) || containsPhpTaint(line, phpVars))
        ) {
          return true;
        }
        if (
          /(?:DB::(?:raw|select|statement|unprepared)|->(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw))\s*\([^)]*(?:"[^"]*\$\{?[A-Za-z_]|\.\s*\$)/.test(
            line,
          )
        ) {
          return true;
        }
        return false;
      });
    },
    rootCause:
      'PDO/mysqli、Laravel DB::raw / whereRaw、または WordPress $wpdb->query へプレースホルダ束縛なしで PHP 変数を直接埋め込むと SQL インジェクションが成立します。',
    defensivePatch: `<?php
// 防御パッチ (PDO / Laravel / WordPress): 必ずプリペアドステートメント＋束縛バインドを使用
$stmt = $pdo->prepare('SELECT id, email FROM users WHERE id = :id');
$stmt->execute(['id' => $validatedId]);
// Laravel: DB::select('SELECT * FROM users WHERE email = ?', [$email]);
// WordPress: $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE ID = %d", $id));`,
    verificationHint: 'DB::raw / $wpdb->query 内での変数直展開が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-PHP-003',
    title: 'PHP / Blade / Twig における未エスケープ出力（XSS 露出）',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-79',
    owaspAsvs: 'V5.3.3 PHP / Blade / Twig Output Encoding',
    appliesTo: (ctx) => PHP_EXTS.has(ctx.ext) || ctx.ext === '.twig',
    evaluate: (ctx) => {
      const { phpVars } = collectPhpTaintedVars(ctx.redactedLines);
      return findMatchingLines(ctx, (line) => {
        if (
          /(?:\becho\b|\bprint\b|<\?=)/.test(line) &&
          !/\b(?:htmlspecialchars|htmlentities|esc_html|esc_attr|esc_url|wp_kses|urlencode|json_encode|intval)\s*\(|\(\s*int\s*\)/.test(
            line,
          ) &&
          containsPhpTaint(line, phpVars)
        ) {
          return true;
        }
        if (/\{!!\s*\$[^!]+\s*!!\}/.test(line) && !/\b(?:Purifier::clean|clean|json_encode)\s*\(/.test(line)) {
          return true;
        }
        if (ctx.ext === '.twig' && /\{\{[^}]*\|\s*raw\b/.test(line)) {
          return true;
        }
        return false;
      });
    },
    rootCause:
      '$_GET/$_POST の未エスケープ echo、Laravel Blade の `{!! $var !!}`、または Twig の `| raw` フィルタは自動エスケープ機構をバイパスし、反射型・格納型 XSS を引き起こします。',
    defensivePatch: `<?php
// 防御パッチ: Blade は {{ $var }}、PHP は htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')、WordPress は esc_html() を強制
echo htmlspecialchars((string) $input, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');`,
    verificationHint: 'Blade の {!! $... !!} および未エスケープ echo が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-PHP-004',
    title: 'PHP 動的ファイルインクルード (LFI/RFI) または SSL ピア検証無効化',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-98',
    owaspAsvs: 'V12.3.1 & V10.2.3 PHP File Inclusion & TLS/SSRF Defense',
    appliesTo: (ctx) => PHP_EXTS.has(ctx.ext),
    evaluate: (ctx) => {
      const { phpVars } = collectPhpTaintedVars(ctx.redactedLines);
      return findMatchingLines(ctx, (line) => {
        if (/\bCURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b/i.test(line)) {
          return true;
        }
        if (
          /\b(?:include|include_once|require|require_once|file_get_contents|readfile|fopen|unlink)\b/.test(line) &&
          containsPhpTaint(line, phpVars)
        ) {
          return true;
        }
        return false;
      });
    },
    rootCause:
      '外部パラメータを include/require/file_get_contents へ渡すとローカルファイル読取・RCE（LFI/SSRF）に直結し、CURLOPT_SSL_VERIFYPEER = false は中間者攻撃を許します。',
    defensivePatch: `<?php
// 防御パッチ: allowlist 辞書でテンプレートを厳格選択し、TLS 証明書検証を常に有効化
const ALLOWED_PAGES = ['home' => __DIR__ . '/views/home.php', 'status' => __DIR__ . '/views/status.php'];
$pageKey = (string) ($_GET['page'] ?? 'home');
if (!isset(ALLOWED_PAGES[$pageKey])) { http_response_code(400); exit; }
require ALLOWED_PAGES[$pageKey];
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);`,
    verificationHint: 'include/require への外部変数直渡しおよび CURLOPT_SSL_VERIFYPEER false が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-K8S-001',
    title: 'Kubernetes / Compose コンテナの特権昇格・ホスト名前空間共有・cluster-admin 過剰付与',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-250',
    owaspAsvs: 'V14.2.1 Container & Pod Security Standards (Restricted)',
    appliesTo: (ctx) =>
      (ctx.ext === '.yaml' || ctx.ext === '.yml') &&
      (/(?:^|\n)\s*apiVersion\s*:/m.test(ctx.redactedContent) ||
        /^(?:docker-)?compose(?:\.[A-Za-z0-9_-]+)?\.ya?ml$/i.test(ctx.baseName)),
    evaluate: (ctx) => {
      const hits = findMatchingLines(ctx, (line) => {
        if (line.trim().startsWith('#')) return false;
        if (
          /^\s*(?:privileged|allowPrivilegeEscalation|hostNetwork|hostPID|hostIPC)\s*:\s*true\b/.test(line) ||
          /\/var\/run\/docker\.sock\b/.test(line)
        ) {
          return { severityOverride: 'critical' };
        }
        if (/^\s*runAsUser\s*:\s*0\b/.test(line) || /^\s*runAsNonRoot\s*:\s*false\b/.test(line)) {
          return { severityOverride: 'high' };
        }
        return false;
      });
      if (
        hits.length === 0 &&
        /name:\s*cluster-admin\b/.test(ctx.redactedContent) &&
        /(?:system:anonymous|system:unauthenticated|kind:\s*ServiceAccount[\s\S]{0,120}?name:\s*default\b)/.test(
          ctx.redactedContent,
        )
      ) {
        const idx = ctx.redactedLines.findIndex((l) => /cluster-admin\b/.test(l));
        if (idx >= 0) {
          hits.push({ line: idx + 1, snippet: sliceRedactedWindow(ctx.redactedLines, idx), severityOverride: 'critical' });
        }
      }
      return hits;
    },
    rootCause:
      '`privileged: true`、`hostNetwork/hostPID`、`/var/run/docker.sock` マウント、`default` ServiceAccount への `cluster-admin` 付与は Pod からノード全体へのエスケープを許します。',
    defensivePatch: `# 防御パッチ: Pod Security Standards (Restricted) + 最小権限 RBAC Role
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]`,
    verificationHint: 'privileged: true, docker.sock マウント, cluster-admin 過剰バインドが 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-AWS-001',
    title: 'AWS IAM ワイルドカード全権限・IMDSv1 許容・Lambda URL 未認証公開',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-269',
    owaspAsvs: 'V4.1.2 Cloud Least-Privilege IAM & Metadata Hardening',
    appliesTo: (ctx) =>
      (ctx.ext === '.tf' ||
        ctx.ext === '.yaml' ||
        ctx.ext === '.yml' ||
        (ctx.ext === '.json' &&
          ctx.baseName !== 'package.json' &&
          ctx.baseName !== 'tsconfig.json' &&
          ctx.baseName !== 'package-lock.json' &&
          ctx.baseName !== 'composer.lock')) &&
      /(?:aws_|AWSTemplateFormatVersion|"Effect"\s*:\s*"Allow")/.test(ctx.redactedContent),
    evaluate: (ctx) => {
      const hasLambdaUrl = /aws_lambda_function_url|AWS::Lambda::Url/.test(ctx.redactedContent);
      const hits = findMatchingLines(ctx, (line) => {
        if (line.trim().startsWith('#')) return false;
        if (/\bhttp_tokens\s*=\s*["']optional["']/.test(line)) {
          return { severityOverride: 'high' };
        }
        if (hasLambdaUrl && (/\bauthorization_type\s*=\s*["']NONE["']/.test(line) || /\bAuthType\s*:\s*NONE\b/.test(line))) {
          return { severityOverride: 'high' };
        }
        return false;
      });
      for (let i = 0; i < ctx.redactedLines.length; i++) {
        const line = ctx.redactedLines[i] ?? '';
        if (line.trim().startsWith('#')) continue;
        if (!/(?:"Effect"|effect)\s*[:=]\s*["']Allow["']/i.test(line)) continue;
        const win = ctx.redactedLines.slice(Math.max(0, i - 2), Math.min(ctx.redactedLines.length, i + 8)).join('\n');
        const hasWildcardAction = /(?:"Action"|actions?)\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(win);
        const hasWildcardResource = /(?:"Resource"|resources?)\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(win);
        if (hasWildcardAction && hasWildcardResource) {
          hits.push({ line: i + 1, snippet: sliceRedactedWindow(ctx.redactedLines, i), severityOverride: 'critical' });
          break;
        }
      }
      return hits;
    },
    rootCause:
      'AWS IAM で `Action: "*"` × `Resource: "*"` を許可するとアカウント全侵害に至り、`http_tokens = "optional"`（IMDSv1）は SSRF 経由での認証情報窃取を許します。',
    defensivePatch: `# 防御パッチ (Terraform): IMDSv2 強制 + リソース単位の最小権限 IAM
metadata_options {
  http_tokens = "required"
}`,
    verificationHint: 'IAM 全権限ワイルドカード (*/*), http_tokens="optional", Lambda Auth=NONE が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-PY-002',
    title: 'FastAPI / Django / SQLAlchemy Web フレームワーク設定不備（CORS 認証情報全開放・CSRF 無効化・DEBUG 固定）',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-352',
    owaspAsvs: 'V4.2.2 & V14.5.3 Web Framework CSRF, CORS & Query Hardening',
    appliesTo: (ctx) => ctx.ext === '.py',
    evaluate: (ctx) => {
      const hits = findMatchingLines(ctx, (line) => {
        if (line.trim().startsWith('#')) return false;
        if (/\btext\s*\(\s*f['"](?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(line)) {
          return { severityOverride: 'critical' };
        }
        if (/^\s*@csrf_exempt\b/.test(line) || /\bmark_safe\s*\(\s*(?!['"])[A-Za-z_]/.test(line)) {
          return { severityOverride: 'high' };
        }
        if (/^\s*DEBUG\s*=\s*True\s*(?:#.*)?$/.test(line)) {
          return { severityOverride: 'medium' };
        }
        return false;
      });
      if (/CORSMiddleware/.test(ctx.redactedContent)) {
        for (let i = 0; i < ctx.redactedLines.length; i++) {
          if (!/CORSMiddleware/.test(ctx.redactedLines[i] ?? '')) continue;
          const win = ctx.redactedLines.slice(i, Math.min(ctx.redactedLines.length, i + 14)).join('\n');
          if (/allow_credentials\s*=\s*True/.test(win) && /allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/.test(win)) {
            hits.push({ line: i + 1, snippet: sliceRedactedWindow(ctx.redactedLines, i), severityOverride: 'high' });
            break;
          }
        }
      }
      return hits;
    },
    rootCause:
      'Django `@csrf_exempt`・`DEBUG=True`・`mark_safe()` や SQLAlchemy `text(f"...")`、FastAPI の `allow_credentials=True` × `allow_origins=["*"]` は CSRF・XSS・SQLi・環境情報露出に直結します。',
    defensivePatch: `# 防御パッチ: 明示的 Origin 許可 + パラメータ束縛 + DEBUG 環境変数化
DEBUG = os.environ.get("DJANGO_DEBUG", "false").lower() == "true"
stmt = text("SELECT id FROM orders WHERE code = :code")`,
    verificationHint: '@csrf_exempt, DEBUG=True 固定, text(f"..."), FastAPI wildcard+credentials CORS が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-GO-002',
    title: 'Go シェル経由コマンド実行・template.HTML 非エスケープ出力・math/rand による秘密値生成',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-78',
    owaspAsvs: 'V5.2.4 & V6.3.1 Go Command, Template & CSPRNG Isolation',
    appliesTo: (ctx) => ctx.ext === '.go',
    evaluate: (ctx) => {
      const hasSecretUsage = /(?:token|secret|nonce|api_?key|password)/i.test(
        ctx.redactedLines.filter((l) => !l.trim().startsWith('//')).join('\n'),
      );
      return findMatchingLines(ctx, (line) => {
        if (/\bexec\.Command(?:Context)?\s*\([^)]*["'](?:sh|bash|\/bin\/sh|\/bin\/bash)["']\s*,\s*["']-c["']/.test(line)) {
          return { severityOverride: 'critical' };
        }
        if (/\btemplate\.(?:HTML|JS|URL)\s*\(\s*(?!")[A-Za-z_]/.test(line)) {
          return { severityOverride: 'high' };
        }
        if (hasSecretUsage && /"math\/rand"/.test(line)) {
          return { severityOverride: 'medium' };
        }
        return false;
      });
    },
    rootCause:
      '`exec.Command("sh", "-c", ...)` はシェル解釈によるコマンド注入を招き、`template.HTML()` は Go テンプレートの自動エスケープを無効化、`"math/rand"` は予測可能なトークン生成につながります。',
    defensivePatch: `// 防御パッチ (Go): 引数配列で直接起動 + crypto/rand 使用
cmd := exec.CommandContext(ctx, "/usr/bin/git", "status", "--porcelain")
_, _ = crypto_rand.Read(tokenBuf)`,
    verificationHint: 'exec.Command("sh", "-c"), template.HTML(var), 認証用途での "math/rand" が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-RS-001',
    title: 'Rust シェルコマンド注入・TLS 検証無効化・format! SQL・SAFETY 根拠なき unsafe',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-78',
    owaspAsvs: 'V5.2.4 & V9.1.1 Rust Memory, TLS & Command Safety',
    appliesTo: (ctx) => ctx.ext === '.rs',
    evaluate: (ctx) => {
      const isGeneratedFfiRust =
        (ctx.baseName === 'frb_generated.rs' || /[._]generated\.rs$/.test(ctx.baseName)) &&
        /(?:@generated\b|automatically generated)/i.test(ctx.redactedLines.slice(0, 10).join('\n'));
      return findMatchingLines(ctx, (line, idx, all) => {
        if (/\bsqlx::query(?:_as)?\s*\(\s*&\s*format!\s*\(/.test(line)) {
          return { severityOverride: 'critical' };
        }
        if (/\bCommand::new\s*\(\s*"(?:sh|bash|cmd)"\s*\)/.test(line)) {
          const win = all.slice(idx, Math.min(all.length, idx + 3)).join(' ');
          if (/\.arg\s*\(\s*"(?:-c|\/C)"/.test(win)) {
            return { severityOverride: 'critical' };
          }
        }
        if (/\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/.test(line)) {
          return { severityOverride: 'high' };
        }
        if (/\bstd::mem::transmute\b/.test(line)) {
          return { severityOverride: 'medium' };
        }
        if (!isGeneratedFfiRust && /\bunsafe\s*\{/.test(line)) {
          const commentWindow = all.slice(Math.max(0, idx - 2), idx + 1).join('\n');
          if (!/\/\/\s*SAFETY:/i.test(commentWindow)) {
            return { severityOverride: 'medium' };
          }
        }
        return false;
      });
    },
    rootCause:
      '`Command::new("sh").arg("-c")`, `danger_accept_invalid_certs(true)`, `sqlx::query(&format!(...))`, および `// SAFETY:` 不変条件のない `unsafe` ブロックは重大な侵害原因になります。',
    defensivePatch: `// 防御パッチ (Rust): 直接プロセス起動・バインドクエリ・SAFETY 不変条件明記
let out = Command::new("/usr/bin/env").arg("status").output()?;
sqlx::query("SELECT id FROM users WHERE id = $1").bind(user_id);`,
    verificationHint: 'danger_accept_invalid_certs, sqlx format!, SAFETY 註釈なし unsafe が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-EX-001',
    title: 'Elixir / Phoenix 動的評価・unsafe binary_to_term・Atom 枯渇 DoS・SQL/HTML 生展開',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-502',
    owaspAsvs: 'V5.5.1 BEAM Atom Table & Phoenix Deserialization Safety',
    appliesTo: (ctx) =>
      ctx.ext === '.ex' || ctx.ext === '.exs' || ctx.ext === '.heex' || ctx.ext === '.leex',
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) => {
        if (line.trim().startsWith('#')) return false;
        if (
          /\bCode\.eval_string\s*\(/.test(line) ||
          (/:erlang\.binary_to_term\s*\(/.test(line) && !/:safe\b/.test(line)) ||
          /(?:^|\s):os\.cmd\s*\(/.test(line) ||
          /\bSystem\.cmd\s*\(\s*"(?:sh|bash)"\s*,\s*\[\s*"-c"/.test(line) ||
          /\bEcto\.Adapters\.SQL\.query!?\s*\([^,]+,\s*"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*#\{/i.test(line)
        ) {
          return { severityOverride: 'critical' };
        }
        if (
          /\bString\.to_atom\s*\(\s*(?!":|")[A-Za-z_]/.test(line) ||
          /\bPhoenix\.HTML\.raw\s*\(|\braw\s*\(\s*(?!["'<])[A-Za-z_@]/.test(line)
        ) {
          return { severityOverride: 'high' };
        }
        return false;
      }),
    rootCause:
      '`:safe` オプション無しの `:erlang.binary_to_term` や `Code.eval_string` は任意コード実行を許し、`String.to_atom` は回収されない BEAM Atom テーブル枯渇（ノード停止）を引き起こします。',
    defensivePatch: `# 防御パッチ (Elixir): :safe 付きデコード & String.to_existing_atom & Ecto バインド
term = :erlang.binary_to_term(payload, [:safe])
atom = String.to_existing_atom(user_key)`,
    verificationHint: 'binary_to_term(:safe 無), Code.eval_string, String.to_atom(動的引数), Ecto SQL補間が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-RB-001',
    title: 'Ruby / Rails 安全でないデシリアライズ・OS コマンド実行・ActiveRecord SQL 注入・CSRF/XSS 露出',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-502',
    owaspAsvs: 'V5.5.1 & V5.3.4 Rails Deserialization, SQLi & CSRF Hardening',
    appliesTo: (ctx) => ctx.ext === '.rb' || ctx.ext === '.erb',
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) => {
        if (line.trim().startsWith('#')) return false;
        if (
          /\bMarshal\.load\s*\(/.test(line) ||
          /\b(?:YAML|Psych)\.unsafe_load\s*\(/.test(line) ||
          /\bsystem\s*\(\s*"[^"]*#\{/.test(line) ||
          /\.(?:where|find_by_sql|order|having)\s*\(\s*"[^"]*#\{/.test(line)
        ) {
          return { severityOverride: 'critical' };
        }
        if (
          /\bskip_before_action\s+:verify_authenticity_token\b/.test(line) ||
          (/\bparams\b|#\{/.test(line) && /\.html_safe\b/.test(line)) ||
          /<%==\s*/.test(line)
        ) {
          return { severityOverride: 'high' };
        }
        if (/\bYAML\.load\s*\(/.test(line) && !/\bYAML\.(?:safe_load|unsafe_load)\b/.test(line)) {
          if (ctx.repoContext?.rubySafeYamlDefault === true) return false;
          return { severityOverride: 'medium' };
        }
        return false;
      }),
    rootCause:
      '`Marshal.load`・`YAML.unsafe_load`（および Ruby 3.1 未満 / Psych 4 未満における `YAML.load`）・文字列補間 `where("...#{}")`・`<%==`・`skip_before_action :verify_authenticity_token` は RCE・SQL 注入・XSS・CSRF バイパスにつながります。`YAML.safe_load` の明示利用を推奨します。',
    defensivePatch: `# 防御パッチ (Ruby/Rails): YAML.safe_load + プレースホルダバインド + CSRF 有効維持
data = YAML.safe_load(raw_yaml, permitted_classes: [Date])
User.where("email = ?", params[:email])`,
    verificationHint: 'Marshal.load, YAML.unsafe_load, 未固定環境の YAML.load, 補間 SQL where("...#{}"), skip verify_authenticity_token が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-SH-001',
    title: 'Shell スクリプトの動的 eval・リモートパイプ実行 (curl | sh)・危険な変数展開 rm -rf・過剰権限 chmod 777',
    stack: 'python-go-cloud',
    severity: 'high',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-78',
    owaspAsvs: 'V14.2.1 Shell & CI Script Hardening',
    appliesTo: (ctx) =>
      !isNonProductionOrTemplateFile(ctx) &&
      (ctx.ext === '.sh' || ctx.ext === '.bash' || ctx.ext === '.zsh' || ctx.isShellScript === true),
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return false;
        if (/(?:^|[;&|]\s*|\s)eval\s+(?:["']?\$|\`)/.test(line)) {
          return { severityOverride: 'critical' };
        }
        if (/\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:\/usr\/bin\/env\s+)?(?:ba|z|da)?sh\b/.test(line)) {
          return { severityOverride: 'high' };
        }
        if (
          /\brm\s+-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*\s+["']?\/?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?["']?\/(?:\*|\s|["']|$)/.test(
            line,
          ) &&
          !/\$\{[A-Za-z_][A-Za-z0-9_]*:\?/.test(line)
        ) {
          return { severityOverride: 'high' };
        }
        if (/\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/.test(line)) {
          return { severityOverride: 'medium' };
        }
        return false;
      }, 6),
    rootCause:
      'シェルでの `eval "$var"` や `curl | bash` は任意コード実行を招き、`:?` ガード無しの `rm -rf "$DIR/"` は未定義変数時にルート破壊を引き起こします。`chmod 777` は全ユーザーへ書換権限を開放します。',
    defensivePatch: `# 防御パッチ (Shell): set -euo pipefail + 安全な変数ガード + chmod 750
set -euo pipefail
rm -rf "\${BUILD_DIR:?}/dist"`,
    verificationHint: 'eval 動的展開, curl|bash, 未ガード rm -rf "$VAR/", chmod 777 が 0 件であることを確認。',
  },

  // =========================================================================
  // 4. Supply-Chain & Secrets (supply-chain-secrets)
  // =========================================================================
  {
    ruleId: 'LNG-SEC-001',
    title: 'ソースコード・構成ファイル内のハードコードされた機密情報・秘密鍵',
    stack: 'supply-chain-secrets',
    severity: 'critical',
    stride: 'Information Disclosure',
    cwe: 'CWE-798',
    owaspAsvs: 'V2.10.4 Zero Hardcoded Credentials',
    appliesTo: (ctx) =>
      !isNonProductionOrTemplateFile(ctx) &&
      ctx.ext !== '.lock' &&
      ctx.baseName !== 'pnpm-lock.yaml' &&
      ctx.baseName !== 'package-lock.json',
    evaluate: (ctx) => {
      const hits: Array<{ line: number; snippet: string }> = [];
      for (const lineNum of ctx.redactedLineNumbers) {
        const idx = lineNum - 1;
        const line = ctx.redactedLines[idx] ?? '';
        const trimmed = line.trim();
        if (!trimmed || isCommentOrRegexDef(trimmed) || trimmed.startsWith('#')) continue;
        // Skip Firebase Web SDK public client apiKey inside firebaseConfig / initializeApp blocks
        if (
          /\bapiKey\s*:[^\r\n]*\[REDACTED_(?:GCP_API_KEY|SECRET)\]/.test(line)
        ) {
          const windowText = ctx.redactedLines
            .slice(Math.max(0, idx - 6), Math.min(ctx.redactedLines.length, idx + 7))
            .join('\n');
          if (
            /\b(?:authDomain|messagingSenderId|appId|storageBucket|firebase\.initializeApp|FIREBASE_CONFIG|WEB_CONFIG)\b/.test(
              windowText,
            )
          ) {
            continue;
          }
        }
        hits.push({
          line: lineNum,
          snippet: sliceRedactedWindow(ctx.redactedLines, idx),
        });
        if (hits.length >= 3) break;
      }
      return hits;
    },
    rootCause:
      'リポジトリ内に API キー・秘密鍵・パスワード文字列が直接記述されており、Git 履歴やクライアント配布物を経由した資格情報漏洩リスクがあります（表示・送信前に自動マスク済み）。',
    defensivePatch: `# 防御パッチ: キーを即時ローテーションして失効させ、環境変数または Secret Manager 参照へ移行
# 1. Google Cloud Secret Manager または実行時環境変数から取得
export GEMINI_API_KEY="$(gcloud secrets versions access latest --secret=gemini-api-key)"
# 2. .gitignore に .env / .env.* を必ず登録`,
    verificationHint: 'リポジトリ全体に対する Secret Redactor スキャンで検出数が 0 件になることを確認。',
  },
  {
    ruleId: 'LNG-SEC-002',
    title: 'GitHub Actions の pull_request_target 使用または未固定サードパーティ Action',
    stack: 'supply-chain-secrets',
    severity: 'high',
    stride: 'Tampering',
    cwe: 'CWE-829',
    owaspAsvs: 'V14.2.3 CI/CD Supply-Chain Pinning',
    appliesTo: (ctx) =>
      ctx.relativePath.includes('.github/workflows/') && (ctx.ext === '.yml' || ctx.ext === '.yaml'),
    evaluate: (ctx) => {
      const hasPrTarget = /\bpull_request_target\b/.test(ctx.redactedContent);
      return findMatchingLines(
        ctx,
        (line) => {
          if (/\bpull_request_target\b/.test(line)) return true;
          const trimmed = line.trim();
          if (/\buses:\s*[^@\s]+@(?:main|master|latest|HEAD|dev|develop)\s*$/.test(trimmed)) {
            return true;
          }
          const tagMatch = trimmed.match(/\buses:\s*([^@\s]+)@(v\d+(?:\.\d+)*)\s*$/);
          if (!tagMatch) return false;
          const actionRepo = tagMatch[1] ?? '';
          if (
            !hasPrTarget &&
            /^(?:actions\/|github\/|google-github-actions\/|hashicorp\/|subosito\/flutter-action\b|erlef\/setup-beam\b|Swatinem\/rust-cache\b|aws-actions\/|azure\/|docker\/)/.test(
              actionRepo,
            )
          ) {
            return false;
          }
          return true;
        },
      );
    },
    rootCause:
      '`pull_request_target` はフォーク PR にシークレット読取権限を与えかねず、タグ指定のみの `uses: action@v4` はタグ書き換えによるサプライチェーン汚染を受けます。',
    defensivePatch: `# 防御パッチ: 最小権限 permissions と 40桁フルコミット SHA 固定を徹底
permissions:
  contents: read

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1 pinned SHA`,
    verificationHint: '.github/workflows 配下の全 uses が 40 桁 16進 SHA に固定され、permissions が明示宣言されていることを確認。',
  },
  {
    ruleId: 'LNG-SEC-004',
    title: 'GitHub Actions シェル実行への外部イベント入力直接展開（CI コマンド注入露出）',
    stack: 'supply-chain-secrets',
    severity: 'critical',
    stride: 'Elevation of Privilege',
    cwe: 'CWE-78',
    owaspAsvs: 'V14.2.3 CI/CD Untrusted Context Isolation',
    appliesTo: (ctx) =>
      ctx.relativePath.includes('.github/workflows/') && (ctx.ext === '.yml' || ctx.ext === '.yaml'),
    evaluate: (ctx) =>
      findMatchingLines(ctx, (line) => {
        if (/^\s*[A-Z_][A-Z0-9_]*\s*:\s*['"]?\$\{\{[^}]+\}\}['"]?\s*$/.test(line)) {
          return false;
        }
        return /\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|discussion\.(?:title|body)|commits\[[^\]]+\]\.message|head_commit\.message|pages\[[^\]]+\]\.page_name)\s*\}\}/.test(
          line,
        );
      }),
    rootCause:
      'PR タイトル・Issue 本文・ブランチ名などの外部入力（`github.event.*`）を `run:` スクリプト内で直接 `${{ ... }}` 展開すると、シェル実行前に文字列展開されて CI トークン窃取・任意コマンド実行が成立します。',
    defensivePatch: `# 防御パッチ: env: 中間環境変数へ束縛し、シェル側では二重引用符付き "$PR_TITLE" として参照
- name: Validate PR metadata safely
  env:
    PR_TITLE: \${{ github.event.pull_request.title }}
  run: |
    printf '%s\\n' "$PR_TITLE" | head -c 120`,
    verificationHint: 'run: ブロック内に github.event.* の直接 ${{ }} 展開が 0 件であり、すべて env: 経由であることを確認。',
  },
  {
    ruleId: 'LNG-SEC-006',
    title: 'ソース・構成ファイル内の双方向制御文字（Trojan Source BiDi 偽装露出）',
    stack: 'supply-chain-secrets',
    severity: 'critical',
    stride: 'Tampering',
    cwe: 'CWE-451',
    owaspAsvs: 'V14.2.1 Trojan Source & BiDi Control Defense',
    appliesTo: (ctx) =>
      !isNonProductionOrTemplateFile(ctx) &&
      (JS_TS_EXTS.has(ctx.ext) ||
        ['.py', '.go', '.dart', '.rs', '.java', '.kt', '.swift', '.sh', '.yml', '.yaml', '.tf', '.rules', '.json', '.gql', '.graphql', '.sql'].includes(ctx.ext)),
    evaluate: (ctx) => {
      const bidiRe = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;
      if (!bidiRe.test(ctx.redactedContent)) return [];
      const hits: StaticRuleMatch[] = [];
      for (let i = 0; i < ctx.redactedLines.length; i++) {
        const line = ctx.redactedLines[i] ?? '';
        if (!bidiRe.test(line)) continue;
        hits.push({
          line: i + 1,
          snippet: sliceRedactedWindow(ctx.redactedLines, i),
        });
        if (hits.length >= 3) break;
      }
      return hits;
    },
    rootCause:
      'ソースコードや IaC/設定ファイル内の双方向制御文字（U+202A–U+202E / U+2066–U+2069）は、人間のコードレビューではコメントに見える処理をコンパイラ/インタプリタ上で実行文として解釈させる Trojan Source 攻撃を成立させます。',
    defensivePatch: `# 防御パッチ: 双方向制御文字 (BiDi) を完全除去し ASCII 制御検証を CI ゲート化
# rg -n "[\\u202A-\\u202E\\u2066-\\u2069\\u200E\\u200F\\u061C]" src/ が 0 件であることを強制`,
    verificationHint: '全ソース・IaC・Workflow ファイルから BiDi 制御文字が 0 件であることを確認。',
  },
  {
    ruleId: 'LNG-SEC-007',
    title: 'クラウドメタデータ・NAT64 / IPv4射影IPv6 を標的とする SSRF 露出',
    stack: 'python-go-cloud',
    severity: 'critical',
    stride: 'Information Disclosure',
    cwe: 'CWE-918',
    owaspAsvs: 'V10.2.3 Cloud Metadata & IPv6/NAT64 SSRF Defense',
    appliesTo: (ctx) =>
      JS_TS_EXTS.has(ctx.ext) || ['.py', '.go', '.dart', '.sh'].includes(ctx.ext),
    evaluate: (ctx) => {
      const hasClientCandidate =
        /\b(?:fetch|axios|got|requests\.|httpx\.|urlopen|http\.(?:Get|Post|NewRequest)|curl)\b/.test(
          ctx.redactedContent,
        );
      if (!hasClientCandidate) return [];
      const { urlVars } = collectOneHopTaintedVars(ctx.redactedLines);
      const clientCallRe =
        /\b(?:fetch|axios(?:\.(?:get|post|request))?|got|requests\.(?:get|post|request)|httpx\.(?:get|post|AsyncClient)|urllib\.request\.urlopen|http\.(?:Get|Post|NewRequest)|curl)\b/;
      const metadataOrTransitionTargetRe =
        /(?:169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254|::ffff:(?:169\.254\.169\.254|a9fe:a9fe)|64:ff9b::(?:169\.254\.169\.254|a9fe:a9fe)|\b2852039166\b|\b0xa9fea9fe\b)/i;
      const pyGoDirectUntrustedRe =
        /\b(?:requests\.(?:get|post|request)|httpx\.(?:get|post)|urllib\.request\.urlopen|http\.(?:Get|Post|NewRequest))\s*\(\s*(?:[^)]*(?:request\.(?:args|form|values|query_params|GET)|r\.URL\.Query\(\)\.Get\s*\())/;
      const pyGoVarCallRe =
        /\b(?:requests\.(?:get|post|request)|httpx\.(?:get|post)|urllib\.request\.urlopen|http\.(?:Get|Post|NewRequest))\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,)]/;
      return findMatchingLines(
        ctx,
        (line) => {
          if (line.trim().startsWith('#')) return false;
          if (!clientCallRe.test(line)) return false;
          return (
            metadataOrTransitionTargetRe.test(line) ||
            pyGoDirectUntrustedRe.test(line) ||
            isSimpleCallWithVar(line, pyGoVarCallRe, urlVars)
          );
        },
      );
    },
    rootCause:
      'IPv4/IPv6 基本検査をすり抜ける NAT64（`64:ff9b::/96`）、IPv4 射影 IPv6（`::ffff:169.254.169.254`）、10/16進表記 IP、または未検証リクエストパラメータ経由のアウトバウンド HTTP リクエストは、GCP/AWS メタデータサーバーからのトークン窃取に直結します。',
    defensivePatch: `// 防御パッチ: DNS 解決後 IP 検証（169.254.0.0/16, ::ffff:0:0/96, 64:ff9b::/96, fc00::/7 拒否）＋ 許可ホスト Allowlist
// Python: ipaddress.ip_address(resolved).is_global かつ ipv4_mapped / NAT64 64:ff9b::/96 拒否`,
    verificationHint: '169.254.169.254 / [::ffff:169.254.169.254] / [64:ff9b::169.254.169.254] 宛て要求が DNS 解決前後に拒否されることを確認。',
  },
];

function findContainingOrphanDirectory(
  relPath: string,
  orphanDirs: ReadonlySet<string> | undefined,
): string | undefined {
  if (!orphanDirs || orphanDirs.size === 0) return undefined;
  for (const dir of orphanDirs) {
    if (relPath === dir || relPath.startsWith(`${dir}/`)) {
      return dir;
    }
  }
  return undefined;
}

export function evaluateFileRules(ctx: FileContext): SecurityFinding[] {
  if (ctx.skipSelfPatternDefinitions === true || isNonProductionOrTemplateFile(ctx)) {
    return [];
  }
  const safeFilePath = redactSecrets(ctx.relativePath).redactedText;
  const orphanDir = findContainingOrphanDirectory(
    safeFilePath,
    ctx.repoContext?.orphanDirectories,
  );
  const findings: SecurityFinding[] = [];
  for (const rule of STATIC_RULES) {
    if (!rule.appliesTo(ctx)) continue;
    const isCredentialLeakRule =
      rule.ruleId === 'LNG-SEC-001' ||
      rule.ruleId === 'LNG-SEC-005' ||
      rule.ruleId === 'LNG-TS-004';
    const matches = rule.evaluate(ctx);
    for (const match of matches) {
      const baseSeverity = match.severityOverride ?? rule.severity;
      const effectiveSeverity: SeverityLevel =
        orphanDir && !isCredentialLeakRule ? 'low' : baseSeverity;
      const baseRootCause = match.rootCauseOverride ?? rule.rootCause;
      const effectiveRootCause = orphanDir
        ? `【孤立資産 (Orphan Asset): \`${orphanDir}/\`】CI・firebase.json・デプロイ定義から未参照のディレクトリです。パッチ修正ではなく「未使用ディレクトリの削除可否確認」を優先してください。 — ${baseRootCause}`
        : baseRootCause;
      const basePatch = match.defensivePatchOverride ?? rule.defensivePatch;
      const effectivePatch = orphanDir
        ? `# [最優先推奨] 未使用ディレクトリの削除可否確認（${orphanDir}/）\n# CI・firebase.json・デプロイ定義から未参照のため、パッチ修正前に退役済み資産として削除可能か確認してください。\n\n${basePatch}`
        : basePatch;
      const isOrphan = Boolean(orphanDir || match.orphanAsset);

      findings.push({
        id: `${rule.ruleId}:${safeFilePath}:${match.line}`,
        ruleId: rule.ruleId,
        title: rule.title,
        stack: rule.stack,
        severity: effectiveSeverity,
        stride: rule.stride,
        cwe: rule.cwe,
        owaspAsvs: rule.owaspAsvs,
        filePath: safeFilePath,
        line: match.line,
        snippetRedacted: match.snippet,
        rootCause: effectiveRootCause,
        defensivePatch: effectivePatch,
        verificationHint: rule.verificationHint,
        source: 'static-rule',
        ...(isOrphan ? { orphanAsset: true } : {}),
      });
    }
  }
  return findings;
}

export function classifyFileStack(relativePath: string, isShellScript = false): StackDomain {
  const ext = path.extname(relativePath).toLowerCase();
  const base = path.basename(relativePath);
  if (
    isShellScript ||
    ext === '.sh' ||
    ext === '.bash' ||
    ext === '.zsh'
  ) {
    return 'python-go-cloud';
  }
  if (
    ext === '.dart' ||
    ext === '.rules' ||
    ext === '.gql' ||
    ext === '.graphql' ||
    ext === '.swift' ||
    base === 'pubspec.yaml' ||
    base === 'Package.swift' ||
    base === 'firebase.json' ||
    base === 'dataconnect.yaml' ||
    base === 'AndroidManifest.xml' ||
    base === 'Info.plist'
  ) {
    return 'flutter-firebase';
  }
  if (
    PHP_EXTS.has(ext) ||
    ext === '.twig' ||
    base === 'composer.json' ||
    base === 'composer.lock' ||
    ext === '.py' ||
    ext === '.go' ||
    ext === '.tf' ||
    ext === '.rs' ||
    ext === '.ex' ||
    ext === '.exs' ||
    ext === '.heex' ||
    ext === '.leex' ||
    ext === '.rb' ||
    ext === '.erb' ||
    base === 'Dockerfile' ||
    base.startsWith('Dockerfile.') ||
    base === 'go.mod' ||
    base === 'Cargo.toml' ||
    base === 'mix.exs' ||
    base === 'Gemfile' ||
    base === 'pyproject.toml' ||
    base === 'requirements.txt'
  ) {
    return 'python-go-cloud';
  }
  if (
    JS_TS_EXTS.has(ext) ||
    /^(?:next|nuxt|svelte|astro|vite)\.config\./.test(base) ||
    base === 'angular.json' ||
    ext === '.html' ||
    ext === '.css'
  ) {
    return 'ts-web-api';
  }
  return 'supply-chain-secrets';
}
