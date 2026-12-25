import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpConfigClient, ReportLanguage } from '../types.ts';
import {
  LOCKFILES,
  NODE_LOCKFILES,
  buildCoverageLedgerFromPaths,
  classifyManifestStack,
  normalizeFlutterAndroidJvmStacks,
  scanCoverageLedgerForDirectory as scanCoverageLedgerPaths,
  type CoverageGapCategory,
  type CoverageGapItem,
  type CoverageGapLedger,
} from './coverage-ledger.ts';
import {
  buildUpdateDecisionBrief,
  type DecisionBrief,
} from './decision-advisor.ts';
export {
  buildCoverageLedgerFromPaths,
  type CoverageGapCategory,
  type CoverageGapItem,
  type CoverageGapLedger,
} from './coverage-ledger.ts';
export {
  SUPPORTED_TECH_CATALOG,
  TECH_CATALOG_CATEGORIES,
  getTechCatalogSummary,
  type TechCatalogCategory,
  type TechCatalogCategoryMeta,
  type TechCatalogItem,
  type TechCatalogSummary,
} from './tech-catalog.ts';

export const CANONICAL_REPO_URL = 'https://github.com/Atlas-Associates-Inc/atlas-longinus.git';
export const CANONICAL_REPO_WEB_URL = 'https://github.com/Atlas-Associates-Inc/atlas-longinus';

export interface FrontierModelRecommendation {
  readonly tier: 'Tier S (Primary Complex Synthesis)' | 'Tier A (Fast Cross-File & Verification)';
  readonly provider: 'Google' | 'Anthropic';
  readonly displayName: string;
  readonly modelId: string;
  readonly why: string;
}

export const RECOMMENDED_FRONTIER_MODELS: readonly FrontierModelRecommendation[] = Object.freeze([
  {
    tier: 'Tier S (Primary Complex Synthesis)',
    provider: 'Google',
    displayName: 'Orchestrator (Carbon)',
    modelId: 'gemini-pro-orchestrator',
    why: 'Planner (Gemini 4 Carbon High) x Executor (Gemini 4 Hydrogen) solves multi-package dependency constraints, OSV CVEs, and zero-regression security boundaries simultaneously.',
  },
  {
    tier: 'Tier S (Primary Complex Synthesis)',
    provider: 'Google',
    displayName: 'Gemini 4 Carbon (High)',
    modelId: 'gemini-4-carbon-high',
    why: 'Flagship deep reasoning architecture audit and multi-constraint remediation synthesis without breaking runtime pins or CDN/auth invariants.',
  },
  {
    tier: 'Tier S (Primary Complex Synthesis)',
    provider: 'Anthropic',
    displayName: 'Claude Opus 5.5 (High) / Claude Code',
    modelId: 'claude-opus-5-5-high',
    why: 'Top-tier Claude reasoning for multi-stack security patching, Composer/npm migration planning, and strict contract preservation.',
  },
  {
    tier: 'Tier A (Fast Cross-File & Verification)',
    provider: 'Google',
    displayName: 'Orchestrator (Neon) / Gemini 4 Neon (XHigh)',
    modelId: 'gemini-pro-orchestrator-neon',
    why: 'High-throughput multi-file upgrade execution and deterministic test gate verification across JS/TS, PHP, Flutter, Python, Go, and Rust.',
  },
  {
    tier: 'Tier A (Fast Cross-File & Verification)',
    provider: 'Anthropic',
    displayName: 'Claude Sonnet (Extended Thinking)',
    modelId: 'Claude Sonnet (Extended Thinking)',
    why: 'Balanced high-accuracy cross-file execution and verification inside Claude Code workspaces.',
  },
]);

export interface LockedPackageDescriptor {
  ecosystem: string;
  name: string;
  version: string;
  lockfiles: string[];
}

export interface OptimalDependencyAction {
  ecosystem: string;
  package: string;
  currentVersion: string;
  manifestRange: string | null;
  recommendedTargetVersion: string | null;
  advisoryIds: string[];
  tier: 'tier1-safe' | 'tier2-major';
  reason: string;
  lockfiles: string[];
}

export interface CleanupJunkEntry {
  path: string;
  bytes: number;
  reason: string;
}

export interface CleanupCacheEntry {
  path: string;
  bytes: number;
  fileCount: number;
  truncated: boolean;
  reason: string;
}

export interface UpdatePreflightReport {
  schemaVersion: 2;
  cwd: string;
  auditedAt: string;
  liveMode: boolean;
  git: {
    isGitRepo: boolean;
    gitRoot: string | null;
    branch: string | null;
    head: string | null;
    dirtyCount: number;
    trackedFilesCount: number;
  };
  runtimePins: {
    nodeEngines: string | null;
    nvmrc: string | null;
    phpRequire: string | null;
    flutterFvm: string | null;
  };
  detectedStacks: Record<string, string[]>;
  detectedFrameworks: string[];
  githubActions: {
    workflowFiles: number;
    pinnedShaCount: number;
    unpinnedReferences: string[];
  };
  lockfilePackageCounts: Record<string, number>;
  osvAudit: {
    status: 'offline-skipped' | 'no-lockfile-packages' | 'ok' | 'unavailable' | 'parse-error';
    scannedPackages: number;
    byEcosystem: Record<string, number>;
    vulnerablePackageCount: number;
    vulnerabilities: Array<{
      ecosystem: string;
      package: string;
      version: string;
      fixedVersions: string[];
      advisoryIds: string[];
      lockfiles: string[];
    }>;
  };
  optimalActions: OptimalDependencyAction[];
  gitPins: Array<{
    file: string;
    ecosystem: string;
    package: string;
    repoUrl: string;
    refType: string;
    pinnedRef: string;
    status: string;
    latestRef: string | null;
  }>;
  mcpPins: Array<{
    file: string;
    server: string;
    registry: string;
    package: string;
    pinnedVersion: string;
  }>;
  cleanup: {
    safeAutoDelete: CleanupJunkEntry[];
    reclaimableCaches: CleanupCacheEntry[];
    protectedSamples: string[];
  };
  hygieneScore: number;
  decisionBrief: DecisionBrief;
  coverageLedger: CoverageGapLedger;
  recommendedModels: readonly FrontierModelRecommendation[];
}

export interface UpdateDeltaReceipt {
  osvVulnerableBefore: number;
  osvVulnerableAfter: number;
  osvVulnerableDelta: number;
  tier1ActionsBefore: number;
  tier1ActionsAfter: number;
  tier2ActionsBefore: number;
  tier2ActionsAfter: number;
  unpinnedActionsBefore: number;
  unpinnedActionsAfter: number;
  safeJunkBefore: number;
  safeJunkAfter: number;
  reclaimableBytesBefore: number;
  reclaimableBytesAfter: number;
  reclaimableBytesFreed: number;
  hygieneScoreBefore: number;
  hygieneScoreAfter: number;
  hygieneScoreDelta: number;
}

export interface CanonicalFreshnessResult {
  canonicalUrl: string;
  localRoot: string;
  localVersion: string;
  localCommit: string | null;
  remoteCommit: string | null;
  zeroDependenciesVerified: boolean;
  status: 'up-to-date' | 'update-available' | 'offline-fallback';
  safeSyncCommand: string;
}

export interface UpdatePreflightDeps {
  fetchFn?: typeof fetch;
  execFileFn?: (
    command: string,
    args: readonly string[],
    options: { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number },
  ) => string;
  now?: () => string;
}

export interface UpdatePreflightOptions {
  live?: boolean;
  deps?: UpdatePreflightDeps;
}

const MAX_MANIFEST_DEPTH = 5;
const DIR_SIZE_MAX_ENTRIES = 10_000;
const OSV_BATCH_SIZE = 500;
const LIVE_TIMEOUT_MS = 10_000;

const HARD_PROTECTED_BASENAMES = new Set([
  'GoogleService-Info.plist',
  'google-services.json',
  ...LOCKFILES,
]);

const HARD_PROTECTED_EXTS = new Set([
  '.pem',
  '.p12',
  '.pfx',
  '.jks',
  '.keystore',
  '.mobileprovision',
  '.pdf',
  '.dmg',
  '.pkg',
  '.ipa',
  '.aab',
  '.apk',
]);

const SKIP_RECURSE_DIRS = new Set([
  '.git',
  '.firebase',
  'node_modules',
  '.pnpm-store',
  '.yarn',
  '.dart_tool',
  '.fvm',
  '.pub-cache',
  '.symlinks',
  '.plugin_symlinks',
  'Pods',
  'DerivedData',
  'target',
  '_build',
  '.venv',
  'venv',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.output',
  '.astro',
  'dist',
  'build',
  'out',
  'coverage',
  '.turbo',
  '.cache',
  '.parcel-cache',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '__pycache__',
  '.terraform',
  '.gradle',
  '.worktrees',
  'vendor',
]);

const RECLAIMABLE_CACHE_DIRS = new Map<string, string>([
  ['__pycache__', 'Python bytecode cache'],
  ['.pytest_cache', 'Pytest cache'],
  ['.mypy_cache', 'Mypy type-check cache'],
  ['.ruff_cache', 'Ruff linter cache'],
  ['.dart_tool', 'Dart/Flutter build tool cache'],
  ['.next', 'Next.js build/cache output'],
  ['.nuxt', 'Nuxt build cache'],
  ['.svelte-kit', 'SvelteKit build output'],
  ['.astro', 'Astro build cache'],
  ['dist', 'Distribution build output (keep if active runtime)'],
  ['build', 'Build artifacts directory'],
  ['out', 'Exported build output'],
  ['coverage', 'Test coverage output'],
  ['.turbo', 'Turborepo cache'],
  ['.parcel-cache', 'Parcel bundler cache'],
  ['DerivedData', 'Xcode DerivedData cache'],
  ['_build', 'Elixir/Mix build output'],
  ['target', 'Cargo/Rust build target output'],
]);

const SAFE_JUNK_BASENAMES = new Set(['.DS_Store', 'Thumbs.db', 'Desktop.ini']);
const SAFE_JUNK_SUFFIXES = ['.bak', '.orig', '.tmp', '.swp', '.swo'];

const SHEBANG_SHELL_PREFIX_RE =
  /^#!\s*\/(?:usr\/bin\/env\s+(?:-S\s+)?)?(?:bin\/|usr\/bin\/)?(?:ba|z|da|k|a)?sh\b/;

const FRAMEWORK_RULES: ReadonlyArray<readonly [string, string]> = [
  ['next', 'Next.js'],
  ['react', 'React'],
  ['vue', 'Vue.js'],
  ['nuxt', 'Nuxt'],
  ['svelte', 'Svelte'],
  ['@sveltejs/kit', 'SvelteKit'],
  ['astro', 'Astro'],
  ['@angular/core', 'Angular'],
  ['express', 'Express'],
  ['fastify', 'Fastify'],
  ['hono', 'Hono'],
  ['@nestjs/core', 'NestJS'],
  ['prisma', 'Prisma'],
  ['drizzle-orm', 'Drizzle ORM'],
  ['jquery', 'jQuery'],
  ['bun-types', 'Bun'],
];

function isHardProtectedFile(relPosix: string): boolean {
  const base = path.posix.basename(relPosix);
  if (HARD_PROTECTED_BASENAMES.has(base)) return true;
  if (base === '.env' || base.startsWith('.env.')) return true;
  const ext = path.posix.extname(base).toLowerCase();
  return HARD_PROTECTED_EXTS.has(ext);
}

function isSafeJunkFilename(baseName: string): boolean {
  if (SAFE_JUNK_BASENAMES.has(baseName)) return true;
  if (baseName.endsWith('~') && baseName.length > 1) return true;
  const lower = baseName.toLowerCase();
  return SAFE_JUNK_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

function defaultExecFile(
  command: string,
  args: readonly string[],
  options: { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number },
): string {
  return execFileSync(command, [...args], {
    cwd: options.cwd ?? os.tmpdir(),
    env: options.env ?? process.env,
    encoding: 'utf8',
    shell: false,
    timeout: options.timeout ?? 5_000,
    maxBuffer: 8 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function probeGitState(rootDir: string, execFn: NonNullable<UpdatePreflightDeps['execFileFn']>) {
  const cleanEnv: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.startsWith('GIT_') && v !== undefined) cleanEnv[k] = v;
  }
  cleanEnv['GIT_OPTIONAL_LOCKS'] = '0';
  cleanEnv['GIT_CONFIG_NOSYSTEM'] = '1';
  cleanEnv['GIT_CONFIG_GLOBAL'] = os.devnull;

  const gitArgs = (extra: string[]) => [
    '--no-optional-locks',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.hooksPath=/dev/null',
    '-C',
    rootDir,
    ...extra,
  ];
  const tryGit = (extra: string[]): string | null => {
    try {
      return execFn('git', gitArgs(extra), { cwd: rootDir, env: cleanEnv, timeout: 5_000 }).replace(/\r?\n$/, '');
    } catch {
      return null;
    }
  };

  const topOut = tryGit(['rev-parse', '--show-toplevel']);
  if (!topOut) {
    return { isGitRepo: false, gitRoot: null, branch: null, head: null, dirtyCount: 0, trackedFiles: new Set<string>() };
  }
  let gitRoot = topOut;
  try {
    gitRoot = fs.realpathSync(topOut);
  } catch {
    // Keep topOut
  }
  const branch = tryGit(['rev-parse', '--abbrev-ref', 'HEAD']);
  const head = tryGit(['rev-parse', '--short', 'HEAD']);
  const statusOut = tryGit(['status', '--porcelain=v1']) ?? '';
  const lsOut = tryGit(['ls-files', '-z']) ?? '';
  const dirtyCount = statusOut ? statusOut.split('\n').filter(Boolean).length : 0;
  const trackedFiles = new Set<string>();
  if (lsOut) {
    for (const rel of lsOut.split('\0')) {
      if (rel) trackedFiles.add(rel.replaceAll(path.sep, '/'));
    }
  }
  return { isGitRepo: true, gitRoot, branch, head, dirtyCount, trackedFiles };
}

function inspectCacheDirectory(absDir: string, gitRootReal: string, trackedFiles: ReadonlySet<string>) {
  let bytes = 0;
  let fileCount = 0;
  let hasProtectedOrTracked = false;
  const stack = [absDir];
  let visited = 0;
  while (stack.length > 0 && visited < DIR_SIZE_MAX_ENTRIES) {
    const curr = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(curr, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (++visited > DIR_SIZE_MAX_ENTRIES) break;
      if (entry.isSymbolicLink()) continue;
      const childPath = path.join(curr, entry.name);
      const relPosix = path.relative(gitRootReal, childPath).replaceAll(path.sep, '/');
      if (entry.isDirectory()) {
        stack.push(childPath);
      } else if (entry.isFile()) {
        if (isHardProtectedFile(relPosix) || trackedFiles.has(relPosix)) {
          hasProtectedOrTracked = true;
        }
        try {
          bytes += fs.lstatSync(childPath).size;
          fileCount += 1;
        } catch {
          // Ignore stat error
        }
      }
    }
  }
  return { bytes, fileCount, hasProtectedOrTracked, truncated: visited >= DIR_SIZE_MAX_ENTRIES };
}

function walkWorkspace(rootReal: string, gitInfo: ReturnType<typeof probeGitState>) {
  const stacks = new Map<string, string[]>();
  const safeAutoDelete: CleanupJunkEntry[] = [];
  const reclaimableCaches: CleanupCacheEntry[] = [];
  const protectedSamples: string[] = [];
  const mcpConfigFiles: string[] = [];
  const allRelativePaths: string[] = [];
  const shebangShellPaths = new Set<string>();

  const addManifest = (stack: string, relPosix: string) => {
    if (!stacks.has(stack)) stacks.set(stack, []);
    stacks.get(stack)!.push(relPosix);
  };

  const toGitRel = (absPath: string) => {
    if (!gitInfo.isGitRepo || !gitInfo.gitRoot) return null;
    const rel = path.relative(gitInfo.gitRoot, absPath).replaceAll(path.sep, '/');
    return rel.startsWith('..') ? null : rel;
  };

  const visit = (dirPath: string, depth: number) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
      return;
    }
    const siblingNames = new Set(entries.map((e) => e.name));
    const isElixirParent = siblingNames.has('mix.exs');
    const isVendoredParent =
      siblingNames.has('go.mod') || siblingNames.has('composer.json') || siblingNames.has('Gemfile');

    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      let lst: fs.Stats;
      try {
        lst = fs.lstatSync(fullPath);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) {
        try {
          const resolved = fs.realpathSync(fullPath);
          if (!resolved.startsWith(rootReal + path.sep) && resolved !== rootReal) continue;
        } catch {
          continue;
        }
      }

      const relPosix = path.relative(rootReal, fullPath).replaceAll(path.sep, '/');
      const gitRel = toGitRel(fullPath) ?? relPosix;

      if (entry.isDirectory()) {
        if (entry.name === 'deps' && isElixirParent) continue;
        if (entry.name === 'vendor' && isVendoredParent) continue;
        if (RECLAIMABLE_CACHE_DIRS.has(entry.name)) {
          const stats = inspectCacheDirectory(fullPath, gitInfo.gitRoot ?? rootReal, gitInfo.trackedFiles);
          if (!stats.hasProtectedOrTracked && stats.fileCount > 0) {
            reclaimableCaches.push({
              path: relPosix,
              reason: RECLAIMABLE_CACHE_DIRS.get(entry.name) ?? 'Build cache',
              bytes: stats.bytes,
              fileCount: stats.fileCount,
              truncated: stats.truncated,
            });
          }
          continue;
        }
        if (SKIP_RECURSE_DIRS.has(entry.name)) continue;
        if (depth < MAX_MANIFEST_DEPTH) visit(fullPath, depth + 1);
        continue;
      }

      if (!entry.isFile()) continue;

      if (isHardProtectedFile(relPosix)) {
        if (protectedSamples.length < 30) protectedSamples.push(relPosix);
      } else if (isSafeJunkFilename(entry.name) && !gitInfo.trackedFiles.has(gitRel)) {
        safeAutoDelete.push({ path: relPosix, bytes: lst.size, reason: 'Untracked OS/editor temp file' });
      }

      const stack = classifyManifestStack(relPosix, entry.name);
      if (stack) {
        addManifest(stack, relPosix);
        if (stack === 'mcp-config') mcpConfigFiles.push(fullPath);
      }

      allRelativePaths.push(relPosix);
      if (path.posix.extname(entry.name) === '' && lst.size > 2 && lst.size <= 512 * 1024) {
        try {
          const fd = fs.openSync(fullPath, 'r');
          try {
            const buf = Buffer.alloc(160);
            const bytes = fs.readSync(fd, buf, 0, 160, 0);
            const firstLine = buf.subarray(0, bytes).toString('utf8').split(/\r?\n/, 1)[0] ?? '';
            if (SHEBANG_SHELL_PREFIX_RE.test(firstLine)) shebangShellPaths.add(relPosix);
          } finally {
            fs.closeSync(fd);
          }
        } catch {
          // Ignore unreadable extensionless file
        }
      }
    }
  };

  visit(rootReal, 0);
  const normalizedStacks = normalizeFlutterAndroidJvmStacks(Object.fromEntries(stacks.entries()));
  return {
    stacks: normalizedStacks,
    safeAutoDelete,
    reclaimableCaches,
    protectedSamples,
    mcpConfigFiles,
    allRelativePaths,
    shebangShellPaths,
  };
}

/**
 * Parses lockfiles across 10 ecosystems (npm, Packagist, crates.io, Pub, PyPI, Hex, Go, RubyGems, Maven, NuGet)
 * into deduplicated OSV.dev package descriptors.
 */
export function parseLockfilesForOsv(
  rootReal: string,
  stacks: Readonly<Record<string, readonly string[]>>,
): LockedPackageDescriptor[] {
  const dedup = new Map<string, LockedPackageDescriptor>();
  const addPkg = (ecosystem: string, name: string | undefined, version: string | undefined, relLock: string) => {
    if (!name || !version) return;
    const cleanVer = ecosystem === 'Packagist' ? version.replace(/^v(?=\d)/i, '') : version;
    const key = `${ecosystem}:${name}@${cleanVer}`;
    if (!dedup.has(key)) {
      dedup.set(key, { ecosystem, name, version: cleanVer, lockfiles: [relLock] });
    } else {
      const entry = dedup.get(key)!;
      if (!entry.lockfiles.includes(relLock)) entry.lockfiles.push(relLock);
    }
  };

  // 1. npm (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock JSONC, deno.lock)
  for (const relLock of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === 'package-lock.json')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relLock), 'utf8')) as {
        packages?: Record<string, { version?: string; link?: boolean }>;
        dependencies?: Record<string, { version?: string }>;
      };
      if (parsed.packages && typeof parsed.packages === 'object') {
        for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
          if (!pkgPath || !meta?.version || meta.link) continue;
          const marker = 'node_modules/';
          const lastIdx = pkgPath.lastIndexOf(marker);
          if (lastIdx < 0) continue;
          const pkgName = pkgPath.slice(lastIdx + marker.length);
          addPkg('npm', pkgName, meta.version, relLock);
        }
      } else if (parsed.dependencies && typeof parsed.dependencies === 'object') {
        for (const [pkgName, meta] of Object.entries(parsed.dependencies)) {
          if (meta?.version) addPkg('npm', pkgName, meta.version, relLock);
        }
      }
    } catch {
      // Ignore malformed package-lock.json
    }
  }

  for (const relLock of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === 'pnpm-lock.yaml')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      // pnpm lockfile v6 / v9 syntax: 'next@16.0.0': or '/@scope/pkg@1.2.3(react@19.0.0)':
      for (const m of text.matchAll(
        /^\s{0,4}['"]?\/?(@?[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?)@([0-9]+\.[0-9]+\.[0-9]+[^('":\s]*)(?:\([^)]*\))?['"]?:\s*$/gm,
      )) {
        const cleanVer = (m[2] ?? '').split('_')[0];
        addPkg('npm', m[1], cleanVer, relLock);
      }
      // pnpm lockfile v5 syntax: /lodash/4.17.20:, /@babel/core/7.23.0:, /react-dom/18.2.0_react@18.2.0:
      for (const m of text.matchAll(
        /^\s{0,4}['"]?\/(@[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+)\/([0-9]+\.[0-9]+\.[0-9]+[^_('":\s]*)(?:_[^'":\s]+|\([^)]*\))?['"]?:\s*$/gm,
      )) {
        addPkg('npm', m[1], m[2], relLock);
      }
    } catch {
      // Ignore unreadable pnpm-lock.yaml
    }
  }

  for (const relLock of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === 'yarn.lock')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      let currentNames: string[] = [];
      for (const line of text.split(/\r?\n/)) {
        if (!line || line.startsWith('#') || line.startsWith('__metadata')) continue;
        if (!/^\s/.test(line) && line.trimEnd().endsWith(':')) {
          const header = line.trim().slice(0, -1);
          const names: string[] = [];
          for (const part of header.split(',')) {
            const cleaned = part.trim().replace(/^['"]|['"]$/g, '');
            if (/@(?:workspace|link|portal|file|exec):/i.test(cleaned)) continue;
            const idx = cleaned.indexOf('@', cleaned.startsWith('@') ? 1 : 0);
            if (idx > 0) names.push(cleaned.slice(0, idx));
          }
          currentNames = [...new Set(names)];
          continue;
        }
        if (currentNames.length > 0) {
          const verMatch = line.match(/^\s{2,4}version(?::\s*|\s+)"?([0-9]+\.[0-9]+\.[0-9]+[^"\s]*)"?/);
          if (verMatch?.[1]) {
            if (verMatch[1] !== '0.0.0-use.local') {
              for (const name of currentNames) addPkg('npm', name, verMatch[1], relLock);
            }
            currentNames = [];
          }
        }
      }
    } catch {
      // Ignore unreadable yarn.lock
    }
  }

  for (const relLock of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === 'bun.lock')) {
    try {
      const raw = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      let cleaned = '';
      let inStr = false;
      for (let i = 0; i < raw.length; i += 1) {
        const ch = raw[i]!;
        if (inStr) {
          cleaned += ch;
          if (ch === '\\' && i + 1 < raw.length) {
            cleaned += raw[i + 1]!;
            i += 1;
            continue;
          }
          if (ch === '"') inStr = false;
          continue;
        }
        if (ch === '"') {
          inStr = true;
          cleaned += ch;
          continue;
        }
        if (ch === '/' && raw[i + 1] === '/') {
          while (i < raw.length && raw[i] !== '\n') i += 1;
          if (i < raw.length) cleaned += '\n';
          continue;
        }
        cleaned += ch;
      }
      const noTrailing = cleaned.replace(/,(\s*[}\]])/g, '$1');
      const parsed = JSON.parse(noTrailing) as { packages?: Record<string, unknown[]> };
      for (const tuple of Object.values(parsed.packages ?? {})) {
        const spec = Array.isArray(tuple) ? tuple[0] : undefined;
        if (typeof spec !== 'string') continue;
        const atIdx = spec.lastIndexOf('@');
        if (atIdx <= 0) continue;
        const name = spec.slice(0, atIdx);
        const ver = spec.slice(atIdx + 1);
        if (/^[0-9]/.test(ver)) addPkg('npm', name, ver, relLock);
      }
    } catch {
      // Ignore malformed bun.lock
    }
  }

  for (const relLock of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === 'deno.lock')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relLock), 'utf8')) as {
        npm?: { packages?: Record<string, unknown>; specifiers?: Record<string, string> };
      };
      for (const pkgKey of Object.keys(parsed?.npm?.packages ?? {})) {
        const baseSpec = pkgKey.split('_')[0] ?? pkgKey;
        const atIdx = baseSpec.lastIndexOf('@');
        if (atIdx <= 0) continue;
        const name = baseSpec.slice(0, atIdx);
        const ver = baseSpec.slice(atIdx + 1);
        if (/^[0-9]/.test(ver)) addPkg('npm', name, ver, relLock);
      }
    } catch {
      // Ignore malformed deno.lock
    }
  }

  // 2. Packagist (composer.lock)
  for (const relLock of (stacks['php-composer'] ?? []).filter((m) => path.posix.basename(m) === 'composer.lock')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relLock), 'utf8')) as {
        packages?: Array<{ name?: string; version?: string }>;
        'packages-dev'?: Array<{ name?: string; version?: string }>;
      };
      for (const list of [parsed.packages ?? [], parsed['packages-dev'] ?? []]) {
        for (const pkg of list) {
          addPkg('Packagist', pkg?.name, pkg?.version, relLock);
        }
      }
    } catch {
      // Ignore malformed composer.lock
    }
  }

  // 3. crates.io (Cargo.lock)
  for (const relLock of (stacks['rust'] ?? []).filter((m) => path.posix.basename(m) === 'Cargo.lock')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      for (const block of text.split('[[package]]').slice(1)) {
        const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
        const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
        const source = block.match(/^\s*source\s*=\s*"([^"]+)"/m)?.[1];
        if (source?.startsWith('registry+')) addPkg('crates.io', name, version, relLock);
      }
    } catch {
      // Ignore unreadable Cargo.lock
    }
  }

  // 4. Hex (mix.lock)
  for (const relLock of (stacks['elixir'] ?? []).filter((m) => path.posix.basename(m) === 'mix.lock')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      for (const m of text.matchAll(/^\s*"([^"]+)":\s*\{:hex,\s*:([a-zA-Z0-9_]+),\s*"([^"]+)"/gm)) {
        addPkg('Hex', m[2], m[3], relLock);
      }
    } catch {
      // Ignore unreadable mix.lock
    }
  }

  // 5. Pub (pubspec.lock)
  for (const relLock of (stacks['flutter-dart'] ?? []).filter((m) => path.posix.basename(m) === 'pubspec.lock')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      let pkgKey: string | null = null;
      let source: string | null = null;
      let hostedName: string | null = null;
      let version: string | null = null;
      const flush = () => {
        if (pkgKey && source === 'hosted' && version) {
          addPkg('Pub', hostedName || pkgKey, version, relLock);
        }
        source = null;
        hostedName = null;
        version = null;
      };
      for (const line of text.split(/\r?\n/)) {
        const pkgMatch = line.match(/^  ([a-zA-Z0-9_]+):\s*$/);
        if (pkgMatch) {
          flush();
          pkgKey = pkgMatch[1] ?? null;
          continue;
        }
        if (!pkgKey) continue;
        const srcMatch = line.match(/^    source:\s*(\S+)/);
        if (srcMatch) source = srcMatch[1] ?? null;
        const nameMatch = line.match(/^      name:\s*"?([^"\s]+)"?/);
        if (nameMatch) hostedName = nameMatch[1] ?? null;
        const verMatch = line.match(/^    version:\s*"([^"]+)"/);
        if (verMatch) version = verMatch[1] ?? null;
      }
      flush();
    } catch {
      // Ignore unreadable pubspec.lock
    }
  }

  // 6. PyPI (uv.lock / poetry.lock / pinned == in requirements*.txt)
  for (const relLock of (stacks['python'] ?? []).filter((m) =>
    ['uv.lock', 'poetry.lock'].includes(path.posix.basename(m)),
  )) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      for (const block of text.split('[[package]]').slice(1)) {
        const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
        const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
        addPkg('PyPI', name, version, relLock);
      }
    } catch {
      // Ignore unreadable Python lockfile
    }
  }
  for (const relReq of (stacks['python'] ?? []).filter((m) =>
    ['requirements.txt', 'requirements-dev.txt'].includes(path.posix.basename(m)),
  )) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relReq), 'utf8');
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.replace(/#.*$/, '').trim();
        if (!line || line.startsWith('-')) continue;
        const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([0-9][A-Za-z0-9_.*+-]*)/);
        if (m) addPkg('PyPI', m[1], m[2], relReq);
      }
    } catch {
      // Ignore unreadable requirements.txt
    }
  }

  // 7. Go (go.mod direct/indirect require lines)
  for (const relMod of (stacks['go'] ?? []).filter((m) => path.posix.basename(m) === 'go.mod')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relMod), 'utf8');
      for (const m of text.matchAll(/^\s*(?:require\s+)?([a-zA-Z0-9._-]+\/[a-zA-Z0-9._/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)/gm)) {
        addPkg('Go', m[1], m[2]?.replace(/^v/, ''), relMod);
      }
    } catch {
      // Ignore unreadable go.mod
    }
  }

  // 8. RubyGems (Gemfile.lock)
  for (const relLock of (stacks['ruby'] ?? []).filter((m) => path.posix.basename(m) === 'Gemfile.lock')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      let inSpecs = false;
      for (const line of text.split(/\r?\n/)) {
        if (/^\s*specs:\s*$/.test(line)) {
          inSpecs = true;
          continue;
        }
        if (inSpecs && /^\S/.test(line)) inSpecs = false;
        if (inSpecs) {
          const gem = line.match(/^    ([a-zA-Z0-9_-]+)\s+\(([0-9][0-9A-Za-z.-]*)\)/);
          if (gem) addPkg('RubyGems', gem[1], gem[2], relLock);
        }
      }
    } catch {
      // Ignore unreadable Gemfile.lock
    }
  }

  // 9. Maven (gradle.lockfile, libs.versions.toml, concrete versions in pom.xml / build.gradle*)
  for (const relLock of (stacks['jvm-dotnet'] ?? []).filter((m) => path.posix.basename(m) === 'gradle.lockfile')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relLock), 'utf8');
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('empty=')) continue;
        const m = trimmed.match(/^([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([0-9][A-Za-z0-9._+-]*)=/);
        if (m) addPkg('Maven', m[1], m[2], relLock);
      }
    } catch {
      // Ignore unreadable gradle.lockfile
    }
  }

  for (const relToml of (stacks['jvm-dotnet'] ?? []).filter((m) => path.posix.basename(m) === 'libs.versions.toml')) {
    try {
      const text = fs.readFileSync(path.join(rootReal, relToml), 'utf8');
      const versions = new Map<string, string>();
      let section = '';
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.replace(/#.*$/, '').trim();
        if (!line) continue;
        const secMatch = line.match(/^\[([A-Za-z0-9_.-]+)\]$/);
        if (secMatch) {
          section = secMatch[1]!;
          continue;
        }
        if (section === 'versions') {
          const kv = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/);
          if (kv) versions.set(kv[1]!, kv[2]!);
        } else if (section === 'libraries') {
          const modMatch = line.match(/\bmodule\s*=\s*["']([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)["']/);
          const groupMatch = line.match(/\bgroup\s*=\s*["']([^"']+)["']/);
          const nameMatch = line.match(/\bname\s*=\s*["']([^"']+)["']/);
          const ga = modMatch?.[1] ?? (groupMatch && nameMatch ? `${groupMatch[1]}:${nameMatch[1]}` : undefined);
          const inlineStr = !ga ? line.match(/=\s*["']([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([0-9][^"']*)["']/) : null;
          if (inlineStr) {
            addPkg('Maven', inlineStr[1], inlineStr[2], relToml);
            continue;
          }
          if (!ga) continue;
          const verLit = line.match(/\bversion\s*=\s*["']([0-9][^"']*)["']/)?.[1];
          const verRef = line.match(/\bversion\.ref\s*=\s*["']([^"']+)["']/)?.[1];
          const resolved = verLit ?? (verRef ? versions.get(verRef) : undefined);
          if (resolved && /^[0-9]/.test(resolved)) addPkg('Maven', ga, resolved, relToml);
        }
      }
    } catch {
      // Ignore unreadable libs.versions.toml
    }
  }

  for (const relPom of (stacks['jvm-dotnet'] ?? []).filter((m) => path.posix.basename(m) === 'pom.xml')) {
    try {
      const cleanXml = fs.readFileSync(path.join(rootReal, relPom), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
      const props = new Map<string, string>();
      const propSection = cleanXml.match(/<properties>([\s\S]*?)<\/properties>/i)?.[1] ?? '';
      for (const pm of propSection.matchAll(/<([A-Za-z0-9_.-]+)>([^<]+)<\/\1>/g)) {
        props.set(pm[1]!, pm[2]!.trim());
      }
      const depBody = cleanXml
        .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/gi, '')
        .replace(/<build>[\s\S]*?<\/build>/gi, '');
      for (const dm of depBody.matchAll(/<dependency>([\s\S]*?)<\/dependency>/gi)) {
        const block = dm[1]!;
        const groupId = block.match(/<groupId>([^<]+)<\/groupId>/i)?.[1]?.trim();
        const artifactId = block.match(/<artifactId>([^<]+)<\/artifactId>/i)?.[1]?.trim();
        const rawVer = block.match(/<version>([^<]+)<\/version>/i)?.[1]?.trim();
        if (!groupId || !artifactId || !rawVer) continue;
        const resolvedVer = rawVer.replace(/\$\{([^}]+)\}/g, (full, key: string) => props.get(key.trim()) ?? full);
        if (/^[0-9][A-Za-z0-9._+-]*$/.test(resolvedVer) && !resolvedVer.includes('${')) {
          addPkg('Maven', `${groupId}:${artifactId}`, resolvedVer, relPom);
        }
      }
    } catch {
      // Ignore unreadable pom.xml
    }
  }

  for (const relGradle of (stacks['jvm-dotnet'] ?? []).filter((m) =>
    ['build.gradle', 'build.gradle.kts'].includes(path.posix.basename(m)),
  )) {
    try {
      const clean = fs
        .readFileSync(path.join(rootReal, relGradle), 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/\/\/.*$/gm, '');
      for (const gm of clean.matchAll(
        /(?:implementation|api|compileOnly|runtimeOnly|testImplementation|ksp|kapt)\s*\(?\s*['"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([0-9][A-Za-z0-9._+-]*)['"]/g,
      )) {
        addPkg('Maven', gm[1], gm[2], relGradle);
      }
    } catch {
      // Ignore unreadable build.gradle*
    }
  }

  // 10. NuGet (packages.lock.json, concrete versions in *.csproj / Directory.Packages.props / packages.config)
  for (const relLock of (stacks['jvm-dotnet'] ?? []).filter((m) => path.posix.basename(m) === 'packages.lock.json')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relLock), 'utf8')) as {
        dependencies?: Record<string, Record<string, { resolved?: string }>>;
      };
      for (const tfmDeps of Object.values(parsed.dependencies ?? {})) {
        if (!tfmDeps || typeof tfmDeps !== 'object') continue;
        for (const [pkgName, meta] of Object.entries(tfmDeps)) {
          if (typeof meta?.resolved === 'string' && /^[0-9]/.test(meta.resolved)) {
            addPkg('NuGet', pkgName, meta.resolved, relLock);
          }
        }
      }
    } catch {
      // Ignore malformed packages.lock.json
    }
  }

  for (const relProj of (stacks['jvm-dotnet'] ?? []).filter((m) => {
    const base = path.posix.basename(m);
    return /\.(?:csproj|fsproj|vbproj)$/i.test(base) || base === 'Directory.Packages.props';
  })) {
    try {
      const cleanXml = fs.readFileSync(path.join(rootReal, relProj), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
      for (const pm of cleanXml.matchAll(/<PackageReference\b([^>]*?)(?:\/>|>([\s\S]*?)<\/PackageReference>)/gi)) {
        const attrs = pm[1] ?? '';
        const body = pm[2] ?? '';
        const pkgName = attrs.match(/\b(?:Include|Update)\s*=\s*"([^"]+)"/i)?.[1]?.trim();
        const attrVer = attrs.match(/\bVersion\s*=\s*"([^"]+)"/i)?.[1]?.trim();
        const bodyVer = body.match(/<Version>([^<]+)<\/Version>/i)?.[1]?.trim();
        const ver = attrVer ?? bodyVer;
        if (pkgName && ver && /^[0-9][A-Za-z0-9._+-]*$/.test(ver) && !ver.includes('$(')) {
          addPkg('NuGet', pkgName, ver, relProj);
        }
      }
    } catch {
      // Ignore unreadable MSBuild project file
    }
  }

  for (const relCfg of (stacks['jvm-dotnet'] ?? []).filter((m) => path.posix.basename(m) === 'packages.config')) {
    try {
      const cleanXml = fs.readFileSync(path.join(rootReal, relCfg), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
      for (const pm of cleanXml.matchAll(/<package\b[^>]*?\bid\s*=\s*"([^"]+)"[^>]*?\bversion\s*=\s*"([0-9][A-Za-z0-9._+-]*)"/gi)) {
        addPkg('NuGet', pm[1], pm[2], relCfg);
      }
    } catch {
      // Ignore unreadable packages.config
    }
  }

  return [...dedup.values()];
}

export function scanCoverageLedgerForDirectory(
  rootDir: string,
  options?: { excludeTopDirs?: ReadonlySet<string> },
): CoverageGapLedger {
  return scanCoverageLedgerPaths(rootDir, {
    ...options,
    countIndexedPackages: (rootReal, stacks) => parseLockfilesForOsv(rootReal, stacks).length,
  });
}

function parseSemverTuple(raw: string): [number, number, number] | null {
  const m = raw.trim().match(/^v?(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  return a[2] - b[2];
}

function readManifestConstraints(rootReal: string, stacks: Readonly<Record<string, readonly string[]>>) {
  const npmRanges = new Map<string, string>();
  const composerRanges = new Map<string, string>();
  const frameworks = new Set<string>();
  let nodeEngines: string | null = null;
  let nvmrc: string | null = null;
  let phpRequire: string | null = null;
  let flutterFvm: string | null = null;

  for (const relPkg of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === 'package.json')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relPkg), 'utf8')) as {
        engines?: { node?: string };
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      if (!nodeEngines && typeof parsed.engines?.node === 'string') nodeEngines = parsed.engines.node;
      for (const map of [parsed.dependencies, parsed.devDependencies]) {
        if (!map || typeof map !== 'object') continue;
        for (const [dep, spec] of Object.entries(map)) {
          if (typeof spec === 'string' && !npmRanges.has(dep)) npmRanges.set(dep, spec);
          for (const [pkgPrefix, fwLabel] of FRAMEWORK_RULES) {
            if (dep === pkgPrefix) frameworks.add(fwLabel);
          }
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  for (const relNvm of (stacks['node-ts'] ?? []).filter((m) => path.posix.basename(m) === '.nvmrc')) {
    try {
      nvmrc = fs.readFileSync(path.join(rootReal, relNvm), 'utf8').trim() || null;
      break;
    } catch {
      // Ignore unreadable .nvmrc
    }
  }

  for (const relComp of (stacks['php-composer'] ?? []).filter((m) => path.posix.basename(m) === 'composer.json')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relComp), 'utf8')) as {
        require?: Record<string, string>;
        'require-dev'?: Record<string, string>;
      };
      if (typeof parsed.require?.['php'] === 'string') phpRequire = parsed.require['php'];
      for (const map of [parsed.require, parsed['require-dev']]) {
        if (!map || typeof map !== 'object') continue;
        for (const [dep, spec] of Object.entries(map)) {
          if (typeof spec === 'string' && !composerRanges.has(dep)) composerRanges.set(dep, spec);
          if (dep === 'laravel/framework') frameworks.add('Laravel');
          if (dep.startsWith('symfony/')) frameworks.add('Symfony');
          if (dep.includes('wordpress') || dep.startsWith('wpackagist-')) frameworks.add('WordPress');
        }
      }
    } catch {
      // Ignore malformed composer.json
    }
  }
  if ((stacks['php-composer'] ?? []).some((m) => path.posix.basename(m) === 'artisan')) frameworks.add('Laravel');
  if ((stacks['php-composer'] ?? []).some((m) => path.posix.basename(m) === 'wp-config.php')) frameworks.add('WordPress');
  if (stacks['flutter-dart']) frameworks.add('Flutter / Dart');
  if (stacks['elixir']) frameworks.add('Elixir');
  if (stacks['swift-apple']) frameworks.add('Swift / SwiftPM');

  for (const relPy of (stacks['python'] ?? []).filter((m) =>
    ['pyproject.toml', 'requirements.txt', 'requirements-dev.txt'].includes(path.posix.basename(m)),
  )) {
    try {
      const raw = fs.readFileSync(path.join(rootReal, relPy), 'utf8').toLowerCase();
      if (/\bfastapi\b/.test(raw)) frameworks.add('FastAPI');
      if (/\bdjango\b/.test(raw)) frameworks.add('Django');
      if (/\bflask\b/.test(raw)) frameworks.add('Flask');
    } catch {
      // Ignore unreadable Python manifest
    }
  }
  for (const relMix of (stacks['elixir'] ?? []).filter((m) => path.posix.basename(m) === 'mix.exs')) {
    try {
      if (/:phoenix\b/.test(fs.readFileSync(path.join(rootReal, relMix), 'utf8'))) frameworks.add('Phoenix');
    } catch {
      // Ignore unreadable mix.exs
    }
  }
  for (const relGem of (stacks['ruby'] ?? []).filter((m) => path.posix.basename(m) === 'Gemfile')) {
    try {
      if (/gem\s+['"]rails['"]/.test(fs.readFileSync(path.join(rootReal, relGem), 'utf8'))) frameworks.add('Ruby on Rails');
    } catch {
      // Ignore unreadable Gemfile
    }
  }
  for (const relCargo of (stacks['rust'] ?? []).filter((m) => path.posix.basename(m) === 'Cargo.toml')) {
    try {
      if (/\b(?:axum|actix-web|rocket|tokio)\b/.test(fs.readFileSync(path.join(rootReal, relCargo), 'utf8'))) {
        frameworks.add('Rust (Axum/Actix/Tokio)');
      }
    } catch {
      // Ignore unreadable Cargo.toml
    }
  }
  for (const relJvm of stacks['jvm-dotnet'] ?? []) {
    const base = path.posix.basename(relJvm);
    if (base === 'pom.xml' || base === 'build.gradle' || base === 'build.gradle.kts' || base === 'gradle.lockfile') {
      frameworks.add('Java / Maven / Gradle');
    }
    if (/\.(?:csproj|fsproj|vbproj)$/i.test(base) || base === 'packages.lock.json' || base === 'Directory.Packages.props') {
      frameworks.add('.NET / NuGet');
    }
    try {
      const raw = fs.readFileSync(path.join(rootReal, relJvm), 'utf8').toLowerCase();
      if (/spring-boot|org\.springframework\.boot/.test(raw)) frameworks.add('Spring Boot / JVM');
      if (/\bkotlin\b|jetbrains\.kotlin/.test(raw)) frameworks.add('Kotlin');
    } catch {
      // Ignore unreadable JVM/.NET file
    }
  }

  for (const relFvm of (stacks['flutter-dart'] ?? []).filter((m) => path.posix.basename(m) === '.fvmrc')) {
    try {
      const fvm = JSON.parse(fs.readFileSync(path.join(rootReal, relFvm), 'utf8')) as { flutter?: string };
      if (typeof fvm.flutter === 'string') flutterFvm = fvm.flutter;
      break;
    } catch {
      // Ignore malformed .fvmrc
    }
  }

  return {
    npmRanges,
    composerRanges,
    frameworks: [...frameworks].sort(),
    runtimePins: { nodeEngines, nvmrc, phpRequire, flutterFvm },
  };
}

function inspectGitHubActions(rootReal: string, workflows: readonly string[]) {
  let pinnedShaCount = 0;
  const unpinnedReferences: string[] = [];
  for (const rel of workflows) {
    try {
      const lines = fs.readFileSync(path.join(rootReal, rel), 'utf8').split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const line = (lines[i] ?? '').trim();
        const m = line.match(/\buses:\s*([^\s#]+)@([^\s#]+)/);
        if (!m) continue;
        const repo = m[1] ?? '';
        const ref = m[2] ?? '';
        if (repo.startsWith('./')) continue;
        if (/^[0-9a-f]{40}$/i.test(ref)) {
          pinnedShaCount += 1;
        } else {
          unpinnedReferences.push(`${rel}:${i + 1} (${repo}@${ref})`);
        }
      }
    } catch {
      // Ignore unreadable workflow
    }
  }
  return { workflowFiles: workflows.length, pinnedShaCount, unpinnedReferences };
}

function extractGitPins(rootReal: string, stacks: Readonly<Record<string, readonly string[]>>) {
  const pins: UpdatePreflightReport['gitPins'] = [];
  for (const relCargo of (stacks['rust'] ?? []).filter((m) => path.posix.basename(m) === 'Cargo.toml')) {
    try {
      const raw = fs.readFileSync(path.join(rootReal, relCargo), 'utf8');
      for (const m of raw.matchAll(/^\s*([A-Za-z0-9_-]+)\s*=\s*\{([^}\n]+)\}/gm)) {
        const pkg = m[1]!;
        const body = m[2]!;
        const repoUrl = body.match(/\bgit\s*=\s*"([^"]+)"/)?.[1];
        if (!repoUrl) continue;
        const tag = body.match(/\btag\s*=\s*"([^"]+)"/)?.[1];
        const rev = body.match(/\brev\s*=\s*"([^"]+)"/)?.[1];
        const branch = body.match(/\bbranch\s*=\s*"([^"]+)"/)?.[1];
        pins.push({
          file: relCargo,
          ecosystem: 'cargo',
          package: pkg,
          repoUrl,
          refType: tag ? 'tag' : rev ? 'rev' : branch ? 'branch' : 'HEAD',
          pinnedRef: tag ?? rev ?? branch ?? 'HEAD',
          status: 'static-pin',
          latestRef: null,
        });
      }
    } catch {
      // Ignore unreadable Cargo.toml
    }
  }
  for (const relResolved of (stacks['swift-apple'] ?? []).filter((m) => path.posix.basename(m) === 'Package.resolved')) {
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(rootReal, relResolved), 'utf8')) as {
        pins?: Array<{ identity?: string; package?: string; location?: string; repositoryURL?: string; state?: { version?: string; revision?: string; branch?: string } }>;
        object?: { pins?: Array<{ package?: string; repositoryURL?: string; state?: { version?: string; revision?: string; branch?: string } }> };
      };
      const entries = parsed.pins ?? parsed.object?.pins ?? [];
      for (const entry of entries) {
        const pkg = entry.identity ?? entry.package;
        const repoUrl = entry.location ?? entry.repositoryURL;
        if (!pkg || !repoUrl) continue;
        const ver = entry.state?.version;
        const rev = entry.state?.revision;
        const branch = entry.state?.branch;
        pins.push({
          file: relResolved,
          ecosystem: 'swift-pm',
          package: pkg,
          repoUrl,
          refType: ver ? 'version' : rev ? 'rev' : branch ? 'branch' : 'HEAD',
          pinnedRef: ver ?? (rev ? rev.slice(0, 12) : branch ?? 'HEAD'),
          status: 'static-pin',
          latestRef: null,
        });
      }
    } catch {
      // Ignore malformed Package.resolved
    }
  }
  return pins;
}

function extractMcpPins(rootReal: string, mcpConfigFiles: readonly string[]): UpdatePreflightReport['mcpPins'] {
  const pins: UpdatePreflightReport['mcpPins'] = [];
  const pkgPinRe = /^(@[a-z0-9-~][a-z0-9-._~]*\/[a-z0-9-~][a-z0-9-._~]*|[a-z0-9-~][a-z0-9-._~]*)@([0-9][0-9A-Za-z.+-]*)$/;
  for (const filePath of mcpConfigFiles) {
    try {
      const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as {
        mcpServers?: Record<string, { command?: string; args?: unknown[] }>;
      };
      const servers = parsed?.mcpServers;
      if (!servers || typeof servers !== 'object') continue;
      const relFile = path.relative(rootReal, filePath).replaceAll(path.sep, '/');
      for (const [serverName, cfg] of Object.entries(servers)) {
        if (!cfg || !Array.isArray(cfg.args)) continue;
        const registry = cfg.command === 'npx' ? 'npm' : cfg.command === 'uvx' ? 'uvx' : null;
        if (!registry) continue;
        for (const arg of cfg.args) {
          if (typeof arg !== 'string' || arg.startsWith('-')) continue;
          const m = arg.match(pkgPinRe);
          if (!m) continue;
          pins.push({ file: relFile, server: serverName, registry, package: m[1]!, pinnedVersion: m[2]! });
        }
      }
    } catch {
      // Ignore malformed MCP JSON
    }
  }
  return pins;
}

function extractFixedVersionsFromVuln(vuln: Record<string, unknown>, ecosystem: string): string[] {
  const out: string[] = [];
  const affected = Array.isArray(vuln['affected']) ? vuln['affected'] : [];
  for (const item of affected) {
    if (!item || typeof item !== 'object') continue;
    const pkg = (item as Record<string, unknown>)['package'] as Record<string, unknown> | undefined;
    if (pkg && typeof pkg['ecosystem'] === 'string' && pkg['ecosystem'].toLowerCase() !== ecosystem.toLowerCase()) {
      continue;
    }
    const ranges = Array.isArray((item as Record<string, unknown>)['ranges'])
      ? ((item as Record<string, unknown>)['ranges'] as Array<Record<string, unknown>>)
      : [];
    for (const r of ranges) {
      const events = Array.isArray(r['events']) ? (r['events'] as Array<Record<string, unknown>>) : [];
      for (const ev of events) {
        if (typeof ev['fixed'] === 'string') {
          out.push(ev['fixed']);
        }
      }
    }
  }
  return [...new Set(out)];
}

/**
 * Constraint Solver: maps OSV advisories against manifest SemVer constraints to separate
 * zero-breaking Tier 1 upgrades from Major Tier 2 migrations requiring explicit human approval.
 */
export function solveOptimalDependencyPlan(
  vulnerabilities: UpdatePreflightReport['osvAudit']['vulnerabilities'],
  npmRanges: ReadonlyMap<string, string>,
  composerRanges: ReadonlyMap<string, string>,
): OptimalDependencyAction[] {
  const actions: OptimalDependencyAction[] = [];
  for (const v of vulnerabilities) {
    const manifestRange =
      v.ecosystem === 'npm'
        ? npmRanges.get(v.package) ?? null
        : v.ecosystem === 'Packagist'
          ? composerRanges.get(v.package) ?? null
          : null;
    const currentTuple = parseSemverTuple(v.version);
    const fixedCandidates = v.fixedVersions
      .map((raw) => ({ raw, tuple: parseSemverTuple(raw) }))
      .filter((x): x is { raw: string; tuple: [number, number, number] } => x.tuple !== null)
      .filter((x) => !currentTuple || compareSemver(x.tuple, currentTuple) > 0)
      .sort((a, b) => compareSemver(a.tuple, b.tuple));

    const sameMajorFix = currentTuple
      ? fixedCandidates.find((c) => c.tuple[0] === currentTuple[0])
      : undefined;
    const bestTarget = sameMajorFix ?? fixedCandidates[0];
    const isExactPin = Boolean(manifestRange && /^[=]?\d+\.\d+\.\d+$/.test(manifestRange.trim()));

    if (sameMajorFix && !isExactPin) {
      actions.push({
        ecosystem: v.ecosystem,
        package: v.package,
        currentVersion: v.version,
        manifestRange,
        recommendedTargetVersion: sameMajorFix.raw,
        advisoryIds: v.advisoryIds,
        tier: 'tier1-safe',
        reason: `Patches ${v.advisoryIds.join(', ')} inside current major series (${v.version} -> ${sameMajorFix.raw}) with zero breaking API shift.`,
        lockfiles: v.lockfiles,
      });
    } else if (bestTarget) {
      actions.push({
        ecosystem: v.ecosystem,
        package: v.package,
        currentVersion: v.version,
        manifestRange,
        recommendedTargetVersion: bestTarget.raw,
        advisoryIds: v.advisoryIds,
        tier: 'tier2-major',
        reason: isExactPin
          ? `Exact pin (${manifestRange}) locks vulnerable release; confirm lockfile bump to ${bestTarget.raw}.`
          : `Remediation (${v.version} -> ${bestTarget.raw}) crosses Major SemVer boundary; requires Tier 2 breaking-change review and explicit Go.`,
        lockfiles: v.lockfiles,
      });
    } else {
      actions.push({
        ecosystem: v.ecosystem,
        package: v.package,
        currentVersion: v.version,
        manifestRange,
        recommendedTargetVersion: null,
        advisoryIds: v.advisoryIds,
        tier: 'tier2-major',
        reason: `No fixed release metadata published yet for ${v.advisoryIds.join(', ')}; apply runtime/WAF mitigation or replace package.`,
        lockfiles: v.lockfiles,
      });
    }
  }
  return actions;
}

async function queryOsvLive(
  packages: readonly LockedPackageDescriptor[],
  fetchFn: typeof fetch,
): Promise<UpdatePreflightReport['osvAudit']> {
  const byEcosystem: Record<string, number> = {};
  for (const pkg of packages) {
    byEcosystem[pkg.ecosystem] = (byEcosystem[pkg.ecosystem] ?? 0) + 1;
  }
  if (packages.length === 0) {
    return {
      status: 'no-lockfile-packages',
      scannedPackages: 0,
      byEcosystem,
      vulnerablePackageCount: 0,
      vulnerabilities: [],
    };
  }

  try {
    const allResults: Array<{ vulns?: Array<Record<string, unknown>> }> = [];
    for (let i = 0; i < packages.length; i += OSV_BATCH_SIZE) {
      const queries = packages.slice(i, i + OSV_BATCH_SIZE).map((p) => ({
        package: { ecosystem: p.ecosystem, name: p.name },
        version: p.version,
      }));
      const res = await fetchFn('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ queries }),
        signal: AbortSignal.timeout(LIVE_TIMEOUT_MS),
      });
      if (!res.ok) {
        return { status: 'unavailable', scannedPackages: packages.length, byEcosystem, vulnerablePackageCount: 0, vulnerabilities: [] };
      }
      const data = (await res.json()) as { results?: Array<{ vulns?: Array<Record<string, unknown>> }> };
      allResults.push(...(data.results ?? []));
    }

    const vulnerabilities: UpdatePreflightReport['osvAudit']['vulnerabilities'] = [];
    for (let i = 0; i < packages.length; i += 1) {
      const vulns = allResults[i]?.vulns;
      if (!Array.isArray(vulns) || vulns.length === 0) continue;
      const pkg = packages[i]!;
      const advisoryIds = vulns.map((v) => String(v['id'] ?? '')).filter(Boolean);
      const fixedVersions = vulns.flatMap((v) => extractFixedVersionsFromVuln(v, pkg.ecosystem));
      vulnerabilities.push({
        ecosystem: pkg.ecosystem,
        package: pkg.name,
        version: pkg.version,
        fixedVersions: [...new Set(fixedVersions)],
        advisoryIds,
        lockfiles: pkg.lockfiles,
      });
    }

    return {
      status: 'ok',
      scannedPackages: packages.length,
      byEcosystem,
      vulnerablePackageCount: vulnerabilities.length,
      vulnerabilities,
    };
  } catch {
    return { status: 'unavailable', scannedPackages: packages.length, byEcosystem, vulnerablePackageCount: 0, vulnerabilities: [] };
  }
}

/**
 * Runs 100% read-only multi-stack dependency, OSV CVE, pin constraint, and cleanup preflight on targetDir.
 */
export async function runUpdatePreflight(
  targetDir: string,
  options?: UpdatePreflightOptions,
): Promise<UpdatePreflightReport> {
  const rootReal = fs.realpathSync(path.resolve(targetDir));
  const execFn = options?.deps?.execFileFn ?? defaultExecFile;
  const fetchFn = options?.deps?.fetchFn ?? globalThis.fetch;
  const nowFn = options?.deps?.now ?? (() => new Date().toISOString());

  const gitInfo = probeGitState(rootReal, execFn);
  const walk = walkWorkspace(rootReal, gitInfo);
  const manifestMeta = readManifestConstraints(rootReal, walk.stacks);
  const githubActions = inspectGitHubActions(rootReal, walk.stacks['github-actions'] ?? []);
  const mcpPins = extractMcpPins(rootReal, walk.mcpConfigFiles);
  const gitPins = extractGitPins(rootReal, walk.stacks);
  const lockedPackages = parseLockfilesForOsv(rootReal, walk.stacks);

  const lockfilePackageCounts: Record<string, number> = {};
  for (const pkg of lockedPackages) {
    lockfilePackageCounts[pkg.ecosystem] = (lockfilePackageCounts[pkg.ecosystem] ?? 0) + 1;
  }

  const osvAudit: UpdatePreflightReport['osvAudit'] = options?.live
    ? await queryOsvLive(lockedPackages, fetchFn)
    : {
        status: 'offline-skipped',
        scannedPackages: lockedPackages.length,
        byEcosystem: lockfilePackageCounts,
        vulnerablePackageCount: 0,
        vulnerabilities: [],
      };

  const optimalActions = solveOptimalDependencyPlan(
    osvAudit.vulnerabilities,
    manifestMeta.npmRanges,
    manifestMeta.composerRanges,
  );
  const coverageLedger = buildCoverageLedgerFromPaths({
    relativePaths: walk.allRelativePaths,
    rootReal,
    shebangShellPaths: walk.shebangShellPaths,
    lockedPackagesIndexed: osvAudit.scannedPackages,
    osvStatus: osvAudit.status,
    npmHasRanges: manifestMeta.npmRanges.size > 0,
    composerHasRanges: manifestMeta.composerRanges.size > 0,
    stacksOverride: walk.stacks,
  });

  const { hygieneScore, decisionBrief } = buildUpdateDecisionBrief({
    osvVulnerableCount: osvAudit.vulnerablePackageCount,
    tier1Count: optimalActions.filter((a) => a.tier === 'tier1-safe').length,
    tier2Count: optimalActions.filter((a) => a.tier === 'tier2-major').length,
    unpinnedActionsCount: githubActions.unpinnedReferences.length,
    safeJunkCount: walk.safeAutoDelete.length,
    reclaimableCachesCount: walk.reclaimableCaches.length,
    osvStatus: osvAudit.status,
    scannedPackages: osvAudit.scannedPackages,
  });

  return {
    schemaVersion: 2,
    cwd: rootReal,
    auditedAt: nowFn(),
    liveMode: Boolean(options?.live),
    git: {
      isGitRepo: gitInfo.isGitRepo,
      gitRoot: gitInfo.gitRoot,
      branch: gitInfo.branch,
      head: gitInfo.head,
      dirtyCount: gitInfo.dirtyCount,
      trackedFilesCount: gitInfo.trackedFiles.size,
    },
    runtimePins: manifestMeta.runtimePins,
    detectedStacks: walk.stacks,
    detectedFrameworks: manifestMeta.frameworks,
    githubActions,
    lockfilePackageCounts,
    osvAudit,
    optimalActions,
    gitPins,
    mcpPins,
    cleanup: {
      safeAutoDelete: walk.safeAutoDelete,
      reclaimableCaches: walk.reclaimableCaches,
      protectedSamples: walk.protectedSamples,
    },
    hygieneScore,
    decisionBrief,
    coverageLedger,
    recommendedModels: RECOMMENDED_FRONTIER_MODELS,
  };
}

/**
 * Computes Before -> After remediation and cleanup delta between two UpdatePreflightReports.
 */
export function computeUpdateDelta(
  before: UpdatePreflightReport,
  after: UpdatePreflightReport,
): UpdateDeltaReceipt {
  if (
    typeof before !== 'object' ||
    before === null ||
    typeof before.osvAudit !== 'object' ||
    before.osvAudit === null ||
    typeof before.osvAudit.vulnerablePackageCount !== 'number' ||
    !Array.isArray(before.optimalActions) ||
    typeof before.githubActions !== 'object' ||
    before.githubActions === null ||
    !Array.isArray(before.githubActions.unpinnedReferences) ||
    typeof before.cleanup !== 'object' ||
    before.cleanup === null ||
    !Array.isArray(before.cleanup.safeAutoDelete) ||
    !Array.isArray(before.cleanup.reclaimableCaches)
  ) {
    throw new Error('Invalid update --baseline JSON: expected an UpdatePreflightReport.');
  }
  const sumBytes = (r: UpdatePreflightReport) => r.cleanup.reclaimableCaches.reduce((acc, c) => acc + c.bytes, 0);
  const reclaimBefore = sumBytes(before);
  const reclaimAfter = sumBytes(after);
  const hygieneBefore =
    typeof before.hygieneScore === 'number' && Number.isFinite(before.hygieneScore)
      ? before.hygieneScore
      : buildUpdateDecisionBrief({
          osvVulnerableCount: before.osvAudit.vulnerablePackageCount,
          tier1Count: before.optimalActions.filter((a) => a.tier === 'tier1-safe').length,
          tier2Count: before.optimalActions.filter((a) => a.tier === 'tier2-major').length,
          unpinnedActionsCount: before.githubActions.unpinnedReferences.length,
          safeJunkCount: before.cleanup.safeAutoDelete.length,
          reclaimableCachesCount: before.cleanup.reclaimableCaches.length,
          osvStatus: before.osvAudit.status,
          scannedPackages: before.osvAudit.scannedPackages,
        }).hygieneScore;
  const hygieneAfter = after.hygieneScore;
  return {
    osvVulnerableBefore: before.osvAudit.vulnerablePackageCount,
    osvVulnerableAfter: after.osvAudit.vulnerablePackageCount,
    osvVulnerableDelta: after.osvAudit.vulnerablePackageCount - before.osvAudit.vulnerablePackageCount,
    tier1ActionsBefore: before.optimalActions.filter((a) => a.tier === 'tier1-safe').length,
    tier1ActionsAfter: after.optimalActions.filter((a) => a.tier === 'tier1-safe').length,
    tier2ActionsBefore: before.optimalActions.filter((a) => a.tier === 'tier2-major').length,
    tier2ActionsAfter: after.optimalActions.filter((a) => a.tier === 'tier2-major').length,
    unpinnedActionsBefore: before.githubActions.unpinnedReferences.length,
    unpinnedActionsAfter: after.githubActions.unpinnedReferences.length,
    safeJunkBefore: before.cleanup.safeAutoDelete.length,
    safeJunkAfter: after.cleanup.safeAutoDelete.length,
    reclaimableBytesBefore: reclaimBefore,
    reclaimableBytesAfter: reclaimAfter,
    reclaimableBytesFreed: Math.max(0, reclaimBefore - reclaimAfter),
    hygieneScoreBefore: hygieneBefore,
    hygieneScoreAfter: hygieneAfter,
    hygieneScoreDelta: hygieneAfter - hygieneBefore,
  };
}

/**
 * Probes the canonical public GitHub repository with git hooks disabled to verify whether a newer
 * release of LONGINUS is published upstream, failing open gracefully when offline.
 */
export function checkCanonicalRepoFreshness(
  longinusRoot: string,
  options?: { deps?: Pick<UpdatePreflightDeps, 'execFileFn'> },
): CanonicalFreshnessResult {
  const rootReal = fs.realpathSync(path.resolve(longinusRoot));
  const execFn = options?.deps?.execFileFn ?? defaultExecFile;
  let localVersion = '0.12.1';
  let zeroDependenciesVerified = false;
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(rootReal, 'package.json'), 'utf8')) as {
      version?: string;
      dependencies?: Record<string, unknown>;
    };
    if (typeof pkg.version === 'string') localVersion = pkg.version;
    zeroDependenciesVerified =
      pkg.dependencies !== undefined &&
      typeof pkg.dependencies === 'object' &&
      Object.keys(pkg.dependencies).length === 0;
  } catch {
    // Keep defaults
  }

  let localCommit: string | null = null;
  try {
    localCommit = execFn(
      'git',
      ['--no-optional-locks', '-c', 'core.hooksPath=/dev/null', '-C', rootReal, 'rev-parse', 'HEAD'],
      { cwd: rootReal, timeout: 3_000 },
    ).trim();
  } catch {
    localCommit = null;
  }

  const safeSyncCommand = `git -c core.hooksPath=/dev/null -c core.fsmonitor=false -C ${JSON.stringify(rootReal)} pull --ff-only ${CANONICAL_REPO_URL} main`;
  let remoteCommit: string | null = null;
  try {
    const lsOut = execFn(
      'git',
      ['-c', 'core.hooksPath=/dev/null', 'ls-remote', CANONICAL_REPO_URL, 'refs/heads/main'],
      {
        cwd: os.tmpdir(),
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '/usr/bin/true' },
        timeout: 4_000,
      },
    ).trim();
    const sha = lsOut.split(/\s+/)[0];
    if (sha && /^[0-9a-f]{40}$/i.test(sha)) remoteCommit = sha;
  } catch {
    remoteCommit = null;
  }

  const status: CanonicalFreshnessResult['status'] = !remoteCommit
    ? 'offline-fallback'
    : localCommit === remoteCommit
      ? 'up-to-date'
      : 'update-available';

  return {
    canonicalUrl: CANONICAL_REPO_URL,
    localRoot: rootReal,
    localVersion,
    localCommit,
    remoteCommit,
    zeroDependenciesVerified,
    status,
    safeSyncCommand,
  };
}

export type SkillClientSelector = McpConfigClient | 'all';
export const ALL_SKILL_CLIENTS: readonly McpConfigClient[] = Object.freeze(['agy', 'claude', 'gemini', 'cursor']);

export interface SkillInstallTargetReceipt {
  client: McpConfigClient;
  path: string;
  bytes: number;
}

export interface SkillInstallReceipt {
  installed: true;
  runtimeRoot: string;
  persistedRuntime: boolean;
  targets: SkillInstallTargetReceipt[];
}

export interface SkillInstallStatus {
  homeDir: string | null;
  anyInstalled: boolean;
  installedClients: McpConfigClient[];
  pathsByClient: Record<McpConfigClient, string>;
}

const SKILL_DISPLAY_PATH_BY_CLIENT: Record<McpConfigClient, string> = Object.freeze({
  agy: '~/.gemini/config/skills/longinus/SKILL.md',
  claude: '~/.claude/commands/longinus.md',
  gemini: '~/.gemini/commands/longinus.toml',
  cursor: '~/.cursor/commands/longinus.md',
});

const RUNTIME_PERSIST_ENTRIES: readonly string[] = Object.freeze([
  'package.json',
  'LICENSE',
  'README.md',
  'action.yml',
  'bin',
  'src',
  'public',
  '.git',
]);

const ONBOARDING_QUESTION_BY_LANG: Record<ReportLanguage, string> = Object.freeze({
  en: 'Register `/longinus` persistently so future runs check the latest canonical release and fall back offline automatically? (`Yes / No`)',
  ja: '次回から最新正本を自動確認（オフライン時は検証済みローカル版へ自動切替）する `/longinus` を常駐登録しますか？（`Yes / No`）',
  'zh-Hans': '是否持久注册 `/longinus`，以便今后自动检查最新官方版本并在离线时无缝回退至本地验证版？（`Yes / No`）',
  'zh-Hant': '是否永久註冊 `/longinus`，以便日後自動檢查最新官方版本並於離線時自動切換至本地驗證版？（`Yes / No`）',
  ko: '다음부터 최신 공식 버전을 자동 확인(오프라인 시 로컬 검증본 자동 전환)하는 `/longinus`를 상시 등록할까요? (`Yes / No`)',
  es: '¿Registrar `/longinus` de forma permanente para comprobar la última versión oficial y usar el respaldo local sin conexión? (`Yes / No`)',
  pt: 'Registrar `/longinus` permanentemente para verificar a versão oficial mais recente e usar fallback local offline? (`Yes / No`)',
  fr: 'Enregistrer `/longinus` de façon permanente pour vérifier la dernière version officielle et basculer hors ligne automatiquement ? (`Yes / No`)',
  de: '`/longinus` dauerhaft registrieren, um automatisch die neueste offizielle Version zu prüfen und offline lokal weiterzulaufen? (`Yes / No`)',
  it: 'Registrare `/longinus` in modo permanente per verificare l’ultima release ufficiale e passare automaticamente alla copia locale offline? (`Yes / No`)',
  ru: 'Зарегистрировать `/longinus` постоянно для проверки последней официальной версии и автоматической работы офлайн? (`Yes / No`)',
  uk: 'Зареєструвати `/longinus` постійно для перевірки останньої офіційної версії та автоматичної роботи офлайн? (`Yes / No`)',
  pl: 'Zarejestrować `/longinus` na stałe, aby sprawdzać najnowsze oficjalne wydanie i automatycznie działać offline? (`Yes / No`)',
  nl: '`/longinus` permanent registreren om automatisch de nieuwste officiële release te controleren en offline lokaal door te werken? (`Yes / No`)',
  tr: 'Gelecek çalıştırmalarda en son resmi sürümü kontrol edip çevrimdışıyken yerel sürüme geçmek için `/longinus` kalıcı olarak kaydedilsin mi? (`Yes / No`)',
  ar: 'هل تريد تسجيل `/longinus` بشكل دائم للتحقق من أحدث إصدار رسمي والعودة تلقائيًا للنسخة المحلية دون إنترنت؟ (`Yes / No`)',
  hi: 'क्या `/longinus` को स्थायी रूप से पंजीकृत करें ताकि हर बार नवीनतम आधिकारिक रिलीज़ जाँची जाए और ऑफ़लाइन होने पर स्थानीय संस्करण चले? (`Yes / No`)',
  id: 'Daftarkan `/longinus` secara permanen agar selalu memeriksa rilis resmi terbaru dan otomatis beralih ke versi lokal saat offline? (`Yes / No`)',
  vi: 'Đăng ký `/longinus` cố định để tự động kiểm tra bản chính thức mới nhất và chuyển sang bản cục bộ khi ngoại tuyến? (`Yes / No`)',
  th: 'ลงทะเบียน `/longinus` แบบถาวรเพื่อตรวจสอบเวอร์ชันทางการล่าสุดอัตโนมัติและสลับไปใช้ฉบับเครื่องเมื่อออฟไลน์หรือไม่? (`Yes / No`)',
});

function tryResolveDefaultPkgRoot(): string | null {
  try {
    return fs.realpathSync(fileURLToPath(new URL('../../', import.meta.url)));
  } catch {
    return null;
  }
}

function tryResolveHomeDir(explicitHome?: string): string | null {
  if (explicitHome && explicitHome.trim().length > 0) return explicitHome;
  try {
    const h = os.homedir();
    return h ? h : null;
  } catch {
    return null;
  }
}

function resolveClientRelativePath(client: McpConfigClient): string {
  switch (client) {
    case 'agy':
      return path.join('.gemini', 'config', 'skills', 'longinus', 'SKILL.md');
    case 'claude':
      return path.join('.claude', 'commands', 'longinus.md');
    case 'gemini':
      return path.join('.gemini', 'commands', 'longinus.toml');
    case 'cursor':
      return path.join('.cursor', 'commands', 'longinus.md');
  }
}

/**
 * O(1) read-only check whether /longinus is already installed in any supported AI client directory.
 */
export function getLonginusSkillInstallStatus(explicitHome?: string): SkillInstallStatus {
  const homeDir = tryResolveHomeDir(explicitHome);
  const pathsByClient: Record<McpConfigClient, string> = {
    agy: homeDir ? path.join(homeDir, resolveClientRelativePath('agy')) : SKILL_DISPLAY_PATH_BY_CLIENT.agy,
    claude: homeDir ? path.join(homeDir, resolveClientRelativePath('claude')) : SKILL_DISPLAY_PATH_BY_CLIENT.claude,
    gemini: homeDir ? path.join(homeDir, resolveClientRelativePath('gemini')) : SKILL_DISPLAY_PATH_BY_CLIENT.gemini,
    cursor: homeDir ? path.join(homeDir, resolveClientRelativePath('cursor')) : SKILL_DISPLAY_PATH_BY_CLIENT.cursor,
  };
  const installedClients: McpConfigClient[] = [];
  if (homeDir) {
    for (const client of ALL_SKILL_CLIENTS) {
      try {
        const st = fs.lstatSync(pathsByClient[client]);
        if (!st.isSymbolicLink() && st.isFile()) installedClients.push(client);
      } catch {
        // Not installed for this client
      }
    }
  }
  return {
    homeDir,
    anyInstalled: installedClients.length > 0,
    installedClients,
    pathsByClient,
  };
}

function isUnderDirPrefix(targetPath: string, prefixDir: string): boolean {
  const normTarget = path.resolve(targetPath);
  const normPrefix = path.resolve(prefixDir);
  if (normTarget === normPrefix) return true;
  const sepPrefix = normPrefix.endsWith(path.sep) ? normPrefix : `${normPrefix}${path.sep}`;
  return normTarget.startsWith(sepPrefix);
}

export function isEphemeralTempPath(candidatePath: string): boolean {
  const candidates = new Set<string>([path.resolve(candidatePath)]);
  try {
    candidates.add(fs.realpathSync(candidatePath));
  } catch {
    // Ignore unresolved candidate
  }
  const prefixes = new Set<string>(['/tmp', '/private/tmp', '/var/folders', '/private/var/folders']);
  try {
    const tmp = os.tmpdir();
    if (tmp) {
      prefixes.add(tmp);
      try {
        prefixes.add(fs.realpathSync(tmp));
      } catch {
        // Ignore unresolved tmpdir
      }
    }
  } catch {
    // Ignore tmpdir lookup errors
  }
  for (const cand of candidates) {
    for (const prefix of prefixes) {
      if (isUnderDirPrefix(cand, prefix)) return true;
    }
  }
  return false;
}

function ensureSafeSubdir(baseReal: string, relDir: string, leafMode = 0o755): string {
  const segments = relDir.split(path.sep);
  let cur = baseReal;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (!seg || seg === '.' || seg === '..') {
      throw new Error('Refusing unsafe path segment during skill install.');
    }
    cur = path.join(cur, seg);
    const isLast = i === segments.length - 1;
    let exists = false;
    try {
      const st = fs.lstatSync(cur);
      exists = true;
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error('Refusing to traverse symbolic link during skill install.');
      }
      if (fs.realpathSync(cur) !== cur) {
        throw new Error('Refusing to traverse non-canonical directory during skill install.');
      }
    } catch (err) {
      if (exists || (err instanceof Error && (err as NodeJS.ErrnoException).code !== 'ENOENT')) {
        throw err;
      }
    }
    if (!exists) {
      fs.mkdirSync(cur, { mode: isLast ? leafMode : 0o755 });
      if (fs.realpathSync(cur) !== cur) {
        throw new Error('Refusing to use non-canonical directory after creation.');
      }
    }
  }
  return cur;
}

function atomicWriteBufferNoSymlink(dirReal: string, fileName: string, data: Buffer, mode = 0o600): number {
  const targetPath = path.join(dirReal, fileName);
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink() || st.isDirectory()) {
      throw new Error('Refusing to overwrite symbolic link or directory.');
    }
  } catch (err) {
    if (err instanceof Error && (err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }
  const tmpName = `.longinus-${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tmpPath = path.join(dirReal, tmpName);
  let fd: number | null = null;
  try {
    fd = fs.openSync(
      tmpPath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
      mode,
    );
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.chmodSync(tmpPath, mode);
    fs.renameSync(tmpPath, targetPath);
    return data.byteLength;
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore temp cleanup error
    }
    throw err;
  }
}

function atomicWriteUtf8NoSymlink(dirReal: string, fileName: string, content: string, mode = 0o600): number {
  return atomicWriteBufferNoSymlink(dirReal, fileName, Buffer.from(content, 'utf8'), mode);
}

function copyEntryNoSymlink(srcPath: string, destDirReal: string, entryName: string, isBinDir = false): void {
  const srcStat = fs.lstatSync(srcPath);
  if (srcStat.isSymbolicLink()) {
    throw new Error('Refusing to persist runtime containing symbolic links.');
  }
  if (srcStat.isDirectory()) {
    const nextDestDir = ensureSafeSubdir(destDirReal, entryName, 0o755);
    const children = fs.readdirSync(srcPath);
    for (const child of children) {
      copyEntryNoSymlink(
        path.join(srcPath, child),
        nextDestDir,
        child,
        isBinDir || entryName === 'bin',
      );
    }
    return;
  }
  if (!srcStat.isFile()) {
    throw new Error('Refusing to persist non-regular runtime entry.');
  }
  const data = fs.readFileSync(srcPath);
  const mode = isBinDir && entryName.endsWith('.mjs') ? 0o755 : 0o644;
  atomicWriteBufferNoSymlink(destDirReal, entryName, data, mode);
}

function verifyRuntimePackageRoot(pkgRoot: string): string {
  const rootStat = fs.lstatSync(pkgRoot);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error('Refusing to install from a symbolic-link or invalid LONGINUS root.');
  }
  const srcRoot = fs.realpathSync(pkgRoot);
  for (const rel of ['package.json', path.join('bin', 'atlas-sovereign.mjs'), path.join('bin', 'longinus.mjs'), path.join('src', 'cli.ts')]) {
    const full = path.join(srcRoot, rel);
    const st = fs.lstatSync(full);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Invalid LONGINUS runtime entry: ${rel}`);
    }
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(srcRoot, 'package.json'), 'utf8')) as {
    dependencies?: Record<string, unknown>;
    devDependencies?: Record<string, unknown>;
  };
  if (
    Object.keys(pkg.dependencies ?? {}).length > 0 ||
    Object.keys(pkg.devDependencies ?? {}).length > 0
  ) {
    throw new Error('Refusing to install LONGINUS runtime with non-empty npm dependencies.');
  }
  return srcRoot;
}

/**
 * Emits a read-only /longinus slash-command skill specification tailored to the caller's AI client
 * (`agy`, `claude`, `gemini`, or `cursor`). Writes zero files unless explicitly installed via --install.
 */
export function buildLonginusSlashSkill(
  client: McpConfigClient,
  longinusRoot = '<LONGINUS_DIR>',
): { client: McpConfigClient; suggestedInstallPath: string; content: string } {
  const body = `---
name: longinus
description: >-
  Unified LONGINUS Sovereign Cloud, Multi-Stack Code (PHP / JS / TS / Flutter / Python / Go / Rust),
  OSV Dependency Optimization & Fail-Closed Cleanup (/longinus). Checks canonical GitHub repo freshness
  before running read-only audit + optimal dependency plan and recommends frontier reasoning AI models.
---

# /longinus — Unified Security, Dependency Optimal Synthesis & Safe Cleanup

## Recommended Frontier AI Models (Multi-Constraint Optimal Synthesis)
- **Tier S (Primary Complex Synthesis)**: \`Orchestrator (Carbon)\` (\`gemini-pro-orchestrator\`), \`Gemini 4 Carbon (High)\` (\`gemini-4-carbon-high\`), or \`Claude Opus 5.5 (High)\` (\`claude-opus-5-5-high\` / \`Claude Code\`).
- **Tier A (Fast Cross-File & Verification)**: \`Orchestrator (Neon)\`, \`Gemini 4 Neon (XHigh)\`, \`Gemini 4 Hydrogen (XHigh)\`, or \`Claude Sonnet (Extended Thinking)\`.
- **Policy Caution**: Never downgrade security or dependency solver passes to lightweight or low-reasoning model tiers.

## Phase 1: Evergreen Canonical Repo Freshness Check (Hook-Disabled & Self-Healing)
Before scanning the workspace, verify whether \`${CANONICAL_REPO_WEB_URL}\` has a newer verified commit:
\`\`\`sh
LONGINUS_ROOT="${longinusRoot}"
if [ ! -f "$LONGINUS_ROOT/bin/atlas-sovereign.mjs" ]; then
  LONGINUS_ROOT="$HOME/.longinus/atlas-longinus"
  if [ ! -f "$LONGINUS_ROOT/bin/atlas-sovereign.mjs" ]; then
    mkdir -p "$HOME/.longinus" && chmod 700 "$HOME/.longinus"
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false clone --depth 1 ${CANONICAL_REPO_URL} "$LONGINUS_ROOT"
  fi
fi
node "$LONGINUS_ROOT/bin/atlas-sovereign.mjs" self-check --format json
\`\`\`
- If \`status === "update-available"\` inside a clean clone of \`${CANONICAL_REPO_WEB_URL}\`, sync safely with \`git -c core.hooksPath=/dev/null -c core.fsmonitor=false -C "$LONGINUS_ROOT" pull --ff-only ${CANONICAL_REPO_URL} main\` and confirm \`"$LONGINUS_ROOT/package.json"\` retains \`"dependencies": {}\`.
- If offline (\`status === "offline-fallback"\`), continue seamlessly using the local verified LONGINUS binary (zero network dependency).

## Phase 2: Read-Only Security Audit + OSV Dependency & Cleanup Preflight
Run both deterministic analyzers against the current repository (\`"$PWD"\`) without mutating any files:
\`\`\`sh
node "$LONGINUS_ROOT/bin/atlas-sovereign.mjs" update "$PWD" --live --format table --lang en
node "$LONGINUS_ROOT/bin/longinus.mjs" "$PWD" --blueprint --emit-patch --with-update --lang en
\`\`\`

## Phase 3: Tiered Optimal Application (With Explicit Human Go Gate)
1. **Executive Decision Brief First**: Lead every summary with the **100-Point Before -> After Score**, **Plain-Spoken Bottom Line ("つまり何が言いたいか")**, **Pros / Cons trade-offs**, and **4-Tier Necessity Temperature** (\`🔴 must-fix\` / \`🟡 recommended\` / \`🟢 optional-keep\` / \`⚪ unevaluated\`). Do NOT force risky edits on \`🟢 optional-keep\` items.
2. **Tier 1 Safe Application**: Apply non-breaking CVE/GHSA patches within current SemVer ranges, deterministic lockfile updates, \`🔴 must-fix\` security patches, and Tier A untracked OS/editor junk removal.
3. **Tier 2 / Tier B Confirmation**: Present all Major framework/runtime upgrades (Tier 2) and build caches (Tier B) alongside hard-protected exclusions (\`.env*\`, keys, PDFs, lockfiles) and wait for explicit human \`Go\`.
4. **Deterministic Gate & Before -> After Receipt**: Re-run project tests, \`update --baseline <before-update.json>\`, and \`longinus --audit --baseline <before-shield.json>\`; stop and never run \`git commit\`, \`git push\`, or production deploy without explicit user \`Go\`.
5. **Tech Stack Registry Expansion**: When adding new stack, framework, language, or package support to LONGINUS, also append an entry to \`src/shield/tech-catalog.ts\` (\`SUPPORTED_TECH_CATALOG\`) so the official icon Bento UI updates automatically.
`;

  if (client === 'gemini') {
    const escaped = body.replaceAll('"""', '\\"\\"\\"');
    return {
      client,
      suggestedInstallPath: SKILL_DISPLAY_PATH_BY_CLIENT.gemini,
      content: `description = "Run LONGINUS unified Cloud/Code defense, OSV dependency optimization & safe cleanup (/longinus)"\nprompt = """\n${escaped}\n"""\n`,
    };
  }
  return {
    client,
    suggestedInstallPath: SKILL_DISPLAY_PATH_BY_CLIENT[client],
    content: body,
  };
}

/**
 * Installs /longinus globally into canonical user AI client paths after explicit user consent.
 * When invoked from an ephemeral temp path (or persistRuntime=true), promotes a verified
 * zero-dependency runtime to ~/.longinus/atlas-longinus (0o700) first so OS reboots cannot break it.
 */
export function installLonginusSlashSkill(options: {
  client: SkillClientSelector;
  pkgRoot: string;
  homeDir?: string;
  persistRuntime?: boolean;
}): SkillInstallReceipt {
  const srcRoot = verifyRuntimePackageRoot(options.pkgRoot);
  const rawHome = tryResolveHomeDir(options.homeDir);
  if (!rawHome) {
    throw new Error('Cannot determine user home directory for --install.');
  }
  const homeStat = fs.lstatSync(rawHome);
  if (homeStat.isSymbolicLink() || !homeStat.isDirectory()) {
    throw new Error('Refusing to install into a symbolic-link or non-directory home.');
  }
  const homeReal = fs.realpathSync(rawHome);

  const shouldPersist = Boolean(options.persistRuntime) || isEphemeralTempPath(srcRoot);
  let runtimeRoot = srcRoot;
  if (shouldPersist) {
    const destRoot = ensureSafeSubdir(homeReal, path.join('.longinus', 'atlas-longinus'), 0o700);
    if (destRoot !== srcRoot) {
      for (const entry of RUNTIME_PERSIST_ENTRIES) {
        const entrySrc = path.join(srcRoot, entry);
        let entryExists = false;
        try {
          fs.lstatSync(entrySrc);
          entryExists = true;
        } catch {
          entryExists = false;
        }
        if (!entryExists) continue;
        copyEntryNoSymlink(entrySrc, destRoot, entry, entry === 'bin');
      }
      verifyRuntimePackageRoot(destRoot);
    }
    runtimeRoot = destRoot;
  }

  const clients: readonly McpConfigClient[] =
    options.client === 'all' ? ALL_SKILL_CLIENTS : [options.client];
  const targets: SkillInstallTargetReceipt[] = [];
  for (const client of clients) {
    const rel = resolveClientRelativePath(client);
    const parentDir = ensureSafeSubdir(homeReal, path.dirname(rel), 0o700);
    const skill = buildLonginusSlashSkill(client, runtimeRoot);
    const bytes = atomicWriteUtf8NoSymlink(parentDir, path.basename(rel), skill.content, 0o600);
    targets.push({
      client,
      path: path.join(parentDir, path.basename(rel)),
      bytes,
    });
  }

  return {
    installed: true,
    runtimeRoot,
    persistedRuntime: shouldPersist,
    targets,
  };
}

/**
 * Returns a localized Yes / No /longinus onboarding prompt when not yet installed,
 * or null once any client already has /longinus installed (zero noise).
 */
export function buildLonginusOnboardingPrompt(
  lang: ReportLanguage,
  options?: { pkgRoot?: string; homeDir?: string },
): string | null {
  const status = getLonginusSkillInstallStatus(options?.homeDir);
  if (status.anyInstalled) return null;
  const rootHint = options?.pkgRoot ?? tryResolveDefaultPkgRoot() ?? '<LONGINUS_DIR>';
  const question = ONBOARDING_QUESTION_BY_LANG[lang] ?? ONBOARDING_QUESTION_BY_LANG.en;
  return [
    `> 💡 **${question}**`,
    `> \`node "${rootHint}/bin/atlas-sovereign.mjs" skill --client agy --install\` *(or \`--client claude\` / \`gemini\` / \`cursor\` / \`all\`)*`,
  ].join('\n');
}

export function formatUpdateReportTable(
  report: UpdatePreflightReport,
  lang: ReportLanguage = 'en',
  delta?: UpdateDeltaReceipt,
  options?: { homeDir?: string; pkgRoot?: string },
): string {
  const isJa = lang === 'ja';
  const lines: string[] = [];
  lines.push(
    isJa
      ? '# LONGINUS — /update 依存関係最適化・OSV脆弱性・安全クリーンアップ事前診断'
      : '# LONGINUS — /update Dependency Optimization, OSV CVE & Safe Cleanup Preflight',
  );
  lines.push('');
  lines.push(isJa ? `- **対象パス**: \`${report.cwd}\`` : `- **Target**: \`${report.cwd}\``);
  lines.push(
    isJa
      ? `- **Git 状態**: ${report.git.isGitRepo ? `ブランチ \`${report.git.branch}\` (${report.git.head ?? 'unborn'}) · 未コミット差分 ${report.git.dirtyCount} 件` : 'Git 管理外'}`
      : `- **Git**: ${report.git.isGitRepo ? `branch \`${report.git.branch}\` (${report.git.head ?? 'unborn'}), dirty=${report.git.dirtyCount}` : 'not a git repository'}`,
  );
  const stackKeys = Object.keys(report.detectedStacks);
  lines.push(
    isJa
      ? `- **検出スタック (${stackKeys.length})**: ${stackKeys.length ? stackKeys.join(', ') : 'なし'}`
      : `- **Detected Stacks (${stackKeys.length})**: ${stackKeys.length ? stackKeys.join(', ') : 'none'}`,
  );
  lines.push(
    isJa
      ? `- **検出フレームワーク**: ${report.detectedFrameworks.length ? report.detectedFrameworks.join(', ') : '汎用 / 該当なし'}`
      : `- **Detected Frameworks**: ${report.detectedFrameworks.length ? report.detectedFrameworks.join(', ') : 'generic / none detected'}`,
  );
  lines.push(
    isJa
      ? `- **固定ランタイム制約**: Node \`${report.runtimePins.nodeEngines ?? report.runtimePins.nvmrc ?? 'N/A'}\` · PHP \`${report.runtimePins.phpRequire ?? 'N/A'}\` · Flutter \`${report.runtimePins.flutterFvm ?? 'N/A'}\``
      : `- **Runtime Pins**: Node \`${report.runtimePins.nodeEngines ?? report.runtimePins.nvmrc ?? 'N/A'}\` · PHP \`${report.runtimePins.phpRequire ?? 'N/A'}\` · Flutter \`${report.runtimePins.flutterFvm ?? 'N/A'}\``,
  );
  lines.push(
    isJa
      ? `- **OSV 照合結果 (${report.osvAudit.status})**: 走査パッケージ ${report.osvAudit.scannedPackages} 件 · 脆弱性検出 ${report.osvAudit.vulnerablePackageCount} 件`
      : `- **OSV Multi-Ecosystem (${report.osvAudit.status})**: ${report.osvAudit.scannedPackages} packages scanned · ${report.osvAudit.vulnerablePackageCount} vulnerable`,
  );
  lines.push(
    isJa
      ? `- **不要ファイル候補 (100% 読取専用 — 未削除)**: Tier A 安全削除候補 ${report.cleanup.safeAutoDelete.length} 件 · Tier B 要確認キャッシュ ${report.cleanup.reclaimableCaches.length} 件 · 絶対保護サンプル ${report.cleanup.protectedSamples.length} 件`
      : `- **Cleanup Candidates (100% Read-Only — Untouched)**: Tier A safe temp ${report.cleanup.safeAutoDelete.length} · Tier B caches ${report.cleanup.reclaimableCaches.length} · Hard-protected samples ${report.cleanup.protectedSamples.length}`,
  );

  if (report.optimalActions.length > 0) {
    lines.push('');
    lines.push(isJa ? '## 非破壊最適アップデート解 (SemVer 制約ソルバー)' : '## Optimal Non-Breaking Upgrade Plan (SemVer Constraint Solver)');
    lines.push(
      isJa
        ? '| 区分 | Ecosystem | パッケージ | 現行 → 推奨版 | 根拠 CVE / 制約理由 |'
        : '| Tier | Ecosystem | Package | Current -> Target | CVE / Constraint Rationale |',
    );
    lines.push('| :--- | :--- | :--- | :--- | :--- |');
    for (const a of report.optimalActions) {
      lines.push(
        `| ${a.tier === 'tier1-safe' ? 'Tier 1 (Safe)' : 'Tier 2 (Confirm Go)'} | ${a.ecosystem} | \`${a.package}\` | \`${a.currentVersion}\` -> \`${a.recommendedTargetVersion ?? 'mitigate'}\` | ${a.reason} |`,
      );
    }
  }

  if (report.decisionBrief) {
    const db = report.decisionBrief;
    lines.push('');
    lines.push(
      isJa
        ? '## 100点満点スコア（改修前 → 改修後）＆「つまり何が言いたいか」'
        : '## 100-Point Score (Before -> After) & Executive Bottom Line',
    );
    lines.push(
      isJa
        ? `- **スコア推移（予測）**: ${db.beforeScore ?? report.hygieneScore}/100 → ${db.projectedAfterScore ?? 100}/100 (+${db.projectedGain}点見込み)`
        : `- **Score Projection**: ${db.beforeScore ?? report.hygieneScore}/100 -> ${db.projectedAfterScore ?? 100}/100 (+${db.projectedGain} pts)`,
    );
    lines.push(
      isJa
        ? `- **改修の必要性温度感**: ${db.temperatureLabelJa}（即時必須 ${db.counts.mustFix} / 推奨 ${db.counts.recommended} / 任意・様子見OK ${db.counts.optionalKeep}）`
        : `- **Necessity Temperature**: ${db.temperatureLabelEn} (must-fix ${db.counts.mustFix} / recommended ${db.counts.recommended} / optional ${db.counts.optionalKeep})`,
    );
    lines.push(
      isJa
        ? `- **つまり何が言いたいか**: ${db.bottomLineJa}`
        : `- **Bottom Line**: ${db.bottomLineEn}`,
    );
    lines.push(
      isJa
        ? `- **改修メリット**: ${db.prosSummaryJa.join(' / ')}`
        : `- **Pros**: ${db.prosSummaryEn.join(' / ')}`,
    );
    lines.push(
      isJa
        ? `- **改修デメリット・注意点**: ${db.consSummaryJa.join(' / ')}`
        : `- **Cons / Trade-offs**: ${db.consSummaryEn.join(' / ')}`,
    );
  }

  if (delta) {
    lines.push('');
    lines.push(isJa ? '## Before -> After 改善証明デルタ' : '## Before -> After Improvement Delta Receipt');
    const scoreDeltaSign = delta.hygieneScoreDelta >= 0 ? `+${delta.hygieneScoreDelta}` : `${delta.hygieneScoreDelta}`;
    lines.push(
      isJa
        ? `- **健全度スコア (実測)**: ${delta.hygieneScoreBefore}/100 -> ${delta.hygieneScoreAfter}/100 (${scoreDeltaSign}点)`
        : `- **Hygiene Score (Measured)**: ${delta.hygieneScoreBefore}/100 -> ${delta.hygieneScoreAfter}/100 (${scoreDeltaSign} pts)`,
    );
    lines.push(
      isJa
        ? `- OSV 脆弱パッケージ: ${delta.osvVulnerableBefore} -> ${delta.osvVulnerableAfter} (削減 ${Math.max(0, -delta.osvVulnerableDelta)} 件) / 回収可能キャッシュ削減: ${delta.reclaimableBytesFreed} bytes`
        : `- OSV Vulnerable Packages: ${delta.osvVulnerableBefore} -> ${delta.osvVulnerableAfter} (fixed ${Math.max(0, -delta.osvVulnerableDelta)}) / Reclaimed Cache Bytes: ${delta.reclaimableBytesFreed} bytes`,
    );
  }

  lines.push('');
  lines.push(
    isJa
      ? '## 監査カバー範囲＆このツールで監査できなかった箇所（誠実開示）'
      : '## Audit Coverage & Unaudited Blind-Spot Disclosure',
  );
  lines.push(
    isJa
      ? `- **深層静的SAST対象ファイル**: ${report.coverageLedger.deepAuditedFileCount} 件 / **ロックファイル索引済み**: ${report.coverageLedger.lockedPackagesIndexed} パッケージ`
      : `- **Deep SAST Source Files**: ${report.coverageLedger.deepAuditedFileCount} / **Locked Packages Indexed**: ${report.coverageLedger.lockedPackagesIndexed}`,
  );
  for (const gap of report.coverageLedger.gaps) {
    const sampleNote = gap.samplePaths.length > 0 ? ` (${gap.samplePaths.join(', ')})` : '';
    lines.push(
      isJa
        ? `- ⚠️ **[${gap.category}]** ${gap.labelJa}${sampleNote} → 推奨: ${gap.actionJa}`
        : `- ⚠️ **[${gap.category}]** ${gap.labelEn}${sampleNote} -> Action: ${gap.actionEn}`,
    );
  }

  lines.push('');
  lines.push(isJa ? '## 推奨最高峰 AI モデル編成 (多制約最適解用)' : '## Recommended Frontier AI Models (Dependency & Security Synthesis)');
  for (const m of report.recommendedModels) {
    lines.push(`- **${m.displayName}** (\`${m.modelId}\`) [${m.tier}]: ${m.why}`);
  }
  const onboarding = buildLonginusOnboardingPrompt(lang, options);
  if (onboarding) {
    lines.push('', onboarding);
  }
  return `${lines.join('\n')}\n`;
}
