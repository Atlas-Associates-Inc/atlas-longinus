import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { McpConfigClient, ReportLanguage } from '../types.ts';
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

const LOCKFILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'npm-shrinkwrap.json',
  'deno.lock',
  'composer.lock',
  'pubspec.lock',
  'Podfile.lock',
  'Cargo.lock',
  'mix.lock',
  'uv.lock',
  'poetry.lock',
  'go.sum',
  'Gemfile.lock',
  '.terraform.lock.hcl',
]);

const NODE_LOCKFILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'npm-shrinkwrap.json',
  'deno.lock',
]);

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

function classifyManifest(relPosix: string, baseName: string): string | null {
  if (
    baseName === 'package.json' ||
    baseName === '.nvmrc' ||
    baseName === '.node-version' ||
    baseName === 'deno.json' ||
    baseName === 'deno.jsonc' ||
    NODE_LOCKFILES.has(baseName)
  ) {
    return 'node-ts';
  }
  if (
    baseName === 'composer.json' ||
    baseName === 'composer.lock' ||
    baseName === 'wp-config.php' ||
    baseName === 'artisan'
  ) {
    return 'php-composer';
  }
  if (
    [
      'pubspec.yaml',
      'pubspec.lock',
      '.fvmrc',
      'Podfile',
      'Podfile.lock',
      'build.gradle',
      'build.gradle.kts',
      'gradle-wrapper.properties',
    ].includes(baseName)
  ) {
    return 'flutter-dart';
  }
  if (['pyproject.toml', 'requirements.txt', 'requirements-dev.txt', 'uv.lock', 'poetry.lock', '.python-version'].includes(baseName)) {
    return 'python';
  }
  if (['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'].includes(baseName)) {
    return 'rust';
  }
  if (['mix.exs', 'mix.lock'].includes(baseName)) {
    return 'elixir';
  }
  if (['go.mod', 'go.sum'].includes(baseName)) {
    return 'go';
  }
  if (['Gemfile', 'Gemfile.lock'].includes(baseName)) {
    return 'ruby';
  }
  if (['Package.swift', 'Package.resolved'].includes(baseName)) {
    return 'swift-apple';
  }
  if (baseName.endsWith('.tf') || baseName === '.terraform.lock.hcl') {
    return 'terraform';
  }
  if (baseName.startsWith('Dockerfile') || /^(?:docker-)?compose.*\.(?:ya?ml)$/i.test(baseName)) {
    return 'docker';
  }
  if (relPosix.startsWith('.github/workflows/') && /\.(?:ya?ml)$/i.test(baseName)) {
    return 'github-actions';
  }
  if (/mcp.*\.json$/i.test(baseName)) {
    return 'mcp-config';
  }
  return null;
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

      const stack = classifyManifest(relPosix, entry.name);
      if (stack) {
        addManifest(stack, relPosix);
        if (stack === 'mcp-config') mcpConfigFiles.push(fullPath);
      }
    }
  };

  visit(rootReal, 0);
  return {
    stacks: Object.fromEntries([...stacks.entries()].sort((a, b) => a[0].localeCompare(b[0]))),
    safeAutoDelete,
    reclaimableCaches,
    protectedSamples,
    mcpConfigFiles,
  };
}

/**
 * Parses lockfiles across 8 ecosystems (npm, Packagist, crates.io, Pub, PyPI, Hex, Go, RubyGems)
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

  // 1. npm (package-lock.json v2/v3 & v1)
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

  // 6. PyPI (uv.lock / poetry.lock)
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

  return [...dedup.values()];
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
  const sumBytes = (r: UpdatePreflightReport) => r.cleanup.reclaimableCaches.reduce((acc, c) => acc + c.bytes, 0);
  const reclaimBefore = sumBytes(before);
  const reclaimAfter = sumBytes(after);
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
  let localVersion = '0.10.0';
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

/**
 * Emits a read-only /longinus slash-command skill specification tailored to the caller's AI client
 * (`agy`, `claude`, `gemini`, or `cursor`). Writes zero files unless explicitly saved by the user.
 */
export function buildLonginusSlashSkill(
  client: McpConfigClient,
  longinusRoot = '<LONGINUS_DIR>',
): { client: McpConfigClient; suggestedInstallPath: string; content: string } {
  const pathByClient: Record<McpConfigClient, string> = {
    agy: '~/.gemini/config/skills/longinus/SKILL.md',
    claude: '~/.claude/commands/longinus.md',
    gemini: '~/.gemini/commands/longinus.toml',
    cursor: '.cursor/rules/longinus.mdc',
  };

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

## Phase 1: Evergreen Canonical Repo Freshness Check (Hook-Disabled)
Before scanning the workspace, verify whether \`${CANONICAL_REPO_WEB_URL}\` has a newer verified commit:
\`\`\`sh
node "${longinusRoot}/bin/atlas-sovereign.mjs" self-check --format json
\`\`\`
- If \`status === "update-available"\` inside a clean clone of \`${CANONICAL_REPO_WEB_URL}\`, sync safely with \`git -c core.hooksPath=/dev/null pull --ff-only\` and confirm \`package.json\` retains \`"dependencies": {}\`.
- If offline (\`status === "offline-fallback"\`), continue seamlessly using the local verified LONGINUS binary (zero network dependency).

## Phase 2: Read-Only Security Audit + OSV Dependency & Cleanup Preflight
Run both deterministic analyzers against the current repository (\`"$PWD"\`) without mutating any files:
\`\`\`sh
node "${longinusRoot}/bin/atlas-sovereign.mjs" update "$PWD" --live --format table --lang en
node "${longinusRoot}/bin/longinus.mjs" "$PWD" --blueprint --emit-patch --with-update --lang en
\`\`\`

## Phase 3: Tiered Optimal Application (With Explicit Human Go Gate)
1. **Tier 1 Safe Application**: Apply non-breaking CVE/GHSA patches within current SemVer ranges, deterministic lockfile updates, security patches, and Tier A untracked OS/editor junk removal.
2. **Tier 2 / Tier B Confirmation**: Present all Major framework/runtime upgrades (Tier 2) and build caches (Tier B) alongside hard-protected exclusions (\`.env*\`, keys, PDFs, lockfiles) and wait for explicit human \`Go\`.
3. **Deterministic Gate & Before -> After Receipt**: Re-run project tests, \`update --baseline <before.json>\`, and LONGINUS audit; stop and never run \`git commit\`, \`git push\`, or production deploy without explicit user \`Go\`.
4. **Tech Stack Registry Expansion**: When adding new stack, framework, language, or package support to LONGINUS, also append an entry to \`src/shield/tech-catalog.ts\` (\`SUPPORTED_TECH_CATALOG\`) so the official icon Bento UI updates automatically.
`;

  if (client === 'gemini') {
    const escaped = body.replaceAll('"""', '\\"\\"\\"');
    return {
      client,
      suggestedInstallPath: pathByClient.gemini,
      content: `description = "Run LONGINUS unified Cloud/Code defense, OSV dependency optimization & safe cleanup (/longinus)"\nprompt = """\n${escaped}\n"""\n`,
    };
  }
  return {
    client,
    suggestedInstallPath: pathByClient[client],
    content: body,
  };
}

export function formatUpdateReportTable(
  report: UpdatePreflightReport,
  lang: ReportLanguage = 'en',
  delta?: UpdateDeltaReceipt,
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

  if (delta) {
    lines.push('');
    lines.push(isJa ? '## Before -> After 改善証明デルタ' : '## Before -> After Improvement Delta Receipt');
    lines.push(
      isJa
        ? `- OSV 脆弱パッケージ: ${delta.osvVulnerableBefore} -> ${delta.osvVulnerableAfter} (削減 ${Math.max(0, -delta.osvVulnerableDelta)} 件) / 回収可能キャッシュ削減: ${delta.reclaimableBytesFreed} bytes`
        : `- OSV Vulnerable Packages: ${delta.osvVulnerableBefore} -> ${delta.osvVulnerableAfter} (fixed ${Math.max(0, -delta.osvVulnerableDelta)}) / Reclaimed Cache Bytes: ${delta.reclaimableBytesFreed} bytes`,
    );
  }

  lines.push('');
  lines.push(isJa ? '## 推奨最高峰 AI モデル編成 (多制約最適解用)' : '## Recommended Frontier AI Models (Dependency & Security Synthesis)');
  for (const m of report.recommendedModels) {
    lines.push(`- **${m.displayName}** (\`${m.modelId}\`) [${m.tier}]: ${m.why}`);
  }
  lines.push('');
  lines.push(
    isJa
      ? `> 💡 **次回から \`/longinus\` で最新監査＆アップデートを実行しますか？** \`node bin/atlas-sovereign.mjs skill --client agy\`（\`agy | claude | gemini | cursor\` 対応）で導入でき、毎回 \`${CANONICAL_REPO_WEB_URL}\` の最新コミットを確認します。`
      : `> 💡 **Install \`/longinus\` for future runs?** Run \`node bin/atlas-sovereign.mjs skill --client claude\` (\`agy | claude | gemini | cursor\`); every \`/longinus\` run checks \`${CANONICAL_REPO_WEB_URL}\` for the latest verified release.`,
  );
  return `${lines.join('\n')}\n`;
}
