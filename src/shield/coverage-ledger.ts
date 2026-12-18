import fs from 'node:fs';
import path from 'node:path';

export type CoverageGapCategory =
  | 'partial-language'
  | 'opaque-binary'
  | 'unlocked-manifest'
  | 'unclassified'
  | 'static-boundary';

export interface CoverageGapItem {
  category: CoverageGapCategory;
  labelEn: string;
  labelJa: string;
  affectedCount: number;
  samplePaths: string[];
  actionEn: string;
  actionJa: string;
}

export interface CoverageGapLedger {
  deepAuditedFileCount: number;
  lockedPackagesIndexed: number;
  gaps: CoverageGapItem[];
}

export const NODE_LOCKFILES: ReadonlySet<string> = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'npm-shrinkwrap.json',
  'deno.lock',
]);

export const LOCKFILES: ReadonlySet<string> = new Set([
  ...NODE_LOCKFILES,
  'composer.lock',
  'pubspec.lock',
  'Podfile.lock',
  'Cargo.lock',
  'mix.lock',
  'uv.lock',
  'poetry.lock',
  'go.sum',
  'Gemfile.lock',
  'Package.resolved',
  'gradle.lockfile',
  'packages.lock.json',
  '.terraform.lock.hcl',
]);

export const DEEP_AUDITED_SOURCE_EXTS: ReadonlySet<string> = new Set([
  '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs',
  '.vue', '.svelte', '.astro', '.html', '.htm', '.css',
  '.php', '.phtml', '.php8', '.inc', '.twig',
  '.py', '.go', '.dart', '.rs',
  '.ex', '.exs', '.heex', '.leex',
  '.rb', '.erb', '.swift',
  '.sh', '.bash', '.zsh',
  '.tf', '.tfvars', '.rules', '.gql', '.graphql', '.yaml', '.yml',
]);

export const PARTIAL_LANGUAGE_EXTS: ReadonlySet<string> = new Set([
  '.java', '.kt', '.kts',
  '.c', '.cc', '.cpp', '.cxx', '.h', '.hpp',
  '.cs', '.fs', '.vb',
  '.scala', '.groovy', '.clj', '.zig', '.sol', '.lua', '.r', '.pl', '.pm', '.ps1', '.psm1', '.sql',
]);

export const OPAQUE_BINARY_EXTS: ReadonlySet<string> = new Set([
  '.wasm', '.jar', '.war', '.ear', '.class',
  '.dll', '.exe', '.so', '.dylib', '.a', '.o',
  '.apk', '.ipa', '.aab', '.pyc', '.whl',
]);

export const EXEMPT_DOC_CONFIG_ASSET_EXTS: ReadonlySet<string> = new Set([
  '.md', '.mdx', '.txt', '.rst', '.adoc', '.arb',
  '.json', '.jsonc', '.json5', '.ndjson', '.toml', '.xml', '.plist',
  '.ini', '.cfg', '.conf', '.properties', '.env', '.lock', '.resolved',
  '.sum', '.mod', '.csproj', '.fsproj', '.vbproj', '.sln', '.props', '.targets',
  '.podspec', '.gradle', '.gemspec', '.scss', '.sass', '.less',
  '.jks', '.keystore', '.p12', '.pfx', '.pem', '.crt', '.cer', '.pub', '.asc', '.sig',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico', '.icns', '.svg',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.mov', '.pdf',
  '.zip', '.gz', '.tar', '.tgz', '.xz', '.bz2', '.7z',
  '.map', '.csv', '.tsv', '.diff', '.patch', '.log', '.snap',
  '.sample', '.example', '.template', '.hcl', '.desktop',
]);

export const EXEMPT_BASENAMES: ReadonlySet<string> = new Set([
  'LICENSE',
  'LICENSE.txt',
  'LICENSE.md',
  'NOTICE',
  'AUTHORS',
  'CHANGELOG',
  'CODEOWNERS',
  'Procfile',
  'Gemfile',
  'Podfile',
  'Brewfile',
  'Vagrantfile',
  'Caddyfile',
  'artisan',
  'gradlew',
  'gradlew.bat',
  'mvnw',
  'mvnw.cmd',
  'go.work',
  'go.work.sum',
  'npm-shrinkwrap.json',
]);

export const SCAN_SKIP_DIRS: ReadonlySet<string> = new Set([
  '.git', '.firebase', 'node_modules', '.pnpm-store', '.yarn',
  '.dart_tool', '.fvm', '.pub-cache', '.symlinks', '.plugin_symlinks', 'ephemeral',
  'Pods', 'DerivedData', 'target', '_build', '.build', '.venv', 'venv',
  '.next', '.nuxt', '.svelte-kit', '.output', '.astro', 'dist', 'build', 'out',
  'coverage', '.turbo', '.cache', '.parcel-cache', '.pytest_cache', '.mypy_cache',
  '.ruff_cache', '__pycache__', '.terraform', '.gradle', '.worktrees', 'vendor',
  '.claude', '.agents', '.codex', '.gemini', '.wrangler', '.vercel',
]);

const DEEP_AUDITED_BASENAMES = new Set(['Dockerfile', 'Makefile', 'GNUmakefile', 'Justfile']);
const DOTNET_PROJECT_RE = /\.(?:csproj|fsproj|vbproj|sln)$/i;
const FLUTTER_ANDROID_HOST_RE =
  /(?:^|\/)android\/(?:build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|app\/build\.gradle(?:\.kts)?|gradle\/wrapper\/gradle-wrapper\.properties)$/i;
const SHEBANG_SHELL_RE =
  /^#!\s*\/(?:usr\/bin\/env\s+(?:-S\s+)?)?(?:bin\/|usr\/bin\/)?(?:ba|z|da|k|a)?sh\b/;

/**
 * Classifies a repository manifest or runtime descriptor into its ecosystem stack bucket.
 */
export function classifyManifestStack(relPosix: string, baseName: string): string | null {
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
  if (['pubspec.yaml', 'pubspec.lock', '.fvmrc', 'Podfile', 'Podfile.lock'].includes(baseName)) {
    return 'flutter-dart';
  }
  if (
    [
      'pom.xml',
      'build.gradle',
      'build.gradle.kts',
      'settings.gradle',
      'settings.gradle.kts',
      'gradle.lockfile',
      'gradle-wrapper.properties',
      'libs.versions.toml',
      'packages.lock.json',
      'Directory.Packages.props',
      'packages.config',
    ].includes(baseName) ||
    DOTNET_PROJECT_RE.test(baseName)
  ) {
    return 'jvm-dotnet';
  }
  if (
    ['pyproject.toml', 'requirements.txt', 'requirements-dev.txt', 'uv.lock', 'poetry.lock', '.python-version'].includes(
      baseName,
    )
  ) {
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

/**
 * Re-associates Flutter Android wrapper files (`android/build.gradle*`) back to `flutter-dart`
 * ONLY when `pubspec.yaml` is present and no standalone JVM/.NET manifests exist.
 */
export function normalizeFlutterAndroidJvmStacks(
  stacks: Readonly<Record<string, readonly string[]>>,
): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(stacks)) {
    out[k] = [...v];
  }
  const hasPubspec = (out['flutter-dart'] ?? []).some((m) => path.posix.basename(m) === 'pubspec.yaml');
  const jvmFiles = out['jvm-dotnet'] ?? [];
  if (hasPubspec && jvmFiles.length > 0) {
    const androidWrapper = jvmFiles.filter((m) => FLUTTER_ANDROID_HOST_RE.test(m));
    const standaloneJvm = jvmFiles.filter((m) => !FLUTTER_ANDROID_HOST_RE.test(m));
    if (standaloneJvm.length === 0 && androidWrapper.length > 0) {
      out['flutter-dart'] = [...(out['flutter-dart'] ?? []), ...androidWrapper];
      delete out['jvm-dotnet'];
    }
  }
  return Object.fromEntries(Object.entries(out).sort((a, b) => a[0].localeCompare(b[0])));
}

/**
 * Collects manifest stack buckets from a list of repository-relative POSIX paths.
 */
export function buildStacksFromRelativePaths(relativePaths: Iterable<string>): Record<string, string[]> {
  const raw: Record<string, string[]> = {};
  for (const relPosix of relativePaths) {
    const baseName = path.posix.basename(relPosix);
    const stack = classifyManifestStack(relPosix, baseName);
    if (!stack) continue;
    if (!raw[stack]) raw[stack] = [];
    raw[stack].push(relPosix);
  }
  return normalizeFlutterAndroidJvmStacks(raw);
}

function safeReadUtf8(rootReal: string | undefined, relPosix: string, maxBytes = 256 * 1024): string | null {
  if (!rootReal) return null;
  try {
    const abs = path.join(rootReal, relPosix);
    const lst = fs.lstatSync(abs);
    if (!lst.isFile() || lst.isSymbolicLink() || lst.size > maxBytes) return null;
    const real = fs.realpathSync(abs);
    if (!real.startsWith(rootReal + path.sep) && real !== rootReal) return null;
    return fs.readFileSync(real, 'utf8');
  } catch {
    return null;
  }
}

function inspectPackageJsonHasRanges(rootReal: string | undefined, pkgPaths: readonly string[]): boolean {
  if (!rootReal) return false;
  for (const relPkg of pkgPaths) {
    const raw = safeReadUtf8(rootReal, relPkg);
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as {
        dependencies?: Record<string, unknown>;
        devDependencies?: Record<string, unknown>;
      };
      const depCount =
        parsed.dependencies && typeof parsed.dependencies === 'object'
          ? Object.keys(parsed.dependencies).length
          : 0;
      const devDepCount =
        parsed.devDependencies && typeof parsed.devDependencies === 'object'
          ? Object.keys(parsed.devDependencies).length
          : 0;
      if (depCount + devDepCount > 0) return true;
    } catch {
      // Ignore malformed package.json
    }
  }
  return false;
}

function inspectComposerJsonHasRanges(rootReal: string | undefined, compPaths: readonly string[]): boolean {
  if (!rootReal) return false;
  for (const relComp of compPaths) {
    const raw = safeReadUtf8(rootReal, relComp);
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as {
        require?: Record<string, unknown>;
        'require-dev'?: Record<string, unknown>;
      };
      const reqKeys =
        parsed.require && typeof parsed.require === 'object'
          ? Object.keys(parsed.require).filter((k) => k !== 'php' && !k.startsWith('ext-'))
          : [];
      const devKeys =
        parsed['require-dev'] && typeof parsed['require-dev'] === 'object'
          ? Object.keys(parsed['require-dev'])
          : [];
      if (reqKeys.length + devKeys.length > 0) return true;
    } catch {
      // Ignore malformed composer.json
    }
  }
  return false;
}

function pomHasUnresolvedOrRangeVersion(pomXml: string): boolean {
  const cleanXml = pomXml.replace(/<!--[\s\S]*?-->/g, '');
  const props = new Map<string, string>();
  const propSection = cleanXml.match(/<properties>([\s\S]*?)<\/properties>/i)?.[1] ?? '';
  for (const m of propSection.matchAll(/<([A-Za-z0-9_.-]+)>([^<]+)<\/\1>/g)) {
    props.set(m[1]!, m[2]!.trim());
  }
  const withoutMgmtOrBuild = cleanXml
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/gi, '')
    .replace(/<build>[\s\S]*?<\/build>/gi, '');
  for (const m of withoutMgmtOrBuild.matchAll(/<dependency>([\s\S]*?)<\/dependency>/gi)) {
    const block = m[1]!;
    const rawVer = block.match(/<version>([^<]+)<\/version>/i)?.[1]?.trim();
    if (!rawVer) return true;
    const resolved = rawVer.replace(/\$\{([^}]+)\}/g, (full, key: string) => props.get(key.trim()) ?? full);
    if (resolved.includes('${') || /^[\[(]|[,*]/.test(resolved)) return true;
  }
  return false;
}

/**
 * Single Source of Truth (SSOT) computing LONGINUS's honest Coverage & Boundary Disclosure
 * across every CLI format (`audit`, `update`, `--blueprint`, `--sarif`, local UI).
 */
export function buildCoverageLedgerFromPaths(params: {
  relativePaths: Iterable<string>;
  rootReal?: string;
  shebangShellPaths?: ReadonlySet<string>;
  lockedPackagesIndexed?: number;
  osvStatus?: 'offline-skipped' | 'live-queried' | 'live-unavailable' | 'ok' | 'no-lockfile-packages' | 'parse-error';
  npmHasRanges?: boolean;
  composerHasRanges?: boolean;
  stacksOverride?: Readonly<Record<string, readonly string[]>>;
}): CoverageGapLedger {
  const { rootReal, shebangShellPaths } = params;
  const relList = Array.from(new Set(params.relativePaths)).sort();
  const stacks = params.stacksOverride
    ? normalizeFlutterAndroidJvmStacks(params.stacksOverride)
    : buildStacksFromRelativePaths(relList);

  let deepAuditedFileCount = 0;
  const partialLanguageCounts = new Map<string, number>();
  const partialLanguageSamples: string[] = [];
  const opaqueBinarySamples: string[] = [];
  let opaqueBinaryCount = 0;
  const unclassifiedCounts = new Map<string, number>();
  const unclassifiedSamples: string[] = [];
  let hasBunBinaryLockOnly = false;
  let hasBunTextLock = false;

  for (const relPosix of relList) {
    const baseName = path.posix.basename(relPosix);
    if (baseName === 'bun.lockb') hasBunBinaryLockOnly = true;
    if (baseName === 'bun.lock') hasBunTextLock = true;

    const ext = path.posix.extname(baseName).toLowerCase();
    const isMinified =
      baseName.endsWith('.min.js') || baseName.endsWith('.min.mjs') || baseName.endsWith('.bundle.js');

    if (
      shebangShellPaths?.has(relPosix) ||
      (!isMinified && DEEP_AUDITED_SOURCE_EXTS.has(ext)) ||
      DEEP_AUDITED_BASENAMES.has(baseName) ||
      baseName.startsWith('Dockerfile.')
    ) {
      deepAuditedFileCount += 1;
    } else if (PARTIAL_LANGUAGE_EXTS.has(ext)) {
      partialLanguageCounts.set(ext, (partialLanguageCounts.get(ext) ?? 0) + 1);
      if (partialLanguageSamples.length < 5) partialLanguageSamples.push(relPosix);
    } else if (OPAQUE_BINARY_EXTS.has(ext) || baseName === 'bun.lockb' || isMinified) {
      opaqueBinaryCount += 1;
      if (opaqueBinarySamples.length < 5) opaqueBinarySamples.push(relPosix);
    } else if (
      EXEMPT_DOC_CONFIG_ASSET_EXTS.has(ext) ||
      EXEMPT_BASENAMES.has(baseName) ||
      baseName.startsWith('.') ||
      /\.(?:example|sample|template)$/i.test(baseName)
    ) {
      // Docs, assets, manifests, lockfiles, certificates: intentionally exempt from unclassified noise
    } else {
      const bucketKey = ext || baseName;
      unclassifiedCounts.set(bucketKey, (unclassifiedCounts.get(bucketKey) ?? 0) + 1);
      if (unclassifiedSamples.length < 5) unclassifiedSamples.push(relPosix);
    }
  }

  hasBunBinaryLockOnly = hasBunBinaryLockOnly && !hasBunTextLock;
  const gaps: CoverageGapItem[] = [];

  if (partialLanguageCounts.size > 0) {
    const extList = [...partialLanguageCounts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([ext, cnt]) => `${ext}(${cnt})`)
      .join(', ');
    const totalPartial = [...partialLanguageCounts.values()].reduce((acc, n) => acc + n, 0);
    gaps.push({
      category: 'partial-language',
      labelEn: `Secret redaction & BiDi checks ran on ${totalPartial} source files [${extList}], but language-specific AST/taint SAST rules are not supported for these extensions.`,
      labelJa: `${totalPartial} 件のコード（${extList}）には 1,529種機密マスク・BiDi検疫を実施済みですが、言語固有の SAST / Taint ルールはこの拡張子に未実装です。`,
      affectedCount: totalPartial,
      samplePaths: partialLanguageSamples,
      actionEn: 'Pair with a native analyzer (e.g. SpotBugs/Clang-Tidy/Roslyn/Slither) or Prover for semantic sinks.',
      actionJa: '言語固有の静的解析ツール（SpotBugs / Clang-Tidy / Roslyn / Slither 等）または Prover と併用してください。',
    });
  }

  const unlockedSamples: string[] = [];
  const findStackFiles = (stack: string, basenames: readonly string[]) =>
    (stacks[stack] ?? []).filter((m) => basenames.includes(path.posix.basename(m)));
  const hasAny = (stack: string, basenames: readonly string[]) => findStackFiles(stack, basenames).length > 0;

  const pkgFiles = findStackFiles('node-ts', ['package.json']);
  if (pkgFiles.length > 0 && !hasAny('node-ts', [...NODE_LOCKFILES])) {
    const hasNpmDeps =
      params.npmHasRanges !== undefined ? params.npmHasRanges : inspectPackageJsonHasRanges(rootReal, pkgFiles);
    if (hasNpmDeps) unlockedSamples.push(pkgFiles[0]!);
  }

  const compFiles = findStackFiles('php-composer', ['composer.json']);
  if (compFiles.length > 0 && !hasAny('php-composer', ['composer.lock'])) {
    const hasCompDeps =
      params.composerHasRanges !== undefined
        ? params.composerHasRanges
        : inspectComposerJsonHasRanges(rootReal, compFiles);
    if (hasCompDeps) unlockedSamples.push(compFiles[0]!);
  }

  const cargoFiles = findStackFiles('rust', ['Cargo.toml']);
  if (cargoFiles.length > 0 && !hasAny('rust', ['Cargo.lock'])) {
    unlockedSamples.push(cargoFiles[0]!);
  }

  const gemFiles = findStackFiles('ruby', ['Gemfile']);
  if (gemFiles.length > 0 && !hasAny('ruby', ['Gemfile.lock'])) {
    unlockedSamples.push(gemFiles[0]!);
  }

  const pubFiles = findStackFiles('flutter-dart', ['pubspec.yaml']);
  if (pubFiles.length > 0 && !hasAny('flutter-dart', ['pubspec.lock'])) {
    unlockedSamples.push(pubFiles[0]!);
  }

  const mixFiles = findStackFiles('elixir', ['mix.exs']);
  if (mixFiles.length > 0 && !hasAny('elixir', ['mix.lock'])) {
    unlockedSamples.push(mixFiles[0]!);
  }

  const swiftFiles = findStackFiles('swift-apple', ['Package.swift']);
  if (swiftFiles.length > 0 && !hasAny('swift-apple', ['Package.resolved'])) {
    unlockedSamples.push(swiftFiles[0]!);
  }

  const hasPyLock = hasAny('python', ['uv.lock', 'poetry.lock']);
  if (!hasPyLock) {
    let hasPinnedReq = false;
    for (const relReq of findStackFiles('python', ['requirements.txt', 'requirements-dev.txt'])) {
      const content = safeReadUtf8(rootReal, relReq);
      if (!content) continue;
      let unpinned = false;
      for (const raw of content.split(/\r?\n/)) {
        const line = raw.replace(/#.*$/, '').trim();
        if (!line || line.startsWith('-')) continue;
        if (/==\s*[0-9]/.test(line)) hasPinnedReq = true;
        else unpinned = true;
      }
      if (unpinned) unlockedSamples.push(relReq);
    }
    if (!hasPinnedReq) {
      for (const relPyproj of findStackFiles('python', ['pyproject.toml'])) {
        const content = safeReadUtf8(rootReal, relPyproj);
        if (content && /^\s*(?:dependencies\s*=|\[tool\.poetry\.dependencies\])/m.test(content)) {
          unlockedSamples.push(relPyproj);
        }
      }
    }
  }

  // JVM (Maven / Gradle) & .NET (NuGet) deterministic lockfile checks
  const jvmFiles = stacks['jvm-dotnet'] ?? [];
  if (jvmFiles.length > 0) {
    const hasGradleLock = hasAny('jvm-dotnet', ['gradle.lockfile']);
    for (const relPom of findStackFiles('jvm-dotnet', ['pom.xml'])) {
      const pomXml = safeReadUtf8(rootReal, relPom);
      if (!hasGradleLock) {
        if (!pomXml || /<dependency>/i.test(pomXml)) {
          unlockedSamples.push(relPom);
        }
      } else if (pomXml && pomHasUnresolvedOrRangeVersion(pomXml)) {
        unlockedSamples.push(relPom);
      }
    }
    if (!hasGradleLock) {
      for (const relGradle of findStackFiles('jvm-dotnet', ['build.gradle', 'build.gradle.kts'])) {
        unlockedSamples.push(relGradle);
      }
    }

    const hasNugetLock = hasAny('jvm-dotnet', ['packages.lock.json']);
    if (!hasNugetLock) {
      for (const relJvm of jvmFiles) {
        const base = path.posix.basename(relJvm);
        if (/\.(?:csproj|fsproj|vbproj)$/i.test(base) || base === 'Directory.Packages.props') {
          unlockedSamples.push(relJvm);
        }
      }
    }
  }

  if (unlockedSamples.length > 0) {
    gaps.push({
      category: 'unlocked-manifest',
      labelEn: `Unpinned/lockfile-less manifests cannot resolve deterministic transitive OSV CVEs (${unlockedSamples.slice(0, 5).join(', ')}).`,
      labelJa: `ロックファイル未固定のマニフェスト（${unlockedSamples.slice(0, 5).join(', ')}）は推移的依存が一意に定まらず完全な OSV 照合を行えません。`,
      affectedCount: unlockedSamples.length,
      samplePaths: unlockedSamples.slice(0, 5),
      actionEn: 'Generate deterministic lockfiles (npm/pnpm/yarn/bun, composer, uv/poetry, Cargo, gradle.lockfile, packages.lock.json, pub, mix).',
      actionJa: '各言語の決定論的ロックファイル（npm/pnpm/yarn/bun・composer.lock・uv.lock・gradle.lockfile・packages.lock.json 等）を生成・コミットしてください。',
    });
  }

  if (hasBunBinaryLockOnly || opaqueBinaryCount > 0) {
    gaps.push({
      category: 'opaque-binary',
      labelEn: `${opaqueBinaryCount} opaque binary/minified artifacts${hasBunBinaryLockOnly ? ' (including binary bun.lockb)' : ''} cannot be inspected by static text rules.`,
      labelJa: `${opaqueBinaryCount} 件のバイナリ／難読化・圧縮ファイル${hasBunBinaryLockOnly ? '（バイナリ bun.lockb を含む）' : ''}は静的テキスト規則で中身を検査できません。`,
      affectedCount: opaqueBinaryCount,
      samplePaths: opaqueBinarySamples,
      actionEn: hasBunBinaryLockOnly
        ? 'Run `bun install --save-text-lockfile` so bun.lock enables full OSV package auditing.'
        : 'Inspect compiled artifacts via source build pipelines or SBOM attestations.',
      actionJa: hasBunBinaryLockOnly
        ? '`bun install --save-text-lockfile` でテキスト版 `bun.lock` を出力すると OSV 照合が可能になります。'
        : 'バイナリ成果物はビルド元ソースおよび SBOM 署名側で検証してください。',
    });
  }

  if (unclassifiedCounts.size > 0) {
    const topBuckets = [...unclassifiedCounts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 5)
      .map(([k, cnt]) => `${k}(${cnt})`)
      .join(', ');
    const totalUnclassified = [...unclassifiedCounts.values()].reduce((acc, n) => acc + n, 0);
    gaps.push({
      category: 'unclassified',
      labelEn: `Unclassified source/script files (${totalUnclassified} files: ${topBuckets}) have no dedicated static analyzer registered.`,
      labelJa: `未分類のファイル形式（${totalUnclassified} 件: ${topBuckets}）は専用の静的解析ルールが未登録です（機密マスクのみ実施）。`,
      affectedCount: totalUnclassified,
      samplePaths: unclassifiedSamples,
      actionEn: 'Review these files manually or run an ecosystem-specific analyzer before production release.',
      actionJa: '本番公開前に手動レビューまたは対象言語専用の静的解析ツールを併用してください。',
    });
  }

  const lockedPackagesIndexed = params.lockedPackagesIndexed ?? 0;
  if ((params.osvStatus === 'offline-skipped' || params.osvStatus === undefined) && lockedPackagesIndexed > 0) {
    gaps.push({
      category: 'static-boundary',
      labelEn: `OSV.dev live CVE lookup was skipped (offline mode); ${lockedPackagesIndexed} locked packages are indexed and ready.`,
      labelJa: `オフライン規定により OSV.dev ライブ照合は未実行です（${lockedPackagesIndexed} パッケージをローカル索引済み）。`,
      affectedCount: lockedPackagesIndexed,
      samplePaths: [],
      actionEn: 'Run `atlas-sovereign update <dir> --live` to check live OSV advisories.',
      actionJa: '既知 CVE の実時間照合を行う場合は `--live` を付けて実行してください。',
    });
  }

  gaps.push({
    category: 'static-boundary',
    labelEn: 'Static analysis cannot verify live cloud IAM console drift, runtime multi-service auth state, or live network DAST/fuzzing.',
    labelJa: '静的解析の性質上、稼働中クラウドの実機コンソール差分・実行時ビジネスロジック認証・ネットワーク越しの DAST 挙動は検証できません。',
    affectedCount: 1,
    samplePaths: [],
    actionEn: 'Verify runtime cloud state via exported Cloud Audit Logs / SCC findings (`*cloud-audit*.json`, `*scc*.json`) and staging tests.',
    actionJa: '実機クラウド状態は Cloud Audit Logs / SCC エクスポート監査およびステージング環境での結合テストで確認してください。',
  });

  return {
    deepAuditedFileCount,
    lockedPackagesIndexed,
    gaps,
  };
}

/**
 * Safely collects relative paths for `atlas-sovereign audit` without following symlinks outside `rootDir`.
 */
export function scanCoverageLedgerForDirectory(
  rootDir: string,
  options?: {
    excludeTopDirs?: ReadonlySet<string>;
    countIndexedPackages?: (rootReal: string, stacks: Readonly<Record<string, readonly string[]>>) => number;
  },
): CoverageGapLedger {
  let rootReal: string;
  try {
    rootReal = fs.realpathSync(rootDir);
  } catch {
    return buildCoverageLedgerFromPaths({ relativePaths: [] });
  }

  const relativePaths: string[] = [];
  const shebangShellPaths = new Set<string>();
  const maxFiles = 10_000;
  const maxDepth = 6;

  const visit = (dirPath: string, depth: number) => {
    if (relativePaths.length >= maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (relativePaths.length >= maxFiles) break;
      const fullPath = path.join(dirPath, entry.name);
      let lst: fs.Stats;
      try {
        lst = fs.lstatSync(fullPath);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      const relPosix = path.relative(rootReal, fullPath).replaceAll(path.sep, '/');
      if (!relPosix) continue;
      if (depth === 0 && options?.excludeTopDirs?.has(entry.name)) continue;
      if (entry.isDirectory()) {
        if (SCAN_SKIP_DIRS.has(entry.name)) continue;
        if (depth < maxDepth) visit(fullPath, depth + 1);
      } else if (entry.isFile()) {
        relativePaths.push(relPosix);
        if (path.posix.extname(entry.name) === '' && lst.size > 2 && lst.size <= 512 * 1024) {
          try {
            const fd = fs.openSync(fullPath, 'r');
            try {
              const buf = Buffer.alloc(160);
              const bytes = fs.readSync(fd, buf, 0, 160, 0);
              const firstLine = buf.subarray(0, bytes).toString('utf8').split(/\r?\n/, 1)[0] ?? '';
              if (SHEBANG_SHELL_RE.test(firstLine)) {
                shebangShellPaths.add(relPosix);
              }
            } finally {
              fs.closeSync(fd);
            }
          } catch {
            // Ignore unreadable extensionless file
          }
        }
      }
    }
  };

  visit(rootReal, 0);
  const stacks = buildStacksFromRelativePaths(relativePaths);
  const lockedPackagesIndexed = options?.countIndexedPackages
    ? options.countIndexedPackages(rootReal, stacks)
    : 0;
  return buildCoverageLedgerFromPaths({
    relativePaths,
    rootReal,
    shebangShellPaths,
    lockedPackagesIndexed,
    stacksOverride: stacks,
  });
}
