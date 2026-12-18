export type TechCatalogCategory =
  | 'infra'
  | 'backend'
  | 'frontend'
  | 'languages'
  | 'frameworks'
  | 'packages';

export interface TechCatalogCategoryMeta {
  readonly id: TechCatalogCategory;
  readonly labelEn: string;
  readonly labelJa: string;
}

export interface TechCatalogItem {
  readonly id: string;
  readonly name: string;
  readonly category: TechCatalogCategory;
  readonly subtitleEn: string;
  readonly subtitleJa: string;
  readonly brandHex: string;
  readonly svgViewBox: '0 0 24 24';
  readonly svgPaths: readonly string[];
  readonly matchTokens: readonly string[];
  readonly evidenceSource: string;
}

export interface TechCatalogSummary {
  readonly totalTechnologies: number;
  readonly osvEcosystemCount: number;
  readonly airlockProfileCount: number;
  readonly byCategory: Readonly<Record<TechCatalogCategory, number>>;
}

export const TECH_CATALOG_CATEGORIES: readonly TechCatalogCategoryMeta[] = Object.freeze([
  { id: 'infra', labelEn: 'Infra & Cloud', labelJa: 'インフラ・クラウド' },
  { id: 'backend', labelEn: 'Backend & Runtimes', labelJa: 'バックエンド・実行基盤' },
  { id: 'frontend', labelEn: 'Frontend & Mobile', labelJa: 'フロントエンド・モバイル' },
  { id: 'languages', labelEn: 'Languages & Code', labelJa: '言語・コード解析' },
  { id: 'frameworks', labelEn: 'Frameworks', labelJa: 'フレームワーク' },
  { id: 'packages', labelEn: 'Packages & OSV', labelJa: 'パッケージ・ロックファイル' },
]);

/**
 * Single Source of Truth (SSOT) for all Infrastructure, Backend, Frontend, Language,
 * Framework, and Package ecosystems supported by LONGINUS.
 * Zero external CDN dependencies: official vector brand marks are embedded locally.
 */
export const SUPPORTED_TECH_CATALOG: readonly TechCatalogItem[] = Object.freeze([
  // ── 1. Infrastructure & Cloud (7) ────────────────────────────────────────────
  {
    id: 'google-cloud',
    name: 'Google Cloud',
    category: 'infra',
    subtitleEn: 'Cloud Run, GKE, IAM & WIF',
    subtitleJa: 'Cloud Run / GKE / IAM・WIF',
    brandHex: '#4285F4',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 4.4c2.8 0 5.2 1.7 6.2 4.2h.4A4.4 4.4 0 0 1 18.5 17.4H6.2a4.9 4.9 0 0 1-.8-9.7A6.7 6.7 0 0 1 12 4.4Zm0 2.5a4.2 4.2 0 0 0-4.1 3.3l-.3 1.2-1.2.2a2.4 2.4 0 0 0 .4 4.7h11.7a1.9 1.9 0 0 0 0-3.8h-1.8l-.6-1.7A4.2 4.2 0 0 0 12 6.9Z',
    ],
    matchTokens: ['gcp', 'google-cloud', 'cloudrun', 'iam'],
    evidenceSource: 'src/graph/gcp-iam-parser.ts',
  },
  {
    id: 'firebase',
    name: 'Firebase',
    category: 'infra',
    subtitleEn: 'Firestore, Storage & App Check',
    subtitleJa: 'Firestore / Storage / App Check',
    brandHex: '#FFCA28',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M5.5 18.2 7.7 3.6c.1-.7 1-.9 1.4-.3l3 5.5 3.2-3.4c.5-.5 1.3-.3 1.5.4L18.5 18l-6.5 3.8-6.5-3.6Zm2.7-1.4 3.8 2.1 3.8-2.1-1.3-7.6-2.4 2.6-2.6-4.7-1.3 9.7Z',
    ],
    matchTokens: ['firebase', 'flutter-firebase', 'firestore'],
    evidenceSource: 'src/graph/firebase-rules-parser.ts',
  },
  {
    id: 'aws',
    name: 'AWS',
    category: 'infra',
    subtitleEn: 'IAM Key Guard & S3 / Lambda',
    subtitleJa: 'IAM鍵検知・S3・Lambda境界',
    brandHex: '#FF9900',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M4.5 14.8c4.4 3.1 10.1 3.3 14.8.4-.5-.9-1.2-1.2-2.2-.9 1.2-.8 2.9-.7 3.9.4-.4 1.4-1.3 2.7-2.4 3.5.3-.7.4-1.2.2-1.8-4.7 3.2-10.7 3-15.2-.5-.4-.3-.1-1 .9-1.1Zm4.1-3.1L10.3 6h1.6l1.7 5.7h-1.4l-.3-1.2H9.9l-.3 1.2H8.6Zm1.7-2.3h1.3L11 7.3l-.7 2.1Z',
    ],
    matchTokens: ['aws', 'cloud'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'terraform',
    name: 'Terraform',
    category: 'infra',
    subtitleEn: 'IaC HCL Static Plan & Drift',
    subtitleJa: 'HCL / Tfstate 静的解析',
    brandHex: '#844FBA',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M3.5 4.2 9.2 7.5v6.4L3.5 10.6V4.2Zm6.7 3.8 5.7 3.3v6.4l-5.7-3.3V8Zm0 7.5 5.7 3.3v4L10.2 19.5v-4Zm6.7-7.5 5.6-3.3v6.4l-5.6 3.3V8Z',
    ],
    matchTokens: ['terraform', 'tf', 'hcl'],
    evidenceSource: 'src/graph/attack-graph.ts',
  },
  {
    id: 'docker',
    name: 'Docker',
    category: 'infra',
    subtitleEn: 'Containerfile & Root Guard',
    subtitleJa: 'Dockerfile / Compose 監査',
    brandHex: '#2496ED',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M13.2 5.5h2.3v2.2h-2.3V5.5Zm-3 2.8h2.3v2.2h-2.3V8.3Zm3 0h2.3v2.2h-2.3V8.3Zm-6 2.8h2.3v2.2H7.2v-2.2Zm3 0h2.3v2.2h-2.3v-2.2Zm3 0h2.3v2.2h-2.3v-2.2Zm8.4 1c-.6-.4-1.8-.6-2.8-.2-.1-1-.8-1.9-1.8-2.4l-.4-.2-.2.4c-.4.9-.5 2.3.2 3.2-.6.4-1.7.7-3.2.7H3.2c-.3 3.7 2.2 6.8 6.4 6.8 4.9 0 8.8-2.3 10.5-6.6 1 0 2.1-.2 2.7-1.1l.2-.4-1.4-.2Z',
    ],
    matchTokens: ['docker', 'container'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'kubernetes',
    name: 'Kubernetes',
    category: 'infra',
    subtitleEn: 'GKE Pod Security & Network',
    subtitleJa: 'GKE / Pod 権限・網羅監査',
    brandHex: '#326CE5',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.5 19.6 6.1l1.9 8.2-5.2 6.7H7.7L2.5 14.3l1.9-8.2L12 2.5Zm0 3.2a6.3 6.3 0 1 0 0 12.6 6.3 6.3 0 0 0 0-12.6Zm0 2.3 1.4 2.4 2.8.5-1.9 2.1.3 2.8-2.6-1.2-2.6 1.2.3-2.8-1.9-2.1 2.8-.5L12 8Z',
    ],
    matchTokens: ['kubernetes', 'k8s', 'gke'],
    evidenceSource: 'src/graph/attack-graph.ts',
  },
  {
    id: 'github-actions',
    name: 'GitHub Actions',
    category: 'infra',
    subtitleEn: 'SHA Pin & Workflow Gate',
    subtitleJa: '40桁SHA固定・CIゲート',
    brandHex: '#2088FF',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.5a9.5 9.5 0 0 0-3 18.5c.5.1.7-.2.7-.5v-1.7c-2.7.6-3.3-1.2-3.3-1.2-.5-1.1-1.1-1.4-1.1-1.4-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.4 1.1 3 .8.1-.7.3-1.1.6-1.4-2.2-.2-4.5-1.1-4.5-4.9 0-1.1.4-2 1-2.7-.1-.2-.4-1.3.1-2.6 0 0 .8-.3 2.7 1a9.4 9.4 0 0 1 5 0c1.9-1.3 2.7-1 2.7-1 .5 1.3.2 2.4.1 2.6.6.7 1 1.6 1 2.7 0 3.8-2.3 4.7-4.5 4.9.4.3.7.9.7 1.9v2.8c0 .3.2.6.7.5A9.5 9.5 0 0 0 12 2.5Z',
    ],
    matchTokens: ['github-actions', 'actions'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },

  // ── 2. Backend & Runtimes (5) ────────────────────────────────────────────────
  {
    id: 'nodejs',
    name: 'Node.js',
    category: 'backend',
    subtitleEn: 'ESM >=22.18 Zero-Build Engine',
    subtitleJa: 'Node >=22.18 / ランタイムpin',
    brandHex: '#5FA04E',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.4 20 7v10l-8 4.6L4 17V7l8-4.6Zm0 2.5L6.2 8.2v6.6L12 18.1l5.8-3.3V8.2L12 4.9Zm0 3.1a3 3 0 0 1 2.9 2.2h-2c-.2-.4-.5-.6-.9-.6-.6 0-1 .4-1 .9 0 .5.4.8 1.3 1 1.7.4 2.7 1 2.7 2.5 0 1.5-1.2 2.5-3 2.5-1.6 0-2.8-.8-3-2.3h2c.2.5.6.8 1.1.8.6 0 1-.4 1-.9s-.4-.8-1.4-1c-1.7-.4-2.6-1.1-2.6-2.5 0-1.5 1.1-2.6 2.9-2.6Z',
    ],
    matchTokens: ['node-ts', 'nodejs', 'npm'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'bun',
    name: 'Bun',
    category: 'backend',
    subtitleEn: 'bun.lock & Bun.spawn Taint',
    subtitleJa: 'bun.lock / Bun.spawn解析',
    brandHex: '#FBF0DF',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 4.5c5 0 9 3 9 6.8 0 3.9-4 7.2-9 7.2s-9-3.3-9-7.2c0-3.8 4-6.8 9-6.8Zm-3.2 5.4a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Zm6.4 0a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Zm-4.9 3.6c.4.8 1 1.2 1.7 1.2s1.3-.4 1.7-1.2h-3.4Z',
    ],
    matchTokens: ['bun', 'bun.lock'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'deno',
    name: 'Deno',
    category: 'backend',
    subtitleEn: 'deno.lock & Deno.Command',
    subtitleJa: 'deno.lock / Deno.Command',
    brandHex: '#70FFAF',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 3a9 9 0 1 0 9 9 9 9 0 0 0-9-9Zm.3 3.2c2.5 0 4.5 1.8 4.8 4.2.2 1.7-.7 3.4-2.1 4.1l.4 4.2H9.6l.3-3.1c-1.8-.3-3.2-1.8-3.2-3.7 0-3.1 2.4-5.7 5.6-5.7Zm-1.7 3.3a1 1 0 1 0 0 2 1 1 0 0 0 0-2Z',
    ],
    matchTokens: ['deno', 'deno.lock'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'graphql',
    name: 'GraphQL',
    category: 'backend',
    subtitleEn: 'Depth & Authz Query Audit',
    subtitleJa: 'スキーマ・認可境界監査',
    brandHex: '#E10098',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.8 19.8 7.3v9.4L12 21.2l-7.8-4.5V7.3L12 2.8Zm0 2.3L6.2 15.6h11.6L12 5.1Zm0 13.7 5.2-3H6.8l5.2 3Z',
    ],
    matchTokens: ['graphql', 'gql'],
    evidenceSource: 'src/shield/scanner.ts',
  },
  {
    id: 'postgresql',
    name: 'PostgreSQL',
    category: 'backend',
    subtitleEn: 'Parameterized SQLi Shield',
    subtitleJa: 'Cloud SQL / SQLi 注入防御',
    brandHex: '#4169E1',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 3.5c4.4 0 7.5 1.5 7.5 3.6v9.8c0 2.1-3.1 3.6-7.5 3.6s-7.5-1.5-7.5-3.6V7.1c0-2.1 3.1-3.6 7.5-3.6Zm0 2c-3.3 0-5.5 1-5.5 1.6S8.7 8.7 12 8.7s5.5-1 5.5-1.6S15.3 5.5 12 5.5Zm-5.5 4.2v2.4c1.3.8 3.3 1.2 5.5 1.2s4.2-.4 5.5-1.2V9.7c-1.4.7-3.4 1-5.5 1s-4.1-.3-5.5-1Z',
    ],
    matchTokens: ['postgres', 'postgresql', 'sql', 'prisma'],
    evidenceSource: 'src/shield/rules.ts',
  },

  // ── 3. Frontend & Mobile (5) ─────────────────────────────────────────────────
  {
    id: 'react',
    name: 'React',
    category: 'frontend',
    subtitleEn: 'React 19 XSS & CSP Safe',
    subtitleJa: 'React 19 XSS / CSP防御',
    brandHex: '#61DAFB',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 10.2a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6Zm0-6.2c4.8 0 8.5 3.6 8.5 8s-3.7 8-8.5 8-8.5-3.6-8.5-8 3.7-8 8.5-8Zm0 1.8c-3.7 0-6.7 2.8-6.7 6.2s3 6.2 6.7 6.2 6.7-2.8 6.7-6.2-3-6.2-6.7-6.2Z',
    ],
    matchTokens: ['react'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'vue',
    name: 'Vue.js',
    category: 'frontend',
    subtitleEn: '.vue v-html & VUE_APP_ Guard',
    subtitleJa: '.vue v-html / VUE_APP_検知',
    brandHex: '#4FC08D',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M2.5 4.5h4.2L12 13.7l5.3-9.2h4.2L12 20.5 2.5 4.5Zm6.2 0h2.4L12 6.4l.9-1.9h2.4L12 10.2 8.7 4.5Z',
    ],
    matchTokens: ['vue', 'vue.js'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'svelte',
    name: 'Svelte / SvelteKit',
    category: 'frontend',
    subtitleEn: '.svelte {@html} & PUBLIC_ Env',
    subtitleJa: '.svelte {@html} / SV_PUBLIC',
    brandHex: '#FF3E00',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M16.5 4.2a4.6 4.6 0 0 0-5.4-.5L6.8 6.3a4.3 4.3 0 0 0-2 3.8 4.2 4.2 0 0 0 .8 2.4 4.3 4.3 0 0 0-.5 2.7 4.6 4.6 0 0 0 7.1 3.2l4.3-2.6a4.3 4.3 0 0 0 2-3.8 4.2 4.2 0 0 0-.8-2.4 4.3 4.3 0 0 0 .5-2.7 4.5 4.5 0 0 0-1.7-2.7Zm-1.2 4.4-4.2 2.6a1.8 1.8 0 0 1-1.6-3.1l4.2-2.6a1.8 1.8 0 0 1 1.6 3.1Zm-1.9 9.2a1.8 1.8 0 0 1-1.6-3.1l4.2-2.6a1.8 1.8 0 0 1 1.6 3.1l-4.2 2.6Z',
    ],
    matchTokens: ['svelte', 'sveltekit'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'angular',
    name: 'Angular',
    category: 'frontend',
    subtitleEn: 'bypassSecurityTrust & HTML Sink',
    subtitleJa: 'bypassSecurityTrust 検知',
    brandHex: '#DD0031',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.6 3.2 5.7l1.3 11.4L12 21.4l7.5-4.3 1.3-11.4L12 2.6Zm0 3.2 4.7 10.6h-1.8l-1-2.3h-3.8l-1 2.3H7.3L12 5.8Zm1.2 6.6-1.2-2.9-1.2 2.9h2.4Z',
    ],
    matchTokens: ['angular'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'flutter',
    name: 'Flutter',
    category: 'frontend',
    subtitleEn: 'WebView, Secure Storage & FVM',
    subtitleJa: 'Flutter / .fvmrc / WebView',
    brandHex: '#47C5FB',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M13.8 2.8 4.6 12l2.8 2.8L19.4 2.8h-5.6Zm0 8.5-5 5 5.1 5h5.5l-5.1-5 5.1-5h-5.6Z',
    ],
    matchTokens: ['flutter-dart', 'flutter', 'flutter-firebase'],
    evidenceSource: 'src/shield/rules.ts',
  },

  // ── 4. Languages & Code (10) ─────────────────────────────────────────────────
  {
    id: 'typescript',
    name: 'TypeScript',
    category: 'languages',
    subtitleEn: '.ts / .tsx / .mts Erasable',
    subtitleJa: '.ts / .tsx / .mts 解析',
    brandHex: '#3178C6',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M3 3h18v18H3V3Zm10.7 9.1H11V19H9v-6.9H6.3v-1.7h7.4v1.7Zm1.2 5.2v-1.8c.6.4 1.4.7 2.2.7.9 0 1.3-.3 1.3-.8 0-.5-.4-.8-1.5-1.2-1.4-.5-2.2-1.2-2.2-2.4 0-1.4 1.1-2.4 2.9-2.4.9 0 1.7.2 2.2.5v1.8c-.6-.4-1.3-.6-2-.6-.8 0-1.2.3-1.2.7 0 .5.4.7 1.4 1.1 1.5.5 2.4 1.2 2.4 2.5 0 1.5-1.1 2.5-3.1 2.5-1 0-1.9-.2-2.4-.6Z',
    ],
    matchTokens: ['node-ts', 'typescript', 'ts-web-api'],
    evidenceSource: 'src/shield/scanner.ts',
  },
  {
    id: 'javascript',
    name: 'JavaScript',
    category: 'languages',
    subtitleEn: '.js / .mjs / .cjs / jQuery',
    subtitleJa: '.js / .mjs / .cjs / DOM防御',
    brandHex: '#F7DF1E',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M3 3h18v18H3V3Zm9.6 13.7c0 1.6-.9 2.4-2.4 2.4-.9 0-1.6-.4-2.1-1.1l1.4-.9c.3.4.5.6.9.6.5 0 .7-.2.7-.9v-5h1.5v4.9Zm1.9.7 1.4-.9c.4.6.9 1 1.7 1 .7 0 1.1-.3 1.1-.8s-.4-.7-1.3-1.1c-1.4-.5-2.4-1.2-2.4-2.5 0-1.3 1-2.3 2.5-2.3 1.1 0 1.9.4 2.4 1.3l-1.3.9c-.3-.5-.6-.7-1.1-.7-.5 0-.8.3-.8.7 0 .5.3.7 1.2 1 1.5.5 2.5 1.1 2.5 2.6 0 1.5-1.2 2.4-2.8 2.4-1.5 0-2.5-.6-3.1-1.6Z',
    ],
    matchTokens: ['javascript', 'jquery'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'php',
    name: 'PHP 8.4 / 8.5',
    category: 'languages',
    subtitleEn: 'LNG-PHP-001..004 & Taint',
    subtitleJa: 'PHP 8.4/8.5 汚染フロー解析',
    brandHex: '#777BB4',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 5.5c5.5 0 9.8 2.9 9.8 6.5S17.5 18.5 12 18.5 2.2 15.6 2.2 12 6.5 5.5 12 5.5Zm-4.9 4.3-1 5h1.5l.3-1.4h1.1c1.3 0 2.2-.7 2.4-1.9.2-1.1-.5-1.7-1.7-1.7H7.1Zm4.6-1.5-1 6.5h1.5l.5-3.2h.9c.5 0 .7.3.6.8l-.4 2.4h1.5l.4-2.7c.2-1.1-.4-1.8-1.5-1.8h-1.2l.3-2h-1.6Zm4.2 1.5-1 5h1.5l.3-1.4h1.1c1.3 0 2.2-.7 2.4-1.9.2-1.1-.5-1.7-1.7-1.7h-2.6Z',
    ],
    matchTokens: ['php-composer', 'php'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'python',
    name: 'Python',
    category: 'languages',
    subtitleEn: 'FastAPI, Flask & uv / Poetry',
    subtitleJa: 'Python / uv / Poetry / AI',
    brandHex: '#3776AB',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M11.9 3C8.5 3 8.8 4.5 8.8 4.5v1.9h3.2v.6H6.9S4.5 6.7 4.5 10.1s2.1 3.3 2.1 3.3h1.3v-1.7s-.1-2.1 2-2.1h3.5s1.9 0 1.9-1.9V4.8S15.6 3 11.9 3Zm-1.4 1.3a.7.7 0 1 1 0 1.4.7.7 0 0 1 0-1.4Zm1.6 16.7c3.4 0 3.1-1.5 3.1-1.5v-1.9H12v-.6h5.1s2.4.3 2.4-3.1-2.1-3.3-2.1-3.3h-1.3v1.7s.1 2.1-2 2.1H10.6s-1.9 0-1.9 1.9v2.9S8.4 21 12.1 21Zm1.4-1.3a.7.7 0 1 1 0-1.4.7.7 0 0 1 0 1.4Z',
    ],
    matchTokens: ['python', 'python-go-cloud'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'go',
    name: 'Go',
    category: 'languages',
    subtitleEn: 'go.mod / go.sum & exec Guard',
    subtitleJa: 'go.mod / SQLi・コマンド注入',
    brandHex: '#00ADD8',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M4.2 10.3h5.1v1.4H4.2v-1.4Zm-.8 2.4h4.5v1.4H3.4v-1.4Zm1.5-4.8h5v1.4h-5V7.9Zm9.8.6a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7Zm0 1.8a1.7 1.7 0 1 0 0 3.4 1.7 1.7 0 0 0 0-3.4Z',
    ],
    matchTokens: ['go', 'golang'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'dart',
    name: 'Dart',
    category: 'languages',
    subtitleEn: 'pubspec.lock & Null-Safety',
    subtitleJa: 'pubspec / Dart SDK解析',
    brandHex: '#0175C2',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M6.2 7.2 11.4 2h5.2l3.8 3.8v11.6L17 20.8H6.2l-3.4-3.4V10.6l3.4-3.4Zm1.5 1.8v8.4h8.4l2.3-2.3V8.2l-2.3-2.3H10.8L7.7 9Z',
    ],
    matchTokens: ['flutter-dart', 'dart'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'rust',
    name: 'Rust',
    category: 'languages',
    subtitleEn: 'Cargo.lock & unsafe Audit',
    subtitleJa: 'Cargo.lock / unsafe監視',
    brandHex: '#DEA584',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 3.2 14 5l2.6-.5.8 2.5 2.5.8-.5 2.6L21 12l-1.6 1.6.5 2.6-2.5.8-.8 2.5-2.6-.5L12 20.8 10 19l-2.6.5-.8-2.5-2.5-.8.5-2.6L3 12l1.6-1.6-.5-2.6 2.5-.8.8-2.5L10 5l2-1.8Zm0 4.3a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z',
    ],
    matchTokens: ['rust', 'cargo', 'crates.io'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'elixir',
    name: 'Elixir / Phoenix',
    category: 'languages',
    subtitleEn: 'mix.lock & Hex OSV Check',
    subtitleJa: 'mix.lock / Hex OSV照合',
    brandHex: '#A855F7',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12.5 2.8c-2 2.9-5.8 6.8-5.8 11.4a5.8 5.8 0 0 0 11.6 0c0-3.2-2.2-6-3.7-8.1-.9-1.2-1.6-2.2-2.1-3.3Zm-.7 7.6c1.2 1.8 2.6 3.5 2.6 5.3a2.6 2.6 0 1 1-5.2 0c0-2 1.3-3.7 2.6-5.3Z',
    ],
    matchTokens: ['elixir', 'hex'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'ruby',
    name: 'Ruby',
    category: 'languages',
    subtitleEn: 'Gemfile.lock & RubyGems',
    subtitleJa: 'Gemfile.lock / RubyGems',
    brandHex: '#CC342D',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M16.8 3.6H7.2L3.3 8.1l8.7 12.3 8.7-12.3-3.9-4.5Zm-8.5 1.8h7.4l2.1 2.5H6.2l2.1-2.5Zm3.7 11.6L6.6 9.5h10.8L12 17Z',
    ],
    matchTokens: ['ruby', 'rubygems'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'swift',
    name: 'Swift',
    category: 'languages',
    subtitleEn: 'Package.resolved & Xcode',
    subtitleJa: 'SwiftPM / Package.resolved',
    brandHex: '#F05138',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M19.8 15.8c.7-2.6.2-5.6-1.8-8.1.9 2.3.7 4.4-.2 5.9C15 11.1 11.4 7.7 8.4 4.8c2 2.9 4 5.5 6.4 8-2.5-1.4-5.4-3.6-8.1-6.5 1.8 2.8 4.4 5.7 7.4 7.8-2.6 1.1-5.8 1-8.7-.4 2.4 2.9 6.6 4.7 10.6 3.7 1.3-.3 2.5-.1 3.7.8.4.3.9 0 .7-.5-.2-.6-.4-1.2-.6-1.9Z',
    ],
    matchTokens: ['swift-apple', 'swift'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },

  // ── 5. Frameworks (10) ───────────────────────────────────────────────────────
  {
    id: 'nextjs',
    name: 'Next.js',
    category: 'frameworks',
    subtitleEn: 'Next 16 SSR & Public Env',
    subtitleJa: 'Next 16 SSR / 公開環境変数',
    brandHex: '#FFFFFF',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.5a9.5 9.5 0 1 0 9.5 9.5A9.5 9.5 0 0 0 12 2.5ZM8.8 8.2h1.6l5.8 7.5 1.3 1.7a7.8 7.8 0 0 1-1.4.8l-5.7-7.4v5.7H8.8V8.2Zm5.6 0H16v5.1l-1.6-2.1V8.2Z',
    ],
    matchTokens: ['next.js', 'nextjs'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'nuxt',
    name: 'Nuxt',
    category: 'frameworks',
    subtitleEn: 'NUXT_PUBLIC_ & Nitro Security',
    subtitleJa: 'NUXT_PUBLIC_ / Nitro境界',
    brandHex: '#00DC82',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M10.1 5.2 3.3 17.5a1 1 0 0 0 .9 1.5h5.2l-1.6-2.8h-2l4.3-7.8 4.4 7.8h-2.1L14 19h5.8a1 1 0 0 0 .9-1.5L15.4 8a1 1 0 0 0-1.7 0l-1.7 3-1.9-3.4-1.8 3.2Z',
    ],
    matchTokens: ['nuxt'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'astro',
    name: 'Astro',
    category: 'frameworks',
    subtitleEn: '.astro set:html & Island Env',
    subtitleJa: '.astro set:html / Island境界',
    brandHex: '#FF5D01',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M10.2 3.8h3.6l4.7 13.7-2.6 1.1-1.8-5.1h-4.2l-1.8 5.1-2.6-1.1L10.2 3.8Zm.4 7.5h2.8L12 7.1l-1.4 4.2Zm-1 7.3c1.5 1.1 3.3 1.1 4.8 0-.4 1.5-1.2 2.4-2.4 2.8-1.2-.4-2-1.3-2.4-2.8Z',
    ],
    matchTokens: ['astro'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'laravel',
    name: 'Laravel',
    category: 'frameworks',
    subtitleEn: 'DB::raw, Blade {!! !!} & artisan',
    subtitleJa: 'DB::raw / Blade {!! !!} 解析',
    brandHex: '#FF2D20',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'm4 6.5 4.2-2.2 4.2 2.2v5l3.7-1.9 4 2.1v5L15.9 19l-3.9-2.1L7.8 19 4 16.9V6.5Zm1.7 1.3v8l2.2 1.2 2.8-1.5V7.9L7.9 6.5 5.7 7.8Zm8.4 4v4.4l2 1.1 2.2-1.2v-4.2l-2.1-1.1-2.1 1Z',
    ],
    matchTokens: ['laravel'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'wordpress',
    name: 'WordPress',
    category: 'frameworks',
    subtitleEn: '$wpdb, wp-config & unserialize',
    subtitleJa: '$wpdb SQLi / wp-config検知',
    brandHex: '#21759B',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.6a9.4 9.4 0 1 0 9.4 9.4A9.4 9.4 0 0 0 12 2.6Zm-7.5 9.4c0-1.1.3-2.2.7-3.1l4 10.7A7.6 7.6 0 0 1 4.5 12Zm7.5 7.6c-.7 0-1.4-.1-2.1-.3l2.2-6.5 2.3 6.3c-.7.3-1.5.5-2.4.5Zm3.9-1.1-2.4-7 2.2 0c.3 1.4.2 2.9-.2 4.4l-.8 2.2c.4.1.8.3 1.2.4Zm1.9-1.4 1.3-3.7c.4-1.1.4-2.1 0-3a7.6 7.6 0 0 1-1.3 6.7Z',
    ],
    matchTokens: ['wordpress'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'symfony',
    name: 'Symfony / Twig',
    category: 'frameworks',
    subtitleEn: 'Twig |raw XSS & Service Auth',
    subtitleJa: 'Twig |raw / Symfony 権限監査',
    brandHex: '#FFFFFF',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.6a9.4 9.4 0 1 0 9.4 9.4A9.4 9.4 0 0 0 12 2.6Zm2.9 4.5c.8 0 1.4.5 1.4 1.2s-.5 1.1-1.1 1.1c-.4 0-.7-.2-.8-.5-.2-.1-.5-.2-.8.1-.5.4-.9 1.3-1.2 2.3h2.1v1.4H12c-.4 1.8-.9 3.6-2 4.6-.7.6-1.5.8-2.2.5-.7-.2-1.1-.8-1.1-1.4 0-.7.5-1.1 1-1.1.4 0 .7.2.9.6.2.1.5 0 .8-.3.5-.5.8-1.7 1.1-2.9H8.6v-1.4h2.2c.4-1.6.9-3 1.9-3.9.7-.6 1.5-.8 2.2-.8Z',
    ],
    matchTokens: ['symfony'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'fastapi',
    name: 'FastAPI',
    category: 'frameworks',
    subtitleEn: 'Async Python API Guardrails',
    subtitleJa: 'FastAPI Pydantic境界監査',
    brandHex: '#009688',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.6a9.4 9.4 0 1 0 9.4 9.4A9.4 9.4 0 0 0 12 2.6Zm1 3.7-1.1 5.1h3.9l-4.9 6.3 1.2-5.1H8.2l4.8-6.3Z',
    ],
    matchTokens: ['fastapi', 'python'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'django',
    name: 'Django',
    category: 'frameworks',
    subtitleEn: 'CSRF, ORM SQLi & mark_safe',
    subtitleJa: 'Django CSRF / mark_safe検知',
    brandHex: '#44B78B',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M11 4.2h2.4v10.2c0 3-1.4 4.7-4.5 4.9l-.6-2.1c2-.2 2.7-1.1 2.7-2.8V4.2Zm3.9 3.6h2.3v8.4c0 2.1-.6 3.3-2.2 3.8l-.6-2c.4-.2.5-.6.5-1.5V7.8Zm0-3.6h2.3v2.2h-2.3V4.2Z',
    ],
    matchTokens: ['django', 'python'],
    evidenceSource: 'src/shield/rules.ts',
  },
  {
    id: 'nestjs',
    name: 'NestJS',
    category: 'frameworks',
    subtitleEn: 'Enterprise TS DI & Auth',
    subtitleJa: 'NestJS Authガード / DI監査',
    brandHex: '#E0234E',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 3.2c4.9 0 8.8 3.9 8.8 8.8 0 3.7-2.2 6.8-5.4 8.1-2 .8-4.7-.4-4.7-2.7 0-1.6 1.2-2.7 2.8-2.7 1.3 0 2.3.8 2.6 2a6.4 6.4 0 0 0 2.2-4.7A6.3 6.3 0 0 0 5.7 12c0 2.3 1.2 4.3 3.1 5.4.6.3.8 1 .4 1.6-.3.6-1 .8-1.6.4A8.8 8.8 0 0 1 3.2 12c0-4.9 3.9-8.8 8.8-8.8Z',
    ],
    matchTokens: ['nestjs'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'drizzle',
    name: 'Drizzle ORM',
    category: 'frameworks',
    subtitleEn: 'sql.raw Template Injection',
    subtitleJa: 'sql.raw テンプレート注入防御',
    brandHex: '#C5F74F',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M6.2 14.5 9.6 7h2.3l-3.4 7.5H6.2Zm4.7 2.5 3.4-7.5h2.3l-3.4 7.5h-2.3Zm4.6-9.5h2.3L16 11.4h-2.3l1.8-3.9Z',
    ],
    matchTokens: ['drizzle orm', 'drizzle-orm', 'drizzle'],
    evidenceSource: 'src/shield/rules.ts',
  },

  // ── 6. Package Managers, Lockfiles & OSV (11) ────────────────────────────────
  {
    id: 'npm',
    name: 'npm',
    category: 'packages',
    subtitleEn: 'package-lock.json & OSV',
    subtitleJa: 'package-lock.json / OSV',
    brandHex: '#CB3837',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M3.5 6.5h17v11h-8.5v-2.1h-2.8v2.1H3.5v-11Zm2.3 2.3v6.4h2.8v-4.1h1.7v4.1h1.7V8.8H5.8Zm8.5 0v6.4h2.3v-4.1h1.6v4.1h.5V8.8h-4.4Z',
    ],
    matchTokens: ['npm'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'pnpm',
    name: 'pnpm',
    category: 'packages',
    subtitleEn: 'pnpm-lock.yaml Strict Tree',
    subtitleJa: 'pnpm-lock.yaml 解析',
    brandHex: '#F69220',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M4 4h4.8v4.8H4V4Zm5.6 0h4.8v4.8H9.6V4Zm5.6 0H20v4.8h-4.8V4Zm0 5.6H20v4.8h-4.8V9.6Zm-5.6 0h4.8v4.8H9.6V9.6Zm0 5.6h4.8V20H9.6v-4.8Zm5.6 0H20V20h-4.8v-4.8Zm-11.2 0h4.8V20H4v-4.8Z',
    ],
    matchTokens: ['pnpm'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'yarn',
    name: 'Yarn',
    category: 'packages',
    subtitleEn: 'yarn.lock Classic & Berry',
    subtitleJa: 'yarn.lock v1 / Berry対応',
    brandHex: '#2C8EBB',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.8a9.2 9.2 0 1 0 9.2 9.2A9.2 9.2 0 0 0 12 2.8Zm.4 4.1c1.7 0 3 1.2 3.1 2.9 0 1.4-.9 2.3-2 2.9-.5.3-.7.6-.7 1.3v2.5h-1.8v-2.4c0-1.4.6-2.3 1.6-2.9.8-.5 1.1-.9 1.1-1.4 0-.7-.6-1.2-1.3-1.2-.8 0-1.3.5-1.4 1.3H9.2c.1-1.8 1.4-3 3.2-3Z',
    ],
    matchTokens: ['yarn'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'composer',
    name: 'Composer / Packagist',
    category: 'packages',
    subtitleEn: 'composer.lock PHP Solver',
    subtitleJa: 'composer.lock / Packagist',
    brandHex: '#F28D1A',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M6.2 4.5h11.6L16.2 19H7.8L6.2 4.5Zm2.4 2.2.8 10.1h5.2l.8-10.1H8.6Zm2.2 2h2.4l-.4 6h-1.6l-.4-6Z',
    ],
    matchTokens: ['packagist', 'composer', 'php-composer'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'cargo',
    name: 'Cargo / crates.io',
    category: 'packages',
    subtitleEn: 'Cargo.lock Registry Pinning',
    subtitleJa: 'Cargo.lock / crates.io',
    brandHex: '#DEA584',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.9 20 7.5v9L12 21.1 4 16.5v-9L12 2.9Zm0 2.3L6.2 8.5 12 11.8l5.8-3.3L12 5.2Zm-6 4.9v5.2l5 2.9V13L6 10.1Zm12 0L13 13v5.2l5-2.9v-5.2Z',
    ],
    matchTokens: ['crates.io', 'cargo', 'rust'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'pub-dev',
    name: 'Dart Pub',
    category: 'packages',
    subtitleEn: 'pubspec.lock Hosted Audit',
    subtitleJa: 'pubspec.lock / Pub OSV',
    brandHex: '#0175C2',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M4.5 5.2 12 3l7.5 2.2v6.6c0 4.6-3.2 8-7.5 9.2-4.3-1.2-7.5-4.6-7.5-9.2V5.2Zm3 2.1v4.4c0 3 1.9 5.4 4.5 6.4 2.6-1 4.5-3.4 4.5-6.4V7.3L12 5.9 7.5 7.3Z',
    ],
    matchTokens: ['pub', 'pubspec', 'flutter-dart'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'pypi-uv',
    name: 'PyPI / uv / Poetry',
    category: 'packages',
    subtitleEn: 'uv.lock & poetry.lock OSV',
    subtitleJa: 'uv.lock / poetry.lock解析',
    brandHex: '#FFD43B',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M6 5h12l-2 4.5v5.8L12 19l-4-3.7V9.5L6 5Zm3.5 2.2.5 1.8h4l.5-1.8h-5Zm.5 3.6v4.1l2 1.8 2-1.8v-4.1h-4Z',
    ],
    matchTokens: ['pypi', 'uv', 'poetry', 'python'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'go-modules',
    name: 'Go Modules',
    category: 'packages',
    subtitleEn: 'go.mod / go.sum Checksum',
    subtitleJa: 'go.mod / go.sum OSV照合',
    brandHex: '#00ADD8',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M4 7.5 12 3l8 4.5v9L12 21l-8-4.5v-9Zm8-1.9L6.5 8.7 12 11.8l5.5-3.1L12 5.6Zm-5.5 4.8v4.9l4.5 2.5v-4.9l-4.5-2.5Zm11 0L13 12.9v4.9l4.5-2.5v-4.9Z',
    ],
    matchTokens: ['go modules', 'go', 'go.mod'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'rubygems',
    name: 'RubyGems',
    category: 'packages',
    subtitleEn: 'Gemfile.lock Spec Index',
    subtitleJa: 'Gemfile.lock / RubyGems',
    brandHex: '#CC342D',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M6.5 4.5h11l3 4.5L12 20.2 3.5 9l3-4.5Zm1.4 2-1.5 2.3h11.2L16.1 6.5H7.9Zm-1.4 4.1 5.5 7 5.5-7H6.5Z',
    ],
    matchTokens: ['rubygems', 'ruby'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'hex-pm',
    name: 'Mix / Hex',
    category: 'packages',
    subtitleEn: 'mix.lock Hex Advisory',
    subtitleJa: 'mix.lock / Hex OSV照合',
    brandHex: '#A855F7',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.8 19.8 7.3v9.4L12 21.2l-7.8-4.5V7.3L12 2.8Zm0 2.6L6.4 8.6v6.8L12 18.6l5.6-3.2V8.6L12 5.4Z',
    ],
    matchTokens: ['hex', 'elixir', 'mix'],
    evidenceSource: 'src/shield/update-preflight.ts',
  },
  {
    id: 'osv-mcp',
    name: 'OSV.dev & MCP',
    category: 'packages',
    subtitleEn: 'Batch CVE & 7 MCP Airlocks',
    subtitleJa: 'OSV一括照合 & 7種MCP検疫',
    brandHex: '#38BDF8',
    svgViewBox: '0 0 24 24',
    svgPaths: [
      'M12 2.5 19.5 5.6v6.1c0 4.8-3.3 8.8-7.5 10.1C7.8 20.5 4.5 16.5 4.5 11.7V5.6L12 2.5Zm0 3.2-4.8 2v4c0 3.1 2.1 5.9 4.8 6.9 2.7-1 4.8-3.8 4.8-6.9v-4l-4.8-2Zm-.8 3h1.6v3.6l2.4 1.4-.8 1.4-3.2-1.9V8.7Z',
    ],
    matchTokens: ['osv', 'mcp-config', 'mcp'],
    evidenceSource: 'src/airlock/profiles.ts',
  },
]);

export function getTechCatalogSummary(): TechCatalogSummary {
  const byCategory: Record<TechCatalogCategory, number> = {
    infra: 0,
    backend: 0,
    frontend: 0,
    languages: 0,
    frameworks: 0,
    packages: 0,
  };
  for (const item of SUPPORTED_TECH_CATALOG) {
    byCategory[item.category] += 1;
  }
  return {
    totalTechnologies: SUPPORTED_TECH_CATALOG.length,
    osvEcosystemCount: 8,
    airlockProfileCount: 7,
    byCategory,
  };
}
