import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanDirectory } from '../graph/attack-graph.ts';
import { formatBlueprint, formatUnifiedBlueprint } from '../report/formatter.ts';
import { proposeRemediations } from '../report/remediation.ts';
import { SUPPORTED_LANGUAGES, type ConsultingAudience, type ReportLanguage } from '../types.ts';
import { executeDefensiveAudit, executeDefensiveAuditWithGraph, scanPortfolioDirectory } from './geminiAnalyzer.ts';
import { buildSarifReport } from './sarif.ts';
import { resolveSafeTargetDirectory, SafeClientError } from './scanner.ts';
import {
  getTechCatalogSummary,
  SUPPORTED_TECH_CATALOG,
  TECH_CATALOG_CATEGORIES,
} from './tech-catalog.ts';
import { RECOMMENDED_FRONTIER_MODELS, runUpdatePreflight } from './update-preflight.ts';
import type { AnalysisMode } from './types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RAW_PROJECT_ROOT = path.resolve(
  __dirname,
  __dirname.includes(`${path.sep}dist${path.sep}`) ? '../../..' : '../..',
);
const PROJECT_ROOT = fsSync.realpathSync(RAW_PROJECT_ROOT);
const DEFAULT_PORTFOLIO_ROOT = path.dirname(PROJECT_ROOT);
const PUBLIC_DIR = path.join(PROJECT_ROOT, 'public');
const FIXTURE_DIR = path.join(PROJECT_ROOT, 'test', 'fixtures', 'sample-polyglot-app');

const MAX_JSON_BODY_BYTES = 32 * 1024;
const MAX_DRAIN_BODY_BYTES = 1024 * 1024;

export class PayloadTooLargeError extends SafeClientError {
  constructor(message: string) {
    super(message);
    this.name = 'PayloadTooLargeError';
  }
}

interface ParsedAuditRequest {
  targetPath: string;
  mode: AnalysisMode;
  apiKey?: string;
  excludeFixtures?: boolean;
}

const VALID_AUDIT_MODES = new Set<AnalysisMode>([
  'gemini-4-carbon',
  'gemini-4-neon',
  'gemini-4-hydrogen',
  'gemini-4-argon',
  'gemini-3.8-flash',
  'deterministic',
]);
const ALLOWED_AUDIT_KEYS = new Set(['targetPath', 'mode', 'apiKey', 'excludeFixtures']);

const AuditRequestSchema = {
  safeParse(
    raw: unknown,
  ): { success: true; data: ParsedAuditRequest } | { success: false } {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      return { success: false };
    }
    const obj = raw as Record<string, unknown>;
    for (const k of Object.keys(obj)) {
      if (!ALLOWED_AUDIT_KEYS.has(k)) return { success: false };
    }
    const targetPath = obj['targetPath'];
    if (typeof targetPath !== 'string' || targetPath.length < 1 || targetPath.length > 1024) {
      return { success: false };
    }
    const rawMode = obj['mode'] ?? 'gemini-3.8-flash';
    if (typeof rawMode !== 'string' || !VALID_AUDIT_MODES.has(rawMode as AnalysisMode)) {
      return { success: false };
    }
    const rawApiKey = obj['apiKey'];
    if (rawApiKey !== undefined && (typeof rawApiKey !== 'string' || rawApiKey.length > 256)) {
      return { success: false };
    }
    const rawExclude = obj['excludeFixtures'];
    if (rawExclude !== undefined && typeof rawExclude !== 'boolean') {
      return { success: false };
    }
    const data: ParsedAuditRequest = {
      targetPath,
      mode: rawMode as AnalysisMode,
    };
    if (rawApiKey !== undefined) data.apiKey = rawApiKey;
    if (rawExclude !== undefined) data.excludeFixtures = rawExclude;
    return { success: true, data };
  },
};

const EmptyObjectSchema = {
  safeParse(raw: unknown): { success: true } | { success: false } {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      return { success: false };
    }
    if (Object.keys(raw as Record<string, unknown>).length !== 0) {
      return { success: false };
    }
    return { success: true };
  },
};

const ALLOWED_UPDATE_PLAN_KEYS = new Set(['targetPath', 'live']);

const UpdatePlanRequestSchema = {
  safeParse(raw: unknown): { success: true; data: { targetPath: string; live: boolean } } | { success: false } {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      return { success: false };
    }
    const obj = raw as Record<string, unknown>;
    for (const k of Object.keys(obj)) {
      if (!ALLOWED_UPDATE_PLAN_KEYS.has(k)) return { success: false };
    }
    const targetPath = obj['targetPath'];
    if (typeof targetPath !== 'string' || targetPath.length < 1 || targetPath.length > 1024) {
      return { success: false };
    }
    const live = obj['live'] ?? false;
    if (typeof live !== 'boolean') {
      return { success: false };
    }
    return { success: true, data: { targetPath, live } };
  },
};

const VALID_AUDIENCES = new Set<ConsultingAudience>(['enterprise', 'municipal', 'sme']);
const VALID_LANGUAGES = new Set<string>(SUPPORTED_LANGUAGES);
const ALLOWED_BLUEPRINT_KEYS = new Set(['targetPath', 'audience', 'lang', 'emitPatch', 'excludeFixtures']);

interface ParsedBlueprintRequest {
  targetPath: string;
  audience: ConsultingAudience;
  lang: ReportLanguage;
  emitPatch: boolean;
  excludeFixtures: boolean;
}

const BlueprintRequestSchema = {
  safeParse(
    raw: unknown,
  ): { success: true; data: ParsedBlueprintRequest } | { success: false } {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      return { success: false };
    }
    const obj = raw as Record<string, unknown>;
    for (const k of Object.keys(obj)) {
      if (!ALLOWED_BLUEPRINT_KEYS.has(k)) return { success: false };
    }
    const targetPath = obj['targetPath'];
    if (typeof targetPath !== 'string' || targetPath.length < 1 || targetPath.length > 1024) {
      return { success: false };
    }
    const rawAudience = obj['audience'] ?? 'enterprise';
    if (typeof rawAudience !== 'string' || !VALID_AUDIENCES.has(rawAudience as ConsultingAudience)) {
      return { success: false };
    }
    const rawLang = obj['lang'] ?? 'ja';
    if (typeof rawLang !== 'string' || !VALID_LANGUAGES.has(rawLang)) {
      return { success: false };
    }
    const rawEmitPatch = obj['emitPatch'] ?? true;
    const rawExcludeFixtures = obj['excludeFixtures'] ?? false;
    if (typeof rawEmitPatch !== 'boolean' || typeof rawExcludeFixtures !== 'boolean') {
      return { success: false };
    }
    return {
      success: true,
      data: {
        targetPath,
        audience: rawAudience as ConsultingAudience,
        lang: rawLang as ReportLanguage,
        emitPatch: rawEmitPatch,
        excludeFixtures: rawExcludeFixtures,
      },
    };
  },
};

function applyHardenedHeaders(res: ServerResponse, nonce?: string): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Host, Origin, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), geolocation=(), microphone=(), focus-without-user-activation=()',
  );
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');

  if (nonce) {
    const csp = [
      "default-src 'self'",
      `script-src 'nonce-${nonce}' 'strict-dynamic' 'report-sample'`,
      "style-src 'self'",
      "img-src 'self' data:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'none'",
      "form-action 'self'",
      "require-trusted-types-for 'script'",
    ].join('; ');
    res.setHeader('Content-Security-Policy', csp);
  }
}

/**
 * Enforces strict loopback Host header matching to defeat DNS rebinding.
 */
function hasValidLoopbackHost(req: IncomingMessage, boundPort: number): boolean {
  const host = req.headers.host;
  if (!host || typeof host !== 'string') return false;
  return host === `127.0.0.1:${boundPort}`;
}

function verifyTimingSafeToken(provided: string | string[] | undefined, expectedHex: string): boolean {
  if (typeof provided !== 'string' || provided.length !== expectedHex.length) {
    return false;
  }
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expectedHex, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isAllowedDocumentNavigation(req: IncomingMessage): boolean {
  const site = req.headers['sec-fetch-site'];
  const mode = req.headers['sec-fetch-mode'];
  const dest = req.headers['sec-fetch-dest'];

  if (Array.isArray(site) || Array.isArray(mode) || Array.isArray(dest)) {
    return false;
  }

  if (site === undefined) return true;
  if (site === 'same-origin' || site === 'none') return true;

  if (
    site === 'cross-site' &&
    mode === 'navigate' &&
    req.method === 'GET' &&
    dest !== 'object' &&
    dest !== 'embed' &&
    dest !== 'iframe'
  ) {
    return true;
  }

  return false;
}

/**
 * Strict Zero-Trust verification for API endpoints (/api/*):
 * - Requires explicit Sec-Fetch-Site: same-origin (rejects missing, array, cross-site, or same-site).
 * - Requires cryptographic X-Longinus-Csrf capability token rendered in same-origin HTML.
 * - For state/audit POSTs, requires explicit Origin === http://127.0.0.1:<port>.
 */
function isAuthorizedApiCall(
  req: IncomingMessage,
  boundPort: number,
  expectedCsrfToken: string,
  requireOrigin: boolean,
): boolean {
  const site = req.headers['sec-fetch-site'];
  if (typeof site !== 'string' || site !== 'same-origin') {
    return false;
  }

  const expectedOrigin = `http://127.0.0.1:${boundPort}`;
  const origin = req.headers.origin;
  if (Array.isArray(origin)) {
    return false;
  }
  if (requireOrigin) {
    if (origin !== expectedOrigin) return false;
  } else if (origin !== undefined && origin !== expectedOrigin) {
    return false;
  }

  return verifyTimingSafeToken(req.headers['x-longinus-csrf'], expectedCsrfToken);
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const declaredLen = req.headers['content-length'];
  if (typeof declaredLen === 'string' && /^\d+$/.test(declaredLen.trim())) {
    const parsedLen = Number(declaredLen.trim());
    if (parsedLen > MAX_JSON_BODY_BYTES) {
      let drained = 0;
      req.on('data', (chunk: Buffer) => {
        drained += chunk.length;
        if (drained > MAX_DRAIN_BODY_BYTES) {
          req.destroy();
        }
      });
      throw new PayloadTooLargeError('リクエストボディがサイズ上限を超えています。');
    }
  }

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let rejectedTooLarge = false;

    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (rejectedTooLarge) {
        if (total > MAX_DRAIN_BODY_BYTES) {
          req.destroy();
        }
        return;
      }
      if (total > MAX_JSON_BODY_BYTES) {
        rejectedTooLarge = true;
        chunks.length = 0;
        reject(new PayloadTooLargeError('リクエストボディがサイズ上限を超えています。'));
        if (total > MAX_DRAIN_BODY_BYTES) {
          req.destroy();
        }
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (rejectedTooLarge) return;
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new SafeClientError('不正な JSON ペイロードです。'));
      }
    });

    req.on('error', (err) => {
      if (!rejectedTooLarge) {
        reject(err);
      }
    });
  });
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  applyHardenedHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function renderIndexHtml(nonce: string, csrfToken: string): string {
  return `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="longinus-csrf" content="${csrfToken}" />
  <title>LONGINUS — Sovereign Consulting &amp; Cyber Defense Spear</title>
  <link rel="icon" type="image/svg+xml" href="/longinus-icon.svg" />
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <header class="topbar" role="banner">
    <div class="topbar-inner">
      <div class="brand-row">
        <img src="/longinus-icon.svg" alt="" width="34" height="34" class="brand-logo" />
        <div class="brand-block">
          <span class="brand-kicker">SOVEREIGN DEFENSIVE SHIELD</span>
          <h1 class="brand-title">LONGINUS</h1>
        </div>
      </div>
      <div class="header-badges" id="header-badges" aria-live="polite">
        <span class="pill pill-blue" id="engine-badge">Gemini Structured Threat Modeler</span>
        <span class="pill pill-emerald" id="readonly-pill">Read-Only &bull; Secret Redacted &bull; 127.0.0.1</span>
        <button type="button" class="btn btn-ghost btn-sm" id="lang-toggle-btn" aria-label="Switch UI Language">EN / 日本語</button>
      </div>
    </div>
  </header>

  <main class="main-shell" id="main-content">
    <section class="control-panel card" aria-labelledby="scan-form-heading">
      <div class="section-head">
        <div>
          <p class="eyebrow">PREVENTIVE SIMULATION &amp; STATIC HARDENING</p>
          <h2 id="scan-form-heading" class="section-title">監査対象リポジトリ &amp; 推論モード指定</h2>
        </div>
        <div class="preset-group" role="group" aria-label="クイック監査プリセット">
          <button type="button" class="btn btn-outline" id="preset-portfolio-btn">全プロダクト一括監査</button>
          <button type="button" class="btn btn-ghost" id="preset-fixture-btn">4スタック脆弱サンプル検証</button>
          <button type="button" class="btn btn-ghost" id="preset-self-btn">Longinus 自己防御監査</button>
          <button type="button" class="btn btn-outline" id="export-md-btn">コンサル設計書出力 (.md)</button>
          <button type="button" class="btn btn-outline" id="export-sarif-btn">SARIF出力 (.sarif)</button>
          <button type="button" class="btn btn-outline" id="run-update-plan-btn">/update 依存最適解</button>
        </div>
      </div>

      <form id="audit-form" class="audit-form" novalidate>
        <div class="field-group field-wide">
          <label for="target-path-input">ローカルリポジトリ絶対パス（完全読取専用）</label>
          <input
            id="target-path-input"
            name="targetPath"
            type="text"
            autocomplete="off"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
            required
            placeholder="/Users/.../your-product-repo"
          />
        </div>

        <div class="field-group">
          <label for="analysis-mode-select">脅威分析エンジン</label>
          <select id="analysis-mode-select" name="mode">
            <option value="gemini-4-carbon">Gemini 4 Carbon（最高峰脅威アーキテクチャ監査 / thinking: high）</option>
            <option value="gemini-4-neon">Gemini 4 Neon（2026-11 GA 高速バランス分析 / thinking: medium〜xhigh 自動）</option>
            <option value="gemini-4-hydrogen">Gemini 4 Hydrogen（超高速エージェント防御分析 / thinking: low〜xhigh 自動）</option>
            <option value="gemini-3.8-flash">Gemini 3.8 Flash（防御パッチ実装・最適 Reasoning 自動選択）</option>
            <option value="gemini-4-argon">Argon High（深層脅威分析・調査・根本解決計画 / thinking: high）</option>
            <option value="deterministic">0トークン決定論的 STRIDE + 静的ルールのみ</option>
          </select>
        </div>

        <div class="field-group">
          <label for="api-key-input">GEMINI_API_KEY（任意・メモリ一時利用のみ）</label>
          <input
            id="api-key-input"
            name="apiKey"
            type="password"
            autocomplete="off"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
            placeholder="環境変数設定時は空欄で自動適用"
          />
        </div>

        <div class="field-actions">
          <button type="submit" class="btn btn-primary" id="run-audit-btn">予防脅威シミュレーション実行</button>
        </div>

        <fieldset class="audience-fieldset">
          <legend>コンサルティング・プロファイル（法規制マッピング・WBS代替ROI・設計書出力に即時反映）</legend>
          <div class="audience-options">
            <label class="audience-radio-label" for="aud-enterprise">
              <input type="radio" id="aud-enterprise" name="audience" value="enterprise" checked />
              <span>上場・エンタープライズ (SOC2 / ISO27001 / NIST)</span>
            </label>
            <label class="audience-radio-label" for="aud-municipal">
              <input type="radio" id="aud-municipal" name="audience" value="municipal" />
              <span>地方自治体・ガバクラ (総務省三層の対策 / ISMAP)</span>
            </label>
            <label class="audience-radio-label" for="aud-sme">
              <input type="radio" id="aud-sme" name="audience" value="sme" />
              <span>中堅・中小企業 (経産省サプライチェーン / IPA / 個情法)</span>
            </label>
          </div>
        </fieldset>
      </form>

      <p class="status-banner" id="status-banner" role="status" aria-live="polite"></p>
    </section>

    <section class="card isolated-region" id="portfolio-section" hidden aria-labelledby="portfolio-heading">
      <div class="section-head">
        <div>
          <p class="eyebrow">PORTFOLIO FLEET SHIELD</p>
          <h2 id="portfolio-heading" class="section-title">ローカル全プロダクト・予防防御姿勢一覧比較表</h2>
        </div>
        <div class="preset-group">
          <div class="telemetry-strip" id="portfolio-kpis"></div>
          <button type="button" class="btn btn-ghost btn-sm" id="close-portfolio-btn">一覧を閉じる</button>
        </div>
      </div>
      <div tabindex="0" role="region" aria-labelledby="portfolio-table-caption" class="table-wrapper">
        <table class="luxury-table portfolio-table">
          <caption id="portfolio-table-caption" class="sr-only">ローカル全プロダクト防御スコア一覧比較表</caption>
          <thead>
            <tr>
              <th scope="col">プロダクト</th>
              <th scope="col">防御スコア</th>
              <th scope="col">走査ファイル</th>
              <th scope="col">深刻度内訳 (C / H / M)</th>
              <th scope="col">最優先予防ハードニング項目</th>
              <th scope="col">詳細分析</th>
            </tr>
          </thead>
          <tbody id="portfolio-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="hero-metrics" aria-label="総合防御スコアと監査サマリ">
      <article class="card metric-score-card">
        <p class="eyebrow">OVERALL DEFENSE POSTURE</p>
        <div class="score-row">
          <span class="score-numeral" id="overall-score">--</span>
          <span class="score-unit">/ 100</span>
        </div>
        <p class="score-before-after" id="score-before-after-line">改修前 → 改修後: -- / 100</p>
        <p class="score-caption" id="repo-meta-line">監査待機中</p>
      </article>

      <article class="card metric-summary-card">
        <div class="summary-head-row">
          <p class="eyebrow">EXECUTIVE PREVENTIVE BRIEF</p>
          <span class="pill pill-emerald" id="triage-temp-badge">待機中</span>
        </div>
        <p class="executive-text" id="executive-summary">ローカルリポジトリを選択して予防脅威分析を開始してください。</p>
        <div class="decision-brief-box" id="decision-brief-box">
          <p class="decision-line" id="bottom-line-text"><strong>つまり何が言いたいか:</strong> 監査を実行すると、100点満点スコア推移・必要性温度感・メリット／デメリットを簡潔に提言します。</p>
          <p class="decision-sub" id="pros-summary-text">メリット: --</p>
          <p class="decision-sub" id="cons-summary-text">デメリット: --</p>
        </div>
        <div class="telemetry-strip" id="telemetry-strip"></div>
      </article>
    </section>

    <section class="stack-grid" id="stack-grid" aria-label="4スタック別防御スコア一覧"></section>

    <section class="dual-layout" id="consulting-craft-section" aria-label="L0クラウド攻撃経路と直交エンジニアリングクラフト">
      <article class="card isolated-region" id="consulting-posture-card" aria-labelledby="consulting-posture-heading">
        <div class="section-head">
          <div>
            <p class="eyebrow">L0 CLOUD GRAPH &amp; WBS CONSULTING ROI</p>
            <h2 id="consulting-posture-heading" class="section-title">クラウド成熟度・クロス境界攻撃経路・コンサル代替試算</h2>
          </div>
          <span class="pill pill-blue" id="cloud-grade-badge">UNSCOPED</span>
        </div>
        <div class="telemetry-strip" id="consulting-kpis"></div>
        <div class="pillar-pills" id="consulting-pillars"></div>
        <ul class="attack-path-list" id="attack-path-list"></ul>
      </article>

      <article class="card isolated-region" id="craft-posture-card" aria-labelledby="craft-posture-heading">
        <div class="section-head">
          <div>
            <p class="eyebrow">ORTHOGONAL ENGINEERING CRAFT &amp; TESTABILITY</p>
            <h2 id="craft-posture-heading" class="section-title">直交スキル・設計純度診断 (LNG-CRAFT)</h2>
          </div>
          <span class="pill pill-emerald" id="craft-archetype-badge">解析待機中</span>
        </div>
        <p class="executive-text" id="craft-summary-text">アルゴリズム深度・DI疎結合・決定論性・境界分離を静的計測します。</p>
        <div class="craft-meters" id="craft-meters"></div>
      </article>
    </section>

    <section class="card isolated-region" id="update-plan-section" aria-labelledby="update-plan-heading">
      <div class="section-head">
        <div>
          <p class="eyebrow">/UPDATE &bull; DEPENDENCY CONSTRAINT SOLVER &bull; FRONTIER AI</p>
          <h2 id="update-plan-heading" class="section-title">/update 依存関係最適化・PHP/JS対応・推奨最高峰AIモデル</h2>
        </div>
        <span class="pill pill-blue" id="update-osv-badge">READY (Offline Lockfile Index)</span>
      </div>
      <div class="telemetry-strip" id="update-plan-kpis"></div>
      <div class="pillar-pills" id="update-frameworks-list"></div>
      <ul class="attack-path-list" id="update-actions-list"></ul>
    </section>

    <section class="tech-bento-showcase isolated-region" id="tech-catalog-section" aria-labelledby="tech-bento-heading">
      <div class="tech-bento-copy">
        <span class="tech-bento-pill" id="tech-bento-pill">SUPPORTED ECOSYSTEMS &middot; INFRA &middot; CODE &middot; PACKAGES</span>
        <h2 id="tech-bento-heading" class="tech-bento-title">
          <span id="tech-bento-title1">全技術基盤を、</span><br>
          <span class="tech-bento-accent" id="tech-bento-title2">1つの盾で。</span>
        </h2>
        <p class="tech-bento-desc" id="tech-bento-desc">クラウド、バックエンド、フロントエンド、言語、フレームワーク、ロックファイルを単一カタログ（SSOT）から自動描写。監査対象で検出された技術はシアン枠でハイライトされます。</p>
        <div class="tech-bento-filters" id="tech-category-filters" role="group" aria-label="技術カテゴリフィルタ"></div>
        <p class="tech-bento-footnote" id="tech-bento-footnote">SIMPLE ICONS (CC0) &amp; STACK VECTOR MARKS &middot; ZERO EXTERNAL CDN</p>
      </div>
      <div class="tech-bento-visual">
        <div class="tech-bento-grid" id="tech-bento-grid"></div>
        <div class="tech-bento-stats">
          <div class="tech-stat-card">
            <div class="tech-stat-numeral" id="tech-stat-total-val">${SUPPORTED_TECH_CATALOG.length}</div>
            <div class="tech-stat-label" id="tech-stat-total-lbl">対応インフラ・言語・FW・パッケージ</div>
          </div>
          <div class="tech-stat-card">
            <div class="tech-stat-numeral" id="tech-stat-osv-val">10</div>
            <div class="tech-stat-label" id="tech-stat-osv-lbl">OSV 依存最適解ロックファイル基盤 (20言語出力)</div>
          </div>
        </div>
      </div>
    </section>

    <section class="dual-layout">
      <article class="card isolated-region" aria-labelledby="trust-map-heading">
        <div class="section-head">
          <div>
            <p class="eyebrow">ARCHITECTURAL TRUST BOUNDARIES</p>
            <h2 id="trust-map-heading" class="section-title">攻撃表面 &amp; 信頼境界マップ</h2>
          </div>
          <span class="legend-inline">
            <span class="dot dot-emerald"></span>堅牢
            <span class="dot dot-amber"></span>要注意
            <span class="dot dot-crimson"></span>要防御パッチ
          </span>
        </div>
        <div class="trust-map-wrap" id="trust-map-container" role="img" aria-label="アーキテクチャ信頼境界グラフ"></div>
      </article>

      <article class="card isolated-region" aria-labelledby="roadmap-heading">
        <div class="section-head">
          <div>
            <p class="eyebrow">PRIORITIZED REMEDIATION</p>
            <h2 id="roadmap-heading" class="section-title">予防ハードニング優先ロードマップ</h2>
          </div>
        </div>
        <ol class="roadmap-list" id="roadmap-list"></ol>
      </article>
    </section>

    <section class="card isolated-region" aria-labelledby="stride-table-caption">
      <div class="section-head">
        <div>
          <p class="eyebrow">STRIDE THREAT EXPOSURE SIMULATION</p>
          <h2 class="section-title">6軸脅威カテゴリ別・受けやすい攻撃傾向と予防制御比較表</h2>
        </div>
      </div>
      <div tabindex="0" role="region" aria-labelledby="stride-table-caption" class="table-wrapper">
        <table class="luxury-table stride-table">
          <caption id="stride-table-caption" class="sr-only">STRIDE 6軸脅威露出と予防対策一覧</caption>
          <thead>
            <tr>
              <th scope="col">脅威軸 (STRIDE)</th>
              <th scope="col">露出リスク</th>
              <th scope="col">防御準備度</th>
              <th scope="col">想定される弱点傾向</th>
              <th scope="col">推奨される予防制御</th>
            </tr>
          </thead>
          <tbody id="stride-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card isolated-region" aria-labelledby="findings-table-caption">
      <div class="section-head">
        <div>
          <p class="eyebrow">ACTIONABLE DEFENSIVE PATCHES</p>
          <h2 class="section-title">検出リスク箇所 &amp; 即時適用可能な防御パッチ一覧</h2>
        </div>
        <div class="filter-bar" role="group" aria-label="技術スタックフィルタ">
          <button type="button" class="chip chip-active" data-stack-filter="all">すべて</button>
          <button type="button" class="chip" data-stack-filter="ts-web-api">TS / JS / Vue / Svelte / Next</button>
          <button type="button" class="chip" data-stack-filter="flutter-firebase">Flutter / Firebase</button>
          <button type="button" class="chip" data-stack-filter="python-go-cloud">PHP / Python / Go / Cloud</button>
          <button type="button" class="chip" data-stack-filter="supply-chain-secrets">Secrets / CI</button>
          <button type="button" class="btn btn-outline btn-sm" id="copy-prompt-btn">修正プロンプトをコピー</button>
        </div>
      </div>

      <div tabindex="0" role="region" aria-labelledby="findings-table-caption" class="table-wrapper">
        <table class="luxury-table findings-table">
          <caption id="findings-table-caption" class="sr-only">検出された構造的リスクと防御パッチ比較表</caption>
          <thead>
            <tr>
              <th scope="col">Rule / 深刻度</th>
              <th scope="col" id="th-triage">改修温度感</th>
              <th scope="col">スタック</th>
              <th scope="col">対象ファイル</th>
              <th scope="col">脅威分類 (STRIDE / CWE)</th>
              <th scope="col">リスク概要</th>
              <th scope="col">防御パッチ</th>
            </tr>
          </thead>
          <tbody id="findings-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card isolated-region" aria-labelledby="destruction-cert-heading">
      <div class="section-head">
        <div>
          <p class="eyebrow">DOD 5220.22-M SANITIZATION &amp; ECDSA P-256 ATTESTATION</p>
          <h2 id="destruction-cert-heading" class="section-title">米国国防総省規格 DoD 5220.22-M 3パス消去 &amp; ECDSA P-256 暗号署名入りデータ破棄証明書</h2>
        </div>
        <span class="pill pill-emerald" id="destruction-cert-badge">VERIFIED &bull; 0o700 ACL + Fernet</span>
      </div>
      <div tabindex="0" role="region" aria-labelledby="destruction-cert-caption" class="table-wrapper">
        <table class="luxury-table">
          <caption id="destruction-cert-caption" class="sr-only">DoD 5220.22-M データ破棄証明書およびECDSA P-256暗号署名</caption>
          <thead>
            <tr>
              <th scope="col">証明項目</th>
              <th scope="col">暗号学的検証値・規格詳細</th>
            </tr>
          </thead>
          <tbody id="destruction-cert-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <dialog id="patch-dialog" closedby="any" aria-labelledby="patch-dialog-title">
    <div class="dialog-body">
      <div class="dialog-header">
        <div>
          <p class="eyebrow" id="dialog-meta-kicker">DEFENSIVE REMEDIATION SPEC</p>
          <h3 id="patch-dialog-title" class="dialog-title">防御パッチ詳細</h3>
        </div>
        <form method="dialog">
          <button type="submit" class="btn btn-ghost" aria-label="モーダルを閉じる">閉じる (Esc)</button>
        </form>
      </div>

      <div class="dialog-section">
        <h4 class="sub-heading">対象箇所（機密自動マスク済み）</h4>
        <p class="mono-location" id="dialog-location"></p>
        <pre class="code-block code-exposed" id="dialog-snippet"></pre>
      </div>

      <div class="dialog-section">
        <h4 class="sub-heading">構造的な根本原因（なぜ狙われやすいか）</h4>
        <p class="dialog-prose" id="dialog-root-cause"></p>
        <p class="dialog-prose dialog-triage-line" id="dialog-triage-line"></p>
        <p class="dialog-prose" id="dialog-pros-line"></p>
        <p class="dialog-prose" id="dialog-cons-line"></p>
      </div>

      <div class="dialog-section">
        <div class="patch-head-row">
          <h4 class="sub-heading emerald-text">推奨される防御ハードニングパッチ</h4>
          <button type="button" class="btn btn-outline btn-sm" id="copy-patch-btn">パッチをコピー</button>
        </div>
        <pre class="code-block code-hardened" id="dialog-patch"></pre>
      </div>

      <div class="dialog-section">
        <h4 class="sub-heading">決定論的検証ポイント</h4>
        <p class="dialog-prose" id="dialog-verify"></p>
      </div>
    </div>
  </dialog>

  <script nonce="${nonce}" src="/app.js" defer></script>
</body>
</html>`;
}

export interface LonginusServerOptions {
  portfolioRoot?: string;
}

export function createLonginusServer(options?: LonginusServerOptions): http.Server {
  const bootCsrfToken = crypto.randomBytes(32).toString('hex');
  const pinnedPortfolioRoot = options?.portfolioRoot ?? DEFAULT_PORTFOLIO_ROOT;

  const server = http.createServer(async (req, res) => {
    try {
      const addr = server.address();
      const boundPort =
        typeof addr === 'object' && addr !== null ? addr.port : (req.socket.localPort ?? 4310);

      // 1. Strict Host allowlist check against DNS rebinding on every route
      if (!hasValidLoopbackHost(req, boundPort)) {
        sendJson(res, 403, { error: 'Forbidden Host header.' });
        return;
      }

      const urlObj = new URL(req.url ?? '/', `http://127.0.0.1:${boundPort}`);
      const pathname = urlObj.pathname;

      // 2. API routes enforce Origin + Sec-Fetch-Site + timing-safe CSRF capability token
      if (pathname.startsWith('/api/')) {
        const requireOrigin = req.method !== 'GET';
        if (!isAuthorizedApiCall(req, boundPort, bootCsrfToken, requireOrigin)) {
          sendJson(res, 403, {
            error: 'Unauthorized API call blocked by Origin / Fetch Metadata / CSRF policy.',
          });
          return;
        }
      } else if (!isAllowedDocumentNavigation(req)) {
        sendJson(res, 403, { error: 'Cross-site request blocked by Fetch Metadata policy.' });
        return;
      }

      if (req.method === 'GET' && pathname === '/') {
        const nonce = crypto.randomBytes(16).toString('base64');
        applyHardenedHeaders(res, nonce);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(renderIndexHtml(nonce, bootCsrfToken));
        return;
      }

      if (
        req.method === 'GET' &&
        (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/longinus-icon.svg')
      ) {
        const fileName = pathname.slice(1);
        const filePath = path.join(PUBLIC_DIR, fileName);
        const content = await fs.readFile(filePath, 'utf8');
        applyHardenedHeaders(res);
        const mime = fileName.endsWith('.css')
          ? 'text/css; charset=utf-8'
          : fileName.endsWith('.svg')
            ? 'image/svg+xml; charset=utf-8'
            : 'application/javascript; charset=utf-8';
        res.writeHead(200, { 'Content-Type': mime });
        res.end(content);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/presets') {
        sendJson(res, 200, {
          selfPath: PROJECT_ROOT,
          fixturePath: FIXTURE_DIR,
          envApiKeyConfigured: Boolean(process.env['GEMINI_API_KEY']?.trim()),
          techCatalog: SUPPORTED_TECH_CATALOG,
          techCatalogCategories: TECH_CATALOG_CATEGORIES,
          techCatalogSummary: getTechCatalogSummary(),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/audit') {
        const contentType = req.headers['content-type'] ?? '';
        if (!contentType.toLowerCase().startsWith('application/json')) {
          sendJson(res, 415, { error: 'Content-Type must be application/json.' });
          return;
        }

        const rawBody = await readJsonBody(req);
        const parsed = AuditRequestSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, { error: '監査リクエストの形式が不正です。' });
          return;
        }

        const { targetPath, mode, apiKey, excludeFixtures } = parsed.data;
        const auditParams: {
          targetPath: string;
          mode: AnalysisMode;
          apiKeyOverride?: string;
          excludeRelativePrefixes?: string[];
        } = {
          targetPath,
          mode: mode as AnalysisMode,
        };
        if (apiKey) {
          auditParams.apiKeyOverride = apiKey;
        }
        if (excludeFixtures) {
          auditParams.excludeRelativePrefixes = ['test'];
        }

        const report = await executeDefensiveAudit(auditParams);
        sendJson(res, 200, report);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/sarif') {
        const contentType = req.headers['content-type'] ?? '';
        if (!contentType.toLowerCase().startsWith('application/json')) {
          sendJson(res, 415, { error: 'Content-Type must be application/json.' });
          return;
        }

        const rawBody = await readJsonBody(req);
        const parsed = AuditRequestSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, { error: 'SARIF 出力リクエストの形式が不正です。' });
          return;
        }

        const { targetPath, excludeFixtures } = parsed.data;
        const report = await executeDefensiveAudit({
          targetPath,
          mode: 'deterministic',
          ...(excludeFixtures ? { excludeRelativePrefixes: ['test'] } : {}),
        });
        const sarif = buildSarifReport(report);
        applyHardenedHeaders(res);
        res.writeHead(200, { 'Content-Type': 'application/sarif+json; charset=utf-8' });
        res.end(JSON.stringify(sarif, null, 2));
        return;
      }

      if (req.method === 'POST' && pathname === '/api/blueprint') {
        const contentType = req.headers['content-type'] ?? '';
        if (!contentType.toLowerCase().startsWith('application/json')) {
          sendJson(res, 415, { error: 'Content-Type must be application/json.' });
          return;
        }

        const rawBody = await readJsonBody(req);
        const parsed = BlueprintRequestSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, { error: 'コンサルティング設計書出力リクエストの形式が不正です。' });
          return;
        }

        const { targetPath, audience, lang, emitPatch, excludeFixtures } = parsed.data;
        const canonicalTarget = await resolveSafeTargetDirectory(targetPath);
        const excludeRelativePrefixes = excludeFixtures ? ['test'] : undefined;
        const { report, cloudGraph } = await executeDefensiveAuditWithGraph({
          targetPath: canonicalTarget,
          mode: 'deterministic',
          ...(excludeRelativePrefixes ? { excludeRelativePrefixes } : {}),
        });
        const graph =
          cloudGraph ??
          scanDirectory(
            canonicalTarget,
            excludeFixtures ? { excludeTopDirs: new Set(['test', 'fixtures']) } : undefined,
          );
        const remediations = emitPatch ? proposeRemediations(graph.findings, canonicalTarget) : [];
        const blueprintMarkdown = formatBlueprint(graph, undefined, remediations, lang, audience, {
          shieldReport: report,
          includeOnboardingFooter: false,
        });
        const unifiedMarkdown = formatUnifiedBlueprint(blueprintMarkdown, report, lang);
        applyHardenedHeaders(res);
        res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' });
        res.end(unifiedMarkdown);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/update-plan') {
        const contentType = req.headers['content-type'] ?? '';
        if (!contentType.toLowerCase().startsWith('application/json')) {
          sendJson(res, 415, { error: 'Content-Type must be application/json.' });
          return;
        }
        const rawBody = await readJsonBody(req);
        const parsed = UpdatePlanRequestSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, { error: 'Update preflight request is malformed.' });
          return;
        }
        const canonicalTarget = await resolveSafeTargetDirectory(parsed.data.targetPath);
        const preflight = await runUpdatePreflight(canonicalTarget, { live: parsed.data.live });
        sendJson(res, 200, {
          preflight,
          recommendedModels: RECOMMENDED_FRONTIER_MODELS,
          techCatalogSummary: getTechCatalogSummary(),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/portfolio') {
        const contentType = req.headers['content-type'] ?? '';
        if (!contentType.toLowerCase().startsWith('application/json')) {
          sendJson(res, 415, { error: 'Content-Type must be application/json.' });
          return;
        }

        const rawBody = await readJsonBody(req);
        const parsed = EmptyObjectSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, { error: 'ポートフォリオ監査リクエストには追加パラメータを指定できません。' });
          return;
        }

        const portfolio = await scanPortfolioDirectory({
          portfolioRoot: pinnedPortfolioRoot,
          selfProjectRoot: PROJECT_ROOT,
        });
        sendJson(res, 200, portfolio);
        return;
      }

      sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      if (res.headersSent) {
        if (!req.destroyed) req.destroy();
        return;
      }
      if (err instanceof PayloadTooLargeError) {
        res.shouldKeepAlive = false;
        res.setHeader('Connection', 'close');
        sendJson(res, 413, { error: err.message });
        req.resume();
        const destroyTimer = setTimeout(() => {
          if (!req.destroyed) {
            req.destroy();
          }
        }, 250);
        destroyTimer.unref();
        req.once('end', () => clearTimeout(destroyTimer));
        req.once('close', () => clearTimeout(destroyTimer));
      } else if (err instanceof SafeClientError) {
        sendJson(res, 400, { error: err.message });
      } else {
        sendJson(res, 500, { error: '監査処理中に内部エラーが発生しました。' });
      }
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 45_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 64;

  return server;
}

export async function startLonginusServer(
  port = 4310,
  options?: LonginusServerOptions,
): Promise<{ server: http.Server; url: string }> {
  const server = createLonginusServer(options);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  return {
    server,
    url: `http://127.0.0.1:${actualPort}`,
  };
}
