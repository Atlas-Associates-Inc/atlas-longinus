import type { GraphResult, Severity } from '../types.ts';
import type {
  SecurityFinding,
  StackPostureSummary,
  StrideCategory,
  StrideScoreItem,
} from './types.ts';

/**
 * Remediation urgency / necessity temperature.
 * - `must-fix`: Critical/Blocker or active High risk; fix immediately.
 * - `recommended`: Orphan High or Medium risk; fix when capacity permits.
 * - `optional-keep`: Low/Info or clean posture; do NOT force risky edits.
 */
export type RemediationTemperature = 'must-fix' | 'recommended' | 'optional-keep';

export interface FindingDecisionMeta {
  temperature: RemediationTemperature;
  temperatureLabelJa: string;
  temperatureLabelEn: string;
  prosJa: string;
  prosEn: string;
  consJa: string;
  consEn: string;
  domain: DecisionDomainId;
}

export interface MeasuredScoreDelta {
  source: 'shield' | 'cloud' | 'update';
  beforeScore: number;
  afterScore: number;
  delta: number;
  findingsBefore: number;
  findingsAfter: number;
}

export interface DecisionBrief {
  scope: 'shield' | 'cloud' | 'update';
  /** Current measured score (0-100), or null when unscoped/incomplete. */
  beforeScore: number | null;
  /** Projected score after applying `must-fix` + `recommended` actions (0-100), or null. */
  projectedAfterScore: number | null;
  /** Projected score gain (`projectedAfterScore - beforeScore`). */
  projectedGain: number;
  /** Measured Before -> After delta when a `--baseline` file was supplied. */
  measuredDelta?: MeasuredScoreDelta;
  overallTemperature: RemediationTemperature;
  temperatureLabelJa: string;
  temperatureLabelEn: string;
  bottomLineJa: string;
  bottomLineEn: string;
  prosSummaryJa: string[];
  prosSummaryEn: string[];
  consSummaryJa: string[];
  consSummaryEn: string[];
  counts: {
    mustFix: number;
    recommended: number;
    optionalKeep: number;
  };
}

export type DecisionDomainId =
  | 'secrets'
  | 'authz-rules'
  | 'xss-csp-dom'
  | 'cors-csrf'
  | 'injection-rce'
  | 'cloud-network-db'
  | 'iam-wif-supplychain'
  | 'finops-resilience'
  | 'ai-model-armor-audit'
  | 'crypto-tls-mobile';

interface DomainAdvice {
  prosJa: string;
  prosEn: string;
  consJa: string;
  consEn: string;
}

const TEMPERATURE_LABELS: Record<RemediationTemperature, { ja: string; en: string }> = {
  'must-fix': {
    ja: '🔴 即時改修必須',
    en: '🔴 Must Fix Immediately',
  },
  recommended: {
    ja: '🟡 余裕があれば改修推奨',
    en: '🟡 Recommended When Convenient',
  },
  'optional-keep': {
    ja: '🟢 無理して改修不要（現状維持OK）',
    en: '🟢 Optional / Safe to Keep As-Is',
  },
};

const DOMAIN_ADVICE: Record<DecisionDomainId, DomainAdvice> = {
  secrets: {
    prosJa: '漏洩した鍵・トークンによる不正課金・データ窃取・アカウント乗っ取りを即時遮断できる。',
    prosEn: 'Immediately eliminates credential theft, unauthorized billing, and account takeover risk.',
    consJa: '鍵ローテーション時に環境変数・CIシークレット更新と一時的な再起動が必要になる。',
    consEn: 'Requires coordinated secret rotation across runtime env vars/CI and a brief reload.',
  },
  'authz-rules': {
    prosJa: '未認証・他ユーザーによるデータ閲覧／改ざん（BOLA/IDOR）を構造的に防止できる。',
    prosEn: 'Structurally blocks unauthenticated or cross-tenant data exposure and tampering (BOLA/IDOR).',
    consJa: '既存クライアントが匿名アクセスに依存している場合、ログイン・App Check連携の回帰確認が必要。',
    consEn: 'Clients relying on anonymous access need auth/App Check flow verification to prevent 403 regressions.',
  },
  'xss-csp-dom': {
    prosJa: 'スクリプト注入によるセッション乗っ取り・フィッシング・Trusted Types違反を根本抑制できる。',
    prosEn: 'Prevents script injection, session hijacking, phishing, and Trusted Types violations.',
    consJa: '厳格なCSPやHTMLサニタイズ導入時に、既存インラインスクリプトやサードパーティ埋込の調整が必要。',
    consEn: 'Strict CSP or sanitization can break inline scripts or third-party embeds unless audited.',
  },
  'cors-csrf': {
    prosJa: '悪性サイトからの認証付きクロスオリジン読取・なりすまし操作を確実にブロックできる。',
    prosEn: 'Blocks credentialed cross-origin reads and state-changing forged requests from untrusted origins.',
    consJa: '正規のサブドメイン・プレビューURLを許可リストから漏らすと通信エラーが起きる。',
    consEn: 'Omitting legitimate subdomains or preview origins from allowlists will break API calls.',
  },
  'injection-rce': {
    prosJa: 'コマンド注入・SQL注入・SSRF等によるサーバー乗っ取りや内部ネットワーク侵入を根絶できる。',
    prosEn: 'Eliminates command/SQL injection and SSRF paths leading to RCE or internal network pivot.',
    consJa: 'クエリ構築や子プロセス呼出の書き換えにより、特殊文字や既存オプション互換のテストが必要。',
    consEn: 'Rewriting queries or subprocess calls requires testing special characters and flag compatibility.',
  },
  'cloud-network-db': {
    prosJa: '外部公開DB・管理ポート・公開バケットからの直接侵入と大規模情報漏洩を遮断できる。',
    prosEn: 'Closes direct internet exposure to databases, management ports, and public storage buckets.',
    consJa: 'VPC/PSC閉域化やIAP経由化により、運用者の接続手順・NAT設計・固定費が変わる場合がある。',
    consEn: 'Private VPC/PSC routing or IAP tunnels change operator access paths and may add small NAT costs.',
  },
  'iam-wif-supplychain': {
    prosJa: '過剰権限・未固定Actions/CI・静的鍵を排除し、侵害時の横展開とサプライチェーン改ざんを防げる。',
    prosEn: 'Limits blast radius and blocks CI/supply-chain tampering by removing static keys and wide permissions.',
    consJa: '40桁SHA固定や最小権限化でCI更新手間・権限不足エラーの初期調整が発生しやすい。',
    consEn: 'SHA pinning and least privilege add bump maintenance and may trigger initial permission denials.',
  },
  'finops-resilience': {
    prosJa: '課金爆発（Denial-of-Wallet）・単一障害点・削除事故・ログ欠損による事業停止リスクを抑制できる。',
    prosEn: 'Prevents runaway cloud billing, single-zone outages, accidental deletes, and audit blind spots.',
    consJa: '上限設定やHA化・長期ログ保持により、急激なトラフィック時のスパイク制限や月額コスト増が生じる。',
    consEn: 'Scaling caps, HA replicas, and longer retention can throttle spikes or raise baseline monthly spend.',
  },
  'ai-model-armor-audit': {
    prosJa: 'プロンプト注入・PII漏洩・LLM学習流用を防ぎ、ISO 42001 / 監査証跡の信頼性を高められる。',
    prosEn: 'Protects against prompt injection, PII leaks, and unintended training retention while aiding auditability.',
    consJa: 'Model Armorやフィルタ追加で数〜数十msのレイテンシ増・誤検知（正常プロンプト拒否）調整が必要。',
    consEn: 'Prompt/SDP filtering adds minor latency and requires tuning to reduce false-positive blocks.',
  },
  'crypto-tls-mobile': {
    prosJa: '通信盗聴・弱暗号・弱乱数・モバイル平文通信によるデータ改ざん／解析リスクを低減できる。',
    prosEn: 'Reduces eavesdropping, weak cipher/PRNG predictability, and cleartext mobile traffic exposure.',
    consJa: '古いOS/クライアント端末・既存ハッシュ形式・ローカル開発HTTP環境との後方互換確認が必要。',
    consEn: 'May affect legacy OS clients, stored hash migrations, or local cleartext development endpoints.',
  },
};

const RULE_ID_DOMAIN_MAP: Readonly<Record<string, DecisionDomainId>> = Object.freeze({
  'LNG-SEC-001': 'secrets',
  'LNG-SEC-005': 'secrets',
  'LNG-TS-004': 'secrets',
  'LNG-FB-005': 'secrets',
  'LNG-FB-001': 'authz-rules',
  'LNG-FB-002': 'authz-rules',
  'LNG-FB-003': 'authz-rules',
  'LNG-FB-006': 'authz-rules',
  'LNG-TS-001': 'xss-csp-dom',
  'LNG-PHP-003': 'xss-csp-dom',
  'LNG-TS-003': 'cors-csrf',
  'LNG-TS-005': 'cors-csrf',
  'LNG-PY-002': 'cors-csrf',
  'LNG-TS-002': 'injection-rce',
  'LNG-TS-006': 'injection-rce',
  'LNG-TS-008': 'injection-rce',
  'LNG-TS-009': 'injection-rce',
  'LNG-CLD-001': 'injection-rce',
  'LNG-CLD-005': 'injection-rce',
  'LNG-PHP-001': 'injection-rce',
  'LNG-PHP-002': 'injection-rce',
  'LNG-PHP-004': 'injection-rce',
  'LNG-GO-002': 'injection-rce',
  'LNG-RS-001': 'injection-rce',
  'LNG-EX-001': 'injection-rce',
  'LNG-RB-001': 'injection-rce',
  'LNG-SH-001': 'injection-rce',
  'LNG-SEC-004': 'injection-rce',
  'LNG-SEC-007': 'injection-rce',
  'LNG-CLD-003': 'cloud-network-db',
  'LNG-K8S-001': 'cloud-network-db',
  'LNG-CLD-002': 'iam-wif-supplychain',
  'LNG-AWS-001': 'iam-wif-supplychain',
  'LNG-SEC-002': 'iam-wif-supplychain',
  'LNG-SEC-006': 'iam-wif-supplychain',
  'LNG-TS-007': 'crypto-tls-mobile',
  'LNG-FB-004': 'crypto-tls-mobile',
  'LNG-SWF-001': 'crypto-tls-mobile',
  'LNG-CLD-004': 'crypto-tls-mobile',
});

export function inferDecisionDomain(ruleId: string, textHint = ''): DecisionDomainId {
  const mapped = RULE_ID_DOMAIN_MAP[ruleId.trim().toUpperCase()];
  if (mapped) return mapped;
  const s = `${ruleId} ${textHint}`.toLowerCase();
  if (/(lng-sec-00[1-5]|secret|key|token|cred|pass|dotenv|env-value|private-key|apikey|signing)/.test(s)) {
    return 'secrets';
  }
  if (/(firestore|storage\.rules|firebase\/|authz|idor|bola|dataconnect|app-check|appcheck|privilege-field|public-read|public-write|recursive-wildcard)/.test(s)) {
    return 'authz-rules';
  }
  if (/(lng-ts-001|xss|csp|innerhtml|dangerously|trusted-types|dom|eval|template-inj|script-tag)/.test(s)) {
    return 'xss-csp-dom';
  }
  if (/(lng-ts-003|lng-ts-005|cors|csrf|cookie|samesite|postmessage|open-redirect|redirect)/.test(s)) {
    return 'cors-csrf';
  }
  if (/(lng-sh-001|lng-ts-004|sql-inj|sqli|cwe-89|cmd|exec|shell|subprocess|ssrf|cwe-918|cwe-78|rce|deserial|pickle|yaml\.load|path-traversal|traversal|prototype|redos)/.test(s)) {
    return 'injection-rce';
  }
  if (/(sql\/|network\/|firewall|0\.0\.0\.0|public-rds|public-database|public-s3|public-storage|bigquery\/|storage\/|gke\/|compute\/|run\/|gcp\/public|vpcsc|ingress)/.test(s)) {
    return 'cloud-network-db';
  }
  if (/(iam\/|wif\/|cicd\/|workflow|actions|pin|supplychain|orgpolicy|oidc|default-service-account|privilege-escalation)/.test(s)) {
    return 'iam-wif-supplychain';
  }
  if (/(finops\/|sre\/|resilience|single-zone|lifecycle|budget|max-instance|max_instance|rate-limit|dos|unbounded|data-residency|gov\/)/.test(s)) {
    return 'finops-resilience';
  }
  if (/(vertex\/|model-armor|model_armor|audit\/|logging\/|scc\/|prompt|ai\/|llm|mcp|airlock)/.test(s)) {
    return 'ai-model-armor-audit';
  }
  return 'crypto-tls-mobile';
}

export function classifyTemperatureFromSeverity(
  severity: Severity | SecurityFinding['severity'],
  orphanAsset = false,
): RemediationTemperature {
  if (severity === 'critical' || severity === 'blocker') return 'must-fix';
  if (severity === 'high') return orphanAsset ? 'recommended' : 'must-fix';
  if (severity === 'medium') return 'recommended';
  return 'optional-keep';
}

export function classifyFindingDecision(input: {
  ruleId: string;
  severity: Severity | SecurityFinding['severity'];
  title?: string;
  orphanAsset?: boolean;
}): FindingDecisionMeta {
  const temperature = classifyTemperatureFromSeverity(input.severity, Boolean(input.orphanAsset));
  const domain = inferDecisionDomain(input.ruleId, input.title ?? '');
  const advice = DOMAIN_ADVICE[domain];
  const labels = TEMPERATURE_LABELS[temperature];

  const isOptional = temperature === 'optional-keep';
  const prosJa = isOptional
    ? `改修すれば軽微な堅牢化に寄与（${advice.prosJa}）`
    : input.orphanAsset
      ? '未使用資産ならパッチ不要で削除でき、攻撃表面と保守コストをゼロにできる。'
      : advice.prosJa;
  const prosEn = isOptional
    ? `Minor hardening upside if convenient (${advice.prosEn})`
    : input.orphanAsset
      ? 'If unused, removing the orphan asset eliminates attack surface and maintenance cost entirely.'
      : advice.prosEn;

  const consJa = isOptional
    ? `実害は極めて軽微。無理に改修すると不要な変更・回帰リスクの方が大きくなり得る（${advice.consJa}）`
    : input.orphanAsset
      ? '稼働中サービスから暗黙参照されていないか、削除前にルーティング・CI設定の確認が必要。'
      : advice.consJa;
  const consEn = isOptional
    ? `Minimal real-world exposure. Forcing a refactor may add regression risk outweighing benefit (${advice.consEn})`
    : input.orphanAsset
      ? 'Verify no live traffic or implicit CI step still references the directory before deletion.'
      : advice.consEn;

  return {
    temperature,
    temperatureLabelJa: labels.ja,
    temperatureLabelEn: labels.en,
    prosJa,
    prosEn,
    consJa,
    consEn,
    domain,
  };
}

function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

/**
 * Computes the deterministic Shield 0-100 defense score using the exact same formula as
 * `buildStackSummaries` + `geminiAnalyzer.ts` (`stackAvg * 0.65 + strideAvg * 0.35`).
 */
export function computeDeterministicShieldScore(params: {
  scannedFiles: number;
  stackSummaries: readonly StackPostureSummary[];
  findings: readonly SecurityFinding[];
}): number {
  const activeStacks = params.stackSummaries.filter(
    (s) => s.detectedFiles > 0 || params.findings.some((f) => f.stack === s.stack),
  );
  if (params.scannedFiles === 0 || activeStacks.length === 0) return 0;

  const stackScores = activeStacks.map((s) => {
    const stackFindings = params.findings.filter((f) => f.stack === s.stack);
    const crit = stackFindings.filter((f) => f.severity === 'critical').length;
    const high = stackFindings.filter((f) => f.severity === 'high').length;
    const med = stackFindings.filter((f) => f.severity === 'medium').length;
    const low = stackFindings.filter((f) => f.severity === 'low').length;
    const penalty = crit * 28 + high * 16 + med * 8 + low * 3;
    const bonus = Math.min(8, s.verifiedControls.length * 2);
    return Math.max(0, Math.min(100, 100 - penalty + (penalty > 0 ? bonus : 0)));
  });
  const stackAvg = stackScores.reduce((sum, n) => sum + n, 0) / stackScores.length;

  const strideCategories: readonly StrideCategory[] = [
    'Spoofing',
    'Tampering',
    'Repudiation',
    'Information Disclosure',
    'Denial of Service',
    'Elevation of Privilege',
  ];
  const strideReadiness = strideCategories.map((cat) => {
    let rawExposure = 6;
    for (const f of params.findings) {
      if (f.stride !== cat) continue;
      rawExposure +=
        f.severity === 'critical' ? 36 : f.severity === 'high' ? 22 : f.severity === 'medium' ? 12 : 5;
    }
    return Math.max(4, 100 - Math.min(96, rawExposure));
  });
  const strideAvg = strideReadiness.reduce((sum, n) => sum + n, 0) / strideReadiness.length;

  return Math.round(stackAvg * 0.65 + strideAvg * 0.35);
}

function summarizeProsCons(metas: readonly FindingDecisionMeta[], maxItems = 3): {
  prosJa: string[];
  prosEn: string[];
  consJa: string[];
  consEn: string[];
} {
  const seenDomains = new Set<DecisionDomainId>();
  const ordered = [...metas].sort((a, b) => {
    const rank: Record<RemediationTemperature, number> = {
      'must-fix': 0,
      recommended: 1,
      'optional-keep': 2,
    };
    return rank[a.temperature] - rank[b.temperature];
  });
  const prosJa: string[] = [];
  const prosEn: string[] = [];
  const consJa: string[] = [];
  const consEn: string[] = [];
  for (const m of ordered) {
    if (seenDomains.has(m.domain)) continue;
    seenDomains.add(m.domain);
    prosJa.push(m.prosJa);
    prosEn.push(m.prosEn);
    consJa.push(m.consJa);
    consEn.push(m.consEn);
    if (prosJa.length >= maxItems) break;
  }
  return { prosJa, prosEn, consJa, consEn };
}

function overallTempFromCounts(counts: { mustFix: number; recommended: number; optionalKeep: number }): RemediationTemperature {
  if (counts.mustFix > 0) return 'must-fix';
  if (counts.recommended > 0) return 'recommended';
  return 'optional-keep';
}

function pickBottomLine(params: {
  scope: 'shield' | 'cloud' | 'update';
  beforeScore: number | null;
  projectedAfterScore: number | null;
  counts: { mustFix: number; recommended: number; optionalKeep: number };
  temp: RemediationTemperature;
  unscoped?: boolean;
  incomplete?: boolean;
}): { ja: string; en: string } {
  if (params.incomplete) {
    return {
      ja: '走査が未完了（scan/* エラー）のため点数評価を保留しています。先に入力パス・シンボリックリンク問題を解消して再実行してください。',
      en: 'Scoring is withheld because the scan was incomplete (scan/* error). Resolve input/symlink issues first and re-run.',
    };
  }
  if (params.unscoped || params.beforeScore === null || params.projectedAfterScore === null) {
    return {
      ja: '評価対象ファイルが0件（UNSCOPED）のため無理に改修する必要はありません。対象ディレクトリを確認してください。',
      en: 'No evaluable target files (UNSCOPED); no edits needed—verify the target directory path.',
    };
  }
  const b = params.beforeScore;
  const a = params.projectedAfterScore;
  const gain = Math.max(0, a - b);
  const { mustFix, recommended, optionalKeep } = params.counts;
  const total = mustFix + recommended + optionalKeep;

  if (total === 0) {
    return {
      ja: `現在 ${b}/100 点で致命的な指摘はありません。無理に改修する必要はなく、現状維持＋CIゲート継続監視で問題ありません。`,
      en: `Currently ${b}/100 with zero actionable findings. No forced edits needed—keep as-is with continuous CI monitoring.`,
    };
  }
  if (params.temp === 'must-fix') {
    return {
      ja: `現在 ${b}/100 点 → 推奨改修後 ${a}/100 点（+${gain}点見込み）。即時対応必須が ${mustFix} 件あるため、ここだけ先に絞って改修すべきです。`,
      en: `Now ${b}/100 → projected ${a}/100 (+${gain} pts). ${mustFix} must-fix item(s) exist—focus remediation on those first.`,
    };
  }
  if (params.temp === 'recommended') {
    return {
      ja: `現在 ${b}/100 点 → 推奨改修後 ${a}/100 点（+${gain}点見込み）。緊急度は中程度（推奨 ${recommended} 件）なので、次スプリント等で余裕があるときに段階改修するのが賢明です。`,
      en: `Now ${b}/100 → projected ${a}/100 (+${gain} pts). Moderate urgency (${recommended} recommended)—schedule gradual fixes when convenient.`,
    };
  }
  return {
    ja: `現在 ${b}/100 点 → 改修しても ${a}/100 点（+${gain}点・軽微 ${optionalKeep} 件のみ）。無理して改修する必要はなく、現状維持で十分安全です。`,
    en: `Now ${b}/100 → at most ${a}/100 (+${gain} pts, ${optionalKeep} low/info item(s) only). No need to force risky edits—staying as-is is reasonable.`,
  };
}

export function buildShieldDecisionBrief(params: {
  scannedFiles: number;
  overallDefenseScore: number;
  stackSummaries: readonly StackPostureSummary[];
  strideMatrix: readonly StrideScoreItem[];
  findings: readonly SecurityFinding[];
  baseline?: { score: number; findingsCount: number };
}): DecisionBrief {
  const activeStacks = params.stackSummaries.filter((s) => s.evaluated);
  const unscoped = params.scannedFiles === 0 || activeStacks.length === 0;
  const metas = params.findings.map((f) => f.triage ?? classifyFindingDecision({
    ruleId: f.ruleId,
    severity: f.severity,
    title: f.title,
    ...(f.orphanAsset !== undefined ? { orphanAsset: f.orphanAsset } : {}),
  }));
  const counts = {
    mustFix: metas.filter((m) => m.temperature === 'must-fix').length,
    recommended: metas.filter((m) => m.temperature === 'recommended').length,
    optionalKeep: metas.filter((m) => m.temperature === 'optional-keep').length,
  };
  const temp = overallTempFromCounts(counts);

  const remainingFindings = params.findings.filter((f) => {
    const m = f.triage ?? classifyFindingDecision({
      ruleId: f.ruleId,
      severity: f.severity,
      title: f.title,
      ...(f.orphanAsset !== undefined ? { orphanAsset: f.orphanAsset } : {}),
    });
    return m.temperature === 'optional-keep';
  });

  const beforeScore = unscoped ? null : clampScore(params.overallDefenseScore);
  const projectedAfterScore = unscoped
    ? null
    : Math.max(
        beforeScore!,
        clampScore(
          computeDeterministicShieldScore({
            scannedFiles: params.scannedFiles,
            stackSummaries: params.stackSummaries,
            findings: remainingFindings,
          }),
        ),
      );
  const projectedGain =
    beforeScore !== null && projectedAfterScore !== null
      ? Math.max(0, projectedAfterScore - beforeScore)
      : 0;

  const bottomLine = pickBottomLine({
    scope: 'shield',
    beforeScore,
    projectedAfterScore,
    counts,
    temp,
    unscoped,
  });
  const pc = summarizeProsCons(metas);
  const labels = TEMPERATURE_LABELS[temp];

  const defaultProsJa = ['現行の防御構成と既存テスト・CDN/互換性を壊さず維持できる。'];
  const defaultProsEn = ['Preserves current hardening, test stability, and production compatibility.'];
  const defaultConsJa = ['無理にリファクタリングすると不要なバグ・回帰コストだけが増える。'];
  const defaultConsEn = ['Forcing unnecessary refactors only adds regression risk and engineering overhead.'];

  const measuredDelta: MeasuredScoreDelta | undefined =
    params.baseline && beforeScore !== null
      ? {
          source: 'shield',
          beforeScore: clampScore(params.baseline.score),
          afterScore: beforeScore,
          delta: beforeScore - clampScore(params.baseline.score),
          findingsBefore: params.baseline.findingsCount,
          findingsAfter: params.findings.length,
        }
      : undefined;

  return {
    scope: 'shield',
    beforeScore,
    projectedAfterScore,
    projectedGain,
    ...(measuredDelta ? { measuredDelta } : {}),
    overallTemperature: temp,
    temperatureLabelJa: labels.ja,
    temperatureLabelEn: labels.en,
    bottomLineJa: bottomLine.ja,
    bottomLineEn: bottomLine.en,
    prosSummaryJa: pc.prosJa.length > 0 ? pc.prosJa : defaultProsJa,
    prosSummaryEn: pc.prosEn.length > 0 ? pc.prosEn : defaultProsEn,
    consSummaryJa: pc.consJa.length > 0 ? pc.consJa : defaultConsJa,
    consSummaryEn: pc.consEn.length > 0 ? pc.consEn : defaultConsEn,
    counts,
  };
}

export function buildCloudDecisionBrief(params: {
  graph: GraphResult;
  computeMetricsFn: (g: GraphResult) => { overallScore: number; incomplete: boolean; unscoped: boolean };
  baseline?: { score: number; findingsCount: number };
}): DecisionBrief {
  const current = params.computeMetricsFn(params.graph);
  const metas = params.graph.findings.map((f) =>
    classifyFindingDecision({ ruleId: f.ruleId, severity: f.severity, title: f.title }),
  );
  const counts = {
    mustFix: metas.filter((m) => m.temperature === 'must-fix').length,
    recommended: metas.filter((m) => m.temperature === 'recommended').length,
    optionalKeep: metas.filter((m) => m.temperature === 'optional-keep').length,
  };
  const temp = overallTempFromCounts(counts);

  let beforeScore: number | null = null;
  let projectedAfterScore: number | null = null;
  if (!current.incomplete && !current.unscoped) {
    beforeScore = clampScore(current.overallScore);
    const keptFindings = params.graph.findings.filter((f) => {
      const m = classifyFindingDecision({ ruleId: f.ruleId, severity: f.severity, title: f.title });
      return m.temperature === 'optional-keep';
    });
    const projectedGraph: GraphResult = {
      ...params.graph,
      findings: keptFindings,
      paths: [],
    };
    const projected = params.computeMetricsFn(projectedGraph);
    projectedAfterScore = Math.max(beforeScore, clampScore(projected.overallScore));
  }
  const projectedGain =
    beforeScore !== null && projectedAfterScore !== null
      ? Math.max(0, projectedAfterScore - beforeScore)
      : 0;

  const bottomLine = pickBottomLine({
    scope: 'cloud',
    beforeScore,
    projectedAfterScore,
    counts,
    temp,
    unscoped: current.unscoped,
    incomplete: current.incomplete,
  });
  const pc = summarizeProsCons(metas);
  const labels = TEMPERATURE_LABELS[temp];

  const measuredDelta: MeasuredScoreDelta | undefined =
    params.baseline && beforeScore !== null
      ? {
          source: 'cloud',
          beforeScore: clampScore(params.baseline.score),
          afterScore: beforeScore,
          delta: beforeScore - clampScore(params.baseline.score),
          findingsBefore: params.baseline.findingsCount,
          findingsAfter: params.graph.findings.length,
        }
      : undefined;

  return {
    scope: 'cloud',
    beforeScore,
    projectedAfterScore,
    projectedGain,
    ...(measuredDelta ? { measuredDelta } : {}),
    overallTemperature: temp,
    temperatureLabelJa: labels.ja,
    temperatureLabelEn: labels.en,
    bottomLineJa: bottomLine.ja,
    bottomLineEn: bottomLine.en,
    prosSummaryJa:
      pc.prosJa.length > 0
        ? pc.prosJa
        : ['現行クラウド境界の安定運用と既存サービス疎通を維持できる。'],
    prosSummaryEn:
      pc.prosEn.length > 0
        ? pc.prosEn
        : ['Preserves current cloud boundary stability and live service connectivity.'],
    consSummaryJa:
      pc.consJa.length > 0
        ? pc.consJa
        : ['無理に設定変更すると疎通断・権限エラー等の運用事故を招く恐れがある。'],
    consSummaryEn:
      pc.consEn.length > 0
        ? pc.consEn
        : ['Unnecessary configuration churn risks connectivity outages or IAM denials.'],
    counts,
  };
}

export function computeUpdateHygieneScore(input: {
  osvVulnerableCount: number;
  tier1Count: number;
  tier2Count: number;
  unpinnedActionsCount: number;
  safeJunkCount: number;
}): number {
  const vulnPenalty = input.osvVulnerableCount * 20;
  const tier1Penalty = input.tier1Count * 6;
  const tier2Penalty = input.tier2Count * 3;
  const unpinnedPenalty = input.unpinnedActionsCount * 6;
  const junkPenalty = Math.min(10, input.safeJunkCount * 2);
  return clampScore(100 - vulnPenalty - tier1Penalty - tier2Penalty - unpinnedPenalty - junkPenalty);
}

export function buildUpdateDecisionBrief(input: {
  osvVulnerableCount: number;
  tier1Count: number;
  tier2Count: number;
  unpinnedActionsCount: number;
  safeJunkCount: number;
  reclaimableCachesCount: number;
  baseline?: { score: number; findingsCount: number };
}): { hygieneScore: number; decisionBrief: DecisionBrief } {
  const hygieneScore = computeUpdateHygieneScore(input);
  const projectedAfterScore = computeUpdateHygieneScore({
    osvVulnerableCount: 0,
    tier1Count: 0,
    tier2Count: 0,
    unpinnedActionsCount: 0,
    safeJunkCount: 0,
  });
  const projectedGain = Math.max(0, projectedAfterScore - hygieneScore);

  const counts = {
    mustFix: input.osvVulnerableCount,
    recommended: input.tier1Count + input.unpinnedActionsCount,
    optionalKeep: input.tier2Count + input.safeJunkCount + input.reclaimableCachesCount,
  };
  const temp = overallTempFromCounts(counts);
  const labels = TEMPERATURE_LABELS[temp];

  const prosJa: string[] = [];
  const prosEn: string[] = [];
  const consJa: string[] = [];
  const consEn: string[] = [];

  if (input.osvVulnerableCount > 0) {
    prosJa.push(`OSV既知脆弱性 ${input.osvVulnerableCount} 件を解消し、依存経由の侵害リスクを遮断できる。`);
    prosEn.push(`Resolves ${input.osvVulnerableCount} known OSV vulnerability(ies), closing supply-chain exposure.`);
    consJa.push('パッチ/マイナー更新でも lockfile 変更後の自動テスト・ビルド確認が必須。');
    consEn.push('Even patch/minor bumps require automated test and build verification after lockfile updates.');
  }
  if (input.tier1Count > 0 || input.unpinnedActionsCount > 0) {
    prosJa.push(`Tier 1 安全更新（${input.tier1Count} 件）・Actions 40桁SHA固定（${input.unpinnedActionsCount} 件）で再現性と防御力を向上できる。`);
    prosEn.push(`Tier 1 safe updates (${input.tier1Count}) and SHA-pinning Actions (${input.unpinnedActionsCount}) harden CI reproducibility.`);
    consJa.push('Actions の SHA 固定後は Dependabot/定期更新でのバージョン追従運用が必要。');
    consEn.push('SHA-pinned Actions need periodic bump hygiene (e.g. Dependabot or /update).');
  }
  if (input.tier2Count > 0) {
    prosJa.push(`Major 更新（${input.tier2Count} 件）は新機能・長期サポート延長が見込める。`);
    prosEn.push(`Major upgrades (${input.tier2Count}) bring new capabilities and extended LTS windows.`);
    consJa.push('破壊的変更・移行工数が大きいため、今すぐ困っていなければ見送っても問題ない。');
    consEn.push('Breaking changes require migration effort; deferring is fine if current version is supported.');
  }
  if (prosJa.length === 0) {
    prosJa.push('既知脆弱性も必須更新もゼロ。現行のロックファイル・CI再現性をそのまま維持できる。');
    prosEn.push('Zero known CVEs or urgent updates; keep the current lockfile and CI reproducibility intact.');
    consJa.push('無理なMajor更新・不要な再構築はビルド不安定化や回帰バグを招く恐れがある。');
    consEn.push('Forcing unnecessary Major bumps risks build instability and regressions.');
  }

  const bottomLine =
    temp === 'must-fix'
      ? {
          ja: `現在 ${hygieneScore}/100 点 → 改修後 ${projectedAfterScore}/100 点（+${projectedGain}点見込み）。OSV脆弱性 ${input.osvVulnerableCount} 件を最優先で解消してください。`,
          en: `Now ${hygieneScore}/100 → projected ${projectedAfterScore}/100 (+${projectedGain} pts). Remediate ${input.osvVulnerableCount} OSV CVE(s) first.`,
        }
      : temp === 'recommended'
        ? {
            ja: `現在 ${hygieneScore}/100 点 → 改修後 ${projectedAfterScore}/100 点（+${projectedGain}点見込み）。緊急CVEはゼロ。Tier 1・SHA固定（${input.tier1Count + input.unpinnedActionsCount} 件）を余裕のある時に進めるのが最適です。`,
            en: `Now ${hygieneScore}/100 → projected ${projectedAfterScore}/100 (+${projectedGain} pts). Zero urgent CVEs; apply Tier 1 / SHA pins (${input.tier1Count + input.unpinnedActionsCount}) when convenient.`,
          }
        : {
            ja: `現在 ${hygieneScore}/100 点 → 改修後 ${projectedAfterScore}/100 点（+${projectedGain}点見込み）。無理して改修する必要はなく、現状維持で十分健全です。`,
            en: `Now ${hygieneScore}/100 → projected ${projectedAfterScore}/100 (+${projectedGain} pts). No forced upgrades needed—current state is healthy.`,
          };

  const currentFindingsCount =
    input.osvVulnerableCount + input.tier1Count + input.tier2Count + input.unpinnedActionsCount;
  const measuredDelta: MeasuredScoreDelta | undefined = input.baseline
    ? {
        source: 'update',
        beforeScore: clampScore(input.baseline.score),
        afterScore: hygieneScore,
        delta: hygieneScore - clampScore(input.baseline.score),
        findingsBefore: input.baseline.findingsCount,
        findingsAfter: currentFindingsCount,
      }
    : undefined;

  return {
    hygieneScore,
    decisionBrief: {
      scope: 'update',
      beforeScore: hygieneScore,
      projectedAfterScore,
      projectedGain,
      ...(measuredDelta ? { measuredDelta } : {}),
      overallTemperature: temp,
      temperatureLabelJa: labels.ja,
      temperatureLabelEn: labels.en,
      bottomLineJa: bottomLine.ja,
      bottomLineEn: bottomLine.en,
      prosSummaryJa: prosJa.slice(0, 3),
      prosSummaryEn: prosEn.slice(0, 3),
      consSummaryJa: consJa.slice(0, 3),
      consSummaryEn: consEn.slice(0, 3),
      counts,
    },
  };
}

/**
 * Parses a previously saved JSON report from:
 * - `longinus --audit --format json` (`overallDefenseScore`, `findings`)
 * - `atlas-sovereign audit --format json` (`decisionBrief.beforeScore` or `findings`)
 * - `atlas-sovereign update --format json` (`hygieneScore`, `osvAudit`, `optimalActions`, `githubActions`)
 */
export function parseBaselineScoreData(raw: unknown): { score: number; findingsCount: number } | undefined {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;

  if (typeof obj['overallDefenseScore'] === 'number' && Number.isFinite(obj['overallDefenseScore'])) {
    const findingsCount = Array.isArray(obj['findings']) ? obj['findings'].length : 0;
    return { score: clampScore(obj['overallDefenseScore']), findingsCount };
  }

  if (typeof obj['hygieneScore'] === 'number' && Number.isFinite(obj['hygieneScore'])) {
    const osv = obj['osvAudit'] as Record<string, unknown> | undefined;
    const vulnCount = typeof osv?.['vulnerablePackageCount'] === 'number' ? osv['vulnerablePackageCount'] : 0;
    const actionsCount = Array.isArray(obj['optimalActions']) ? obj['optimalActions'].length : 0;
    const gh = obj['githubActions'] as Record<string, unknown> | undefined;
    const unpinnedCount = Array.isArray(gh?.['unpinnedReferences']) ? gh['unpinnedReferences'].length : 0;
    return { score: clampScore(obj['hygieneScore']), findingsCount: vulnCount + actionsCount + unpinnedCount };
  }

  const db = obj['decisionBrief'] as Record<string, unknown> | undefined;
  if (typeof db?.['beforeScore'] === 'number' && Number.isFinite(db['beforeScore'])) {
    const findingsCount = Array.isArray(obj['findings']) ? obj['findings'].length : 0;
    return { score: clampScore(db['beforeScore']), findingsCount };
  }

  if (Array.isArray(obj['findings'])) {
    const findings = obj['findings'] as Array<Record<string, unknown>>;
    const penalty = findings.reduce((sum, f) => {
      const sev = String(f?.['severity'] ?? '').toLowerCase();
      return sum + (sev === 'blocker' || sev === 'critical' ? 35 : sev === 'high' ? 18 : sev === 'medium' ? 8 : sev === 'low' ? 3 : 0);
    }, 0);
    return { score: clampScore(100 - Math.min(100, penalty / 5)), findingsCount: findings.length };
  }

  return undefined;
}
