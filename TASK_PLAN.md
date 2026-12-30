# Longinus — Defensive Posture & Architectural Threat Modeling Platform

## Architecture / Overview

Longinus は、ローカルリポジトリのソースコードおよびインフラ設定を**完全読み取り専用・非破壊**で静的解析し、`@google/genai`（Interactions API Structured Output）と決定論的ルールエンジンを組み合わせて「どの信頼境界が・どの脅威カテゴリ（STRIDE / OWASP ASVS / CWE）に対して構造的に脆いか」を可視化し、**具体的な防御パッチ・ハードニング設定（CSP / WAF / Firestore Rules / IAM / 入力検証）**を提示する予防・防御特化型 Web ダッシュボードである。

```
[Local Repository (Read-Only)]
        │  AT_FDCWD 単一要素 O_NOFOLLOW 検証・親ディレクトリ競合遮断・逐次 opendir 予算上限
        ▼
[1. Multi-Stack Static Scanner (src/scanner.ts, src/rules.ts)]
   ├─ TypeScript / Next.js / Node.js (DOM XSS sinks, CORS, CSP, Cookie, Exec)
   ├─ Flutter / Dart + Firebase (firestore.rules, storage.rules, Cleartext, Functions)
   ├─ Python / Go / Cloud Run (Dockerfile root/ENV, IAM allUsers, shell=True, TLS)
   └─ Generic Supply-Chain & Secrets (Secret 検出・Lockfile・GitHub Actions)
        │
        ▼
[2. Lexical Multiline Secret Redactor & Zero-Snippet Digest (src/redactor.ts)]
   └─ 引用符付きキー・複数行 .env/テンプレート・PEM・YAML をローカルで即時マスクし、外部送信はコード抜粋ゼロの構造テレメトリに限定
        │
        ▼
[3. Closed-Catalog Architectural Threat Modeler (src/geminiAnalyzer.ts)]
   ├─ Live Mode: `@google/genai` Interactions API (`store: false`, 閉世界 Enum カタログ JSON Schema `response_format`)
   │    Models: `gemini-4-argon` (`thinking_level: 'high'` 深層分析・調査) / `gemini-3.8-flash` (`thinking_level: 'low' | 'medium' | 'high'` 自動最適判定)
   └─ Deterministic Mode: API キー未設定時・0トークン指定時も完全動作する STRIDE 構造推論
        │
        ▼
[4. Loopback Hardened Web Server & Quiet Luxury UI (src/server.ts, public/*)]
   └─ `127.0.0.1` 限定バインド・リクエスト毎 CSP Nonce・Trusted Types・Fetch Metadata 保護
```

### Hard Invariants

1. **防御・予防専守（Defensive-Only Invariant）**: 攻撃ペイロード、エクスプロイトコード、インジェクション文字列、PoC クラッシュ入力、認証バイパススクリプト、能動的ネットワーク走査を一切生成・実行しない。出力は「欠陥箇所・根本原因・STRIDE/CWE 分類・防御パッチ」に厳格限定する。
2. **対象リポジトリ完全非変更（Read-Only Target Invariant）**: 監査対象ディレクトリに対して書込み・削除・コード実行（`child_process` 等での対象スクリプト実行）を一切行わない。
3. **ゼロ機密漏洩（Zero Secret Exfiltration Invariant）**: 検出された API キー・秘密鍵・トークンはローカルメモリ上で `[REDACTED]` に置換し、UI 生表示および Gemini API 送信ペイロードから完全に除去する。Gemini API 呼び出しは常に `store: false` を指定する。
4. **ローカル専用セキュアバインド（Loopback & Web Security Invariant）**: Web サーバーは `127.0.0.1` のみにバインドし、Per-request CSP Nonce、`require-trusted-types-for 'script'`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Sec-Fetch-Site` 検証を強制する。クライアント JS で `innerHTML` を一切使用しない。
5. **最新 Gemini SDK 準拠**: `@google/genai` (`>=2.29.1`) の `ai.interactions.create` + `response_format: { type: "text", mime_type: "application/json", schema }` と `zod` 検証のみを使用し、旧 SDK や廃止済みモデル ID を一切含めない。

### Non-Goals（やらないこと）

- 能動的なペネトレーションテスト、ポートスキャン、ファジング、実際の HTTP 攻撃リクエスト送信。
- バイナリ逆コンパイル・ディスアセンブルによる脆弱性探索。
- 外部ネットワーク公開（`0.0.0.0` バインド）やクラウドへの自動デプロイ・`git commit`・`git push`。
- 不要なサブフォルダ乱造やプロジェクト外へのファイル生成。

---

## Task List

- [x] **Task-1: プロジェクト基盤・型契約・機密リダクション実装**
  - 対象ファイル: `package.json`, `tsconfig.json`, `.gitignore`, `src/types.ts`, `src/redactor.ts`
  - 内容: Node.js 22 + TypeScript + `@google/genai` + `zod` の最小構成を定義し、4スタック共通の脅威モデル型（STRIDE・Finding・TrustBoundary・DefensivePatch）とローカル機密マスク器を実装する。
  - やらないこと: 重厚なフロントエンドバンドラ（Webpack/Next 等）の導入や過剰な依存追加。
- [x] **Task-2: 4スタック横断・決定論的静的解析エンジン実装**
  - 対象ファイル: `src/rules.ts`, `src/scanner.ts`
  - 内容: TS/Next.js/Node.js、Flutter/Dart+Firebase、Python/Go/Cloud Run、汎用サプライチェーン/Secret の静的監査ルール群、安全なパス正規化・シンボリックリンク防御付きファイル走査器、信頼境界（Trust Boundary）自動抽出を実装する。
  - やらないこと: 監査対象コードの動的実行、攻撃ペイロード生成。
- [x] **Task-3: Gemini Interactions API 構造化脅威モデリングエンジン実装**
  - 対象ファイル: `src/geminiAnalyzer.ts`
  - 内容: `@google/genai` の `interactions.create`（`store: false`, JSON Schema 構造化出力）を用いたトークン節約型アーキテクチャ脅威分析（`gemini-3.8-flash` / `gemini-4-argon` 切替対応）と、API キー未設定時の決定論的 STRIDE フォールバック分析、および防御出力ガードレール検証を実装する。
  - やらないこと: 未マスクの生コード全文送信、廃止済み `generateContent` / 旧モデル名の使用。
- [x] **Task-4: ハードニング済みローカル Web サーバー & Quiet Luxury ダッシュボード実装**
  - 対象ファイル: `src/server.ts`, `src/cli.ts`, `public/styles.css`, `public/app.js`
  - 内容: `127.0.0.1` バインド・CSP Nonce・Trusted Types・Fetch Metadata 保護を備えた HTTP サーバーと、LVMH カラーパレット（`#0284c7`, `#059669`, `#e11d48`）・細字タイポグラフィ・STRIDE マトリクス・SVG 信頼境界マップ・コンテナクエリ対応レスポンシブ比較表・`<dialog closedby="any">` 防御パッチ詳細モーダル・Markdown レポート出力を実装する。
  - やらないこと: `innerHTML` の使用、外部 CDN フォント/スクリプト読込（完全ローカル自己完結でゼロ外部通信リークを実現）。
- [x] **Task-5: 決定論的ユニットテスト・ベンチマーク Fixture・Pixel Visual Gate 検証**
  - 対象ファイル: `test/scanner.test.ts`, `test/fixtures/sample-polyglot-app/*`, `.agents/pixel-visual-gate.json`
  - 内容: 4スタックの脆弱な設定例（安全なダミー設定のみ）を含む検証用 Fixture、機密マスク・パストラバーサル拒否・CSP/ヘッダ検証・Gemini スキーマ検証のユニットテスト、およびモバイル/デスクトップ両画面の Pixel Visual Gate 検証を実施する。
  - やらないこと: 実在の認証情報や攻撃スクリプトのテストデータ化。
- [x] **Task-6: 実プロダクト横断監査に基づく機密マスク精度強化 & 深層静的防御ルール拡張**
  - 対象ファイル: `src/redactor.ts`, `src/rules.ts`, `src/scanner.ts`
  - 内容: 実リポジトリ走査で判明した生成成果物ディレクトリ（`out`, `.build`, `DerivedData` 等）・バイナリアセット除外最適化と、Python 変数識別子 / HTML `type="password"` / 環境変数ルックアップ呼び出しの誤検知排除、および SQL Injection（`CWE-89`）・SSRF/Open Redirect（`CWE-918`）・脆弱乱数/ハッシュ（`CWE-338`/`CWE-328`）・GitHub Actions Script Injection（`CWE-78`）・署名鍵バイナリ混入（`CWE-522`）の予防ルール追加を行う。
  - やらないこと: 既存の多行機密マスク不変条件や `AT_FDCWD` シンボリックリンク遮断の弱体化。
- [x] **Task-7: OASIS SARIF 2.1.0 出力 & CI 閾値ゲート（`--sarif` / `--fail-on` / `--portfolio`）実装**
  - 対象ファイル: `src/sarif.ts`, `src/cli.ts`, `src/types.ts`
  - 内容: GitHub Code Scanning / IDE 互換の決定論的 SARIF 2.1.0 エクスポータ（スニペット二重マスク保証）、深刻度閾値に応じた CI 終了コード制御（`--fail-on critical|high|medium|low` → 検出時 exit `2`）、および CLI ポートフォリオ一括読取専用監査モードを実装する。
  - やらないこと: 外部通信を伴うテレメトリ送信や監査対象リポジトリへのファイル書込み。
- [x] **Task-8: ローカル全プロダクト横断・防御姿勢一覧比較マトリクス & 前回比スコア推移 UI 実装**
  - 対象ファイル: `src/server.ts`, `public/app.js`, `public/styles.css`, `test/scanner.test.ts`
  - 内容: サーバー起動時に固定された親ワークスペース直下リポジトリを完全読取専用・0トークンで一括診断する `/api/portfolio`（`Host` + `Origin` + `Sec-Fetch-Site` + `X-Longinus-Csrf` 保護・コード抜粋ゼロ）と、LVMH Quiet Luxury コンテナクエリ対応比較表・1クリック詳細ドリルダウン・SARIF ダウンロード・再監査時の前回比スコアデルタ表示、および回帰テスト一式を実装する。
  - やらないこと: 任意親ディレクトリの外部指定受付（ディレクトリ列挙オラクル化防止）や `innerHTML` の使用。
- [x] **Task-9: 公式最新 GCP/Firebase/Gemini API 仕様整合・CISO コンサル設計書高度化・高速化最適化**
  - 対象ファイル: `src/shield/geminiAnalyzer.ts`, `src/shield/redactor.ts`, `src/shield/rules.ts`, `src/shield/scanner.ts`, `src/shield/sarif.ts`, `src/shield/cli.ts`, `src/graph/gcp-iam-parser.ts`, `src/graph/audit-log-parser.ts`, `src/graph/attack-graph.ts`, `src/report/remediation.ts`, `src/report/formatter.ts`, `test/scanner.test.ts`, `test/graph.test.ts`, `test/cli.test.ts`
  - 内容: Gemini Interactions API (`Api-Revision: 2026-05-20` の `steps` 配列) 正式対応、`redactor.ts` 高速プリフィルタ最適化、2026 公式 Google Cloud L0 ルール 7 種（Model Armor・VPC-SC・Org Policy・Binary Authorization・UBLA/PAP・Vertex Endpoint・静的SA鍵）・Data Connect `@auth` 検出（`LNG-FB-006`）・監査ログ拡張、自己診断 Blueprint 改善、および公式2026リファレンスアーキテクチャ設計書拡張を実施する。
  - やらないこと: 外部 npm 依存追加、`test/fixtures` の破壊的変更、無承認の `git commit` / `push`。
- [x] **Task-10: ダッシュボード×コンサル設計書統合・GCP CIS/SCC 境界拡張・Mermaid トポロジー図・Visual Gate 検証**
  - 対象ファイル: `src/graph/gcp-iam-parser.ts`, `src/report/remediation.ts`, `src/report/formatter.ts`, `src/shield/cli.ts`, `src/shield/types.ts`, `src/shield/geminiAnalyzer.ts`, `src/shield/rules.ts`, `src/shield/server.ts`, `public/app.js`, `public/styles.css`, `test/graph.test.ts`, `test/cli.test.ts`, `test/scanner.test.ts`
  - 内容: L0 コンサル成熟度・攻撃経路・WBS ROI・`LNG-CRAFT` の Web ダッシュボード統合と Zero-Trust `/api/blueprint` 実装、GCP ファイアウォール/VM/KMS 90日ローテーション/Cloud Run 平文シークレット/WORM監査バケット/Cloud Armor WAF/SQL SSL_NOT_ENFORCED 追加、Mermaid `flowchart LR` トポロジー図生成、JS Import 高速ガード、および `pixel-visual-gate` 全通過を実施する。
  - やらないこと: `innerHTML` の使用、外部 npm 依存の追加、無承認の `git commit` / `push`。
- [x] **Task-11: 全出力常時 coverageLedger 開示・10エコシステム OSV (Maven/NuGet)・Shell SAST (LNG-SH-001)・ロックファイル＆Ruby 精度強化 (v0.11.0)**
  - 対象ファイル: `TASK_PLAN.md`, `src/shield/coverage-ledger.ts`, `src/shield/scanner.ts`, `src/shield/rules.ts`, `src/shield/types.ts`, `src/shield/geminiAnalyzer.ts`, `src/shield/sarif.ts`, `src/shield/update-preflight.ts`, `src/shield/tech-catalog.ts`, `src/types.ts`, `src/cli.ts`, `src/report/sarif.ts`, `src/report/formatter.ts`, `public/app.js`, `README.md`, `test/scanner.test.ts`, `test/cli.test.ts`, `test/phase2.test.ts`
  - 内容: `coverage-ledger.ts` へ未監査領域判定を一元化して全 CLI（`longinus` / `atlas-sovereign`）・両 SARIF・Blueprint・プロンプト・ローカル UI へ常時表示（`unclassified` 分類含む）、`.sql` スキャン盲点の解消、Maven（`pom.xml` / `build.gradle` / `gradle.lockfile`）＆ NuGet（`*.csproj` / `packages.lock.json`）対応による 10 エコシステム OSV 拡大、`pnpm-lock.yaml` v5 ＆ Yarn Berry ワークスペース除外、Shell SAST（`LNG-SH-001`）、Ruby `YAML.load` 誤検知是正、中立 AWS モノグラム＋6種 Simple Icons (CC0) 追加を実施する。
  - やらないこと: `--fail-on-gap` オプション、外部 npm 依存の追加、サイト側リポジトリの編集、無承認の `git commit` / `push`。
- [x] **Task-12: 4クライアント /longinus 永続原子的インストーラ (--install)・/tmp 再起動消失防止・自己修復ブートストラップ・20言語ゼロノイズ Yes/No オンボーディング (v0.11.1)**
  - 対象ファイル: `package.json`, `TASK_PLAN.md`, `src/report/sarif.ts`, `src/shield/sarif.ts`, `src/shield/update-preflight.ts`, `src/cli.ts`, `src/report/formatter.ts`, `src/shield/cli.ts`, `src/shield/server.ts`, `README.md`, `test/phase2.test.ts`, `test/cli.test.ts`
  - 内容: Cursor 正規グローバルパス（`~/.cursor/commands/longinus.md`）への是正、`skill --client agy|claude|gemini|cursor|all [--install] [--format text|json]` による `/tmp` 一時クローンからの `~/.longinus/atlas-longinus`（`0o700`）永続化＆シンボリックリンク拒否・原子的 `0o600` 書込み、フック無効自己修復ブートストラップ、未常駐時のみ Blueprint/Update 末尾に1回だけ出す20言語 `Yes / No` オンボーディング導線、および隔離 `HOME` 回帰テストを追加する。
  - やらないこと: 監査対象 repo への書込み、`--install` 未指定時のファイル生成、外部 npm 依存の追加、サイト側リポジトリの編集、無承認の `git commit` / `push`。
- [x] **Task-13: 100点満点スコア（改修前→後）・「つまり何が言いたいか」簡潔提言・メリット／デメリット・必要性温度感トリアージ (v0.12.0)**
  - 対象ファイル: `package.json`, `src/shield/decision-advisor.ts`, `src/shield/types.ts`, `src/shield/scanner.ts`, `src/shield/geminiAnalyzer.ts`, `src/shield/update-preflight.ts`, `src/report/formatter.ts`, `src/report/sarif.ts`, `src/shield/sarif.ts`, `src/cli.ts`, `src/shield/cli.ts`, `src/shield/server.ts`, `public/styles.css`, `public/app.js`, `test/decision-advisor.test.ts`, `test/phase2.test.ts`, `test/cli.test.ts`, `test/scanner.test.ts`, `TASK_PLAN.md`, `README.md`
  - 内容: 純粋型依存リーフ `decision-advisor.ts` による10ドメインのメリット／デメリット・温度感（`must-fix` / `recommended` / `optional-keep`）・100点満点前後予測＆実測 `--baseline` デルタ・簡潔結論（`つまり何が言いたいか`）を全 CLI・Blueprint・Update・プロンプト・Web UI（Trusted Types 準拠・ゼロ `innerHTML`・ゼロ inline `style`）へ統合し、`#tech-stat-osv-val` を `10` に更新する。
  - やらないこと: 外部 npm 依存の追加、`test/phase2.test.ts` の `scan/unsafe-path` 互換破壊、無承認の `git commit` / `push` / release。
- [x] **Task-14: 4段階温度感 (`unevaluated` 新設)・オフライン `/update` 偽安全排除＆予測点整合・Cloud×Code 統合ブリーフ・スコープ厳格 `--baseline` 検証・プロンプト行別温度感・Web UI `/update` 反映 (v0.12.1)**
  - 対象ファイル: `package.json`, `src/shield/decision-advisor.ts`, `src/shield/types.ts`, `src/shield/geminiAnalyzer.ts`, `src/shield/update-preflight.ts`, `src/report/formatter.ts`, `src/report/sarif.ts`, `src/shield/sarif.ts`, `src/cli.ts`, `src/shield/cli.ts`, `public/app.js`, `test/decision-advisor.test.ts`, `test/cli.test.ts`, `TASK_PLAN.md`, `README.md`
  - 内容: 未評価（UNSCOPED / INCOMPLETE）・オフライン OSV 未照合時の偽 `🟢` を `⚪ unevaluated` へ分離（コード専業 repo の `longinus --audit` 誘導付き）、`/update` の `optional-keep` 予測スコア自己矛盾解消、統合 Blueprint 1章の Cloud×Code 厳格温度感マージ＆9章デルタ出力、`parseScopedBaseline` による異種/不正 `--baseline` Fail-Closed 遮断、修正プロンプト各指摘行への温度感タグ付与、Web UI `/update` パネル反映および `--help` / `/longinus` / `README.md` 整備を実施する。
  - やらないこと: 外部 npm 依存の追加、SARIF 独自プロパティ肥大化、無承認の `git commit` / `push` / release。
- [x] **Task-15: 実プロダクト検証に基づく 3 ルール（`LNG-FB-004` / `LNG-SEC-001` / `LNG-RS-001`）外科的誤検知ゼロ化＆100% True Positive 維持 (v0.12.2)**
  - 対象ファイル: `package.json`, `src/shield/rules.ts`, `src/shield/redactor.ts`, `src/report/sarif.ts`, `src/shield/sarif.ts`, `src/shield/update-preflight.ts`, `test/scanner.test.ts`, `test/cli.test.ts`, `TASK_PLAN.md`, `README.md`
  - 内容: Dart SPKI ピン留め時の Fail-Closed `badCertificateCallback => false` / `{ return false; }` 除外（`LNG-FB-004`）、UserInfo・機密クエリを含まない純粋 `https://` API エンドポイント URL 変数のマスク除外（`LNG-SEC-001`）、`@generated` ヘッダ付き `frb_generated.rs` / `*[._]generated.rs` の `unsafe {` SAFETY 註釈サブチェック除外（`LNG-RS-001`：コマンド注入・TLS無効化等の重大検査は維持）および TP/FP 単体回帰テストを実装する。
  - やらないこと: True Positive 検出感度の低下、外部 npm 依存の追加、他リポジトリへの書込み。

---

## Acceptance Criteria

以下の全コマンドが終了コード `0` で通過すること：

1. 型検査・ビルド検証: `pnpm run build`
2. ユニット＆セキュリティ不変条件テスト（Node 標準テストランナー）: `pnpm test`
3. Pixel Visual Gate ツール自己診断 & デスクトップ/モバイル UI 検証:
   - `node ~/.gemini/config/scripts/pixel-visual-gate.mjs --self-test`
   - サーバー起動状態で `node ~/.gemini/config/scripts/pixel-visual-gate.mjs --config .agents/pixel-visual-gate.json --base-url http://127.0.0.1:4310`
