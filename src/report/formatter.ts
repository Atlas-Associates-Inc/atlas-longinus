import type { ConsultingAudience, DualProverVerdict, GraphResult, Remediation, ReportLanguage, Severity } from '../types.ts';
import type { AuditReport, ConsultingPostureSummary } from '../shield/types.ts';
import type { CoverageGapLedger } from '../shield/coverage-ledger.ts';
import {
  buildCloudDecisionBrief,
  classifyFindingDecision,
  mergeCloudAndShieldDecisionBriefs,
  type DecisionBrief,
} from '../shield/decision-advisor.ts';
import {
  buildLonginusOnboardingPrompt,
  type UpdatePreflightReport,
} from '../shield/update-preflight.ts';
import {
  executeZeroDiskMemoryAttestation,
  verifyDestructionCertificate,
} from '../airlock/destruction-certificate.ts';
import { redactSecrets } from '../airlock/sanitizer.ts';

export interface BlueprintFormatOptions {
  shieldReport?: AuditReport;
  updateReport?: UpdatePreflightReport;
  coverageLedger?: CoverageGapLedger;
  decisionBrief?: DecisionBrief;
  baselineScore?: { score: number; findingsCount: number };
  homeDir?: string;
  includeOnboardingFooter?: boolean;
}

export interface ConsultingWorkItem {
  id: 'wbs-1-docs' | 'wbs-2-cloud-iac' | 'wbs-3-code-shield' | 'wbs-4-craft' | 'wbs-5-patch-prover' | 'wbs-6-compliance';
  titleJa: string;
  titleEn: string;
  basisJa: string;
  basisEn: string;
  roleJa: string;
  roleEn: string;
  hours: number;
  hourlyRateJpy: number;
  hourlyRateUsd: number;
  subtotalJpy: number;
  subtotalUsd: number;
}

export interface ConsultingWbsEstimate {
  items: ConsultingWorkItem[];
  totalHours: number;
  totalJpy: number;
  totalUsd: number;
}

export const severityRank: Record<Severity, number> = { blocker: 0, high: 1, medium: 2, low: 3, info: 4 };

export function meetsThreshold(graph: GraphResult, threshold: Severity): boolean {
  return [...graph.findings, ...graph.paths].some(item => severityRank[item.severity] <= severityRank[threshold]);
}

// Terminal control sequences and bidirectional controls cannot change the apparent report.
export function displayText(text: string): string {
  return redactSecrets(text).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, ' ');
}

const RULE_TITLE_JA: Record<string, string> = {
  'firebase/public-read': '無条件の公開読み取りルール',
  'firebase/public-write': '無条件の公開書き込みルール',
  'firebase/recursive-wildcard': '再帰ワイルドカードによる公開データ露出',
  'firebase/privilege-fields': 'ユーザードキュメント書き込みのフィールド許可リスト欠如',
  'gcp/public-service': '公開IAM権限付与 (allUsers / allAuthenticatedUsers)',
  'gcp/public-ingress': '外部インターネットIngressの有効化',
  'iam/default-service-account': '既定サービスアカウントへの強力なロール付与',
  'iam/privilege-escalation': 'IAM権限昇格・なりすまし可能なロール付与',
  'wif/unpinned-provider': 'GitHub Actions WIFプロバイダーのリポジトリ制約欠如',
  'gke/node-identity-exposure': 'GKEノードの既定SA利用・Workload Identity未設定',
  'sql/public-authorized-network': 'Cloud SQLの全公開ネットワーク許可 (0.0.0.0/0)',
  'sql/unencrypted-public-ip': 'Cloud SQL公開IPv4のSSL/TLS必須化欠如',
  'sql/missing-resilience-guardrails': 'Cloud SQLの削除保護・自動バックアップ未設定',
  'vertex/public-workbench-exposure': 'Vertex AI Workbenchの公開IP露出',
  'bigquery/public-dataset-exposure': 'BigQueryデータセットの公開共有設定',
  'finops/unbounded-serverless-scaling': 'サーバーレスの最大インスタンス上限 (max_instance_count) 未設定',
  'gov/data-residency-violation': 'ガバメントクラウド・国内データ主権違反（国外・マルチリージョン配置）',
  'sre/single-zone-database': 'Cloud SQL単一ゾーン (ZONAL) 構成による災害時SPOFリスク',
  'finops/storage-missing-lifecycle': 'Cloud Storageライフサイクル管理 (lifecycle_rule) 未設定',
  'data/missing-cmek-encryption': '顧客管理暗号鍵 (CMEK / Cloud KMS) 未設定',
  'cicd/unpinned-workflow-action': 'GitHub Actionsの未固定ブランチ参照・過剰権限 (write-all)',
  'audit/logging-tampering': 'Cloud Audit Logs: ログシンク改ざん・監査設定の無効化',
  'audit/iam-persistence': 'Cloud Audit Logs: 永続化・特権IAM変更の検出',
  'audit/impersonation-chain': 'Cloud Audit Logs: サービスアカウントなりすまし・トークン発行チェーン',
  'audit/sensitive-data-access': 'Cloud Audit Logs: 機密データ・シークレットへの不審アクセス',
  'scc/active-finding': 'Security Command Center (SCC) アクティブ検出事項',
  'aws/public-s3-bucket': 'AWS S3バケットの公開ACL・パブリックアクセスブロック無効化',
  'aws/public-rds-instance': 'AWS RDSデータベースのインターネット公開設定 (publicly_accessible = true)',
  'aws/unpinned-github-oidc': 'AWS IAMロールのGitHub OIDCリポジトリ制約 (sub) 欠如',
  'azure/public-storage-blob': 'Azure Storage Accountの匿名パブリックBlobアクセス許可',
  'azure/public-database-network': 'Azure Databaseサーバーのパブリックネットワークアクセス有効化',
  'iam/static-service-account-key': 'Terraform管理の静的サービスアカウント鍵（JSON鍵）作成',
  'orgpolicy/guardrail-disabled': 'Google Cloud Organization Policy セキュリティガードレール無効化',
  'storage/public-access-guardrail-disabled': 'Cloud Storage 均一アクセス制御 (UBLA) / 公開防止ガード無効化',
  'vertex/public-ai-endpoint': 'Vertex AI / Vector Search エンドポイントのパブリック公開',
  'vertex/model-armor-disabled': 'Google Cloud Model Armor プロンプト防御フィルタ無効化',
  'vpcsc/permissive-perimeter': 'VPC Service Controls (VPC-SC) 境界の広域バイパス／空制限',
  'supplychain/binary-authorization-disabled': 'Binary Authorization コンテナ署名検証のバイパス設定',
  'compute/open-firewall-ingress': 'VPCファイアウォール管理・DBポート等の全インターネット公開 (0.0.0.0/0)',
  'compute/exposed-vm-instance': 'Compute Engine VM のShielded制御無効化・シリアルポート開放・過剰権限SA',
  'kms/missing-key-rotation': 'Cloud KMS 対称暗号鍵の90日以内自動ローテーション未設定 (KMS_KEY_NOT_ROTATED)',
  'run/plaintext-secret-env': 'Cloud Run / Functions 環境変数への平文シークレット直書き',
  'logging/unlocked-audit-bucket': 'Cloud Logging 監査ログバケットの WORM ロック無効化 (locked = false)',
  'network/missing-cloud-armor-waf': '外部 Load Balancer Backend の Cloud Armor WAF / IAP 未接続',
};

const RULE_MESSAGE_JA: Record<string, string> = {
  'firebase/public-read': '認証や条件なしでデータの読み取りが許可されています。最小権限の認証条件を追加してください。',
  'firebase/public-write': '認証や条件なしでデータの書き込み・改ざんが許可されています。最小権限の認証条件を追加してください。',
  'firebase/recursive-wildcard': '再帰ワイルドカード {document=**} により配下のサブコレクションまで公開読み取りが波及しています。',
  'firebase/privilege-fields': '書き込みルールに request.resource.data.keys().hasOnly([...]) によるフィールド制限がなく、権限属性の書き換えリスクがあります。',
  'gcp/public-service': 'allUsers または allAuthenticatedUsers に公開呼び出し権限が付与されています。',
  'gcp/public-ingress': '外部Ingressが有効です。認証ポリシーを別途確認してください。',
  'iam/default-service-account': 'Compute Engine / App Engine / Cloud Build の既定サービスアカウントに過剰な権限が付与されています。専用SAへ分離してください。',
  'iam/privilege-escalation': 'サービスアカウントのなりすましやIAMポリシー変更により権限昇格が可能なロールが付与されています。',
  'wif/unpinned-provider': 'Workload Identity Pool Provider に attribute.repository の固定条件がなく、外部リポジトリから認証されるリスクがあります。',
  'gke/node-identity-exposure': 'GKEクラスタまたはノードプールが既定SAまたは広範な cloud-platform スコープを使用しており、Workload Identity が未設定です。',
  'sql/public-authorized-network': 'Cloud SQL の承認済みネットワークに 0.0.0.0/0 が含まれており、全インターネットから接続可能です。',
  'sql/unencrypted-public-ip': 'Cloud SQL で公開IPv4が有効ですが、SSL/TLS通信の強制 (require_ssl / ENCRYPTED_ONLY) が設定されていません。',
  'sql/missing-resilience-guardrails': 'Cloud SQL で削除保護 (deletion_protection = true) または自動バックアップが有効化されていません。',
  'vertex/public-workbench-exposure': 'Vertex AI Workbench / Notebook インスタンスで公開IPの無効化 (disable_public_ip = true) が設定されていません。',
  'bigquery/public-dataset-exposure': 'BigQuery データセットが allUsers または allAuthenticatedUsers に公開されています。',
  'finops/unbounded-serverless-scaling': 'Cloud Run / Cloud Functions に正の max_instance_count 上限がなく、課金爆発 (Denial-of-Wallet) のリスクがあります。',
  'gov/data-residency-violation': 'データ基盤が日本国内リージョン（asia-northeast1 東京 / asia-northeast2 大阪）以外の国外またはマルチリージョンに配置されています。',
  'sre/single-zone-database': 'Cloud SQL / AWS RDS が単一ゾーン (ZONAL / multi_az = false) 構成のため、ゾーン障害や広域災害時に自動フェイルオーバーできません。マルチゾーン高可用性構成を推奨します。',
  'finops/storage-missing-lifecycle': 'バケットに lifecycle_rule が未設定のため、不要オブジェクトの蓄積による毎月のストレージ費用肥大化リスクがあります。',
  'data/missing-cmek-encryption': 'Cloud KMS の顧客管理暗号鍵 (default_kms_key_name) が未設定です。機密データ主権のためCMEK設定を推奨します。',
  'cicd/unpinned-workflow-action': 'GitHub Actions で可変ブランチ参照 (@main/@master) または permissions: write-all が使われており、CIサプライチェーン侵害リスクがあります。',
  'aws/public-s3-bucket': 'AWS S3 バケットで公開ACL (public-read / public-read-write) または block_public_acls = false が設定されており、バケット内オブジェクトが外部露出しています。',
  'aws/public-rds-instance': 'AWS RDS インスタンスで publicly_accessible = true が設定されており、VPC外部からデータベースエンドポイントへ到達可能です。',
  'aws/unpinned-github-oidc': 'AWS IAM ロールの assume_role_policy で token.actions.githubusercontent.com:sub によるリポジトリ固定条件が欠如しています。',
  'azure/public-storage-blob': 'Azure Storage Account で allow_nested_items_to_be_public = true が有効化されており、匿名アクセスによるBlob列挙・漏洩リスクがあります。',
  'azure/public-database-network': 'Azure Database サーバーで public_network_access_enabled = true が有効化されており、パブリックネットワークから到達可能です。',
  'iam/static-service-account-key': 'google_service_account_key により長寿命秘密鍵が Terraform State に永続化されます。Workload Identity Federation へ移行してください。',
  'orgpolicy/guardrail-disabled': '鍵発行禁止・UBLA・公開SQL禁止などの重要な Organization Policy 制約が明示的に無効化されています。',
  'storage/public-access-guardrail-disabled': 'uniform_bucket_level_access = false または public_access_prevention = "inherited" によりレガシーACLや誤公開リスクが残存しています。',
  'vertex/public-ai-endpoint': 'Vertex AI Endpoint / Vector Search Index Endpoint が公開インターネットに露出しています。Private Service Connect + VPC-SC 内へ隔離してください。',
  'vertex/model-armor-disabled': 'Model Armor テンプレートの防御フィルタが DISABLED、またはプロンプトインジェクション検知が欠落しています。',
  'vpcsc/permissive-perimeter': 'VPC Service Controls 境界で restricted_services が空、または ANY_IDENTITY + ワイルドカード "*" によりデータ持ち出し遮断が機能していません。',
  'supplychain/binary-authorization-disabled': 'Binary Authorization が ALWAYS_ALLOW または DISABLED に設定されており、未署名コンテナの本番デプロイを阻止できません。',
  'compute/open-firewall-ingress': 'VPCファイアウォールの source_ranges に 0.0.0.0/0 または ::/0 が指定され、SSH/RDP/DBポートまたは全プロトコルが外部公開されています。',
  'compute/exposed-vm-instance': 'Compute Engine VM で既定SA + cloud-platform スコープ利用、シリアルポート有効化、または Shielded VM 保護の無効化が検出されました。',
  'kms/missing-key-rotation': 'Cloud KMS 対称暗号鍵 (ENCRYPT_DECRYPT) に 90日以内 (<= 7776000s) の自動ローテーション周期が設定されていません。',
  'run/plaintext-secret-env': 'Cloud Run / Functions の環境変数に SECRET / KEY / PASSWORD 等が Secret Manager 参照ではなく平文リテラルで定義されています。',
  'logging/unlocked-audit-bucket': 'Cloud Logging の監査ログバケットで locked = false が明示されており、改ざん・保持期間短縮による証跡隠滅が可能です。',
  'network/missing-cloud-armor-waf': '外部公開 Load Balancer の Backend Service に Cloud Armor WAF (security_policy) または IAP が関連付けられていません。',
};

const RULE_DEEP_RATIONALE_JA: Record<string, string> = {
  'firebase/public-read': '【背景・攻撃メカニズム】プロジェクトIDと公開Web API Keyはクライアントバンドルから誰でも取得可能なため、未認証の `allow read: if true` が残存すると、REST API / SDK 経由でコレクション全件のバルク抽出（スクレイピング・個人情報漏洩）が数秒で成立します。【最新知見による根治策】公開カタログ等で単一ドキュメント取得のみを許可する場合は `allow get: if true; allow list: if false;` に分離し、ユーザー・テナント領域は `request.auth != null && request.auth.uid == userId`（または Custom Claims / メンバーシップ検証関数）で厳格に境界統制してください。',
  'firebase/public-write': '【背景・攻撃メカニズム】未認証または無条件の書き込み許可により、攻撃者が任意のJSONペイロードや悪성スクリプト格納オブジェクトを直接注入でき、DB汚染・ストレージ踏み台化・無制限書き込みによる課金爆発（Denial-of-Wallet）を引き起こします。【最新知見による根治策】`request.auth != null` に加え、オーナーシップ一致検証・スキーマ型検証・`request.resource.size` 上限および管理者ロール検証（`request.auth.token.admin == true`）を組み合わせてください。',
  'firebase/recursive-wildcard': '【背景・攻撃メカニズム】Firestore/Storage のセキュリティルールは「いずれか1つの match ブロックが true を返せば許可（OR評価）」される仕様です。上位で `{document=**}` や `{allPaths=**}` に公開許可を与えると、下位サブコレクションで厳格なルールを書いても全てバイパスされます。【最新知見による根治策】再帰ワイルドカードでの広域許可を廃止し、明示的なコレクション単位のマッチと `allow get` / `allow list` の粒度分離を徹底してください。',
  'firebase/privilege-fields': '【背景・攻撃メカニズム】ドキュメント全体の `update` を許可しフィールド制限を省くと、クライアントから `{"role":"admin","plan":"enterprise","isVerified":true}` を送信する Mass Assignment（権限昇格）攻撃が成立します。【最新知見による根治策】作成時は `request.resource.data.keys().hasOnly([...])`、更新時は `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])` を強制し、特権属性の不変性（Immutability）をCEL ASTレベルで保証してください。',
  'gcp/public-service': '【背景・攻撃メカニズム】Cloud Run / Cloud Functions に `allUsers` または `allAuthenticatedUsers` の Invoker 権限を付与すると、IAM認証層を通過してアプリケーションエンドポイントが直接インターネットに露出します。内部APIや管理バッチの場合、認証バイパスやL7 DDoS/課金攻撃の直撃を受けます。【最新知見による根治策】内部マイクロサービスは `roles/run.invoker` を呼び出し元の専用サービスアカウントのみに限定し、公開Web APIの場合は External Application Load Balancer + Cloud Armor WAF + IAP（および Cloud Run Direct VPC Egress）経由に集約してください。',
  'gcp/public-ingress': '【背景・攻撃メカニズム】`INGRESS_TRAFFIC_ALL` が有効な状態では、VPC外部からデフォルトの `.run.app` / `.cloudfunctions.net` URL へ直接トラフィックを送信でき、WAF（Cloud Armor）やロードバランサーのセキュリティ統制を迂回されるリスクがあります。【最新知見による根治策】`INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` または `INGRESS_TRAFFIC_INTERNAL_ONLY` に設定し、全ての外部通信を Cloud Load Balancing + Cloud Armor WAF 経由に強制してください。',
  'iam/default-service-account': '【背景・攻撃メカニズム】Compute Engine / App Engine / Cloud Build のデフォルトSAはプロジェクト編集者（`roles/editor`）相当の広範な権限を持つケースが多く、1つのワークロードでSSRFやRCEが発生すると、メタデータサーバー（`169.254.169.254`）からOAuthトークンを窃取されプロジェクト全体が掌握されます。【最新知見による根治策】ワークロード毎に専用の最小権限SAを作成し、リソース単位のIAMバインディングに分離してください。',
  'iam/privilege-escalation': '【背景・攻撃メカニズム】プロジェクト階層での `roles/iam.serviceAccountUser`、`serviceAccountTokenCreator`、`iam.securityAdmin`、`resourcemanager.projectIamAdmin` 付与は、上位権限SAへのなりすまし（Impersonation / `actAs` / トークン発行）を介した水平・垂直権限昇格チェーン（Privilege Escalation Path）を形成します。【最新知見による根治策】プロジェクト全体のバインディングを廃止し、`google_service_account_iam_member` で特定の非特権ランタイムSAリソース単体にのみスコープを限定してください。',
  'wif/unpinned-provider': '【背景・攻撃メカニズム】GitHub Actions 等の OIDC Workload Identity Pool Provider で `attribute_condition` によるリポジトリ制約がない場合、同一IdP（GitHub上の任意の第三者リポジトリやフォーク）から発行されたJWTトークンで本番GCPサービスアカウントへ認証・侵入される致命的な横断侵害が成立します。【最新知見による根治策】`attribute_condition = "assertion.repository == \'owner/repo\' && assertion.ref == \'refs/heads/main\'"` のようにリポジトリとブランチを暗号学的にピン留めしてください。',
  'gke/node-identity-exposure': '【背景・攻撃メカニズム】Workload Identity 未設定かつノードプールが既定Compute SAや `cloud-platform` スコープを持つ場合、コンテナ内の任意のPodからノードのメタデータサーバー経由でGCPプロジェクト全体のトークンを奪取可能です。【最新知見による根治策】クラスタで `workload_identity_config`、Shielded GKE Nodes（`enable_shielded_nodes = true`）、Dataplane V2（`datapath_provider = "ADVANCED_DATAPATH"`）、および Binary Authorization（`PROJECT_SINGLETON_POLICY_ENFORCE`）を有効化し、ノードプールには最小権限の専用SAを割り当ててください。',
  'sql/public-authorized-network': '【背景・攻撃メカニズム】Cloud SQL の `authorized_networks` に `0.0.0.0/0` を設定すると、全世界のボットネットからDBポート（5432/3306）へ直接ブルートフォース攻撃・ゼロデイ攻撃・クレデンシャルスタッフィングが可能になります。【最新知見による根治策】`0.0.0.0/0` を即時削除し、Private Service Connect (PSC) または Private IP + Cloud SQL Auth Proxy（`cloudsql.iam_authentication = "on"` によるIAM認証 + mTLS強制）経由の閉域接続へ移行してください。',
  'sql/unencrypted-public-ip': '【背景・攻撃メカニズム】公開IPv4が有効なCloud SQLで `ssl_mode` が暗号化必須になっていない場合、平文でのDB認証情報・クエリ結果の盗聴や中間者攻撃（MITM）が成立します。【最新知見による根治策】Cloud SQL 公式ベストプラクティスに従い `ssl_mode = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"`（または `ENCRYPTED_ONLY`）および `cloudsql.iam_authentication = "on"` を強制し、不要な `ipv4_enabled` を `false` に設定してください。',
  'sql/missing-resilience-guardrails': '【背景・攻撃メカニズム】`deletion_protection = true` および自動バックアップ（Point-in-Time Recovery）が未設定の場合、Terraformの誤適用や侵害時の破壊工作（ランサムウェア・DB削除）により、基幹データが永久に消失（RPO=無限大）します。【最新知見による根治策】`deletion_protection = true` と `backup_configuration { enabled = true, point_in_time_recovery_enabled = true }` を必須ガードレールとしてIaCで固定してください。',
  'vertex/public-workbench-exposure': '【背景・攻撃メカニズム】Vertex AI Workbench / Notebook に公開IPが付与されていると、Jupyter環境が外部スキャンに晒され、付属SAの権限を通じた学習データ・独自モデル重み・BigQuery/GCS資産の流出経路となります。【最新知見による根治策】`disable_public_ip = true` で閉域VPC（デフォルトVPC不使用）に隔離し、VPC Service Controls・Cloud KMS CMEK・Model Armor と最小権限SAを組み合わせたゼロトラストAI基盤を構築してください。',
  'bigquery/public-dataset-exposure': '【背景・攻撃メカニズム】BigQuery データセットへの `allUsers` / `allAuthenticatedUsers` 付与は、全インターネットまたは任意のGoogleアカウント保有者に対してDWH内の顧客・財務・統計テーブル全件のクエリ実行とエクスポートを許します。【最新知見による根治策】公開プリンシパルを即時削除し、VPC Service Controls (VPC-SC) 境界と認可された組織内グループ・SAのみにアクセスを限定してください。',
  'finops/unbounded-serverless-scaling': '【背景・攻撃メカニズム】Cloud Run / Cloud Functions に正の `max_instance_count` 上限がない場合、L7フラッド攻撃や無限再帰バグ発生時に数千インスタンスへ無制限オートスケールし、数時間で数百万円規模のクラウド破産（Denial-of-Wallet）や下流DBのコネクション枯渇を引き起こします。【最新知見による根治策】ワークロードのキャパシティ設計に基づき明示的な `scaling { max_instance_count = N }` を設定し、予算アラートと併用してください。',
  'gov/data-residency-violation': '【背景・攻撃メカニズム】リソースが国外リージョンや広域マルチリージョン（`US` / `EU` 等）に配置されると、日本のデジタル庁ガバメントクラウド利用基準・ISMAP・経済安全保障および個人情報保護法第28条（越境移転規制）に抵触し、公共調達失格や外国法制によるデータ開示請求リスクが生じます。【最新知見による根治策】Organization Policy（`gcp.resourceLocations`）とTerraformで `asia-northeast1`（東京）および `asia-northeast2`（大阪）に厳格固定してください。',
  'sre/single-zone-database': '【背景・攻撃メカニズム】Cloud SQL が単一ゾーン（`ZONAL`）構成の場合、該当データセンターの電源・ネットワーク障害や広域災害時に自動フェイルオーバーが機能せず、数時間〜数日間の全面サービス停止（RTO違反・BCP破綻）に直結します。【最新知見による根治策】本番DBは `availability_type = "REGIONAL"`（プライマリ＋別ゾーン待機レプリカによる自動HAフェイルオーバー）を構成してください。',
  'finops/storage-missing-lifecycle': '【背景・攻撃メカニズム】Cloud Storage バケットに `lifecycle_rule` が未設定の場合、古いビルド成果物・一時ファイル・監査ログ・マルチパート未完了断片が永久にStandardクラスに蓄積し、複利的に毎月のストレージ課金を圧迫します。【最新知見による根治策】一定期間経過後の Nearline/Coldline/Archive 移行または自動削除（`Delete` / `AbortIncompleteMultipartUpload`）ルールを定義してください。',
  'data/missing-cmek-encryption': '【背景・攻撃メカニズム】Google管理のデフォルト暗号鍵（GMEK）のみに依存すると、自組織のセキュリティ部門側で暗号鍵の即時ローテーション・緊急失効（Crypto-Shredding）・鍵アクセス監査証跡の独立統制ができません。【最新知見による根治策】Cloud KMS の顧客管理暗号鍵（CMEK: `default_kms_key_name`）を適用し、鍵管理権限とデータアクセス権限の職務分掌（Separation of Duties）を確立してください。',
  'cicd/unpinned-workflow-action': '【背景・攻撃メカニズム】GitHub Actions で `@main` / `@v1` 等の可変タグ参照や `permissions: write-all` を使用すると、サードパーティActionの侵害（例: `tj-actions` 等のタグ書き換え攻撃）時にCIランナーから本番シークレット流出やリポジトリ改ざんが直ちに成立します。【最新知見による根治策】サードパーティActionは40桁のフルコミットSHAで不変ピン留めし、`permissions` はジョブ単位の最小権限（`contents: read` 等）に制限してください。',
  'audit/logging-tampering': '【背景・攻撃メカニズム】攻撃者は侵入直後に痕跡を消すため、`SetIamPolicy` や `UpdateSink` で Cloud Audit Logs のロギングシンク停止・フィルタ改ざんを行います。【最新知見による根治策】組織レベル集約シンク（Organization Aggregated Sink）とロック付きバケット（Bucket Lock / WORM）で監査証跡の不変性を保証し、ロギング管理権限をSOC専任者に限定してください。',
  'audit/iam-persistence': '【背景・攻撃メカニズム】侵害後の攻撃者が長期潜伏（Persistence）を図る際、不正なサービスアカウント鍵（`CreateServiceAccountKey`）の発行や外部WIFプロバイダーの追加を行います。【最新知見による根治策】該当クレデンシャルを即時失効させ、Organization Policy `iam.disableServiceAccountKeyCreation` で物理鍵の発行自体を恒久禁止してください。',
  'audit/impersonation-chain': '【背景・攻撃メカニズム】`GenerateAccessToken` / `SignBlob` / `SignJwt` の連鎖呼び出しは、低権限SAを踏み台にして高権限SAの短命トークンを動的生成する多段ラテラルムーブメントの決定的兆候です。【最新知見による根治策】委任チェーン上の不要な `serviceAccountTokenCreator` バインディングを剥奪し、IAM Conditions で呼び出し元IP・VPC・サービスを制限してください。',
  'audit/sensitive-data-access': '【背景・攻撃メカニズム】Secret Manager の `AccessSecretVersion` や BigQuery / Cloud Storage への異常なバルク読み取りは、奪取されたランタイムIDを用いた機密資産の外部流出（Exfiltration）フェーズを示します。【最新知見による根治策】VPC Service Controls で境界外へのデータ持ち出しを遮断し、シークレット参照権限を実際にそのシークレットを必要とする単一Cloud Runサービスのみに分離してください。',
  'scc/active-finding': '【背景・攻撃メカニズム】Security Command Center (SCC) の ACTIVE 指摘は、クラウド実環境上で現在進行形で露出・脆弱性・不審挙動が観測されていることを示します。【最新知見による根治策】IaC（Terraform）側の宣言コードと実環境ドリフトを突合し、本設計書の自動生成パッチで恒久修正を適用してください。',
  'aws/public-s3-bucket': '【背景・攻撃メカニズム】S3 バケットで公開ACL（`public-read` / `public-read-write`）や `block_public_acls = false` が設定されていると、バケット名列挙ボットにより数分以内にバックアップ・顧客PII・静的資産の改ざんや全件抽出が成立します。【最新知見による根治策】`acl = "private"` とし、`aws_s3_bucket_public_access_block` の全4属性（`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`）を `true` に固定したうえで、公開配信は CloudFront OAC (Origin Access Control) 経由のみに限定してください。',
  'aws/public-rds-instance': '【背景・攻撃メカニズム】`publicly_accessible = true` の RDS インスタンスはパブリックDNSと公開IPを持ち、セキュリティグループの設定ミスや一時的な開放と重なった瞬間にインターネットから直接DBへの侵入を許します。【最新知見による根治策】`publicly_accessible = false` に設定してプライベートサブネット内に完全隔離し、踏み台が必要な場合も AWS Systems Manager Session Manager や RDS Proxy 経由で接続してください。',
  'aws/unpinned-github-oidc': '【背景・攻撃メカニズム】AWS IAM ロールの信頼ポリシーで `token.actions.githubusercontent.com` を許可しつつ `sub` クレーム（`repo:owner/name:...`）をピン留めしない場合、GitHub上の任意の第三者リポジトリから `AssumeRoleWithWebIdentity` を呼び出して当該AWSロールを乗っ取ることが可能です。【最新知見による根治策】`Condition.StringEquals`（または特定ブランチ限定 `StringLike`）で `"token.actions.githubusercontent.com:sub": "repo:owner/repo:ref:refs/heads/main"` を厳格固定してください。',
  'azure/public-storage-blob': '【背景・攻撃メカニズム】Azure Storage Account で `allow_nested_items_to_be_public = true` が有効な場合、配下のコンテナで匿名読み取りが誤設定された際にストレージアカウント全体の機密Blobが外部へ直接露出します。【最新知見による根治策】`allow_nested_items_to_be_public = false` でアカウントレベルの匿名アクセスを全面禁止し、Azure Private Endpoint または Microsoft Entra ID 認可を強制してください。',
  'azure/public-database-network': '【背景・攻撃メカニズム】Azure PostgreSQL / MySQL / SQL Server で `public_network_access_enabled = true` が有効な場合、パブリックインターネットからマネージドDBエンドポイントへの接続試行が可能になります。【最新知見による根治策】`public_network_access_enabled = false` に設定し、Azure VNet 統合または Private Link (Private Endpoint) 経由の閉域通信のみに限定してください。',
  'iam/static-service-account-key': '【背景・攻撃メカニズム】`google_service_account_key` により発行された静的JSON秘密鍵は有効期限が長く、`terraform.tfstate` に平文格納され漏洩・使い回し侵害の主要因となります。【最新知見による根治策】静的鍵リソースを完全削除して IAM で即時失効させ、外部CI/CDには Workload Identity Federation（属性条件固定）、Google Cloud 内ワークロードにはアタッチ済み短命サービスアカウントを使用してください。',
  'orgpolicy/guardrail-disabled': '【背景・攻撃メカニズム】`iam.disableServiceAccountKeyCreation` や `storage.publicAccessPrevention`、`sql.restrictPublicIp` 等の組織ポリシー制約を個別プロジェクトで無効化すると、統制ドリフトにより秘密鍵乱造やパブリックバケット作成が再び可能になります。【最新知見による根治策】組織・フォルダ階層から Terraform で `enforced = true` / `enforce = "TRUE"` を強制継承し、プロジェクト単位の例外緩和を禁止してください。',
  'storage/public-access-guardrail-disabled': '【背景・攻撃メカニズム】`uniform_bucket_level_access = false` や `public_access_prevention = "inherited"` はオブジェクト単位のレガシーACLを許容し、単一設定ミスによる `allUsers` 公開・バケット全件漏洩を招きます。【最新知見による根治策】全バケットに `uniform_bucket_level_access = true` および `public_access_prevention = "enforced"` を強制し、IAM のみで境界統制してください。',
  'vertex/public-ai-endpoint': '【背景・攻撃メカニズム】Vertex AI Endpoint や Vector Search Index Endpoint に公開エンドポイントを有効化すると、推論API・埋め込みベクトル空間が外部インターネットから直接到達可能になり、モデル抽出・悪用課金・RAGデータ露出の標的となります。【最新知見による根治策】`public_endpoint_enabled = false` でパブリック公開を遮断し、Private Service Connect (PSC) + VPC Service Controls + Model Armor 経由に限定してください。',
  'vertex/model-armor-disabled': '【背景・攻撃メカニズム】Model Armor のプロンプトインジェクション／ジェイルブレイク検知や悪性URI・SDPフィルタが無効化されていると、LLM アプリケーションへの間接プロンプト注入・システムプロンプト窃取・機密PII出力を入口・出口で遮断できません。【最新知見による根治策】`google_model_armor_template` で `filter_enforcement = "ENABLED"` と `pi_and_jailbreak_filter_settings` / `malicious_uri_filter_settings` / `sdp_settings` を強制し、Security Command Center (SCC) と統合監査してください。',
  'vpcsc/permissive-perimeter': '【背景・攻撃メカニズム】VPC Service Controls 境界で `restricted_services` が空配列、または Ingress ポリシーに `ANY_IDENTITY` + `access_level = "*"` が含まれている場合、境界内の正規資格情報を使った外部プロジェクトへのデータ持ち出し（GCSコピー・BigQueryエクスポート・Secret取得）を阻止できません。【最新知見による根治策】`aiplatform.googleapis.com`, `storage.googleapis.com`, `bigquery.googleapis.com`, `secretmanager.googleapis.com` を `restricted_services` に登録し、最小限のID・条件のみ許可してください。',
  'supplychain/binary-authorization-disabled': '【背景・攻撃メカニズム】Binary Authorization が `ALWAYS_ALLOW` または `DISABLED` に設定されていると、CI/CD 署名や脆弱性評価（SLSA Attestation）を持たない改ざんイメージや第三者コンテナが GKE / Cloud Run 上でそのまま実行されます。【最新知見による根治策】`evaluation_mode = "REQUIRE_ATTESTATION"`（クラスタ側は `PROJECT_SINGLETON_POLICY_ENFORCE`）を設定し、署名済みダイジェスト（`@sha256:...`）イメージのみ本番デプロイを許可してください。',
  'compute/open-firewall-ingress': '【背景・攻撃メカニズム】VPC ファイアウォールで `0.0.0.0/0` や `::/0` から SSH（22）・RDP（3389）・PostgreSQL/MySQL/Redis 等の管理／DBポートまたは全プロトコル通信を許可すると、自動ボットによる総当たり侵入・踏み台化が直ちに成立します。【最新知見による根治策】公開管理ポートルールを撤去し、保守接続は Identity-Aware Proxy（`35.235.240.0/20`）＋ OS Login、通信は Private CIDR に限定してください。',
  'compute/exposed-vm-instance': '【背景・攻撃メカニズム】既定 Compute SA への `cloud-platform` スコープ付与、`serial-port-enable = true`、あるいは Shielded VM 整合性監視の無効化は、メタデータサーバー経由の権限奪取・永続化・ルートキット侵入リスクを高めます。【最新知見による根治策】最小権限の専用SA＋限定スコープを割り当て、`enable_secure_boot` / `enable_vtpm` / `enable_integrity_monitoring` を有効化し、シリアルポートを無効化してください。',
  'kms/missing-key-rotation': '【背景・攻撃メカニズム】対称暗号鍵に自動ローテーション周期（推奨 90日 = `7776000s` 以下）がない場合、長期鍵の露出影響範囲が時間とともに拡大し、Security Command Center (`KMS_KEY_NOT_ROTATED`) および ISMAP / CIS 監査で不適合となります。【最新知見による根治策】`rotation_period = "7776000s"` を設定し、鍵の定期更新と新バージョンの継続監査を自動化してください。',
  'run/plaintext-secret-env': '【背景・攻撃メカニズム】Cloud Run / Functions の `env { value = "..." }` にシークレットを直書きすると、Terraform State・リビジョン履歴・GCPコンソール権限者へ平文資格情報が露出し、ローテーションや失効追跡も不能になります。【最新知見による根治策】`value_source { secret_key_ref { secret = ... version = "..." } }` を用いて Secret Manager から実行時に動的マウントし、ランタイムSAへ最小権限を付与してください。',
  'logging/unlocked-audit-bucket': '【背景・攻撃メカニズム】監査ログバケットで `locked = false` のまま運用すると、特権侵害後の攻撃者が保持日数を短縮・バケット削除してフォレンジック証拠を隠滅できます。【最新知見による根治策】`locked = true` により WORM 不変性を強制してください（※ロック適用は不可逆のため保持日数・リージョン確定後に適用）。',
  'network/missing-cloud-armor-waf': '【背景・攻撃メカニズム】外部 Load Balancer の Backend Service に Cloud Armor WAF（`security_policy`）または IAP が未接続の場合、L7 DDoS・ボットスクレイピング・SQLi/XSS 等のアプリケーション攻撃がそのままオリジンへ到達します。【最新知見による根治策】事前構成済み WAF ルールおよびレート制限を含む `google_compute_security_policy` を関連付け、SCC でトラフィックスパイクを監視してください。',
};

const RULE_DEEP_RATIONALE_EN: Record<string, string> = {
  'firebase/public-read': '[Root-Cause & Attack Mechanics] Because Firebase project IDs and Web API keys are publicly embedded in client bundles, an unauthenticated `allow read: if true` grant lets any external actor bulk-enumerate and exfiltrate entire collections in seconds via REST/SDK calls. [2026 Best-Practice Prescription] For public catalogs, split read permissions into `allow get: if true; allow list: if false;`; for user or tenant data, enforce strict identity isolation (`request.auth != null && request.auth.uid == userId` or verified custom claims).',
  'firebase/public-write': '[Root-Cause & Attack Mechanics] Unconditional write permissions allow arbitrary payload injection, database poisoning, malware hosting, and unbounded storage/document creation (Denial-of-Wallet). [2026 Best-Practice Prescription] Enforce `request.auth != null`, strict ownership matching, schema field/type validation, payload size bounds, or explicit administrator claim checks (`request.auth.token.admin == true`).',
  'firebase/recursive-wildcard': '[Root-Cause & Attack Mechanics] Firebase Security Rules evaluate with OR-semantics across matching blocks: once a parent `{document=**}` or `{allPaths=**}` rule grants access, stricter rules on nested subcollections cannot revoke it. [2026 Best-Practice Prescription] Replace broad recursive wildcards with explicit collection-scoped match blocks and separate `get` vs. `list` semantics.',
  'firebase/privilege-fields': '[Root-Cause & Attack Mechanics] Allowing document writes without restricting modifiable keys enables Mass Assignment privilege escalation (e.g., a client injecting `{"role":"admin","tier":"enterprise"}`). [2026 Best-Practice Prescription] Enforce `request.resource.data.keys().hasOnly([...])` on create and `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])` on update so privileged attributes remain cryptographically immutable.',
  'gcp/public-service': '[Root-Cause & Attack Mechanics] Granting `allUsers` or `allAuthenticatedUsers` the `roles/run.invoker` or Cloud Functions invoker role bypasses Cloud IAM perimeter authentication, exposing internal microservices directly to L7 DDoS, auth bypass, and Denial-of-Wallet attacks. [2026 Best-Practice Prescription] Restrict invoker bindings to specific caller service accounts and front public endpoints with Cloud Load Balancing + Cloud Armor / IAP.',
  'gcp/public-ingress': '[Root-Cause & Attack Mechanics] Enabling `INGRESS_TRAFFIC_ALL` allows direct internet traffic to default `.run.app` / `.cloudfunctions.net` URLs, bypassing WAF (Cloud Armor) and perimeter load balancer controls. [2026 Best-Practice Prescription] Set ingress to `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` or `INGRESS_TRAFFIC_INTERNAL_ONLY` to enforce zero-trust network routing.',
  'iam/default-service-account': '[Root-Cause & Attack Mechanics] Default Compute Engine, App Engine, and Cloud Build service accounts often inherit broad `roles/editor` project permissions; a single SSRF or container escape lets an attacker harvest tokens from `169.254.169.254` and compromise the entire GCP project. [2026 Best-Practice Prescription] Provision a dedicated, workload-specific service account with minimal resource-scoped IAM bindings.',
  'iam/privilege-escalation': '[Root-Cause & Attack Mechanics] Project-wide grants of `roles/iam.serviceAccountUser`, `serviceAccountTokenCreator`, `iam.securityAdmin`, or `resourcemanager.projectIamAdmin` allow an identity to impersonate (`actAs` / mint tokens for) higher-privileged service accounts, creating a direct privilege-escalation path. [2026 Best-Practice Prescription] Eliminate project-level impersonation bindings and scope `google_service_account_iam_member` strictly to a single non-privileged target runtime service account.',
  'wif/unpinned-provider': '[Root-Cause & Attack Mechanics] Without a restrictive `attribute_condition` on a Workload Identity Pool Provider, OIDC JWTs minted from any untrusted GitHub repository or fork on the same IdP can authenticate into production GCP roles. [2026 Best-Practice Prescription] Pin `attribute_condition` to the exact repository owner/name and protected branch ref (`assertion.repository == \'owner/repo\'`).',
  'gke/node-identity-exposure': '[Root-Cause & Attack Mechanics] Running GKE node pools with the default Compute service account or `cloud-platform` OAuth scope without Workload Identity lets any compromised Pod query the node metadata server and steal node-level GCP credentials. [2026 Best-Practice Prescription] Enable `workload_identity_config`, Shielded GKE Nodes, Dataplane V2 (`ADVANCED_DATAPATH`), and Binary Authorization, and attach a dedicated least-privilege SA to every node pool.',
  'sql/public-authorized-network': '[Root-Cause & Attack Mechanics] Authorizing `0.0.0.0/0` on Cloud SQL exposes database ports directly to internet-wide brute-force, credential stuffing, and protocol exploitation. [2026 Best-Practice Prescription] Remove `0.0.0.0/0` immediately and connect exclusively via Private Service Connect (PSC) or Private IP + Cloud SQL Auth Proxy with `cloudsql.iam_authentication = "on"`.',
  'sql/unencrypted-public-ip': '[Root-Cause & Attack Mechanics] Exposing a Cloud SQL endpoint without enforced TLS/client verification permits cleartext interception and MITM attacks. [2026 Best-Practice Prescription] Enforce `ssl_mode = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"` (or `ENCRYPTED_ONLY`) with `cloudsql.iam_authentication = "on"`, and set `ipv4_enabled = false` wherever private connectivity is available.',
  'sql/missing-resilience-guardrails': '[Root-Cause & Attack Mechanics] Omitting `deletion_protection = true` and automated point-in-time backups leaves production databases vulnerable to accidental Terraform destruction or ransomware wipe with unrecoverable data loss (infinite RPO). [2026 Best-Practice Prescription] Enforce `deletion_protection = true` and `backup_configuration { enabled = true, point_in_time_recovery_enabled = true }` in IaC.',
  'vertex/public-workbench-exposure': '[Root-Cause & Attack Mechanics] Vertex AI Workbench / Notebook instances with public IPs expose interactive compute environments that hold privileged service account credentials and direct access to proprietary training datasets and model weights. [2026 Best-Practice Prescription] Set `disable_public_ip = true` inside a custom private VPC inside VPC Service Controls, enable Cloud KMS CMEK, enforce Model Armor, and attach a least-privilege service account.',
  'bigquery/public-dataset-exposure': '[Root-Cause & Attack Mechanics] Binding `allUsers` or `allAuthenticatedUsers` on a BigQuery dataset allows anyone on the internet to query and exfiltrate analytical, financial, or PII tables. [2026 Best-Practice Prescription] Revoke public principals immediately, enforce VPC Service Controls (VPC-SC) perimeters, and grant dataset access only to explicit organizational principals.',
  'finops/unbounded-serverless-scaling': '[Root-Cause & Attack Mechanics] Serverless workloads (Cloud Run / Cloud Functions) without a positive `max_instance_count` ceiling can scale to thousands of instances during traffic floods or retry storms, causing catastrophic Denial-of-Wallet billing spikes and exhausting downstream database connections. [2026 Best-Practice Prescription] Define an explicit `scaling { max_instance_count = N }` upper bound aligned with downstream capacity and FinOps budget guardrails.',
  'gov/data-residency-violation': '[Root-Cause & Attack Mechanics] Deploying storage or database resources in foreign or multi-regional locations violates sovereign Government Cloud mandates, ISMAP, and cross-border data transfer regulations (APPI Art.28 / GDPR), exposing data to extraterritorial legal jurisdiction. [2026 Best-Practice Prescription] Pin resource `location` / `region` to approved domestic regions (`asia-northeast1` Tokyo or `asia-northeast2` Osaka) and enforce `gcp.resourceLocations` via Organization Policy.',
  'sre/single-zone-database': '[Root-Cause & Attack Mechanics] A single-zone (`ZONAL`) Cloud SQL instance represents a single point of failure (SPOF); a zone outage or regional disaster halts all database operations without automatic failover, violating enterprise RTO/BCP targets. [2026 Best-Practice Prescription] Configure `availability_type = "REGIONAL"` to maintain synchronous multi-zone standby replicas with automatic failover.',
  'finops/storage-missing-lifecycle': '[Root-Cause & Attack Mechanics] Buckets lacking `lifecycle_rule` policies accumulate stale artifacts, logs, and incomplete multipart uploads indefinitely in Standard storage, driving compounding monthly FinOps waste. [2026 Best-Practice Prescription] Define automated `lifecycle_rule` transitions to Archive/Coldline tiers and expiration rules for transient objects.',
  'data/missing-cmek-encryption': '[Root-Cause & Attack Mechanics] Relying solely on provider-managed keys prevents independent cryptographic key rotation, instant crypto-shredding revocation, and separation of duties between cloud admins and key custodians. [2026 Best-Practice Prescription] Configure Customer-Managed Encryption Keys (`encryption { default_kms_key_name = ... }`) backed by Cloud KMS with hardware security module (HSM) protection.',
  'cicd/unpinned-workflow-action': '[Root-Cause & Attack Mechanics] Referencing mutable Git tags/branches (`@main`, `@v1`) or granting `permissions: write-all` in GitHub Actions exposes the CI/CD pipeline to upstream tag-hijacking supply-chain attacks and token exfiltration. [2026 Best-Practice Prescription] Pin every third-party action to an immutable 40-character commit SHA and scope `permissions` to least-privilege (`contents: read`).',
  'audit/logging-tampering': '[Root-Cause & Attack Mechanics] Adversaries routinely modify or disable Cloud Audit Log sinks (`UpdateSink`, `SetIamPolicy`) post-compromise to blind SIEM detection and erase forensic evidence. [2026 Best-Practice Prescription] Route logs through an immutable Organization Aggregated Sink backed by a Bucket-Locked (WORM) storage bucket and alert immediately on sink configuration changes.',
  'audit/iam-persistence': '[Root-Cause & Attack Mechanics] Unapproved IAM policy bindings or long-lived service account key creations (`CreateServiceAccountKey`) allow attackers to maintain persistent backdoor access independent of initial entry vectors. [2026 Best-Practice Prescription] Revoke unauthorized grants immediately and enforce Organization Policy `iam.disableServiceAccountKeyCreation`.',
  'audit/impersonation-chain': '[Root-Cause & Attack Mechanics] Chained `GenerateAccessToken`, `SignBlob`, or `SignJwt` audit events indicate active lateral movement where a low-privilege identity mints short-lived credentials for privileged service accounts. [2026 Best-Practice Prescription] Break unnecessary delegation chains and bind `roles/iam.serviceAccountTokenCreator` only with strict IAM Conditions.',
  'audit/sensitive-data-access': '[Root-Cause & Attack Mechanics] Anomalous `AccessSecretVersion` or bulk data read events indicate active credential harvesting and crown-jewel data exfiltration by a compromised workload identity. [2026 Best-Practice Prescription] Enforce VPC Service Controls egress boundaries and partition Secret Manager bindings per individual service account.',
  'scc/active-finding': '[Root-Cause & Attack Mechanics] An ACTIVE Security Command Center finding confirms a live runtime exposure or misconfiguration observed in the cloud environment. [2026 Best-Practice Prescription] Reconcile live cloud state with Terraform IaC and apply the review-only remediation patch to eliminate drift.',
  'aws/public-s3-bucket': '[Root-Cause & Attack Mechanics] Configuring a public ACL (`public-read` / `public-read-write`) or setting `block_public_acls = false` on an S3 bucket exposes stored objects to automated bucket-enumeration bots, bulk data exfiltration, and bucket poisoning. [2026 Best-Practice Prescription] Enforce `acl = "private"`, set all four `aws_s3_bucket_public_access_block` attributes (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`) to `true`, and serve public assets exclusively through CloudFront Origin Access Control (OAC).',
  'aws/public-rds-instance': '[Root-Cause & Attack Mechanics] Setting `publicly_accessible = true` assigns a public IP and DNS endpoint to the RDS database, exposing it to internet-wide brute-force and protocol exploitation if security groups are misconfigured. [2026 Best-Practice Prescription] Set `publicly_accessible = false`, isolate the RDS instance inside private VPC subnets, and connect via RDS Proxy or AWS Systems Manager Session Manager.',
  'aws/unpinned-github-oidc': '[Root-Cause & Attack Mechanics] Trusting `token.actions.githubusercontent.com` in `assume_role_policy` without constraining `token.actions.githubusercontent.com:sub` allows any third-party GitHub repository to call `AssumeRoleWithWebIdentity` and hijack the AWS IAM role. [2026 Best-Practice Prescription] Pin `token.actions.githubusercontent.com:sub` to the exact repository and branch (`repo:owner/name:ref:refs/heads/main`).',
  'azure/public-storage-blob': '[Root-Cause & Attack Mechanics] Enabling `allow_nested_items_to_be_public = true` on an Azure Storage Account permits anonymous public read access to blob containers, risking mass PII and backup leakage. [2026 Best-Practice Prescription] Set `allow_nested_items_to_be_public = false` at the storage account level and enforce Microsoft Entra ID authorization with Azure Private Endpoint.',
  'azure/public-database-network': '[Root-Cause & Attack Mechanics] Enabling `public_network_access_enabled = true` on Azure PostgreSQL, MySQL, or SQL Server exposes the managed database endpoint to external network reachability. [2026 Best-Practice Prescription] Set `public_network_access_enabled = false` and route all database traffic through Azure VNet integration or Private Link.',
  'iam/static-service-account-key': '[Root-Cause & Attack Mechanics] Provisioning `google_service_account_key` writes long-lived private key material directly into Terraform state, creating high-impact credential leakage and lateral-movement risk. [2026 Best-Practice Prescription] Delete the key resource, revoke exported keys in IAM, enforce Organization Policy `iam.disableServiceAccountKeyCreation`, and authenticate via pinned Workload Identity Federation.',
  'orgpolicy/guardrail-disabled': '[Root-Cause & Attack Mechanics] Disabling foundational Organization Policy guardrails (`iam.disableServiceAccountKeyCreation`, `storage.publicAccessPrevention`, `sql.restrictPublicIp`, `compute.skipDefaultNetworkCreation`) re-opens static key sprawl and public cloud data exposure. [2026 Best-Practice Prescription] Set `enforced = true` / `enforce = "TRUE"` at the Organization/Folder hierarchy in Terraform.',
  'storage/public-access-guardrail-disabled': '[Root-Cause & Attack Mechanics] Setting `uniform_bucket_level_access = false` or `public_access_prevention = "inherited"` permits legacy object ACL overrides and accidental internet exposure. [2026 Best-Practice Prescription] Enforce `uniform_bucket_level_access = true` and `public_access_prevention = "enforced"` on every bucket.',
  'vertex/public-ai-endpoint': '[Root-Cause & Attack Mechanics] Enabling `public_endpoint_enabled = true` on Vertex AI Endpoints or Vector Search Index Endpoints exposes proprietary models, RAG embeddings, and billing quotas directly to internet attackers. [2026 Best-Practice Prescription] Set `public_endpoint_enabled = false` and front traffic via Private Service Connect inside VPC Service Controls.',
  'vertex/model-armor-disabled': '[Root-Cause & Attack Mechanics] Disabling Model Armor filters or omitting `pi_and_jailbreak_filter_settings` leaves Gemini/Vertex AI prompts and responses unprotected against indirect prompt injection, malicious URIs, and PII exfiltration. [2026 Best-Practice Prescription] Enable `filter_enforcement = "ENABLED"` on PI/jailbreak, malicious URI, and SDP settings and integrate alerts with Security Command Center.',
  'vpcsc/permissive-perimeter': '[Root-Cause & Attack Mechanics] Leaving `restricted_services = []` or allowing `ANY_IDENTITY` with `access_level = "*"` inside a VPC Service Controls perimeter allows compromised identities to exfiltrate data across project boundaries. [2026 Best-Practice Prescription] Protect `aiplatform.googleapis.com`, `storage.googleapis.com`, `bigquery.googleapis.com`, and `secretmanager.googleapis.com` with strict ingress/egress allowlists.',
  'supplychain/binary-authorization-disabled': '[Root-Cause & Attack Mechanics] Setting Binary Authorization to `ALWAYS_ALLOW` or `DISABLED` allows unsigned, unverified container images to deploy onto GKE or Cloud Run. [2026 Best-Practice Prescription] Enforce `REQUIRE_ATTESTATION` (`PROJECT_SINGLETON_POLICY_ENFORCE` on GKE) requiring cryptographic CI/CD attestations and immutable SHA-256 digests.',
  'compute/open-firewall-ingress': '[Root-Cause & Attack Mechanics] Exposing SSH (`22`), RDP (`3389`), database ports (`5432`, `3306`, `6379`), or `protocol = "all"` to `0.0.0.0/0` or `::/0` invites immediate automated brute-force, lateral movement, and service compromise across the VPC. [2026 Best-Practice Prescription] Remove broad public CIDRs, route administrative access exclusively through Identity-Aware Proxy (`35.235.240.0/20`) + OS Login, and enable firewall rule logging.',
  'compute/exposed-vm-instance': '[Root-Cause & Attack Mechanics] Attaching the default Compute SA with `cloud-platform` scope, enabling interactive serial ports, or disabling Shielded VM controls amplifies blast radius from metadata credential theft and rootkit persistence. [2026 Best-Practice Prescription] Attach a dedicated least-privilege service account, disable `serial-port-enable`, and keep Shielded VM Secure Boot, vTPM, and integrity monitoring enabled.',
  'kms/missing-key-rotation': '[Root-Cause & Attack Mechanics] Symmetric `ENCRYPT_DECRYPT` Cloud KMS keys lacking automated rotation (`rotation_period <= 7776000s`) widen cryptographic key-compromise exposure and trigger SCC `KMS_KEY_NOT_ROTATED` / CIS compliance failures. [2026 Best-Practice Prescription] Configure `rotation_period = "7776000s"` (90 days or shorter) in Terraform.',
  'run/plaintext-secret-env': '[Root-Cause & Attack Mechanics] Embedding literal secret values inside Cloud Run / Functions `env` blocks exposes credentials in Terraform state, revision history, and deployment consoles (SCC Secrets in environment variables). [2026 Best-Practice Prescription] Reference Secret Manager via `value_source { secret_key_ref { ... } }` with dedicated runtime IAM least privilege.',
  'logging/unlocked-audit-bucket': '[Root-Cause & Attack Mechanics] Leaving `locked = false` on audit log buckets enables compromised privileged accounts to shorten retention or delete forensic trails (`logging.buckets.update`). [2026 Best-Practice Prescription] Set `locked = true` for WORM log immutability after verifying retention period and domestic region.',
  'network/missing-cloud-armor-waf': '[Root-Cause & Attack Mechanics] Exposing an External Load Balancer Backend Service without Cloud Armor WAF (`security_policy`) or IAP leaves application origins directly exposed to L7 DDoS, bot floods, and OWASP Top 10 exploits. [2026 Best-Practice Prescription] Attach a `google_compute_security_policy` with adaptive WAF and rate-limiting rules (plus IAP for internal portals).',
};

function localizeLimitationJa(text: string): string {
  return displayText(text)
    .replace('Static rules analysis recognizes literal public grants and potential field-allowlist omissions; it does not evaluate functions, compound expressions, rule validity, or deployed configuration.', '静的ルール解析はリテラルの公開許可とフィールド許可リスト欠如を検出しますが、関数・複合式・実環境のデプロイ状態は評価しません。')
    .replace('Terraform analysis covers literal resources and direct references within one module; variables, provider defaults, modules, count/for_each, custom roles and dynamic expressions are not evaluated.', 'Terraform解析は単一モジュール内のリテラル定義と直接参照を対象とし、変数・モジュール・count/for_each・カスタムロール・動的な式は評価しません。')
    .replace('Workflow analysis reads literal auth-step inputs only; YAML aliases, expressions, triggers, repository restrictions and live IAM trust require review.', 'GitHubワークフロー解析は google-github-actions/auth のリテラル記述のみを読み取ります。YAMLエイリアス・動的な式・トリガー・実環境IAM信頼設定は確認が必要です。')
    .replace('GitHub auth inputs are dynamic, incomplete or unsupported; no identity connection was inferred.', 'GitHub認証ステップの入力が動的・不完全または非対応のため、ID接続は推論されませんでした。')
    .replace('IAM role or members are dynamic or unsupported; this grant was not resolved.', 'IAMのroleまたはmembersが動的表現または非対応のため、この権限付与は解決されませんでした。')
    .replace('Runtime identity could not be resolved safely; explicit account or project-number evidence is required for cross-file correlation.', '実行時サービスアカウントを安全に解決できませんでした（ファイル横断の関連付けには明示的なサービスアカウントまたはプロジェクト番号が必要です）。')
    .replace('Runtime service account is absent or unresolved; no default identity was inferred.', '実行時サービスアカウントが未指定または未解決のため、既定IDの推論は行われませんでした。')
    .replace('Runtime identity uses a service default inferred from the explicit project; deployed identity and account existence were not verified.', '明示されたプロジェクトから既定の実行時サービスアカウントを推論しました（実環境のデプロイ状態は未検証です）。')
    .replace('Excluded generated, cache, or worktree directories were not traversed: ', '自動生成・キャッシュ・worktree等の除外ディレクトリは走査対象外としました: ')
    .replace('. Audit a subdirectory directly if infrastructure configs reside there.', '（インフラ設定が含まれる場合はサブディレクトリを直接指定して監査してください）。')
    .replace('Exported Cloud Audit Logs and SCC findings reflect point-in-time observations and do not verify current live cloud state.', 'エクスポートされたCloud Audit LogsおよびSCCの検出事項は出力時点の記録であり、現在のクラウド実環境の状態を保証するものではありません。')
    .replace('Static analysis does not establish deployed policy, runtime exploitability or completeness for unsupported syntax; files must remain stable during scanning.', '静的解析はデプロイ済みポリシーや実行時の攻撃成立性、未対応構文の網羅性を保証しません。走査中は対象ファイルを変更しないでください。');
}

function localizePathJa(text: string): string {
  return displayText(text)
    .replace(/Unauthenticated Firebase client/g, '未認証のFirebaseクライアント')
    .replace(/Authenticated Firebase client/g, '認証済みのFirebaseクライアント')
    .replace(/Public internet \(0\.0\.0\.0\/0\)/g, '公開インターネット (0.0.0.0/0)')
    .replace(/SCC active public exposure/g, 'SCC検出の公開露出')
    .replace(/GitHub workflow using /g, 'GitHubワークフロー: ')
    .replace(/firestore rules /g, 'Firestoreルール ')
    .replace(/storage rules /g, 'Storageルール ')
    .replace(/firestore data matching /g, 'Firestoreデータ ')
    .replace(/storage data matching /g, 'Storageデータ ')
    .replace(/Potential privilege fields at /g, '権限昇格リスクのあるフィールド: ')
    .replace(/Secret Manager secrets in /g, 'Secret Managerシークレット: ')
    .replace(/BigQuery datasets in /g, 'BigQueryデータセット: ')
    .replace(/BigQuery dataset /g, 'BigQueryデータセット ')
    .replace(/Cloud Storage objects in /g, 'Cloud Storageオブジェクト: ')
    .replace(/Cloud SQL databases in /g, 'Cloud SQLデータベース: ')
    .replace(/Cloud SQL database in /g, 'Cloud SQLデータベース: ')
    .replace(/Cloud SQL instance /g, 'Cloud SQLインスタンス ')
    .replace(/Vertex AI endpoint /g, 'Vertex AIエンドポイント ')
    .replace(/VPC network perimeter/g, 'VPCネットワーク境界')
    .replace(/Exported static service account key/g, 'Terraform出力の静的SA秘密鍵')
    .replace(/Project administration in /g, 'プロジェクト管理権限: ')
    .replace(/Project resources in /g, 'プロジェクトリソース: ');
}

const REMEDIATION_JA: Record<string, string> = {
  'Deny public access until an application-specific authorization rule is reviewed. This proposal may interrupt intended public reads.': 'アプリケーション固有の認可ルールが確認されるまで公開アクセスを拒否します（意図した公開読み取りがある場合は `allow get: if true;` 等の最小範囲を検討してください）。',
  'Deny public writes until ownership and field validation are defined. Review availability impact before applying.': '所有者確認とフィールド検証が定義されるまで公開書き込みを拒否します。適用前に影響範囲を確認してください。',
  'Restrict recursive matches to intended collections or object prefixes and enforce ownership at every matching allow clause.': '再帰ワイルドカード `{allPaths=**}` の適用範囲を必要なコレクションやプレフィックスに限定し、各 allow 句で認証・所有者確認を強制してください。',
  'Use keys().hasOnly(approvedFields) for creates and diff(resource.data).affectedKeys().hasOnly(approvedFields) for updates. Choose allowed fields from the application schema.': '作成時は `keys().hasOnly(approvedFields)`、更新時は `diff(resource.data).affectedKeys().hasOnly(approvedFields)` を使用し、書き換え可能なフィールドを明示的に制限してください。',
  'Remove allUsers/allAuthenticatedUsers invoker grants and grant invocation to the required identities only.': '`allUsers` / `allAuthenticatedUsers` の公開呼び出し権限を削除し、必要なサービスアカウントや認証済みIDのみに付与してください。',
  'Restrict ingress to internal traffic; verify that required callers still have a supported route.': 'Ingress を内部トラフィック（または内部ロードバランサー経由）に制限し、正規の呼び出し元経路を確認してください。',
  'Use a dedicated runtime service account with resource-scoped permissions required by this workload.': '既定サービスアカウントの使用をやめ、ワークロード固有の最小権限を持つ専用サービスアカウントへ分離してください。',
  'Remove unnecessary impersonation or policy-administration grants; scope necessary grants to named service accounts.': '不要なサービスアカウントなりすまし権限やIAM管理権限を削除し、必要な場合は特定の対象サービスアカウントにスコープを限定してください。',
  'Bind the provider to an exact trusted repository and owner using a restrictive attribute condition; validate subject and branch claims.': 'Workload Identity Pool Provider の `attribute_condition` で信頼するGitHubリポジトリ（`owner/repo`）を厳密に固定してください。',
  'Pin the workload identity provider and service account, restrict token permissions to the deployment job, and constrain repository claims on the provider.': 'ワークフローの Workload Identity Provider とサービスアカウントを固定し、トークン権限を該当ジョブのみに制限してください。',
  'Review the recorded logging change, restore required audit collection and sink routing through an approved change, and restrict logging administration to designated responders.': '記録されたログ設定・シンク変更を確認して監査ログ収集を復旧し、ロギング管理権限を限定してください。',
  'Investigate the recorded identity or IAM policy change; revoke unapproved credentials and grants through incident response, and constrain workload identity providers to trusted subjects.': '記録されたID・IAMポリシー変更を調査し、未承認の鍵や権限付与を失効させてください。',
  'Review the observed caller and service account delegation chain, remove unnecessary impersonation grants, and scope approved delegation to named identities and resources.': '観測された呼び出し元とサービスアカウント委任チェーンを確認し、不要ななりすまし権限を削除してください。',
  'Validate the observed data access against workload requirements, investigate unapproved access, and restrict resource permissions to the intended identities.': '観測された機密データアクセスが業務要件通りか確認し、リソース権限を最小化してください。',
  'Review the active Security Command Center finding and affected resource configuration, confirm the exposure, and apply a resource-specific remediation through the approved change process.': 'アクティブな Security Command Center (SCC) 検出事項と対象リソース設定を確認し、露出を遮断してください。',
  'Configure workload_identity_config on the cluster and assign a dedicated, least-privilege service_account to every node pool instead of the default Compute Engine account.': 'GKEクラスタで `workload_identity_config` を有効化し、各ノードプールに既定SAではなく最小権限の専用サービスアカウントを割り当ててください。',
  'Remove 0.0.0.0/0 from authorized_networks and connect through Cloud SQL Auth Proxy, Private Service Connect, or private IP.': '`authorized_networks` から `0.0.0.0/0` を削除し、Cloud SQL Auth Proxy・Private Service Connect・プライベートIP経由で接続してください。',
  'Set ssl_mode = "ENCRYPTED_ONLY" (or require_ssl = true) and disable public IPv4 (ipv4_enabled = false) where private connectivity is available.': '`ssl_mode = "ENCRYPTED_ONLY"`（または `require_ssl = true`）を設定してTLS暗号化を強制し、プライベート接続が可能な場合は公開IPv4（`ipv4_enabled = false`）を無効化してください。',
  'Set deletion_protection = true and enable automated backups (backup_configuration { enabled = true }) on production Cloud SQL instances.': '本番 Cloud SQL インスタンスで削除保護（`deletion_protection = true`）と自動バックアップ（`backup_configuration { enabled = true }`）を有効化してください。',
  'Set disable_public_ip = true (or no_public_ip = true) on Vertex AI Workbench / Notebook instances and attach a dedicated least-privilege service account.': 'Vertex AI Workbench / Notebook インスタンスで公開IPを無効化（`disable_public_ip = true`）し、最小権限の専用サービスアカウントを割り当ててください。',
  'Remove allUsers and allAuthenticatedUsers from BigQuery dataset access blocks and grant access only to specific organizational principals.': 'BigQuery データセットのアクセス設定から `allUsers` / `allAuthenticatedUsers` を削除し、組織内の認可されたプリンシパルのみに権限を付与してください。',
  'Configure an explicit scaling { max_instance_count = ... } upper bound on Cloud Run and Cloud Functions to prevent Denial-of-Wallet cost spikes.': 'Cloud Run / Cloud Functions に明示的な `max_instance_count` 上限を設定し、Denial-of-Wallet（クラウド課金爆発）を防止してください。',
  'Pin resource location/region to approved domestic regions (such as asia-northeast1 Tokyo or asia-northeast2 Osaka for Japan Government Cloud & municipal workloads) instead of multi-region or foreign regions.': 'ガバメントクラウド・国内データ主権に準拠するため、リソースの `location` / `region` を日本国内リージョン（`asia-northeast1` 東京 または `asia-northeast2` 大阪）に固定してください。',
  'Upgrade Cloud SQL availability_type from "ZONAL" to "REGIONAL" to ensure automatic multi-zone failover for disaster recovery (BCP) and high availability.': '災害時BCP・業務継続性確保のため、Cloud SQL の `availability_type` を `"ZONAL"` から `"REGIONAL"`（マルチゾーン高可用性）へ変更してください。',
  'Add a lifecycle_rule block to transition or expire stale objects automatically and prevent unbounded monthly storage cost growth.': '不要データの自動アーカイブ・削除を行う `lifecycle_rule` ブロックを追加し、毎月のストレージ課金の肥大化を防止してください。',
  'Configure encryption { default_kms_key_name = ... } using a customer-managed Cloud KMS key (CMEK) to enforce cryptographic data sovereignty.': '顧客管理の Cloud KMS 暗号鍵（`encryption { default_kms_key_name = ... }`）を設定し、暗号鍵の主権・失効管理を自社統制下に置いてください。',
  'Pin GitHub Actions uses: steps to immutable commit SHAs (or verified release tags) and replace permissions: write-all with least-privilege read permissions.': 'GitHub Actions の `uses:` を不変のコミットSHA（または検証済みリリースタグ）に固定し、`permissions: write-all` を最小限の `contents: read` 等に縮小してください。',
  'Set S3 bucket ACL to "private" and enforce block_public_acls = true and block_public_policy = true on aws_s3_bucket_public_access_block.': 'S3 バケットの ACL を `"private"` に設定し、`aws_s3_bucket_public_access_block` で `block_public_acls = true` および `block_public_policy = true` を強制してください。',
  'Set publicly_accessible = false on aws_db_instance and place the database in isolated private VPC subnets.': '`aws_db_instance` の `publicly_accessible = false` を設定し、データベースをプライベートVPCサブネット内に隔離してください。',
  'Constrain token.actions.githubusercontent.com:sub in assume_role_policy to a specific trusted repository (repo:owner/name:ref:refs/heads/main).': '`assume_role_policy` の条件句で `token.actions.githubusercontent.com:sub` を信頼する特定リポジトリ（`repo:owner/name:ref:refs/heads/main`）に固定してください。',
  'Set allow_nested_items_to_be_public = false (and allow_blob_public_access = false) on azurerm_storage_account.': '`azurerm_storage_account` で `allow_nested_items_to_be_public = false` を設定し、匿名パブリックアクセスを遮断してください。',
  'Set public_network_access_enabled = false on Azure Database servers and route traffic through Azure Private Endpoint.': 'Azure Database サーバーで `public_network_access_enabled = false` を設定し、Azure Private Endpoint 経由の閉域通信に限定してください。',
  'Remove google_service_account_key from Terraform state, revoke the exported key in IAM, migrate workloads to Workload Identity Federation, and enforce constraints/iam.disableServiceAccountKeyCreation.': 'Terraform から `google_service_account_key` を削除して IAM 側で即時失効し、Workload Identity Federation への移行と Organization Policy `iam.disableServiceAccountKeyCreation` を強制してください。',
  'Enforce the Organization Policy guardrail (enforced = true / enforce = "TRUE") to block key creation, public storage ACLs, public Cloud SQL IPs, or default VPC networks.': 'Organization Policy ガードレール（`enforced = true` / `enforce = "TRUE"`）を有効化し、静的鍵作成・公開バケット・公開SQL・既定VPCの逸脱を組織レベルでブロックしてください。',
  'Enable uniform_bucket_level_access = true and public_access_prevention = "enforced" on Cloud Storage buckets.': 'Cloud Storage バケットで `uniform_bucket_level_access = true` および `public_access_prevention = "enforced"` を有効化してください。',
  'Set public_endpoint_enabled = false on Vertex AI endpoints and route inference/vector traffic privately via Private Service Connect inside VPC Service Controls.': 'Vertex AI エンドポイントで `public_endpoint_enabled = false` を設定し、VPC Service Controls 境界内の Private Service Connect 経由で閉域アクセスしてください。',
  'Set filter_enforcement = "ENABLED" on Model Armor prompt injection/jailbreak, malicious URI, and SDP inspection filters.': 'Model Armor テンプレートでプロンプト注入・悪性URI・SDPフィルタの `filter_enforcement = "ENABLED"` を強制してください。',
  'Specify restricted_services (aiplatform, storage, bigquery, secretmanager) and remove ANY_IDENTITY wildcard ingress rules from the VPC Service Controls perimeter.': 'VPC Service Controls 境界の `restricted_services` に Vertex AI / Storage / BigQuery / Secret Manager を指定し、`ANY_IDENTITY` + `"*"` のバイパス定義を削除してください。',
  'Require cryptographic container image attestations in Binary Authorization (REQUIRE_ATTESTATION / PROJECT_SINGLETON_POLICY_ENFORCE) instead of ALWAYS_ALLOW or DISABLED.': 'Binary Authorization を `ALWAYS_ALLOW` / `DISABLED` から変更し、CI/CD 署名検証必須（`REQUIRE_ATTESTATION` / `PROJECT_SINGLETON_POLICY_ENFORCE`）を強制してください。',
  'Remove 0.0.0.0/0 and ::/0 from ingress firewall rules exposing management/DB ports or protocol "all"; restrict source_ranges to IAP (35.235.240.0/20) or private VPC CIDRs.': '管理・DBポートまたは全プロトコルを公開するファイアウォールから `0.0.0.0/0` / `::/0` を削除し、IAP (`35.235.240.0/20`) または閉域 CIDR に制限してください。',
  'Attach a dedicated least-privilege service account, disable serial-port-enable, and keep Shielded VM integrity controls (enable_secure_boot, enable_vtpm, enable_integrity_monitoring) enabled.': 'Compute VM に最小権限の専用サービスアカウントを割り当て、`serial-port-enable` の無効化および Shielded VM 制御の有効化を維持してください。',
  'Set rotation_period = "7776000s" (90 days or shorter) on ENCRYPT_DECRYPT Cloud KMS crypto keys.': 'Cloud KMS 対称暗号鍵に 90日以内（`rotation_period = "7776000s"`）の自動ローテーションを設定してください。',
  'Replace literal secret env { value = "..." } definitions with Secret Manager references via value_source { secret_key_ref { ... } }.': 'Cloud Run / Functions の平文シークレット環境変数（`value = "..."`）を廃止し、`value_source { secret_key_ref { ... } }` 経由で Secret Manager を参照してください。',
  'Set locked = true on Cloud Logging audit log buckets (note: locking a bucket permanently prevents deleting the bucket or shortening retention).': 'Cloud Logging 監査ログバケットで `locked = true` を設定し、WORM 改ざん防止を強制してください（※ロックは不可逆操作です）。',
  'Attach a Cloud Armor WAF security_policy (and IAP where applicable) to externally facing google_compute_backend_service resources.': '外部公開 Backend Service に Cloud Armor WAF（`security_policy`）および必要に応じた IAP を接続してください。',
};

function localizeRemediationJa(text: string): string {
  const clean = displayText(text);
  return REMEDIATION_JA[clean] ?? clean;
}

export function formatTable(
  graph: GraphResult,
  prover?: DualProverVerdict,
  remediations: Remediation[] = [],
  lang: ReportLanguage = 'en',
  coverageLedger?: CoverageGapLedger,
  decisionBrief?: DecisionBrief,
): string {
  const effectiveBrief =
    decisionBrief ??
    buildCloudDecisionBrief({
      graph,
      computeMetricsFn: computeConsultingMetrics,
    });
  if (lang === 'ja') {
    const lines = ['LONGINUS', '重大度    場所      検出内容'];
    for (const finding of graph.findings) {
      const titleJa = RULE_TITLE_JA[finding.ruleId] ?? displayText(finding.title);
      const msgJa = RULE_MESSAGE_JA[finding.ruleId] ?? displayText(finding.message);
      lines.push(`${finding.severity.toUpperCase().padEnd(8)}  ${displayText(finding.location.file)}:${finding.location.line}  ${titleJa} [${finding.ruleId}]`);
      lines.push(`          ${msgJa}`);
    }
    if (!graph.findings.length) lines.push('解析対象の入力で指摘は検出されませんでした（指摘なし・安全性の完全な保証ではありません）。');
    for (const path of graph.paths) lines.push(`攻撃経路 ${path.severity.toUpperCase()} (${path.confidence === 'confirmed' ? '確定' : '潜在'}): ${localizePathJa(path.description)}`);
    for (const limitation of graph.limitations) lines.push(`制約事項: ${localizeLimitationJa(limitation)}`);
    if (coverageLedger && coverageLedger.gaps.length > 0) {
      lines.push(`未監査・限界開示: 深層SAST対象 ${coverageLedger.deepAuditedFileCount} 件 / ロックファイル索引 ${coverageLedger.lockedPackagesIndexed} パッケージ`);
      for (const gap of coverageLedger.gaps) {
        const sampleNote = gap.samplePaths.length > 0 ? ` (${gap.samplePaths.map(displayText).join(', ')})` : '';
        lines.push(`  未監査・限界開示 [${gap.category}]: ${displayText(gap.labelJa)}${sampleNote}`);
      }
    }
    if (prover) {
      lines.push(`Prover判定 ${prover.mode}: ${prover.status}`);
      for (const [lane, verdict] of Object.entries(prover.lanes)) lines.push(`  ${lane}: ${verdict.status} — ${displayText(verdict.rationale)}`);
    }
    for (const remediation of remediations) {
      lines.push(`修正提案 ${remediation.findingId}: ${localizeRemediationJa(remediation.description)}`);
      if (remediation.diff) lines.push(remediation.diff.trimEnd());
    }
    const scoreStr =
      effectiveBrief.beforeScore === null
        ? 'N/A'
        : `${effectiveBrief.beforeScore}/100 → ${effectiveBrief.projectedAfterScore ?? effectiveBrief.beforeScore}/100 (+${effectiveBrief.projectedGain}点)`;
    lines.push(`スコア(前後予測): ${scoreStr} | 温度感: ${effectiveBrief.temperatureLabelJa}`);
    lines.push(`つまり何が言いたいか: ${effectiveBrief.bottomLineJa}`);
    lines.push(`改修メリット: ${effectiveBrief.prosSummaryJa[0] ?? '-'}`);
    lines.push(`改修デメリット: ${effectiveBrief.consSummaryJa[0] ?? '-'}`);
    return lines.join('\n') + '\n';
  }
  const lines = ['LONGINUS', 'SEVERITY  LOCATION  FINDING'];
  for (const finding of graph.findings) {
    lines.push(`${finding.severity.toUpperCase().padEnd(8)}  ${displayText(finding.location.file)}:${finding.location.line}  ${displayText(finding.title)} [${finding.ruleId}]`);
    lines.push(`          ${displayText(finding.message)}`);
  }
  if (!graph.findings.length) lines.push('No findings in the analyzed inputs; this is not a completeness guarantee.');
  for (const path of graph.paths) lines.push(`PATH ${path.severity.toUpperCase()} (${path.confidence}): ${displayText(path.description)}`);
  for (const limitation of graph.limitations) lines.push(`LIMITATION: ${displayText(limitation)}`);
  if (coverageLedger && coverageLedger.gaps.length > 0) {
    lines.push(`COVERAGE BOUNDARY: Deep SAST source files=${coverageLedger.deepAuditedFileCount}, Locked packages indexed=${coverageLedger.lockedPackagesIndexed}`);
    for (const gap of coverageLedger.gaps) {
      const sampleNote = gap.samplePaths.length > 0 ? ` (${gap.samplePaths.map(displayText).join(', ')})` : '';
      lines.push(`  COVERAGE BOUNDARY [${gap.category}]: ${displayText(gap.labelEn)}${sampleNote}`);
    }
  }
  if (prover) {
    lines.push(`PROVER ${prover.mode}: ${prover.status}`);
    for (const [lane, verdict] of Object.entries(prover.lanes)) lines.push(`  ${lane}: ${verdict.status} — ${displayText(verdict.rationale)}`);
  }
  for (const remediation of remediations) {
    lines.push(`PROPOSAL ${remediation.findingId}: ${displayText(remediation.description)}`);
    if (remediation.diff) lines.push(remediation.diff.trimEnd());
  }
  const scoreStrEn =
    effectiveBrief.beforeScore === null
      ? 'N/A'
      : `${effectiveBrief.beforeScore}/100 -> ${effectiveBrief.projectedAfterScore ?? effectiveBrief.beforeScore}/100 (+${effectiveBrief.projectedGain} pts)`;
  lines.push(`SCORE (Before -> After): ${scoreStrEn} | Temperature: ${effectiveBrief.temperatureLabelEn}`);
  lines.push(`BOTTOM LINE: ${effectiveBrief.bottomLineEn}`);
  lines.push(`PROS: ${effectiveBrief.prosSummaryEn[0] ?? '-'}`);
  lines.push(`CONS: ${effectiveBrief.consSummaryEn[0] ?? '-'}`);
  return lines.join('\n') + '\n';
}

function controlDomain(ruleId: string): string {
  if (ruleId.startsWith('firebase/') || ruleId.startsWith('bigquery/') || ruleId.startsWith('data/') || ruleId.startsWith('gov/') || ruleId.startsWith('storage/') || ruleId.startsWith('vpcsc/') || ruleId.startsWith('kms/') || ruleId === 'aws/public-s3-bucket' || ruleId === 'azure/public-storage-blob') return 'Firebase & Data Perimeter';
  if (ruleId.startsWith('iam/') || ruleId.startsWith('wif/') || ruleId.startsWith('cicd/') || ruleId.startsWith('orgpolicy/') || ruleId === 'aws/unpinned-github-oidc') return 'Identity & Workload Federation';
  if (ruleId.startsWith('gke/') || ruleId.startsWith('compute/') || ruleId.startsWith('network/') || ruleId.startsWith('run/') || ruleId === 'sql/public-authorized-network' || ruleId === 'sql/unencrypted-public-ip' || ruleId.startsWith('gcp/') || ruleId.startsWith('supplychain/') || ruleId === 'aws/public-rds-instance' || ruleId === 'azure/public-database-network') return 'Cloud Workload & Database Hardening';
  if (ruleId.startsWith('vertex/') || ruleId.startsWith('audit/') || ruleId.startsWith('scc/') || ruleId.startsWith('logging/')) return 'AI / Vertex & Runtime Threat Governance';
  if (ruleId.startsWith('finops/') || ruleId === 'sql/missing-resilience-guardrails' || ruleId.startsWith('sre/')) return 'FinOps Cost Guardrails & Resilience';
  return 'Scan Completeness & Input Safety';
}

interface ComplianceMapping {
  enterprise: string;
  municipalJa: string;
  municipalEn: string;
  smeJa: string;
  smeEn: string;
}

const COMPLIANCE_MAP: Record<string, ComplianceMapping> = {
  'firebase/public-read': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.3 / NIST PR.AA-03',
    municipalJa: '総務省ガイドライン(β\'モデル) アクセス制御 / ISMAP 9.4',
    municipalEn: 'MIC Municipal Security Guideline (Access Control) / ISMAP 9.4',
    smeJa: '個人情報保護法第23条(安全管理措置) / IPA 5か条(公開設定確認)',
    smeEn: 'APPI Art.23 (Data Safeguards) / IPA 5 Principles',
  },
  'firebase/public-write': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.3 / NIST PR.DS-01',
    municipalJa: '総務省ガイドライン 改ざん防止・認可統制 / ISMAP 9.4.1',
    municipalEn: 'MIC Municipal Security Guideline (Integrity) / ISMAP 9.4.1',
    smeJa: '経産省サプライチェーン評価(データ改ざん防止) / 個人情報保護法第23条',
    smeEn: 'METI Supply-Chain Security (Integrity) / APPI Art.23',
  },
  'firebase/recursive-wildcard': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.3 / NIST PR.AA-05',
    municipalJa: '総務省ガイドライン 最小権限原則 / デジタル庁GC基準',
    municipalEn: 'MIC Municipal Security Guideline (Least Privilege)',
    smeJa: '個人情報保護法第23条(意図せぬ情報露出防止)',
    smeEn: 'APPI Art.23 (Unintended Data Exposure Prevention)',
  },
  'firebase/privilege-fields': {
    enterprise: 'SOC2 CC6.3 / ISO27001 A.8.2 / NIST PR.AA-05',
    municipalJa: '総務省ガイドライン 職務分掌・権限昇格防止 / ISMAP 9.2',
    municipalEn: 'MIC Municipal Guideline (Privilege Separation) / ISMAP 9.2',
    smeJa: '経産省サプライチェーン評価(不正権限変更防止)',
    smeEn: 'METI Supply-Chain Security (Privilege Control)',
  },
  'gcp/public-service': {
    enterprise: 'SOC2 CC6.6 / ISO27001 A.8.20 / NIST PR.IR-01',
    municipalJa: '総務省 三層の対策(インターネット接続系分離) / ISMAP 13.1',
    municipalEn: 'MIC Three-Tier Isolation / ISMAP 13.1',
    smeJa: 'IPA サイバーセキュリティお助け隊基準(外部公開制限)',
    smeEn: 'IPA SME Cyber Security Standard (Perimeter Control)',
  },
  'gcp/public-ingress': {
    enterprise: 'SOC2 CC6.6 / ISO27001 A.8.22 / NIST PR.IR-01',
    municipalJa: 'デジタル庁ガバメントクラウド 閉域網・経路統制 / ISMAP 13.1.3',
    municipalEn: 'Digital Agency GovCloud Network Boundary / ISMAP 13.1.3',
    smeJa: '経産省サプライチェーン評価(ネットワーク境界防御)',
    smeEn: 'METI Supply-Chain Security (Network Boundary)',
  },
  'iam/default-service-account': {
    enterprise: 'SOC2 CC6.3 / ISO27001 A.8.2 / NIST PR.AA-05',
    municipalJa: 'デジタル庁ガバメントクラウド IAM最小権限 / ISMAP 9.2.3',
    municipalEn: 'Digital Agency GovCloud IAM Least Privilege / ISMAP 9.2.3',
    smeJa: '経産省サプライチェーン評価(特権ID管理・使い回し禁止)',
    smeEn: 'METI Supply-Chain Security (Privileged ID Hygiene)',
  },
  'iam/privilege-escalation': {
    enterprise: 'SOC2 CC6.2 / ISO27001 A.8.2 / NIST PR.AA-05',
    municipalJa: '総務省ガイドライン 特権ID統制 / ISMAP 9.2.3',
    municipalEn: 'MIC Municipal Privileged Access Control / ISMAP 9.2.3',
    smeJa: '経産省サプライチェーン評価(管理者権限の最小化)',
    smeEn: 'METI Supply-Chain Security (Admin Least Privilege)',
  },
  'wif/unpinned-provider': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.5 / NIST PR.AA-01',
    municipalJa: 'デジタル庁ガバメントクラウド 外部連携認証固定 / ISMAP 9.4.2',
    municipalEn: 'Digital Agency GovCloud Federated Trust / ISMAP 9.4.2',
    smeJa: '経産省サプライチェーン評価(委託先・外部接続認証の制限)',
    smeEn: 'METI Supply-Chain Security (Third-Party Auth Pinning)',
  },
  'gke/node-identity-exposure': {
    enterprise: 'SOC2 CC6.3 / ISO27001 A.8.9 / NIST PR.PS-01',
    municipalJa: 'デジタル庁ガバメントクラウド コンテナ分離統制 / ISMAP 12.1',
    municipalEn: 'Digital Agency GovCloud Container Hardening / ISMAP 12.1',
    smeJa: '経産省サプライチェーン評価(サーバー実行権限の分離)',
    smeEn: 'METI Supply-Chain Security (Workload Isolation)',
  },
  'sql/public-authorized-network': {
    enterprise: 'SOC2 CC6.6 / ISO27001 A.8.20 / NIST PR.DS-01',
    municipalJa: '総務省 三層の対策(基幹DBのインターネット直接接続禁止) / ISMAP 13.1',
    municipalEn: 'MIC Three-Tier DB Isolation / ISMAP 13.1',
    smeJa: '個人情報保護法第23条 / IPA(顧客DBの外部直結遮断)',
    smeEn: 'APPI Art.23 / IPA (Database Perimeter Isolation)',
  },
  'sql/unencrypted-public-ip': {
    enterprise: 'SOC2 CC6.7 / ISO27001 A.8.24 / NIST PR.DS-02',
    municipalJa: '総務省ガイドライン 通信経路の暗号化(TLS強制) / ISMAP 10.1',
    municipalEn: 'MIC Guideline In-Transit Encryption (TLS) / ISMAP 10.1',
    smeJa: '個人情報保護法第23条(通信の暗号化措置)',
    smeEn: 'APPI Art.23 (Encryption in Transit)',
  },
  'sql/missing-resilience-guardrails': {
    enterprise: 'SOC2 A1.2 / ISO27001 A.8.13 / NIST PR.IR-04',
    municipalJa: '総務省ガイドライン 業務継続計画(BCP)・データ保全 / ISMAP 12.3',
    municipalEn: 'MIC Municipal BCP & Backup Integrity / ISMAP 12.3',
    smeJa: 'IPA ランサムウェア対策(自動バックアップ＆誤削除防止)',
    smeEn: 'IPA Ransomware Resilience (Automated Backup & Deletion Lock)',
  },
  'vertex/public-workbench-exposure': {
    enterprise: 'SOC2 CC6.6 / ISO27001:2022 A.8.20 / ISO42001 A.6 / NIST AI RMF Manage-2',
    municipalJa: '総務省・デジタル庁 生成AI利活用ガイドライン(閉域AI環境・GCAS) / ISMAP',
    municipalEn: 'Digital Agency GenAI Governance (Private AI Runtime) / ISMAP',
    smeJa: '経産省 AI事業者ガイドライン・サプライチェーン評価(AI環境の情報漏洩防止)',
    smeEn: 'METI AI & Supply-Chain Governance Guideline (AI Runtime Protection)',
  },
  'bigquery/public-dataset-exposure': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.3 / NIST PR.DS-01',
    municipalJa: '総務省ガイドライン 住民・統計データの非公開統制 / ISMAP 8.2',
    municipalEn: 'MIC Municipal Data Classification & Access / ISMAP 8.2',
    smeJa: '個人情報保護法第23条(分析データ・顧客名簿の外部漏洩防止)',
    smeEn: 'APPI Art.23 (Analytics & Customer Data Protection)',
  },
  'finops/unbounded-serverless-scaling': {
    enterprise: 'SOC2 A1.1 / ISO27001 A.8.6 / NIST PR.IR-03 (FinOps Capacity)',
    municipalJa: 'デジタル庁ガバメントクラウド 歳出予算超過防止・上限統制',
    municipalEn: 'Digital Agency GovCloud Budget Cap & Capacity Control',
    smeJa: '中小企業FinOps(クラウド請求書の突発的な高額課金防止)',
    smeEn: 'SME FinOps (Monthly Cloud Bill Spike Protection)',
  },
  'gov/data-residency-violation': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.5.34 / GDPR & Sovereign Data Residency',
    municipalJa: 'デジタル庁ガバメントクラウド 国内データ主権(東京・大阪リージョン限定)',
    municipalEn: 'Digital Agency GovCloud Domestic Data Residency (JP Only)',
    smeJa: '個人情報保護法第28条(外国にある第三者への提供制限・国内保管)',
    smeEn: 'APPI Art.28 (Cross-Border Data Transfer & Domestic Storage)',
  },
  'sre/single-zone-database': {
    enterprise: 'SOC2 A1.2 / ISO27001 A.8.14 / NIST PR.IR-04 (Multi-Zone HA)',
    municipalJa: '総務省 自治体BCP・震災時システム継続要件(マルチゾーン冗長化)',
    municipalEn: 'MIC Municipal Disaster BCP (Multi-Zone High Availability)',
    smeJa: '中小企業事業継続力強化計画(災害時のシステム停止防止)',
    smeEn: 'SME Business Continuity Plan (Disaster Failover)',
  },
  'finops/storage-missing-lifecycle': {
    enterprise: 'SOC2 A1.1 / ISO27001 A.8.10 / FinOps Storage Lifecycle',
    municipalJa: 'デジタル庁ガバメントクラウド 公文書・ログ保管期限と運用費最適化',
    municipalEn: 'Digital Agency GovCloud Retention & Storage Cost Optimization',
    smeJa: '中小企業FinOps(不要データの自動整理による毎月の固定費削減)',
    smeEn: 'SME FinOps (Automated Storage Cleanup & Cost Reduction)',
  },
  'data/missing-cmek-encryption': {
    enterprise: 'SOC2 CC6.7 / ISO27001 A.8.24 / NIST PR.DS-01 (CMEK Key Sovereignty)',
    municipalJa: 'デジタル庁ガバメントクラウド・ISMAP 10.1.2 暗号鍵の主体管理(CMEK)',
    municipalEn: 'Digital Agency GovCloud & ISMAP 10.1.2 Customer-Managed Keys',
    smeJa: '個人情報保護法第23条(高度暗号化・鍵管理の厳格化)',
    smeEn: 'APPI Art.23 (Customer-Controlled Encryption Keys)',
  },
  'cicd/unpinned-workflow-action': {
    enterprise: 'SOC2 CC8.1 / ISO27001 A.8.25 / NIST SR.1 (CI/CD Supply Chain)',
    municipalJa: '総務省ガイドライン 委託先・開発パイプラインの改ざん防止 / ISMAP 14.2',
    municipalEn: 'MIC Guideline Software Supply-Chain Integrity / ISMAP 14.2',
    smeJa: '経産省サプライチェーン評価(開発・更新プログラム経由の侵入防止)',
    smeEn: 'METI Supply-Chain Security (CI/CD Pipeline Integrity)',
  },
  'aws/public-s3-bucket': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.3 / NIST PR.DS-01 (S3 Public Access Block)',
    municipalJa: 'デジタル庁ガバメントクラウド(AWS) S3パブリックアクセス完全遮断 / ISMAP 9.4',
    municipalEn: 'Digital Agency GovCloud (AWS) S3 Public Access Block / ISMAP 9.4',
    smeJa: '個人情報保護法第23条 / IPA(クラウドストレージの公開設定遮断)',
    smeEn: 'APPI Art.23 / IPA (S3 Bucket Public Exposure Prevention)',
  },
  'aws/public-rds-instance': {
    enterprise: 'SOC2 CC6.6 / ISO27001 A.8.20 / NIST PR.IR-01 (RDS Private Subnet Isolation)',
    municipalJa: '総務省 三層の対策・ガバメントクラウド(AWS) 基幹DBの閉域分離 / ISMAP 13.1',
    municipalEn: 'MIC Three-Tier DB Isolation (AWS RDS Private Subnet) / ISMAP 13.1',
    smeJa: '個人情報保護法第23条 / IPA(顧客DBの外部公開遮断)',
    smeEn: 'APPI Art.23 / IPA (RDS Public Endpoint Prohibition)',
  },
  'aws/unpinned-github-oidc': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.5 / NIST PR.AA-01 (AWS OIDC Subject Pinning)',
    municipalJa: 'デジタル庁ガバメントクラウド(AWS) 外部連携OIDC認証固定 / ISMAP 9.4.2',
    municipalEn: 'Digital Agency GovCloud (AWS) OIDC Subject Pinning / ISMAP 9.4.2',
    smeJa: '経産省サプライチェーン評価(委託先・外部接続認証の制限)',
    smeEn: 'METI Supply-Chain Security (AWS OIDC Repository Pinning)',
  },
  'azure/public-storage-blob': {
    enterprise: 'SOC2 CC6.1 / ISO27001 A.8.3 / NIST PR.DS-01 (Azure Blob Private Access)',
    municipalJa: 'デジタル庁ガバメントクラウド(Azure) 匿名Blobアクセス禁止 / ISMAP 9.4',
    municipalEn: 'Digital Agency GovCloud (Azure) Anonymous Blob Prohibition / ISMAP 9.4',
    smeJa: '個人情報保護法第23条(クラウドストレージの外部公開防止)',
    smeEn: 'APPI Art.23 (Azure Blob Public Access Prevention)',
  },
  'azure/public-database-network': {
    enterprise: 'SOC2 CC6.6 / ISO27001:2022 A.8.20 / NIST CSF 2.0 PR.IR-01 (Azure Private Link)',
    municipalJa: '総務省 三層の対策・ガバメントクラウド(Azure) DB閉域網接続 / ISMAP 13.1',
    municipalEn: 'MIC Three-Tier DB Isolation (Azure Private Endpoint) / ISMAP 13.1',
    smeJa: '個人情報保護法第23条(データベースのインターネット直結遮断)',
    smeEn: 'APPI Art.23 (Azure Database Public Network Isolation)',
  },
  'iam/static-service-account-key': {
    enterprise: 'SOC2 CC6.1 / ISO27001:2022 A.5.17 / NIST CSF 2.0 PR.AA-01 (Keyless WIF)',
    municipalJa: 'デジタル庁ガバメントクラウド 静的秘密鍵禁止・WIF移行 / ISMAP 9.4',
    municipalEn: 'Digital Agency GovCloud Keyless WIF Mandate / ISMAP 9.4',
    smeJa: '経産省サプライチェーン評価(固定秘密鍵の排除・漏洩防止)',
    smeEn: 'METI Supply-Chain Security (Static Key Elimination)',
  },
  'orgpolicy/guardrail-disabled': {
    enterprise: 'SOC2 CC5.2 / ISO27001:2022 A.8.9 / NIST CSF 2.0 GV.OC-03 (Org Policy)',
    municipalJa: 'デジタル庁ガバメントクラウド 組織ポリシー強制ガードレール / ISMAP 6.2',
    municipalEn: 'Digital Agency GovCloud Organization Policy Guardrails / ISMAP 6.2',
    smeJa: 'IPA 情報セキュリティ5か条・組織一括ガードレール統制',
    smeEn: 'IPA Security Baseline (Centralized Cloud Guardrails)',
  },
  'storage/public-access-guardrail-disabled': {
    enterprise: 'SOC2 CC6.1 / ISO27001:2022 A.8.3 / NIST CSF 2.0 PR.DS-01 (UBLA & PAP)',
    municipalJa: '総務省ガイドライン・デジタル庁 GCAS バケット公開防止強制 / ISMAP 9.4',
    municipalEn: 'Digital Agency GovCloud Storage Public Access Prevention / ISMAP 9.4',
    smeJa: '個人情報保護法第23条(誤設定による公開データ流出の恒久遮断)',
    smeEn: 'APPI Art.23 (Uniform Bucket-Level & Public Access Prevention)',
  },
  'vertex/public-ai-endpoint': {
    enterprise: 'SOC2 CC6.6 / ISO27001:2022 A.8.20 / ISO42001 A.6 / NIST AI RMF Manage-2',
    municipalJa: '総務省・デジタル庁 生成AIガイドライン(閉域推論基盤・PSC接続) / ISMAP',
    municipalEn: 'Digital Agency GenAI Governance (Private AI Endpoints / PSC) / ISMAP',
    smeJa: '経産省 AI事業者ガイドライン(AI推論API・RAG資産の非公開保護)',
    smeEn: 'METI AI Governance Guideline (Private Inference Perimeter)',
  },
  'vertex/model-armor-disabled': {
    enterprise: 'SOC2 CC6.8 / ISO42001:2023 A.9 / NIST AI 600-1 & AI RMF Measure-2 (Model Armor)',
    municipalJa: 'デジタル庁・総務省 生成AI利用におけるプロンプト注入・情報漏洩対策',
    municipalEn: 'Digital Agency GenAI Prompt-Injection & Data-Leakage Screening',
    smeJa: '経産省 AI事業者ガイドライン(AI入出力フィルタリングと機密保護)',
    smeEn: 'METI AI Governance Guideline (Prompt & PII Screening Controls)',
  },
  'vpcsc/permissive-perimeter': {
    enterprise: 'SOC2 CC6.6 / ISO27001:2022 A.8.22 / NIST CSF 2.0 PR.DS-01 (VPC Service Controls)',
    municipalJa: '総務省 三層の対策・β\'モデル データ持ち出し境界統制 (VPC-SC) / ISMAP 13.1',
    municipalEn: 'MIC Three-Tier / GovCloud Data Exfiltration Perimeter (VPC-SC) / ISMAP 13.1',
    smeJa: '個人情報保護法第23条・経産省評価(API経由のデータ持ち出し遮断)',
    smeEn: 'APPI Art.23 & METI (Cloud Service Perimeter Egress Guard)',
  },
  'supplychain/binary-authorization-disabled': {
    enterprise: 'SOC2 CC8.1 / ISO27001:2022 A.8.25 / NIST SSDF PW.4 (Binary Authorization)',
    municipalJa: 'デジタル庁ガバメントクラウド・ISMAP 14.2 署名済みコンテナ実行強制',
    municipalEn: 'Digital Agency GovCloud & ISMAP 14.2 Signed Container Attestation',
    smeJa: '経産省サプライチェーン評価(改ざん・未検証コンテナ実行の防止)',
    smeEn: 'METI Supply-Chain Security (Binary Authorization Attestation)',
  },
  'compute/open-firewall-ingress': {
    enterprise: 'SOC2 CC6.6 / ISO27001:2022 A.8.20 / CIS GCP 3.6-3.7 (Firewall Ingress)',
    municipalJa: '総務省 三層の対策・ISMAP 13.1 インターネット接続口・保守ポート遮断',
    municipalEn: 'MIC Three-Tier Isolation / ISMAP 13.1 Firewall Perimeter Control',
    smeJa: 'IPA サイバーセキュリティ5か条(不要ポート公開遮断・ランサムウェア侵入防止)',
    smeEn: 'IPA SME Security Baseline (Close Exposed SSH/RDP/DB Ports)',
  },
  'compute/exposed-vm-instance': {
    enterprise: 'SOC2 CC6.3 / ISO27001:2022 A.8.9 / CIS GCP 4.1-4.9 (Shielded VM & Least Privilege)',
    municipalJa: 'デジタル庁ガバメントクラウド 仮想マシン完全性・最小権限SA統制 / ISMAP 9.2',
    municipalEn: 'Digital Agency GovCloud Compute Integrity & Least Privilege / ISMAP 9.2',
    smeJa: '経産省サプライチェーン評価(サーバー権限分離・初期アカウント乱用防止)',
    smeEn: 'METI Supply-Chain Security (VM Service Account & Integrity Hardening)',
  },
  'kms/missing-key-rotation': {
    enterprise: 'SOC2 CC6.7 / ISO27001:2022 A.8.24 / CIS GCP 1.10 (KMS 90-Day Key Rotation)',
    municipalJa: 'ISMAP 10.1.2 暗号鍵ライフサイクル・定期ローテーション統制 (90日以内)',
    municipalEn: 'ISMAP 10.1.2 Cryptographic Key Rotation (<= 90 Days)',
    smeJa: '個人情報保護法第23条(暗号鍵の適切な更新・管理措置)',
    smeEn: 'APPI Art.23 (Automated Cryptographic Key Rotation)',
  },
  'run/plaintext-secret-env': {
    enterprise: 'SOC2 CC6.1 / ISO27001:2022 A.5.17 / CWE-798 (Secret Manager Reference)',
    municipalJa: 'デジタル庁ガバメントクラウド・ISMAP 9.4 シークレット平文記述禁止・KMS保護',
    municipalEn: 'Digital Agency GovCloud & ISMAP 9.4 Secret Manager Integration',
    smeJa: '経産省サプライチェーン評価(APIキー・パスワードの平文管理禁止)',
    smeEn: 'METI Supply-Chain Security (Eliminate Plaintext Env Secrets)',
  },
  'logging/unlocked-audit-bucket': {
    enterprise: 'SOC2 CC7.2 / ISO27001:2022 A.8.15 / CIS GCP 2.3 (Locked Audit Log Bucket)',
    municipalJa: '総務省ガイドライン・ISMAP 12.4 監査証跡の不変性保全 (WORMロック)',
    municipalEn: 'MIC Guideline & ISMAP 12.4 Immutable Audit Log Retention (WORM)',
    smeJa: '経産省サプライチェーン評価(インシデント証跡の改ざん防止)',
    smeEn: 'METI Supply-Chain Security (Immutable Audit Trail)',
  },
  'network/missing-cloud-armor-waf': {
    enterprise: 'SOC2 CC6.6 / ISO27001:2022 A.8.20 / NIST CSF 2.0 PR.IR-01 (Cloud Armor WAF)',
    municipalJa: '総務省ガイドライン・デジタル庁GCAS 公開Web基盤のWAF防御必須化 / ISMAP 13.1',
    municipalEn: 'MIC / Digital Agency GovCloud Public Web WAF & DDoS Defense / ISMAP 13.1',
    smeJa: 'IPA Webセキュリティ指針(外部API・ECサイトへのWAF/DDoS保護)',
    smeEn: 'IPA Web Hardening Standard (WAF & Rate-Limit Defense)',
  },
};

function getCompliance(ruleId: string): ComplianceMapping {
  return COMPLIANCE_MAP[ruleId] ?? {
    enterprise: 'SOC2 CC7.2 / ISO27001 A.8.15 / NIST DE.CM-01',
    municipalJa: '総務省ガイドライン 監査ログ・監視統制 / ISMAP 12.4',
    municipalEn: 'MIC Municipal Audit & Monitoring / ISMAP 12.4',
    smeJa: '経産省サプライチェーン評価(不正アクセス検知・証跡保全)',
    smeEn: 'METI Supply-Chain Security (Monitoring & Audit Trail)',
  };
}

const PILLARS = [
  'Firebase & Data Perimeter',
  'Identity & Workload Federation',
  'Cloud Workload & Database Hardening',
  'AI / Vertex & Runtime Threat Governance',
  'FinOps Cost Guardrails & Resilience',
] as const;

const PILLAR_JA: Record<string, string> = {
  'Firebase & Data Perimeter': 'Firebase・データ境界統制',
  'Identity & Workload Federation': 'ID・ワークロードフェデレーション (IAM/WIF)',
  'Cloud Workload & Database Hardening': 'クラウドワークロード・DB堅牢化',
  'AI / Vertex & Runtime Threat Governance': 'AI / Vertex・実行時脅威ガバナンス',
  'FinOps Cost Guardrails & Resilience': 'FinOps コスト統制・レジリエンス',
  'Scan Completeness & Input Safety': '走査完全性・入力安全性',
};

function scoreGrade(score: number, incomplete: boolean): string {
  if (incomplete) return 'INCOMPLETE';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

const WBS_RATES_BY_AUDIENCE: Record<
  ConsultingAudience,
  Record<'docs' | 'cloud' | 'appsec' | 'craft' | 'patch' | 'compliance', { jpy: number; usd: number; roleJa: string; roleEn: string }>
> = {
  sme: {
    docs: { jpy: 25_000, usd: 170, roleJa: 'リードコンサルタント', roleEn: 'Lead Consultant' },
    cloud: { jpy: 32_000, usd: 215, roleJa: 'Cloud Security Architect', roleEn: 'Cloud Security Architect' },
    appsec: { jpy: 30_000, usd: 200, roleJa: 'AppSec Engineer', roleEn: 'AppSec Engineer' },
    craft: { jpy: 35_000, usd: 235, roleJa: 'Principal Architect', roleEn: 'Principal Architect' },
    patch: { jpy: 32_000, usd: 215, roleJa: 'Staff Security Engineer', roleEn: 'Staff Security Engineer' },
    compliance: { jpy: 28_000, usd: 190, roleJa: 'Compliance Lead Auditor', roleEn: 'Compliance Lead Auditor' },
  },
  municipal: {
    docs: { jpy: 30_000, usd: 200, roleJa: 'リードコンサルタント', roleEn: 'Lead Consultant' },
    cloud: { jpy: 38_000, usd: 255, roleJa: 'Cloud Security Architect', roleEn: 'Cloud Security Architect' },
    appsec: { jpy: 35_000, usd: 235, roleJa: 'AppSec Engineer', roleEn: 'AppSec Engineer' },
    craft: { jpy: 42_000, usd: 280, roleJa: 'Principal Architect', roleEn: 'Principal Architect' },
    patch: { jpy: 38_000, usd: 255, roleJa: 'Staff Security Engineer', roleEn: 'Staff Security Engineer' },
    compliance: { jpy: 36_000, usd: 240, roleJa: 'Compliance Lead Auditor', roleEn: 'Compliance Lead Auditor' },
  },
  enterprise: {
    docs: { jpy: 35_000, usd: 240, roleJa: 'リードコンサルタント', roleEn: 'Lead Consultant' },
    cloud: { jpy: 45_000, usd: 300, roleJa: 'Cloud Security Architect', roleEn: 'Cloud Security Architect' },
    appsec: { jpy: 40_000, usd: 270, roleJa: 'AppSec Engineer', roleEn: 'AppSec Engineer' },
    craft: { jpy: 50_000, usd: 335, roleJa: 'Principal Architect', roleEn: 'Principal Architect' },
    patch: { jpy: 45_000, usd: 300, roleJa: 'Staff Security Engineer', roleEn: 'Staff Security Engineer' },
    compliance: { jpy: 45_000, usd: 300, roleJa: 'Compliance Lead Auditor', roleEn: 'Compliance Lead Auditor' },
  },
};

function roundHalfHour(raw: number): number {
  if (!Number.isFinite(raw) || raw <= 0) return 0;
  return Math.max(0.5, Math.round(raw * 2) / 2);
}

function buildWorkItem(params: {
  id: ConsultingWorkItem['id'];
  titleJa: string;
  titleEn: string;
  basisJa: string;
  basisEn: string;
  rate: { jpy: number; usd: number; roleJa: string; roleEn: string };
  hours: number;
}): ConsultingWorkItem {
  return {
    id: params.id,
    titleJa: params.titleJa,
    titleEn: params.titleEn,
    basisJa: params.basisJa,
    basisEn: params.basisEn,
    roleJa: params.rate.roleJa,
    roleEn: params.rate.roleEn,
    hours: params.hours,
    hourlyRateJpy: params.rate.jpy,
    hourlyRateUsd: params.rate.usd,
    subtotalJpy: Math.round(params.hours * params.rate.jpy),
    subtotalUsd: Math.round(params.hours * params.rate.usd),
  };
}

export function computeConsultingWbs(params: {
  graph: GraphResult;
  prover?: DualProverVerdict;
  remediations: Remediation[];
  audience: ConsultingAudience;
  shieldReport?: AuditReport;
}): ConsultingWbsEstimate {
  const { graph, prover, remediations, audience, shieldReport } = params;
  const incomplete = graph.findings.some(finding => finding.ruleId.startsWith('scan/'));
  if (incomplete) {
    return { items: [], totalHours: 0, totalJpy: 0, totalUsd: 0 };
  }

  const rates = WBS_RATES_BY_AUDIENCE[audience];
  const items: ConsultingWorkItem[] = [];
  const iacFindings = graph.findings.filter(f => !f.ruleId.startsWith('scan/'));
  const distinctIacRules = new Set(iacFindings.map(f => f.ruleId));

  // 1. Docs & Config Inventory
  const docCount = shieldReport
    ? shieldReport.docAndConfigFiles
    : new Set(iacFindings.map(f => f.location.file)).size;
  const docBytes = shieldReport ? shieldReport.docAndConfigBytes : 0;
  if (docCount > 0) {
    const docKb = Math.max(1, Math.round(docBytes / 1024));
    const hours = roundHalfHour(0.5 + docCount * 0.2 + (docBytes / 65_536) * 0.25);
    items.push(
      buildWorkItem({
        id: 'wbs-1-docs',
        titleJa: '1. 要件・設計ドキュメント／構成棚卸し',
        titleEn: '1. Docs & Configuration Inventory',
        basisJa: `文書・構成ファイル ${docCount} 件${docBytes > 0 ? ` (${docKb} KB)` : ''}`,
        basisEn: `${docCount} doc/config files${docBytes > 0 ? ` (${docKb} KB)` : ''}`,
        rate: rates.docs,
        hours,
      }),
    );
  }

  // 2. L0 Cloud IaC & Attack-Path Analysis
  const iacCounts: Record<Severity, number> = { blocker: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of iacFindings) iacCounts[f.severity]++;
  const hasCloudScope = graph.nodes.length > 0 || graph.edges.length > 0 || iacFindings.length > 0;
  if (hasCloudScope) {
    const hours = roundHalfHour(
      0.5 +
        graph.nodes.length * 0.25 +
        graph.edges.length * 0.1 +
        graph.paths.length * 0.75 +
        iacCounts.blocker * 1.5 +
        iacCounts.high * 1.0 +
        iacCounts.medium * 0.5 +
        iacCounts.low * 0.25,
    );
    items.push(
      buildWorkItem({
        id: 'wbs-2-cloud-iac',
        titleJa: '2. L0 クラウド IaC ＆ 攻撃経路解析',
        titleEn: '2. L0 Cloud IaC & Attack-Path Analysis',
        basisJa: `ノード ${graph.nodes.length} · エッジ ${graph.edges.length} · 経路 ${graph.paths.length} · 指摘 (B:${iacCounts.blocker}/H:${iacCounts.high}/M:${iacCounts.medium}/L:${iacCounts.low})`,
        basisEn: `${graph.nodes.length} nodes · ${graph.edges.length} edges · ${graph.paths.length} paths · findings (B:${iacCounts.blocker}/H:${iacCounts.high}/M:${iacCounts.medium}/L:${iacCounts.low})`,
        rate: rates.cloud,
        hours,
      }),
    );
  }

  // 3. 4-Stack Code & 1,529-Pattern Secret Audit
  const evaluatedStacks = shieldReport ? shieldReport.stackSummaries.filter(s => s.evaluated) : [];
  const stackFiles = evaluatedStacks.reduce((sum, s) => sum + s.detectedFiles, 0);
  if (
    shieldReport !== undefined &&
    (evaluatedStacks.length > 0 || shieldReport.findings.length > 0 || shieldReport.redactedSecretsCount > 0)
  ) {
    const cCrit = shieldReport.findings.filter(f => f.severity === 'critical').length;
    const cHigh = shieldReport.findings.filter(f => f.severity === 'high').length;
    const cMed = shieldReport.findings.filter(f => f.severity === 'medium').length;
    const cLow = shieldReport.findings.filter(f => f.severity === 'low').length;
    const hours = roundHalfHour(
      0.5 +
        stackFiles * 0.1 +
        evaluatedStacks.length * 0.5 +
        cCrit * 1.5 +
        cHigh * 1.0 +
        cMed * 0.5 +
        cLow * 0.2 +
        Math.min(5, shieldReport.redactedSecretsCount * 0.1),
    );
    items.push(
      buildWorkItem({
        id: 'wbs-3-code-shield',
        titleJa: '3. 4-Stack コード＆1,529種シークレット監査',
        titleEn: '3. 4-Stack Code & 1,529-Pattern Secret Audit',
        basisJa: `対象 ${stackFiles} 件 (${evaluatedStacks.length} stacks) · 指摘 (C:${cCrit}/H:${cHigh}/M:${cMed}/L:${cLow}) · マスク ${shieldReport.redactedSecretsCount} 件`,
        basisEn: `${stackFiles} files (${evaluatedStacks.length} stacks) · findings (C:${cCrit}/H:${cHigh}/M:${cMed}/L:${cLow}) · ${shieldReport.redactedSecretsCount} redacted`,
        rate: rates.appsec,
        hours,
      }),
    );
  }

  // 4. Orthogonal Craft & Testability Structure Diagnosis (LNG-CRAFT)
  if (shieldReport !== undefined && shieldReport.craftProfile.metrics.productionCodeFiles > 0) {
    const m = shieldReport.craftProfile.metrics;
    const hs = shieldReport.craftProfile.untestableHotspots.length;
    const hours = roundHalfHour(0.5 + m.productionCodeFiles * 0.08 + m.algorithmicSignalCount * 0.15 + hs * 0.75);
    items.push(
      buildWorkItem({
        id: 'wbs-4-craft',
        titleJa: '4. 直交クラフト＆テスタビリティ診断 (LNG-CRAFT)',
        titleEn: '4. Orthogonal Craft & Testability Diagnosis (LNG-CRAFT)',
        basisJa: `本番コード ${m.productionCodeFiles} 件 · アルゴリズム信号 ${m.algorithmicSignalCount} · 非対称結合 ${hs} 件`,
        basisEn: `${m.productionCodeFiles} prod files · ${m.algorithmicSignalCount} algo signals · ${hs} untestable hotspots`,
        rate: rates.craft,
        hours,
      }),
    );
  }

  // 5. Remediation Patch Synthesis & L2 AI Prover
  const propCount = remediations.length;
  const diffCount = remediations.filter(r => r.diff && r.diff.trim().length > 0).length;
  const laneCount = prover ? Object.keys(prover.lanes).length : 0;
  if (propCount > 0 || prover !== undefined) {
    const hours = roundHalfHour(
      (propCount > 0 ? 0.5 + diffCount * 0.75 + (propCount - diffCount) * 0.25 : 0) +
        (prover ? 1.5 + laneCount * 0.75 : 0),
    );
    items.push(
      buildWorkItem({
        id: 'wbs-5-patch-prover',
        titleJa: '5. 是正パッチ生成＆L2 AI Prover 検証',
        titleEn: '5. Remediation Patch Synthesis & L2 AI Prover',
        basisJa: `修正提案 ${propCount} 件 (Unified Diff ${diffCount} 件)${prover ? ` · L2 Prover (${prover.mode}, ${laneCount} 系統)` : ''}`,
        basisEn: `${propCount} proposals (${diffCount} unified diffs)${prover ? ` · L2 Prover (${prover.mode}, ${laneCount} lanes)` : ''}`,
        rate: rates.patch,
        hours,
      }),
    );
  }

  // 6. Regulatory Compliance Mapping & 30/60/90-Day Roadmap
  const hasCodeScope = evaluatedStacks.length > 0;
  if (hasCloudScope || hasCodeScope) {
    const shieldDistinctRules = shieldReport ? new Set(shieldReport.findings.map(f => f.ruleId)).size : 0;
    const ruleTypes = distinctIacRules.size + shieldDistinctRules;
    const audFactor = audience === 'enterprise' ? 1.5 : audience === 'municipal' ? 1.25 : 1.0;
    const hours = roundHalfHour((1.0 + ruleTypes * 0.5) * audFactor);
    items.push(
      buildWorkItem({
        id: 'wbs-6-compliance',
        titleJa: '6. 法規制マッピング＆30/60/90日ロードマップ設計',
        titleEn: '6. Regulatory Mapping & 30/60/90-Day Roadmap',
        basisJa: `検出ルール種別 ${ruleTypes} 種 × ${audience.toUpperCase()} 係数 (${audFactor}x)`,
        basisEn: `${ruleTypes} distinct rules × ${audience.toUpperCase()} factor (${audFactor}x)`,
        rate: rates.compliance,
        hours,
      }),
    );
  }

  const totalHours = Number(items.reduce((sum, i) => sum + i.hours, 0).toFixed(1));
  const totalJpy = items.reduce((sum, i) => sum + i.subtotalJpy, 0);
  const totalUsd = items.reduce((sum, i) => sum + i.subtotalUsd, 0);
  return { items, totalHours, totalJpy, totalUsd };
}

function computeConsultingMetrics(graph: GraphResult) {
  const counts: Record<Severity, number> = { blocker: 0, high: 0, medium: 0, low: 0, info: 0 };
  const pillarPenalties = new Map<string, number>(PILLARS.map(pillar => [pillar, 0]));
  const locusPenalties = new Map<string, { domain: string; penalty: number }>();
  const distinctRuleIds: string[] = [];
  for (const finding of graph.findings) {
    counts[finding.severity]++;
    if (!distinctRuleIds.includes(finding.ruleId)) distinctRuleIds.push(finding.ruleId);
    const domain = controlDomain(finding.ruleId);
    if (pillarPenalties.has(domain)) {
      const penalty = finding.severity === 'blocker' ? 35 : finding.severity === 'high' ? 18 : finding.severity === 'medium' ? 8 : 3;
      const scopeMatch = finding.ruleId.startsWith('firebase/')
        ? finding.message.match(/ (?:at|match) (\/[^\s.]*?)\.?$/)?.[1]
        : undefined;
      const locusKey = `${domain}:${finding.location.file}:${scopeMatch ?? finding.location.line}`;
      const prev = locusPenalties.get(locusKey);
      if (!prev || penalty > prev.penalty) {
        locusPenalties.set(locusKey, { domain, penalty });
      }
    }
  }
  for (const { domain, penalty } of locusPenalties.values()) {
    pillarPenalties.set(domain, (pillarPenalties.get(domain) ?? 0) + penalty);
  }
  const incomplete = graph.findings.some(finding => finding.ruleId.startsWith('scan/'));
  const unscoped = !incomplete && graph.nodes.length === 0 && graph.findings.length === 0;
  const pillarScores = PILLARS.map(pillar => ({
    pillar,
    score: unscoped ? 0 : Math.max(0, 100 - (pillarPenalties.get(pillar) ?? 0)),
  }));
  const rawAverage = Math.round(pillarScores.reduce((sum, item) => sum + item.score, 0) / PILLARS.length);
  const overallScore = incomplete || unscoped ? 0 : rawAverage;
  const grade = unscoped ? 'UNSCOPED' : scoreGrade(overallScore, incomplete);
  return { counts, distinctRuleIds, incomplete, unscoped, pillarScores, overallScore, grade };
}

function sanitizeMermaidLabel(raw: string): string {
  return displayText(raw)
    .replace(/["`<>]/g, "'")
    .replace(/\|/g, '/')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 56);
}

function buildMermaidTopologyLines(graph: GraphResult, lang: ReportLanguage): string[] {
  const isJa = lang === 'ja';
  const header = isJa
    ? '### ゼロトラスト目標トポロジー＆攻撃経路図 (Mermaid)'
    : '### Zero-Trust Target Topology & Attack-Path Diagram (Mermaid)';

  if (graph.paths.length === 0) {
    return [
      header,
      '```mermaid',
      'flowchart LR',
      isJa
        ? '  Internet["外部ユーザー / パートナー"] -->|"HTTPS / TLS 1.3"| WAF["External ALB + Cloud Armor WAF"]'
        : '  Internet["External Client / Partner"] -->|"HTTPS / TLS 1.3"| WAF["External ALB + Cloud Armor WAF"]',
      isJa
        ? '  WAF -->|"IAP / App Check"| Runtime["Cloud Run / GKE (Workload Identity · Non-Root)"]'
        : '  WAF -->|"IAP / App Check"| Runtime["Cloud Run / GKE (Workload Identity · Non-Root)"]',
      isJa
        ? '  Runtime -->|"PSC 閉域接続 (VPC-SC)"| Data["Cloud SQL mTLS+IAM / Vertex Model Armor / KMS CMEK"]'
        : '  Runtime -->|"Private Service Connect (VPC-SC)"| Data["Cloud SQL mTLS+IAM / Vertex Model Armor / KMS CMEK"]',
      '```',
      '',
    ];
  }

  const nodeLabelById = new Map(graph.nodes.map(n => [n.id, n.label]));
  const lines: string[] = [header, '```mermaid', 'flowchart LR'];
  const maxPaths = graph.paths.slice(0, 4);
  const emittedNodes = new Set<string>();
  const idMap = new Map<string, string>();
  const shortId = (rawId: string): string => {
    const existing = idMap.get(rawId);
    if (existing) return existing;
    const assigned = `N${idMap.size + 1}`;
    idMap.set(rawId, assigned);
    return assigned;
  };
  for (let pIdx = 0; pIdx < maxPaths.length; pIdx++) {
    const p = maxPaths[pIdx];
    const sevLabel = `${p.severity.toUpperCase()} (${p.confidence === 'confirmed' ? (isJa ? '確定' : 'confirmed') : (isJa ? '潜在' : 'potential')})`;
    for (let i = 0; i < p.nodes.length - 1; i++) {
      const fromId = shortId(p.nodes[i]);
      const toId = shortId(p.nodes[i + 1]);
      const fromText = sanitizeMermaidLabel(nodeLabelById.get(p.nodes[i]) ?? p.nodes[i]);
      const toText = sanitizeMermaidLabel(nodeLabelById.get(p.nodes[i + 1]) ?? p.nodes[i + 1]);
      const fromDecl = emittedNodes.has(fromId) ? fromId : `${fromId}["${fromText}"]`;
      const toDecl = emittedNodes.has(toId) ? toId : `${toId}["${toText}"]`;
      emittedNodes.add(fromId);
      emittedNodes.add(toId);
      const edgeTag = i === 0 ? `|"${sevLabel}"|` : '-->';
      lines.push(`  ${fromDecl} ${edgeTag === '-->' ? '-->' : `-->${edgeTag}`} ${toDecl}`);
    }
  }
  lines.push(
    isJa
      ? '  Choke["推奨遮断ゲート: VPC-SC + Cloud Armor + Keyless WIF + CMEK"] -.->|"緩和統制"| N1'
      : '  Choke["Recommended Choke Point: VPC-SC + Cloud Armor + Keyless WIF + CMEK"] -.->|"Mitigate"| N1',
    '```',
    '',
  );
  return lines;
}

export function summarizeGraphForConsulting(
  graph: GraphResult,
  shieldReport?: AuditReport,
): ConsultingPostureSummary {
  const { counts, incomplete, unscoped, pillarScores, overallScore, grade } = computeConsultingMetrics(graph);
  const wbsEnterprise = computeConsultingWbs({
    graph,
    remediations: [],
    audience: 'enterprise',
    ...(shieldReport ? { shieldReport } : {}),
  });
  const wbsMunicipal = computeConsultingWbs({
    graph,
    remediations: [],
    audience: 'municipal',
    ...(shieldReport ? { shieldReport } : {}),
  });
  const wbsSme = computeConsultingWbs({
    graph,
    remediations: [],
    audience: 'sme',
    ...(shieldReport ? { shieldReport } : {}),
  });

  return {
    cloudScanStatus: incomplete ? 'INCOMPLETE' : unscoped ? 'UNSCOPED' : 'COMPLETE',
    cloudMaturityScore: unscoped || incomplete ? null : overallScore,
    cloudGrade: grade,
    cloudFindingsCount: graph.findings.length,
    cloudBlockerCount: counts.blocker,
    cloudHighCount: counts.high,
    cloudMediumCount: counts.medium,
    attackPathsCount: graph.paths.length,
    topAttackPaths: graph.paths.slice(0, 5).map(p => ({
      severity: p.severity,
      confidence: p.confidence,
      description: localizePathJa(p.description),
    })),
    pillarScores: pillarScores.map(item => ({
      pillar: item.pillar,
      labelJa: PILLAR_JA[item.pillar] ?? item.pillar,
      score: unscoped ? null : item.score,
      grade: unscoped ? 'UNSCOPED' : scoreGrade(item.score, incomplete),
    })),
    wbsByAudience: {
      enterprise: {
        totalHours: wbsEnterprise.totalHours,
        totalJpy: wbsEnterprise.totalJpy,
        totalUsd: wbsEnterprise.totalUsd,
        workstreamCount: wbsEnterprise.items.length,
      },
      municipal: {
        totalHours: wbsMunicipal.totalHours,
        totalJpy: wbsMunicipal.totalJpy,
        totalUsd: wbsMunicipal.totalUsd,
        workstreamCount: wbsMunicipal.items.length,
      },
      sme: {
        totalHours: wbsSme.totalHours,
        totalJpy: wbsSme.totalJpy,
        totalUsd: wbsSme.totalUsd,
        workstreamCount: wbsSme.items.length,
      },
    },
  };
}

export function formatUnifiedBlueprint(
  blueprintMarkdown: string,
  shieldReport: AuditReport,
  lang: ReportLanguage,
  options?: { homeDir?: string },
): string {
  const isJa = lang === 'ja';
  const shieldUnscoped =
    shieldReport.scannedFiles === 0 ||
    shieldReport.stackSummaries.every((s) => !s.evaluated);
  const overallScoreLabel = shieldUnscoped
    ? isJa
      ? '**N/A (UNSCOPED — 評価対象のコード・構成ファイル 0 件のため未評価)**'
      : '**N/A (UNSCOPED — 0 code/stack files evaluated)**'
    : `**${shieldReport.overallDefenseScore}/100**`;

  const sectionLines: string[] = [
    blueprintMarkdown.trimEnd(),
    '',
    '---',
    '',
    isJa
      ? `## 9. 4-Stack ソースコード＆1,529種シークレット防衛シールド統合監査 (${shieldReport.repoName})`
      : `## 9. 4-Stack Source Code & 1,529-Pattern Secret Shield Unified Audit (${shieldReport.repoName})`,
    isJa
      ? `- **総合コード防御スコア**: ${overallScoreLabel}`
      : `- **Overall Code Defense Score**: ${overallScoreLabel}`,
    isJa
      ? `- **走査ファイル数**: ${shieldReport.scannedFiles} files (切り詰め: \`${shieldReport.scanTruncated}\` · 自動マスク保護機密: ${shieldReport.redactedSecretsCount} 箇所 · 所要 ${shieldReport.durationMs}ms)`
      : `- **Scanned Files**: ${shieldReport.scannedFiles} files (Truncated: \`${shieldReport.scanTruncated}\` · Redacted Secrets Protected: ${shieldReport.redactedSecretsCount} · Duration: ${shieldReport.durationMs}ms)`,
    isJa
      ? `- **エグゼクティブ予防要約**: ${shieldReport.executiveSummary}`
      : `- **Executive Preventive Summary**: ${shieldReport.executiveSummary}`,
    ...(shieldReport.decisionBrief
      ? [
          isJa
            ? `- **4-Stack スコア推移（予測）**: ${shieldReport.decisionBrief.beforeScore === null ? 'N/A (UNSCOPED)' : `${shieldReport.decisionBrief.beforeScore}/100 → ${shieldReport.decisionBrief.projectedAfterScore ?? shieldReport.decisionBrief.beforeScore}/100 (+${shieldReport.decisionBrief.projectedGain}点見込み)`} · **温度感**: ${shieldReport.decisionBrief.temperatureLabelJa}`
            : `- **4-Stack Score Projection**: ${shieldReport.decisionBrief.beforeScore === null ? 'N/A (UNSCOPED)' : `${shieldReport.decisionBrief.beforeScore}/100 -> ${shieldReport.decisionBrief.projectedAfterScore ?? shieldReport.decisionBrief.beforeScore}/100 (+${shieldReport.decisionBrief.projectedGain} pts)`} · **Temperature**: ${shieldReport.decisionBrief.temperatureLabelEn}`,
          ...(shieldReport.decisionBrief.measuredDelta
            ? [
                isJa
                  ? `- **4-Stack 実測ベースライン比**: ${shieldReport.decisionBrief.measuredDelta.beforeScore}/100 → ${shieldReport.decisionBrief.measuredDelta.afterScore}/100 (${shieldReport.decisionBrief.measuredDelta.delta >= 0 ? `+${shieldReport.decisionBrief.measuredDelta.delta}` : shieldReport.decisionBrief.measuredDelta.delta}点)`
                  : `- **4-Stack Measured Baseline Delta**: ${shieldReport.decisionBrief.measuredDelta.beforeScore}/100 -> ${shieldReport.decisionBrief.measuredDelta.afterScore}/100 (${shieldReport.decisionBrief.measuredDelta.delta >= 0 ? `+${shieldReport.decisionBrief.measuredDelta.delta}` : shieldReport.decisionBrief.measuredDelta.delta} pts)`,
              ]
            : []),
          isJa
            ? `- **4-Stack つまり何が言いたいか**: ${shieldReport.decisionBrief.bottomLineJa}`
            : `- **4-Stack Bottom Line**: ${shieldReport.decisionBrief.bottomLineEn}`,
        ]
      : []),
    '',
    isJa ? '### 4技術スタック別・防御姿勢スコア一覧' : '### 4-Stack Defense Posture Breakdown',
    isJa
      ? '| 技術スタック | 対象ファイル | 防御スコア | 指摘内訳 (Critical / High / Medium / Low) |'
      : '| Stack | Detected Files | Defense Score | Findings (Critical / High / Medium / Low) |',
    '| --- | ---: | ---: | --- |',
    ...shieldReport.stackSummaries.map((s) => {
      const hasAnyFinding = s.criticalCount + s.highCount + s.mediumCount + s.lowCount > 0;
      if (s.detectedFiles === 0 && !hasAnyFinding) {
        return isJa
          ? `| ${s.label} | 0 | N/A (対象 0件) | - |`
          : `| ${s.label} | 0 | N/A (0 files) | - |`;
      }
      return `| ${s.label} | ${s.detectedFiles} | **${s.defenseScore}/100** | C:${s.criticalCount} / H:${s.highCount} / M:${s.mediumCount} / L:${s.lowCount} |`;
    }),
    '',
    isJa
      ? '### 直交エンジニアリング・クラフト＆テスタビリティ診断 (Orthogonal Skill & Testability Archetype)'
      : '### Orthogonal Engineering Craft & Testability Archetype Diagnosis',
    isJa
      ? `- **診断アーキタイプ**: \`${shieldReport.craftProfile.archetypeId}\` — **${shieldReport.craftProfile.archetypeLabel}**`
      : `- **Diagnosed Archetype**: \`${shieldReport.craftProfile.archetypeId}\` — **${shieldReport.craftProfile.archetypeLabel}**`,
    isJa
      ? `- **構造診断サマリー**: ${shieldReport.craftProfile.diagnosisSummary}`
      : `- **Structural Diagnosis**: ${shieldReport.craftProfile.diagnosisSummary}`,
    '',
    isJa
      ? '| 直交スキル評価軸 (Orthogonal Axis) | スコア | 構造テレメトリ指標 |'
      : '| Orthogonal Evaluation Axis | Score | Structural Telemetry Metric |',
    '| --- | ---: | --- |',
    isJa
      ? `| アルゴリズム・暗号・データ構造深度 | **${shieldReport.craftProfile.dimensions.algorithmicDepthScore}/100** | アルゴリズム/暗号プリミティブ信号: ${shieldReport.craftProfile.metrics.algorithmicSignalCount} 件 |`
      : `| Algorithmic, Crypto & Data-Structure Depth | **${shieldReport.craftProfile.dimensions.algorithmicDepthScore}/100** | Algorithmic/Crypto Primitive Signals: ${shieldReport.craftProfile.metrics.algorithmicSignalCount} |`,
    isJa
      ? `| テスタビリティ・DI疎結合度 (Testability) | **${shieldReport.craftProfile.dimensions.testabilityScore}/100** | 本番コード: ${shieldReport.craftProfile.metrics.productionCodeFiles} / テスト: ${shieldReport.craftProfile.metrics.testFiles} (比率: ${shieldReport.craftProfile.metrics.testToCodeRatio}) · I/O密結合: ${shieldReport.craftProfile.metrics.coupledIoInAlgorithmicFiles} 件 |`
      : `| Testability & Dependency Injection Decoupling | **${shieldReport.craftProfile.dimensions.testabilityScore}/100** | Prod Files: ${shieldReport.craftProfile.metrics.productionCodeFiles} / Tests: ${shieldReport.craftProfile.metrics.testFiles} (Ratio: ${shieldReport.craftProfile.metrics.testToCodeRatio}) · Coupled I/O in Algo: ${shieldReport.craftProfile.metrics.coupledIoInAlgorithmicFiles} |`,
    isJa
      ? `| 決定論性・境界制御 (Determinism & Bounds) | **${shieldReport.craftProfile.dimensions.determinismScore}/100** | 非注入クロック/PRNG状態: ${shieldReport.craftProfile.metrics.uninjectedNonDeterminismFiles} 件 · 巨大Godモジュール: ${shieldReport.craftProfile.metrics.oversizedGodModules} 件 |`
      : `| Determinism & Resource Bounds | **${shieldReport.craftProfile.dimensions.determinismScore}/100** | Uninjected Clock/PRNG Files: ${shieldReport.craftProfile.metrics.uninjectedNonDeterminismFiles} · Untested God-Modules: ${shieldReport.craftProfile.metrics.oversizedGodModules} |`,
    isJa
      ? `| セキュリティ信頼境界 (Security Boundary) | **${shieldReport.craftProfile.dimensions.securityBoundaryScore}/100** | 4-Stack ゼロトラスト境界防御スコア連動 |`
      : `| Security & Trust Boundary Isolation | **${shieldReport.craftProfile.dimensions.securityBoundaryScore}/100** | Coupled with 4-Stack Zero-Trust Boundary Posture |`,
    '',
    ...(shieldReport.craftProfile.untestableHotspots.length > 0
      ? [
          isJa
            ? '#### Untestable Code / 非対称結合ホットスポット (`LNG-CRAFT-001..003`)'
            : '#### Untestable Code & Asymmetry Hotspots (`LNG-CRAFT-001..003`)',
          ...shieldReport.craftProfile.untestableHotspots.flatMap((h) => [
            `- **[\`${h.ruleId}\`]** \`${h.filePath}:${h.line}\` — **${h.title}**`,
            `  - ${h.asymmetrySignal}`,
            `  - *Refactoring*: ${h.refactoringPatch}`,
          ]),
          '',
        ]
      : []),
    isJa ? '### 4-Stack コードレベル優先指摘一覧' : '### 4-Stack Code-Level Prioritized Findings',
  ];

  if (shieldReport.findings.length === 0) {
    sectionLines.push(
      isJa
        ? '4技術スタック全体で重大な静的コード露出は検出されませんでした。'
        : 'No static code exposures were detected across the 4 technology stacks.',
    );
  } else {
    for (const f of shieldReport.findings.slice(0, 25)) {
      const t = f.triage ?? classifyFindingDecision({
        ruleId: f.ruleId,
        severity: f.severity,
        title: f.title,
        ...(f.orphanAsset !== undefined ? { orphanAsset: f.orphanAsset } : {}),
      });
      sectionLines.push(
        `- **[${f.severity.toUpperCase()} · ${isJa ? t.temperatureLabelJa : t.temperatureLabelEn}]** \`${f.filePath}:${f.line}\` — **${f.title}** (\`${f.ruleId}\` · *${f.stride}* · *${f.cwe}* · *${f.owaspAsvs}*)`,
        `  - ${f.rootCause}`,
        isJa
          ? `  - メリット: ${t.prosJa} / デメリット: ${t.consJa}`
          : `  - Pros: ${t.prosEn} / Cons: ${t.consEn}`,
      );
    }
  }

  sectionLines.push(
    '',
    isJa
      ? '### AI エージェント用・第一原理修正プロンプト'
      : '### AI Agent First-Principles Remediation Prompt',
    '```text',
    shieldReport.remediationPrompt,
    '```',
  );

  const onboarding = buildLonginusOnboardingPrompt(
    lang,
    options?.homeDir !== undefined ? { homeDir: options.homeDir } : undefined,
  );
  if (onboarding) {
    sectionLines.push('', '---', '', onboarding);
  }

  return `${sectionLines.join('\n')}\n`;
}

export function formatBlueprint(
  graph: GraphResult,
  prover?: DualProverVerdict,
  remediations: Remediation[] = [],
  lang: ReportLanguage = 'en',
  audience: ConsultingAudience = 'enterprise',
  options: BlueprintFormatOptions = {},
): string {
  const { counts, distinctRuleIds, incomplete, unscoped, pillarScores, overallScore, grade } =
    computeConsultingMetrics(graph);
  const cloudBrief =
    options.decisionBrief ??
    buildCloudDecisionBrief({
      graph,
      computeMetricsFn: computeConsultingMetrics,
      ...(options.baselineScore ? { baseline: options.baselineScore } : {}),
      ...(options.coverageLedger ? { codeFilesDetected: options.coverageLedger.deepAuditedFileCount } : {}),
    });
  const effectiveBrief = mergeCloudAndShieldDecisionBriefs(
    cloudBrief,
    options.shieldReport?.decisionBrief,
  );
  const wbs = computeConsultingWbs({
    graph,
    prover,
    remediations,
    audience,
    ...(options.shieldReport !== undefined ? { shieldReport: options.shieldReport } : {}),
  });
  const intakeSummary = `audience=${audience} grade=${grade} score=${unscoped ? 'N/A' : `${overallScore}/100`} wbsHours=${wbs.totalHours.toFixed(1)}h blocker=${counts.blocker} high=${counts.high} medium=${counts.medium} low=${counts.low} nodes=${graph.nodes.length} paths=${graph.paths.length} patches=${remediations.filter(item => item.diff).length}`;
  const destructionCert =
    options.shieldReport?.destructionCertificate &&
    verifyDestructionCertificate(options.shieldReport.destructionCertificate)
      ? options.shieldReport.destructionCertificate
      : executeZeroDiskMemoryAttestation(intakeSummary);

  if (lang === 'ja') {
    const audienceLabelJa = audience === 'municipal' ? '地方自治体・ガバメントクラウド向け（総務省三層の対策・デジタル庁基準・ISMAP対応）'
      : audience === 'sme' ? '中堅・中小企業・ひとり情シス向け（経産省サプライチェーン評価・IPA 5か条・個人情報保護法・FinOps対応）'
      : 'エンタープライズ・上場企業向け（SOC2・ISO27001・NIST CSF 2.0・全領域統合）';
    const scanStatusJa = incomplete
      ? '未完了（先に scan/* の入力診断エラーを解消してください）'
      : unscoped
        ? '⚠️ 未評価 — 対象クラウドIaC・構成ファイル未検出 (UNSCOPED: *.tf / *.rules / IAM JSON / 監査ログが 0 件のため適合証明不可)'
        : '完了 (COMPLETE)';
    const scoreLineJa = unscoped
      ? `- アーキテクチャ成熟度スコア: N/A (Grade: UNSCOPED — 構成ファイル未提出)`
      : `- アーキテクチャ成熟度スコア: ${overallScore}/100 (Grade: ${grade})`;
    const shieldEvaluated = options.shieldReport !== undefined && options.shieldReport.stackSummaries.some(s => s.evaluated);
    const codeLayerLineJa = shieldEvaluated
      ? `- アプリケーション＆シークレット層 (4-Stack Shield): ${options.shieldReport!.overallDefenseScore}/100 (走査 ${options.shieldReport!.scannedFiles} files · クラフト診断: \`${options.shieldReport!.craftProfile.archetypeId}\`)`
      : undefined;
    const roiLineJa = wbs.totalHours === 0
      ? `- 外部コンサル削減効果の試算: ¥0（実測WBS工数 0.0h — 評価対象ファイル 0 件）`
      : `- 外部コンサル削減効果の試算: ¥${wbs.totalJpy.toLocaleString('en-US')}（実測WBS工数 合計 ${wbs.totalHours.toFixed(1)}h · 実行 ${wbs.items.length} 工程を ¥0 で代替）`;
    const wbsRowsJa = wbs.items.length > 0
      ? wbs.items.map(item =>
        `| ${item.titleJa} | ${item.basisJa} | ${item.roleJa} | ${item.hours.toFixed(1)}h | ¥${item.hourlyRateJpy.toLocaleString('en-US')}/h | ¥${item.subtotalJpy.toLocaleString('en-US')} |`)
      : ['| 該当作業なし (入力 0件) | 走査対象ファイル 0 件 | - | 0.0h | ¥0/h | ¥0 |'];
    const lines = [
      '# LONGINUS — 自律型クラウド・DX・AI コンサルティング＆セキュリティ設計書',
      '',
      '## 1. エグゼクティブリスク要約（社内専属コンサルAI — 外部コンサル不要）',
      `- 対象コンサルプロファイル: ${audienceLabelJa}`,
      `- 走査ステータス: ${scanStatusJa}`,
      scoreLineJa,
      ...(codeLayerLineJa ? [codeLayerLineJa] : []),
      `- 検出件数: 合計 ${graph.findings.length} 件 (BLOCKER: ${counts.blocker}, HIGH: ${counts.high}, MEDIUM: ${counts.medium}, LOW: ${counts.low})`,
      `- 到達可能なクロス境界攻撃経路: ${graph.paths.length} 本`,
      `- 解析対象クラウド証跡 (L0 Graph): リソース/IDノード ${graph.nodes.length} 件 · 権限エッジ ${graph.edges.length} 本`,
      `- ⚠️ 静的監査の境界と免責: 本レポートは提出された静的ファイル（IaC・IAM JSON・Rules・監査ログ・ソースコード）のみの評価です。未提出の実クラウド環境設定、APIクォータ枯渇（HTTP 429）、共有トークン運用、URI長超過（HTTP 414）等のランタイム障害やSOC2実運用証跡を保証するものではありません。`,
      roiLineJa,
    ];
    if (prover) {
      lines.push(`- Sovereign Prover (${prover.mode}): ${prover.status}`);
      for (const [lane, verdict] of Object.entries(prover.lanes)) {
        lines.push(`  - ${lane} (${displayText(verdict.model)}): ${verdict.status} — ${displayText(verdict.rationale)}`);
      }
    }
    lines.push(
      '',
      '### 100点満点スコア推移・つまり何が言いたいか・改修メリット／デメリット',
      `- **スコア推移（予測）**: ${effectiveBrief.beforeScore === null ? 'N/A (UNSCOPED)' : `${effectiveBrief.beforeScore}/100 → ${effectiveBrief.projectedAfterScore ?? effectiveBrief.beforeScore}/100 (+${effectiveBrief.projectedGain}点見込み)`}`,
      `- **改修の必要性温度感**: ${effectiveBrief.temperatureLabelJa}（即時必須 ${effectiveBrief.counts.mustFix} / 推奨 ${effectiveBrief.counts.recommended} / 無理して改修不要 ${effectiveBrief.counts.optionalKeep}）`,
      ...(effectiveBrief.measuredDelta
        ? [`- **実測ベースライン比**: ${effectiveBrief.measuredDelta.beforeScore}/100 → ${effectiveBrief.measuredDelta.afterScore}/100 (${effectiveBrief.measuredDelta.delta >= 0 ? `+${effectiveBrief.measuredDelta.delta}` : effectiveBrief.measuredDelta.delta}点)`]
        : []),
      `- **つまり何が言いたいか**: ${effectiveBrief.bottomLineJa}`,
      `- **改修メリット**: ${effectiveBrief.prosSummaryJa.join(' / ')}`,
      `- **改修デメリット・注意点**: ${effectiveBrief.consSummaryJa.join(' / ')}`,
      '',
      '### 外部コンサル代替工数・費用明細（WBS 都度積算）',
      '| 作業項目 | 算定根拠 | 専門単価区分 | 工数 (h) | 単価 | 小計 |',
      '| --- | --- | --- | ---: | ---: | ---: |',
      ...wbsRowsJa,
      `| **合計** | **実行済み ${wbs.items.length} 項目** | - | **${wbs.totalHours.toFixed(1)}h** | - | **¥${wbs.totalJpy.toLocaleString('en-US')}** |`,
      '',
      '### 5領域アーキテクチャ成熟度スコアカード',
      '| コンサル評価領域 | スコア | グレード |',
      '| --- | --- | --- |',
      ...pillarScores.map(item =>
        unscoped
          ? `| ${PILLAR_JA[item.pillar] ?? item.pillar} | N/A | UNSCOPED (未提出) |`
          : `| ${PILLAR_JA[item.pillar] ?? item.pillar} | ${item.score}/100 | ${scoreGrade(item.score, incomplete)} |`),
      '',
      '### 法規制・ガイドライン自動マッピング表（総務省・デジタル庁・ISMAP ／ 経産省・IPA・個情法 ／ SOC2・ISO27001）',
      '| ルールID | 地方自治体・公共（総務省・デジタル庁・ISMAP） | 中小企業・取引先提出（経産省・IPA・個人情報保護法） | グローバル・上場企業（SOC2 / ISO27001 / NIST） |',
      '| --- | --- | --- | --- |',
      ...(distinctRuleIds.length
        ? distinctRuleIds.map(ruleId => {
          const c = getCompliance(ruleId);
          return `| \`${ruleId}\` | ${c.municipalJa} | ${c.smeJa} | ${c.enterprise} |`;
        })
        : unscoped
          ? ['| `未評価 (UNSCOPED)` | ⚠️ 構成ファイル0件（総務省・ISMAP適合証明不可） | ⚠️ 構成ファイル0件（経産省・個情法適合証明不可） | ⚠️ 構成ファイル0件（SOC2 / ISO27001 適合保証外） |']
          : ['| `静的違反なし (提出範囲内)` | 提出構成ファイル内で既知の静的違反なし（※実環境・ISMAP運用監査の代替ではありません） | 提出構成ファイル内で既知の静的違反なし（※実運用統制は別途要確認） | 提出構成ファイル内で既知の静的違反なし（※SOC2 / ISO27001 運用証跡の代替ではありません） |']),
      '',
      '## 2. 30 / 60 / 90日 自律改修ロードマップ',
      '- **フェーズ 1（1〜30日目 — 即時封じ込め＆AI Airlock 接続）**: BLOCKER および確定公開露出（Firebase Rules / Data Connect `PUBLIC` ミューテーション、`0.0.0.0/0` Cloud SQL、公開 BigQuery / Storage バケット、公開 Cloud Run / Vertex エンドポイント、静的SA鍵・ログ改ざん）を遮断し、`atlas-sovereign mcp-config --client gemini` で社内 AI の MCP サーバーを読み取り専用化する。',
      '- **フェーズ 2（31〜60日目 — ゼロトラスト境界・Model Armor・データ主権・BCP 堅牢化）**: Organization Policy（`iam.disableServiceAccountKeyCreation` / `storage.publicAccessPrevention`）強制、VPC Service Controls + Private Service Connect による閉域化、`google_model_armor_template` 導入、国内リージョン（東京 `asia-northeast1`・大阪 `asia-northeast2`）固定、Cloud SQL の `REGIONAL` HA・`TRUSTED_CLIENT_CERTIFICATE_REQUIRED`・`cloudsql.iam_authentication = "on"`・削除保護・PITR強制、Vertex AI / Vector Search / Storage への Cloud KMS HSM CMEK 設定、Binary Authorization 強制を実施する。',
      '- **フェーズ 3（61〜90日目 — 自走型 CI/CD 退行防止ゲート）**: GitHub Actions の Pull Request チェック（40桁SHA固定・WIF条件固定）に `atlas-sovereign audit` と `longinus --sarif` を組み込み、外部コンサルなしで設定・コード双方の退行を自動ブロックする。',
      '',
      '### 公式ベストプラクティス準拠・目標リファレンスアーキテクチャ (2026 Official Target Reference Architecture)',
      '| 防御レイヤー | 2026 公式 Google Cloud / Firebase 準拠基準 | 本プロファイルでの重点統制 |',
      '| :--- | :--- | :--- |',
      '| **1. ゼロトラスト境界・通信** | **VPC Service Controls** (`restricted_services` で Vertex AI / Storage / BigQuery / Secret Manager を囲い込み) + **Private Service Connect (PSC)** + External ALB + **Cloud Armor WAF** + Cloud Run `Direct VPC Egress` & `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` | ' + (audience === 'municipal' ? '総務省三層の対策・β\'モデル準拠の閉域PSC通信と国内リージョン（東京/大阪）厳格固定' : audience === 'sme' ? '公開APIへのCloud Armor適用と不要公開ポート・バケット（UBLA/PAP）の全遮断' : 'マルチプロジェクトVPC-SC境界・Cloud Armorレート制限・Secret Manager実行時注入の完全自動化') + ' |',
      '| **2. キーレスID・DB認証** | Org Policy `constraints/iam.disableServiceAccountKeyCreation` 強制 + GitHub **WIF**（`attribute.repository` 厳格一致）+ GKE `Workload Identity` & `Dataplane V2` + Cloud SQL `cloudsql.iam_authentication = "on"` & `ssl_mode = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"` | ' + (audience === 'municipal' ? '委託先SIer含めた静的SA鍵の全面廃止と特権IAM（TokenCreator/actAs）の職務分掌監査' : audience === 'sme' ? '既定SAの廃止・CI静的鍵ゼロ化による低コストな侵害連鎖遮断' : 'SOC2 CC6 / ISO 27001:2022 A.5-A.8 準拠のゼロトラストIDライフサイクル統制') + ' |',
      '| **3. ソブリンAI・Model Armor** | **Model Armor** (`google_model_armor_template`: PI/Jailbreak + Malicious URI + SDP 強制・SCC統合) + Vertex AI / Vector Search 閉域エンドポイント (`public_endpoint_enabled = false`) + **Cloud KMS HSM CMEK** (Crypto-Shredding対応) + Gemini Interactions API `store: false` + `atlas-sovereign airlock` | ' + (audience === 'municipal' ? '行政データのLLM学習非利用保証（store:false）・国内リージョン推論・CMEK即時鍵失効設計' : audience === 'sme' ? '顧客個人情報流出・プロンプト注入を無償Airlock＋Model Armorで二重防御' : 'ISO/IEC 42001:2023・NIST AI RMF / AI 600-1 準拠のAIガバナンス＆SCC一元監視') + ' |',
      '| **4. サプライチェーン・Firebase・FinOps** | **Binary Authorization** (`REQUIRE_ATTESTATION`) + Distroless `nonroot` `@sha256` 固定 + Firebase **App Check** 強制（`enforceAppCheck: true`）＆ **Data Connect `@auth(level: USER)`** + Cloud Run/Functions `max_instance_count` 上限 & 課金予算サーキットブレーカー | ' + (audience === 'municipal' ? 'ISMAP 14.2 準拠の署名済みコンテナ実行保証・Cloud SQL `REGIONAL` 震災BCP冗長化・歳出予算上限固定' : audience === 'sme' ? '経産省サプライチェーン対策評価制度の証跡自動出力・Denial-of-Wallet課金爆発防止とLifecycle費目最適化' : '全4スタックコード + IaC + SARIF PRゲートによる継続的エンジニアリング品質・FinOps統制') + ' |',
      '',
      ...buildMermaidTopologyLines(graph, 'ja'),
      '## 3. 統制ドメイン別の優先指摘一覧',
    );
    if (!graph.findings.length) {
      lines.push('解析対象の入力で指摘は検出されませんでした（指摘なし・安全性の完全な保証ではありません）。');
    } else {
      for (const finding of [...graph.findings].sort((a, b) => severityRank[a.severity] - severityRank[b.severity])) {
        const domainJa = PILLAR_JA[controlDomain(finding.ruleId)] ?? controlDomain(finding.ruleId);
        const titleJa = RULE_TITLE_JA[finding.ruleId] ?? displayText(finding.title);
        const msgJa = RULE_MESSAGE_JA[finding.ruleId] ?? displayText(finding.message);
        const deepJa = RULE_DEEP_RATIONALE_JA[finding.ruleId];
        const t = classifyFindingDecision({ ruleId: finding.ruleId, severity: finding.severity, title: titleJa });
        lines.push(`- **[${finding.severity.toUpperCase()} · ${t.temperatureLabelJa}]** \`${displayText(finding.location.file)}:${finding.location.line}\` — **${titleJa}** (\`${finding.ruleId}\` · *${domainJa}*)`);
        lines.push(`  - ${msgJa}`);
        lines.push(`  - メリット: ${t.prosJa} / デメリット: ${t.consJa}`);
        if (deepJa) lines.push(`  - ${deepJa}`);
      }
    }
    lines.push('', '## 4. 到達可能なクロス境界攻撃経路');
    if (!graph.paths.length) {
      lines.push('解析対象の入力で到達可能なクロス境界攻撃経路は検出されませんでした。');
    } else {
      for (const path of graph.paths) {
        lines.push(`- **攻撃経路 ${path.severity.toUpperCase()} (${path.confidence === 'confirmed' ? '確定' : '潜在'})**: ${localizePathJa(path.description)}`);
      }
    }
    if (remediations.length) {
      lines.push('', '## 5. レビュー専用の自動修正パッチ案');
      for (const remediation of remediations) {
        lines.push(`- **修正提案 ${remediation.findingId}** (\`${displayText(remediation.file)}\`): ${localizeRemediationJa(remediation.description)}`);
        if (remediation.diff) lines.push('```diff', remediation.diff.trimEnd(), '```');
      }
    }
    if (graph.limitations.length) {
      lines.push('', '## 6. 走査範囲と解析上の制約');
      for (const limitation of graph.limitations) lines.push(`- 制約事項: ${localizeLimitationJa(limitation)}`);
    }
    lines.push(
      '',
      '## 7. 組織別コンサル成果物＆自律実行モード（社内専属コンサルAI — Apache-2.0）',
      '- **社内専属コンサルAI即時構築（Apache-2.0、¥0／完全無料）**: `LONGINUS` を自社の AI エージェントに読み込ませるだけで、外部コンサルティングファームを一切不要にする社内専属コンサルAIを即座に構築できます。',
      '- **🏛️ 地方自治体・公共機関向け（財政課・議会予算要求＆委託先SIer指示用）**: 上記マッピング表を「総務省ガイドライン（三層の対策・β\'モデル）・デジタル庁ガバメントクラウド利用基準・ISMAP」適合根拠および庁内稟議・SIer是正指示書としてそのまま転記可能です。',
      '- **🏢 中小企業・ひとり情シス向け（大手取引先・金融機関・補助金提出用）**: 上記マッピング表を「経済産業省サプライチェーン対策評価制度・IPA情報セキュリティ5か条・個人情報保護法第23条（安全管理措置）」の取引先提出用回答シートとしてそのまま活用可能です。',
      '- **🧠 推奨最高峰 AI モデル編成（脆弱性 × 依存制約の同時最適解用）**: 複数ロックファイル・OSV CVE・非破壊制約を破綻なく同時解決するため、**`Orchestrator (Carbon)` (`gemini-pro-orchestrator`) / `Gemini 4 Carbon (High)` / `Claude Opus 5.5 (High)` (`Claude Code`)**（主力横断: `Orchestrator (Neon)` / `Claude Sonnet`）を推奨します（軽量低推論モデルは非推奨）。',
      ...(options.updateReport
        ? [
            `- **📦 /update 依存・フレームワーク最適化サマリ**: 検出スタック \`${Object.keys(options.updateReport.detectedStacks).join(', ') || 'none'}\` · フレームワーク \`${options.updateReport.detectedFrameworks.join(', ') || 'generic'}\` · OSV走査 ${options.updateReport.osvAudit.scannedPackages} 件（Tier A 安全掃除候補 ${options.updateReport.cleanup.safeAutoDelete.length} 件 / Tier B 要確認キャッシュ ${options.updateReport.cleanup.reclaimableCaches.length} 件）`,
          ]
        : []),
      ...(() => {
        const ledger = options.updateReport?.coverageLedger ?? options.shieldReport?.coverageLedger ?? options.coverageLedger;
        if (!ledger) return [];
        return [
          `- **🔍 未監査・限界の誠実開示 (Coverage Gaps — 深層SAST ${ledger.deepAuditedFileCount} 件 / 索引済み ${ledger.lockedPackagesIndexed} パッケージ)**:`,
          ...ledger.gaps.map((g) => {
            const s = g.samplePaths.length > 0 ? ` (${g.samplePaths.join(', ')})` : '';
            return `  - ⚠️ **[${g.category}]** ${g.labelJa}${s} → 推奨: ${g.actionJa}`;
          }),
        ];
      })(),
      `- **Redacted Sprint Intake Summary**: \`${intakeSummary}\``,
      '',
      '## 8. 米国国防総省規格 DoD 5220.22-M 消去＆ECDSA P-256 暗号署名入りデータ破棄証明書',
      `- **証明書ID (Certificate ID)**: \`${destructionCert.certificateId}\` (${destructionCert.issuedAt})`,
      `- **対象リポジトリ保護モード**: \`${destructionCert.targetReadOnlyMode}\``,
      `- **一時領域隔離＆暗号化規格**: \`ACL ${destructionCert.ephemeralVaultAcl}\` + \`${destructionCert.encryptionStandard}\` (SHA-256: \`${destructionCert.fernetCiphertextSha256}\`)`,
      `- **完全消去規格 (Sanitization Standard)**: \`${destructionCert.sanitizationStandard}\` (${destructionCert.passesCompleted} パス上書き完了 · 計 ${destructionCert.totalBytesOverwritten} bytes 消去 · Pass-3 SHA-256: \`${destructionCert.pass3OverwriteSha256}\`)`,
      `- **暗号署名アルゴリズム**: \`${destructionCert.signatureAlgorithm}\` (検証ステータス: \`${destructionCert.verified ? 'VERIFIED' : 'FAILED'}\`)`,
      `- **公開鍵フィンガープリント (SPKI SHA-256)**: \`${destructionCert.publicKeyFingerprintSha256}\``,
      `- **ECDSA P-256 デジタル署名 (Base64URL)**: \`${destructionCert.signatureBase64Url}\``,
    );
    if (options.includeOnboardingFooter !== false) {
      const onboarding = buildLonginusOnboardingPrompt(
        lang,
        options.homeDir !== undefined ? { homeDir: options.homeDir } : undefined,
      );
      if (onboarding) {
        lines.push('', '---', '', onboarding);
      }
    }
    return lines.join('\n') + '\n';
  }

  const audienceLabelEn = audience === 'municipal' ? 'Municipal & Public Sector (GovCloud Data Residency, Disaster BCP & ISMAP)'
    : audience === 'sme' ? 'Small & Medium Enterprise / Lean IT (Supply-Chain Security, FinOps Cost Protection & Plain-Language Playbook)'
    : 'Enterprise & Public Company (SOC2, ISO/IEC 27001, NIST CSF 2.0 & Full-Spectrum Governance)';
  const scanStatusEn = incomplete
    ? 'INCOMPLETE (resolve scan/* diagnostics first)'
    : unscoped
      ? 'UNSCOPED (0 cloud/IaC/IAM/Firebase inputs detected — cannot certify cloud posture)'
      : 'COMPLETE';
  const scoreLineEn = unscoped
    ? `- Architecture Maturity Score: N/A (Grade: UNSCOPED — 0 infrastructure inputs analyzed)`
    : `- Architecture Maturity Score: ${overallScore}/100 (Grade: ${grade})`;
  const shieldEvaluatedEn = options.shieldReport !== undefined && options.shieldReport.stackSummaries.some(s => s.evaluated);
  const codeLayerLineEn = shieldEvaluatedEn
    ? `- Application & Secret Shield Layer (4-Stack): ${options.shieldReport!.overallDefenseScore}/100 (${options.shieldReport!.scannedFiles} files · Craft Archetype: \`${options.shieldReport!.craftProfile.archetypeId}\`)`
    : undefined;
  const roiLineEn = wbs.totalHours === 0
    ? `- Estimated External Consulting Equivalent Saved: $0 (0.0h — 0 auditable files submitted)`
    : `- Estimated External Consulting Equivalent Saved: $${wbs.totalUsd.toLocaleString('en-US')} (${wbs.totalHours.toFixed(1)}h across ${wbs.items.length} WBS workstreams displaced for $0)`;
  const wbsRowsEn = wbs.items.length > 0
    ? wbs.items.map(item =>
      `| ${item.titleEn} | ${item.basisEn} | ${item.roleEn} | ${item.hours.toFixed(1)}h | $${item.hourlyRateUsd.toLocaleString('en-US')}/h | $${item.subtotalUsd.toLocaleString('en-US')} |`)
    : ['| None (0 Inputs) | 0 auditable files submitted | - | 0.0h | $0/h | $0 |'];
  const lines = [
    '# LONGINUS — Autonomous Cloud/DX/AI Consulting & Security Blueprint',
    '',
    '## 1. Executive Risk Summary (In-House Consulting AI — Zero External Consultants Needed)',
    `- Consulting Profile: ${audienceLabelEn}`,
    `- Scan Status: ${scanStatusEn}`,
    scoreLineEn,
    ...(codeLayerLineEn ? [codeLayerLineEn] : []),
    `- Findings: ${graph.findings.length} total (BLOCKER: ${counts.blocker}, HIGH: ${counts.high}, MEDIUM: ${counts.medium}, LOW: ${counts.low})`,
    `- Reachable Cross-Boundary Attack Paths: ${graph.paths.length}`,
    `- Analyzed Cloud/IaC Evidence (L0 Graph): ${graph.nodes.length} resource/identity nodes · ${graph.edges.length} permission edges`,
    `- Scope & Runtime Disclaimer: Reflects static analysis of submitted files only; does NOT certify unsubmitted live cloud state, API quota exhaustion (HTTP 429), shared runtime tokens, or runtime protocol errors (HTTP 414).`,
    roiLineEn,
  ];
  if (prover) {
    lines.push(`- Sovereign Prover (${prover.mode}): ${prover.status}`);
    for (const [lane, verdict] of Object.entries(prover.lanes)) {
      lines.push(`  - ${lane} (${displayText(verdict.model)}): ${verdict.status} — ${displayText(verdict.rationale)}`);
    }
  }
  lines.push(
    '',
    '### 100-Point Score (Before -> After), Bottom Line & Trade-offs',
    `- **Score Projection**: ${effectiveBrief.beforeScore === null ? 'N/A (UNSCOPED)' : `${effectiveBrief.beforeScore}/100 -> ${effectiveBrief.projectedAfterScore ?? effectiveBrief.beforeScore}/100 (+${effectiveBrief.projectedGain} pts)`}`,
    `- **Necessity Temperature**: ${effectiveBrief.temperatureLabelEn} (must-fix ${effectiveBrief.counts.mustFix} / recommended ${effectiveBrief.counts.recommended} / optional ${effectiveBrief.counts.optionalKeep})`,
    ...(effectiveBrief.measuredDelta
      ? [`- **Measured Baseline Delta**: ${effectiveBrief.measuredDelta.beforeScore}/100 -> ${effectiveBrief.measuredDelta.afterScore}/100 (${effectiveBrief.measuredDelta.delta >= 0 ? `+${effectiveBrief.measuredDelta.delta}` : effectiveBrief.measuredDelta.delta} pts)`]
      : []),
    `- **Bottom Line**: ${effectiveBrief.bottomLineEn}`,
    `- **Pros**: ${effectiveBrief.prosSummaryEn.join(' / ')}`,
    `- **Cons / Trade-offs**: ${effectiveBrief.consSummaryEn.join(' / ')}`,
    '',
    '### External Consulting WBS Effort & Fee Breakdown',
    '| Work Item | Basis | Specialist Role | Effort (h) | Rate | Subtotal |',
    '| --- | --- | --- | ---: | ---: | ---: |',
    ...wbsRowsEn,
    `| **Total** | **${wbs.items.length} executed workstreams** | - | **${wbs.totalHours.toFixed(1)}h** | - | **$${wbs.totalUsd.toLocaleString('en-US')}** |`,
    '',
    '### 5-Pillar Architecture Maturity Scorecard',
    '| Consulting Pillar | Score | Grade |',
    '| --- | --- | --- |',
    ...pillarScores.map(item =>
      unscoped
        ? `| ${item.pillar} | N/A | UNSCOPED |`
        : `| ${item.pillar} | ${item.score}/100 | ${scoreGrade(item.score, incomplete)} |`),
    '',
    '### Regulatory & Framework Compliance Mapping (Enterprise SOC2/ISO27001, Municipal GovCloud/ISMAP & SME Supply-Chain)',
    '| Rule ID | Enterprise (SOC2 / ISO27001 / NIST CSF 2.0) | Municipal & Public Sector (GovCloud / ISMAP) | SME & Supply-Chain Partner Readiness |',
    '| --- | --- | --- | --- |',
    ...(distinctRuleIds.length
      ? distinctRuleIds.map(ruleId => {
        const c = getCompliance(ruleId);
        return `| \`${ruleId}\` | ${c.enterprise} | ${c.municipalEn} | ${c.smeEn} |`;
      })
      : unscoped
        ? ['| `UNSCOPED (0 Inputs)` | Not Evaluated — 0 inputs submitted (cannot claim SOC2/ISO27001 alignment) | Not Evaluated — 0 GovCloud/ISMAP inputs submitted | Not Evaluated — 0 supply-chain IaC inputs submitted |']
        : ['| `No Static Violations (In-Scope)` | No static misconfigurations in analyzed files (not a live SOC2/ISO27001 operational certification) | No static misconfigurations in analyzed files (verify live GovCloud/ISMAP controls) | No static misconfigurations in analyzed files (verify runtime operational controls) |']),
    '',
    '## 2. Autonomous 30 / 60 / 90-Day Remediation Roadmap',
    '- **Phase 1 (Day 1-30 — Immediate Containment & AI Airlock)**: Eliminate BLOCKER and confirmed public exposures (Firebase Rules / Data Connect `PUBLIC` mutations, 0.0.0.0/0 Cloud SQL, public BigQuery/Storage buckets, public Cloud Run / Vertex endpoints, static SA keys, logging tampering) and wrap internal AI MCP servers with `atlas-sovereign mcp-config --client gemini`.',
    '- **Phase 2 (Day 31-60 — Zero-Trust Perimeter, Model Armor, Sovereignty, BCP & FinOps Hardening)**: Enforce Organization Policies (`iam.disableServiceAccountKeyCreation`, `storage.publicAccessPrevention`), establish VPC Service Controls + Private Service Connect perimeters, deploy `google_model_armor_template` prompt/PII filters, enforce Cloud SQL `REGIONAL` HA + `TRUSTED_CLIENT_CERTIFICATE_REQUIRED` + `cloudsql.iam_authentication` + PITR, apply Cloud KMS HSM CMEK across Storage/Vertex AI/Vector Search, enable GKE Workload Identity & Binary Authorization (`REQUIRE_ATTESTATION`), cap serverless `max_instance_count`, and pin GitHub WIF / Actions.',
    '- **Phase 3 (Day 61-90 — Continuous Self-Driving CI/CD Gate)**: Enforce `atlas-sovereign audit` and `longinus --sarif` in 40-char SHA-pinned GitHub Actions pull-request checks so posture drift is blocked automatically without external consultants.',
    '',
    '### 2026 Official Google Cloud, Firebase & Sovereign AI Reference Architecture',
    '| Control Layer | Official 2026 Google Cloud / Firebase Baseline | Profile-Specific Priority |',
    '| :--- | :--- | :--- |',
    '| **1. Zero-Trust Perimeter** | **VPC Service Controls** (protecting Vertex AI, Storage, BigQuery, Secret Manager) + **Private Service Connect (PSC)** + External ALB + **Cloud Armor WAF** + Cloud Run Direct VPC Egress & `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` | ' + (audience === 'municipal' ? 'GovCloud isolated PSC routing and strict domestic region pinning (`asia-northeast1` / `asia-northeast2`)' : audience === 'sme' ? 'Cloud Armor front-door rate limiting and Storage Uniform Bucket-Level Access + enforced Public Access Prevention' : 'Cross-project VPC-SC exfiltration perimeter with automated Secret Manager runtime injection') + ' |',
    '| **2. Keyless Identity & DB Auth** | Org Policy `constraints/iam.disableServiceAccountKeyCreation` + pinned GitHub **WIF** (`attribute.repository`) + GKE **Workload Identity** & **Dataplane V2** + Cloud SQL `cloudsql.iam_authentication = "on"` & `TRUSTED_CLIENT_CERTIFICATE_REQUIRED` | ' + (audience === 'municipal' ? 'Zero static SA JSON keys across SIer/contractor workflows and separation of duties on impersonation IAM' : audience === 'sme' ? 'Immediate static key elimination and removal of default Compute/Cloud Build service accounts' : 'SOC2 CC6 / ISO/IEC 27001:2022 A.5-A.8 continuous IAM & database authentication governance') + ' |',
    '| **3. Sovereign AI & Model Armor** | **Model Armor** (`google_model_armor_template` PI/Jailbreak, Malicious URI, SDP -> SCC) + Private Vertex AI & Vector Search (`public_endpoint_enabled = false`) + **Cloud KMS HSM CMEK** + Gemini Interactions API `store: false` + `atlas-sovereign airlock` | ' + (audience === 'municipal' ? 'Zero training retention (`store:false`), domestic inference endpoints, and instant CMEK crypto-shredding' : audience === 'sme' ? 'Dual-layer prompt injection & PII redaction via zero-cost Airlock + Model Armor' : 'ISO/IEC 42001:2023 & NIST AI RMF / AI 600-1 AI risk governance integrated with SCC') + ' |',
    '| **4. Supply Chain, Firebase & FinOps** | **Binary Authorization** (`REQUIRE_ATTESTATION`) + Distroless `nonroot` `@sha256` + Firebase **App Check** (`enforceAppCheck: true`) & **Data Connect `@auth(level: USER)`** + `max_instance_count` & billing budget circuit breakers | ' + (audience === 'municipal' ? 'ISMAP 14.2 signed container attestation, Cloud SQL `REGIONAL` disaster BCP HA, and public budget caps' : audience === 'sme' ? 'Partner supply-chain security attestation, Denial-of-Wallet protection, and Storage lifecycle cost control' : 'Continuous 4-stack Shield + L0 IaC SARIF CI/CD gating with zero runtime regressions') + ' |',
    '',
    ...buildMermaidTopologyLines(graph, 'en'),
    '## 3. Prioritized Findings & Control Domains',
  );
  if (!graph.findings.length) {
    lines.push('No findings in the analyzed inputs; this is not a completeness guarantee.');
  } else {
    for (const finding of [...graph.findings].sort((a, b) => severityRank[a.severity] - severityRank[b.severity])) {
      const deepEn = RULE_DEEP_RATIONALE_EN[finding.ruleId];
      const t = classifyFindingDecision({ ruleId: finding.ruleId, severity: finding.severity, title: finding.title });
      lines.push(`- **[${finding.severity.toUpperCase()} · ${t.temperatureLabelEn}]** \`${displayText(finding.location.file)}:${finding.location.line}\` — **${displayText(finding.title)}** (\`${finding.ruleId}\` · *${controlDomain(finding.ruleId)}*)`);
      lines.push(`  - ${displayText(finding.message)}`);
      lines.push(`  - Pros: ${t.prosEn} / Cons: ${t.consEn}`);
      if (deepEn) lines.push(`  - ${deepEn}`);
    }
  }
  lines.push('', '## 4. Reachable Cross-Boundary Attack Paths');
  if (!graph.paths.length) {
    lines.push('No reachable cross-boundary attack paths were enumerated in the analyzed inputs.');
  } else {
    for (const path of graph.paths) {
      lines.push(`- **PATH ${path.severity.toUpperCase()} (${path.confidence})**: ${displayText(path.description)}`);
    }
  }
  if (remediations.length) {
    lines.push('', '## 5. Review-Only Remediation Proposals');
    for (const remediation of remediations) {
      lines.push(`- **PROPOSAL ${remediation.findingId}** (\`${displayText(remediation.file)}\`): ${displayText(remediation.description)}`);
      if (remediation.diff) lines.push('```diff', remediation.diff.trimEnd(), '```');
    }
  }
  if (graph.limitations.length) {
    lines.push('', '## 6. Scan Scope & Limitations');
    for (const limitation of graph.limitations) lines.push(`- LIMITATION: ${displayText(limitation)}`);
  }
  lines.push(
    '',
    '## 7. Execution Mode & Audience Deliverables (In-House Consulting AI — Apache-2.0)',
    '- **Instant In-House Consulting AI (Apache-2.0, $0 / Free)**: Load `LONGINUS` into your company\'s AI agent to instantly build an enterprise, municipal, or SME Cloud/DX/AI consulting AI in-house, making external consulting firms completely unnecessary.',
    '- **Municipal & Public Sector Deliverable (`--audience municipal`)**: Directly maps findings to Government Cloud data residency, disaster BCP multi-zone HA, and ISMAP controls for budget proposals and vendor RFP verification.',
    '- **SME & Supply-Chain Deliverable (`--audience sme`)**: Provides a plain-language 3-step remediation prescription, FinOps monthly cloud bill protection, and partner security assessment evidence.',
    '- **Recommended Frontier AI Models (Dependency x Security Optimal Synthesis)**: For solving multi-lockfile SemVer constraints, OSV CVEs, and zero-regression security patches simultaneously, use **`Orchestrator (Carbon)` (`gemini-pro-orchestrator`)**, **`Gemini 4 Carbon (High)`**, or **`Claude Opus 5.5 (High)` (`Claude Code`)** (cross-file workhorse: `Orchestrator (Neon)` / `Claude Sonnet`).',
    ...(options.updateReport
      ? [
          `- **/update Dependency & Cleanup Preflight**: Stacks \`${Object.keys(options.updateReport.detectedStacks).join(', ') || 'none'}\` · Frameworks \`${options.updateReport.detectedFrameworks.join(', ') || 'generic'}\` · ${options.updateReport.osvAudit.scannedPackages} locked packages indexed (Tier A temp ${options.updateReport.cleanup.safeAutoDelete.length} / Tier B caches ${options.updateReport.cleanup.reclaimableCaches.length})`,
        ]
      : []),
    ...(() => {
      const ledger = options.updateReport?.coverageLedger ?? options.shieldReport?.coverageLedger ?? options.coverageLedger;
      if (!ledger) return [];
      return [
        `- **Unaudited & Static-Scope Disclosure (${ledger.deepAuditedFileCount} deep SAST source files · ${ledger.lockedPackagesIndexed} locked packages indexed)**:`,
        ...ledger.gaps.map((g) => {
          const s = g.samplePaths.length > 0 ? ` (${g.samplePaths.join(', ')})` : '';
          return `  - [${g.category}] ${g.labelEn}${s} -> Action: ${g.actionEn}`;
        }),
      ];
    })(),
    `- **Redacted Sprint Intake Summary**: \`${intakeSummary}\``,
    '',
    '## 8. DoD 5220.22-M 3-Pass Sanitization & ECDSA P-256 Signed Certificate of Data Destruction',
    `- **Certificate ID**: \`${destructionCert.certificateId}\` (${destructionCert.issuedAt})`,
    `- **Target Repository Protection**: \`${destructionCert.targetReadOnlyMode}\``,
    `- **Ephemeral Vault & Encryption**: \`ACL ${destructionCert.ephemeralVaultAcl}\` + \`${destructionCert.encryptionStandard}\` (SHA-256: \`${destructionCert.fernetCiphertextSha256}\`)`,
    `- **Sanitization Standard**: \`${destructionCert.sanitizationStandard}\` (${destructionCert.passesCompleted} passes completed · ${destructionCert.totalBytesOverwritten} total bytes overwritten · Pass-3 SHA-256: \`${destructionCert.pass3OverwriteSha256}\`)`,
    `- **Signature Algorithm**: \`${destructionCert.signatureAlgorithm}\` (Verification Status: \`${destructionCert.verified ? 'VERIFIED' : 'FAILED'}\`)`,
    `- **Public Key Fingerprint (SPKI SHA-256)**: \`${destructionCert.publicKeyFingerprintSha256}\``,
    `- **ECDSA P-256 Digital Signature (Base64URL)**: \`${destructionCert.signatureBase64Url}\``,
  );
  if (options.includeOnboardingFooter !== false) {
    const onboarding = buildLonginusOnboardingPrompt(
      lang,
      options.homeDir !== undefined ? { homeDir: options.homeDir } : undefined,
    );
    if (onboarding) {
      lines.push('', '---', '', onboarding);
    }
  }
  return lines.join('\n') + '\n';
}
